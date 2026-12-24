from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

_P = 2 ** 255 - 19
_A24 = 121665
_BASE_U = (9).to_bytes(32, "little")
_IDENTITY_FORMAT = "noxis-messenger-identity-v1"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    raw = str(text or "").strip()
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return base64.urlsafe_b64decode(raw.encode("ascii"))


def _clamp_scalar(raw: bytes) -> bytes:
    if len(raw) != 32:
        raise ValueError("X25519 private key must be 32 bytes")
    out = bytearray(raw)
    out[0] &= 248
    out[31] &= 127
    out[31] |= 64
    return bytes(out)


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    mask = -int(bool(swap))
    dummy = mask & (x_2 ^ x_3)
    return x_2 ^ dummy, x_3 ^ dummy


def x25519(private_key: bytes, peer_public_key: bytes) -> bytes:
    """Pure-Python RFC 7748 X25519.

    The implementation intentionally uses only Python integer arithmetic so it
    works in the Android build where the native ``cryptography`` extension is
    not bundled. It is not used for bulk data; only 32-byte key agreement.
    """
    scalar_bytes = _clamp_scalar(bytes(private_key))
    if len(peer_public_key) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    scalar = int.from_bytes(scalar_bytes, "little")
    x_1 = int.from_bytes(peer_public_key, "little") & ((1 << 255) - 1)
    if x_1 >= _P:
        x_1 %= _P

    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    for bit_index in range(254, -1, -1):
        bit = (scalar >> bit_index) & 1
        swap ^= bit
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = bit

        a = (x_2 + z_2) % _P
        aa = (a * a) % _P
        b = (x_2 - z_2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x_3 = ((da + cb) ** 2) % _P
        z_3 = (x_1 * ((da - cb) ** 2)) % _P
        x_2 = (aa * bb) % _P
        z_2 = (e * (aa + _A24 * e)) % _P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    result = (x_2 * pow(z_2, _P - 2, _P)) % _P
    shared = int(result).to_bytes(32, "little")
    if hmac.compare_digest(shared, b"\x00" * 32):
        raise ValueError("X25519 rejected all-zero shared secret")
    return shared


def public_from_private(private_key: bytes) -> bytes:
    return x25519(private_key, _BASE_U)


def _hkdf_sha256(ikm: bytes, *, info: bytes, salt: bytes = b"", length: int = 32) -> bytes:
    if length <= 0 or length > 255 * hashlib.sha256().digest_size:
        raise ValueError("invalid HKDF output length")
    actual_salt = salt or (b"\x00" * hashlib.sha256().digest_size)
    prk = hmac.new(actual_salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    previous = b""
    counter = 1
    while len(out) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(previous)
        counter += 1
    return bytes(out[:length])


def _aead_class():
    try:
        from noxis_crypto_aead import ChaCha20Poly1305  # type: ignore
        return ChaCha20Poly1305
    except Exception:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # type: ignore
            return ChaCha20Poly1305
        except Exception as exc:  # pragma: no cover - only if base package is broken
            raise RuntimeError("ChaCha20-Poly1305 backend is unavailable") from exc


def _aead_encrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    cls = _aead_class()
    return bytes(cls(bytes(key)).encrypt(bytes(nonce), bytes(data), bytes(aad)))


def _aead_decrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    cls = _aead_class()
    return bytes(cls(bytes(key)).decrypt(bytes(nonce), bytes(data), bytes(aad)))


@dataclass(frozen=True)
class BridgeIdentity:
    local_uid: str
    device_id: str
    display_name: str
    private_key_b64: str
    public_key_b64: str
    created_at: int
    server_user_id: str = ""
    invite_code: str = ""
    device_token: str = ""
    telegram_account_id: str = ""
    account_login: str = ""

    def private_key_bytes(self) -> bytes:
        return _unb64(self.private_key_b64)

    def public_key_bytes(self) -> bytes:
        return _unb64(self.public_key_b64)

    def auth_packet(self) -> dict[str, str]:
        return {
            "user_id": self.server_user_id,
            "device_id": self.device_id,
            "device_token": self.device_token,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": _IDENTITY_FORMAT,
            "local_uid": self.local_uid,
            "device_id": self.device_id,
            "display_name": self.display_name,
            "private_key_b64": self.private_key_b64,
            "public_key_b64": self.public_key_b64,
            "created_at": int(self.created_at),
            "server_user_id": self.server_user_id,
            "invite_code": self.invite_code,
            "device_token": self.device_token,
            "telegram_account_id": self.telegram_account_id,
            "account_login": self.account_login,
        }


def _data_root() -> Path:
    try:
        from tgexport_core.paths import get_paths  # type: ignore
        root = Path(get_paths().data_root)
    except Exception:
        root = Path(os.environ.get("NOXIS_DATA_ROOT") or (Path.home() / ".noxis"))
    root = root.expanduser().resolve() / "noxis_messenger"
    root.mkdir(parents=True, exist_ok=True)
    return root


def identity_path() -> Path:
    return _data_root() / "identity.json"


def identity_profile_path(telegram_account_id: str) -> Path:
    account = str(telegram_account_id or "").strip()
    if not account:
        raise ValueError("telegram_account_id is required")
    key = hashlib.sha256(account.encode("utf-8")).hexdigest()[:24]
    root = _data_root() / "account_identities"
    root.mkdir(parents=True, exist_ok=True)
    return root / f"identity-{key}.json"


def noxis_identity_profile_path(account_key: str) -> Path:
    """Return an identity profile path keyed by the NØXIS account, not transport id.

    ``account_key`` is normally a login before authentication and the stable
    NØXIS user id after authentication. Only a SHA-256 prefix is used on disk.
    """
    key_raw = str(account_key or "").strip().casefold()
    if not key_raw:
        raise ValueError("NØXIS account key is required")
    key = hashlib.sha256(("noxis:" + key_raw).encode("utf-8")).hexdigest()[:32]
    root = _data_root() / "noxis_account_identities"
    root.mkdir(parents=True, exist_ok=True)
    return root / f"identity-{key}.json"


def stash_noxis_identity_profile(identity: Optional[BridgeIdentity] = None) -> Optional[Path]:
    identity = identity or load_identity()
    if identity is None:
        return None
    account_key = str(identity.server_user_id or identity.account_login or "").strip()
    if not account_key:
        return None
    target = noxis_identity_profile_path(account_key)
    _atomic_json(target, identity.to_dict())
    return target


def activate_noxis_user_profile(user_id: str, display_name: str = "") -> BridgeIdentity:
    """Activate the local E2EE/device identity for a known NØXIS user id.

    Transport-bound authentication learns ``user_id`` from the already
    authenticated Telegram/VK route before the password is submitted. This lets
    one device keep separate cryptographic identities for different NØXIS
    accounts without inventing a textual account login.
    """
    uid = str(user_id or "").strip()
    if not uid:
        raise ValueError("NØXIS user_id is required")
    current = load_identity()
    if current is not None and str(current.server_user_id or "") == uid:
        desired = str(display_name or "").strip()
        if desired and desired != current.display_name:
            payload = current.to_dict(); payload.pop("format", None); payload["display_name"] = desired
            current = BridgeIdentity(**payload); save_identity(current)
        stash_noxis_identity_profile(current)
        return current
    if current is not None:
        stash_noxis_identity_profile(current)
        stash_identity_profile(current)
    profile = noxis_identity_profile_path(uid)
    if profile.exists():
        try:
            raw = json.loads(profile.read_text(encoding="utf-8"))
        except Exception:
            raw = None
        restored = _identity_from_dict(raw) if isinstance(raw, dict) else None
        if restored is not None:
            payload = restored.to_dict(); payload.pop("format", None)
            payload["server_user_id"] = uid
            payload["account_login"] = ""
            desired = str(display_name or "").strip()
            if desired:
                payload["display_name"] = desired
            restored = BridgeIdentity(**payload)
            save_identity(restored); stash_noxis_identity_profile(restored)
            return restored
    fresh = rotate_identity(str(display_name or "").strip() or "NØXIS User", reason="noxis-user-switch")
    payload = fresh.to_dict(); payload.pop("format", None); payload["server_user_id"] = uid; payload["account_login"] = ""
    fresh = BridgeIdentity(**payload)
    save_identity(fresh); stash_noxis_identity_profile(fresh)
    return fresh


def activate_noxis_login_profile(login: str, display_name: str = "") -> BridgeIdentity:
    """Activate a device identity for a NØXIS login without using Telegram state."""
    account_login = str(login or "").strip()
    if not account_login:
        raise ValueError("NØXIS login is required")
    current = load_identity()
    if current is not None and str(current.account_login or "").casefold() == account_login.casefold():
        desired = str(display_name or "").strip()
        if desired and desired != current.display_name:
            payload = current.to_dict(); payload.pop("format", None); payload["display_name"] = desired
            current = BridgeIdentity(**payload)
            save_identity(current)
        stash_noxis_identity_profile(current)
        return current
    if current is not None:
        stash_noxis_identity_profile(current)
        stash_identity_profile(current)
    profile = noxis_identity_profile_path(account_login)
    if profile.exists():
        try:
            raw = json.loads(profile.read_text(encoding="utf-8"))
        except Exception:
            raw = None
        restored = _identity_from_dict(raw) if isinstance(raw, dict) else None
        if restored is not None:
            payload = restored.to_dict(); payload.pop("format", None)
            payload["account_login"] = account_login
            desired = str(display_name or "").strip()
            if desired:
                payload["display_name"] = desired
            restored = BridgeIdentity(**payload)
            save_identity(restored)
            stash_noxis_identity_profile(restored)
            return restored
    fresh = rotate_identity(str(display_name or "").strip() or "NØXIS User", reason="noxis-account-switch")
    payload = fresh.to_dict(); payload.pop("format", None); payload["account_login"] = account_login
    fresh = BridgeIdentity(**payload)
    save_identity(fresh)
    stash_noxis_identity_profile(fresh)
    return fresh


def _atomic_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + f".{secrets.token_hex(4)}.tmp")
    try:
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temp, path)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
    finally:
        try:
            temp.unlink(missing_ok=True)
        except Exception:
            pass


def _identity_from_dict(raw: Dict[str, Any]) -> Optional[BridgeIdentity]:
    try:
        identity = BridgeIdentity(
            local_uid=str(raw.get("local_uid") or ""),
            device_id=str(raw.get("device_id") or ""),
            display_name=str(raw.get("display_name") or "NØXIS User"),
            private_key_b64=str(raw.get("private_key_b64") or ""),
            public_key_b64=str(raw.get("public_key_b64") or ""),
            created_at=int(raw.get("created_at") or 0),
            server_user_id=str(raw.get("server_user_id") or ""),
            invite_code=str(raw.get("invite_code") or ""),
            device_token=str(raw.get("device_token") or ""),
            telegram_account_id=str(raw.get("telegram_account_id") or ""),
            account_login=str(raw.get("account_login") or ""),
        )
        if len(identity.private_key_bytes()) != 32 or len(identity.public_key_bytes()) != 32:
            return None
        if not hmac.compare_digest(public_from_private(identity.private_key_bytes()), identity.public_key_bytes()):
            return None
        return identity
    except Exception:
        return None


def load_identity() -> Optional[BridgeIdentity]:
    path = identity_path()
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    return _identity_from_dict(raw) if isinstance(raw, dict) else None


def save_identity(identity: BridgeIdentity) -> None:
    if _identity_from_dict(identity.to_dict()) is None:
        raise ValueError("invalid NØXIS Messenger identity")
    _atomic_json(identity_path(), identity.to_dict())


def save_device_session(previous: BridgeIdentity, updated: BridgeIdentity) -> None:
    """Keep aliases of this device consistent without replacing E2EE keys."""
    root = _data_root()
    for folder in ("account_identities", "noxis_account_identities"):
        for path in (root / folder).glob("identity-*.json"):
            try:
                raw = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            if (str(raw.get("device_id") or "") == previous.device_id
                    and str(raw.get("public_key_b64") or "") == previous.public_key_b64
                    and str(raw.get("server_user_id") or "") == previous.server_user_id):
                _atomic_json(path, updated.to_dict())
    save_identity(updated)
    stash_identity_profile(updated)
    stash_noxis_identity_profile(updated)


def stash_identity_profile(identity: Optional[BridgeIdentity] = None) -> Optional[Path]:
    identity = identity or load_identity()
    if identity is None or not str(identity.telegram_account_id or "").strip():
        return None
    target = identity_profile_path(identity.telegram_account_id)
    _atomic_json(target, identity.to_dict())
    return target


def activate_identity_profile(telegram_account_id: str, display_name: str = "") -> BridgeIdentity:
    account = str(telegram_account_id or "").strip()
    if not account:
        raise ValueError("telegram_account_id is required")
    current = load_identity()
    if current is not None and str(current.telegram_account_id or "") == account:
        desired = str(display_name or "").strip()
        if desired and desired != current.display_name:
            payload = current.to_dict(); payload.pop("format", None); payload["display_name"] = desired
            current = BridgeIdentity(**payload)
            save_identity(current)
            stash_identity_profile(current)
        return current
    if current is not None:
        stash_identity_profile(current)
    profile = identity_profile_path(account)
    if profile.exists():
        try:
            raw = json.loads(profile.read_text(encoding="utf-8"))
        except Exception:
            raw = None
        restored = _identity_from_dict(raw) if isinstance(raw, dict) else None
        if restored is not None and str(restored.telegram_account_id or "") == account:
            desired = str(display_name or "").strip()
            if desired and desired != restored.display_name:
                payload = restored.to_dict(); payload.pop("format", None); payload["display_name"] = desired
                restored = BridgeIdentity(**payload)
            save_identity(restored)
            stash_identity_profile(restored)
            return restored
    fresh = rotate_identity(str(display_name or "").strip() or "NØXIS User", reason="telegram-account-switch")
    payload = fresh.to_dict(); payload.pop("format", None); payload["telegram_account_id"] = account
    fresh = BridgeIdentity(**payload)
    save_identity(fresh)
    stash_identity_profile(fresh)
    return fresh


def _new_identity(display_name: str = "") -> BridgeIdentity:
    private_key = _clamp_scalar(os.urandom(32))
    public_key = public_from_private(private_key)
    identity = BridgeIdentity(
        local_uid="nxlocal_" + uuid.uuid4().hex[:20],
        device_id="nxdev_" + uuid.uuid4().hex,
        display_name=str(display_name or "").strip() or "NØXIS User",
        private_key_b64=_b64(private_key),
        public_key_b64=_b64(public_key),
        created_at=int(time.time()),
    )
    return identity


def create_identity(display_name: str = "") -> BridgeIdentity:
    identity = _new_identity(display_name)
    save_identity(identity)
    return identity


def select_noxis_user_identity(user_id: str, display_name: str = "") -> BridgeIdentity:
    """Prepare account keys without activating a profile before authentication."""
    current = load_identity()
    candidate = current if current and current.server_user_id == user_id else None
    if candidate is None:
        path = noxis_identity_profile_path(user_id)
        if path.is_file():
            candidate = _identity_from_dict(json.loads(path.read_text("utf-8")))
    candidate = candidate or _new_identity(display_name)
    payload = candidate.to_dict(); payload.pop("format", None)
    payload.update(server_user_id=user_id, account_login="")
    if display_name:
        payload["display_name"] = display_name
    return BridgeIdentity(**payload)


def ensure_identity(display_name: str = "") -> BridgeIdentity:
    identity = load_identity()
    if identity is None:
        return create_identity(display_name)
    desired = str(display_name or "").strip()
    if desired and desired != identity.display_name:
        payload = identity.to_dict()
        payload.pop("format", None)
        payload["display_name"] = desired
        identity = BridgeIdentity(**payload)
        save_identity(identity)
    return identity


def update_registered_identity(identity: BridgeIdentity, user: Dict[str, Any], telegram_account_id: str = "") -> BridgeIdentity:
    payload = identity.to_dict()
    payload.pop("format", None)
    payload.update({
        "server_user_id": str(user.get("user_id") or identity.server_user_id),
        "invite_code": str(user.get("invite_code") or identity.invite_code),
        "device_token": str(user.get("device_token") or identity.device_token),
        "telegram_account_id": str(telegram_account_id or identity.telegram_account_id),
        "account_login": str(user.get("login") or identity.account_login),
    })
    updated = BridgeIdentity(**payload)
    save_identity(updated)
    stash_identity_profile(updated)
    stash_noxis_identity_profile(updated)
    return updated


def seal_json_for_public_key(recipient_public_key_b64: str, payload: Dict[str, Any]) -> Dict[str, str]:
    recipient = _unb64(recipient_public_key_b64)
    if len(recipient) != 32:
        raise ValueError("recipient public key is invalid")
    ephemeral_private = _clamp_scalar(os.urandom(32))
    ephemeral_public = public_from_private(ephemeral_private)
    shared = x25519(ephemeral_private, recipient)
    key = _hkdf_sha256(shared, info=b"noxis-messenger-sealed-json-v1")
    nonce = os.urandom(12)
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad = b"NXMB1-SEAL"
    ciphertext = _aead_encrypt(key, nonce, body, aad)
    return {
        "alg": "x25519-hkdf-sha256-chacha20poly1305",
        "epk": _b64(ephemeral_public),
        "nonce": _b64(nonce),
        "ct": _b64(ciphertext),
    }


def open_json_with_private_key(identity: BridgeIdentity, packet: Dict[str, str]) -> Dict[str, Any]:
    if str(packet.get("alg") or "") != "x25519-hkdf-sha256-chacha20poly1305":
        raise ValueError("unsupported sealed-key algorithm")
    shared = x25519(identity.private_key_bytes(), _unb64(str(packet.get("epk") or "")))
    key = _hkdf_sha256(shared, info=b"noxis-messenger-sealed-json-v1")
    plain = _aead_decrypt(key, _unb64(str(packet.get("nonce") or "")), _unb64(str(packet.get("ct") or "")), b"NXMB1-SEAL")
    obj = json.loads(plain.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("sealed payload is not an object")
    return obj


def encrypt_text_payload(text: str, content_key: bytes, object_id: str) -> Dict[str, str]:
    if len(content_key) != 32:
        raise ValueError("content key must be 32 bytes")
    nonce = os.urandom(12)
    aad = ("NXMB1-TEXT|" + str(object_id or "")).encode("utf-8")
    ciphertext = _aead_encrypt(content_key, nonce, str(text or "").encode("utf-8"), aad)
    return {"alg": "chacha20poly1305", "nonce": _b64(nonce), "ct": _b64(ciphertext)}


def decrypt_text_payload(payload: Dict[str, str], content_key: bytes, object_id: str) -> str:
    if str(payload.get("alg") or "") != "chacha20poly1305":
        raise ValueError("unsupported message payload algorithm")
    aad = ("NXMB1-TEXT|" + str(object_id or "")).encode("utf-8")
    plain = _aead_decrypt(content_key, _unb64(str(payload.get("nonce") or "")), _unb64(str(payload.get("ct") or "")), aad)
    return plain.decode("utf-8")


def encrypt_attachment_payload(data: bytes, content_key: bytes, object_id: str, index: int, name: str) -> Dict[str, str]:
    if len(content_key) != 32:
        raise ValueError("content key must be 32 bytes")
    raw = bytes(data)
    nonce = os.urandom(12)
    safe_name = str(name or "attachment.bin")
    aad = (f"NXMB1-FILE|{str(object_id or '')}|{int(index)}|{safe_name}").encode("utf-8")
    ciphertext = _aead_encrypt(content_key, nonce, raw, aad)
    return {
        "alg": "chacha20poly1305",
        "nonce": _b64(nonce),
        "ct": _b64(ciphertext),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def decrypt_attachment_payload(payload: Dict[str, str], content_key: bytes, object_id: str, index: int, name: str) -> bytes:
    if str(payload.get("alg") or "") != "chacha20poly1305":
        raise ValueError("unsupported attachment payload algorithm")
    safe_name = str(name or "attachment.bin")
    aad = (f"NXMB1-FILE|{str(object_id or '')}|{int(index)}|{safe_name}").encode("utf-8")
    plain = _aead_decrypt(content_key, _unb64(str(payload.get("nonce") or "")), _unb64(str(payload.get("ct") or "")), aad)
    expected = str(payload.get("sha256") or "").strip().lower()
    if expected and not hmac.compare_digest(hashlib.sha256(plain).hexdigest(), expected):
        raise ValueError("attachment integrity check failed")
    return plain


def new_content_key() -> bytes:
    return os.urandom(32)


def b64_content_key(key: bytes) -> str:
    if len(key) != 32:
        raise ValueError("content key must be 32 bytes")
    return _b64(key)


def unb64_content_key(value: str) -> bytes:
    key = _unb64(value)
    if len(key) != 32:
        raise ValueError("content key is invalid")
    return key


def rotate_identity(display_name: str = "", reason: str = "account-change") -> BridgeIdentity:
    current = load_identity()
    if current is not None:
        stash_identity_profile(current)
    path = identity_path()
    if path.exists():
        archive = path.parent / "identity_archive"
        archive.mkdir(parents=True, exist_ok=True)
        safe_reason = "".join(ch for ch in str(reason or "rotation") if ch.isalnum() or ch in "-_.")[:40] or "rotation"
        target = archive / f"identity-{int(time.time())}-{safe_reason}-{secrets.token_hex(4)}.json"
        try:
            os.replace(path, target)
        except Exception:
            try:
                target.write_bytes(path.read_bytes())
                path.unlink(missing_ok=True)
            except Exception:
                pass
    return create_identity(display_name)
