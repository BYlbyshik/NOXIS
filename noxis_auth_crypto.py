from __future__ import annotations

import base64
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict

from noxis_bridge_crypto import (
    BridgeIdentity,
    public_from_private,
    open_json_with_private_key,
    seal_json_for_public_key,
)


@dataclass(frozen=True)
class AuthKeyPair:
    private_key_b64: str
    public_key_b64: str

    def public_payload(self) -> Dict[str, str]:
        return {
            "alg": "x25519-hkdf-sha256-chacha20poly1305",
            "public_key_b64": self.public_key_b64,
        }


def _identity_from_keys(private_key_b64: str, public_key_b64: str) -> BridgeIdentity:
    return BridgeIdentity(
        local_uid="auth-bootstrap",
        device_id="auth-bootstrap",
        display_name="NØXIS Auth Bootstrap",
        private_key_b64=private_key_b64,
        public_key_b64=public_key_b64,
        created_at=0,
    )


def load_or_create_server_key(path: Path) -> AuthKeyPair:
    path = Path(path)
    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        private_key = str(raw.get("private_key_b64") or "").strip()
        public_key = str(raw.get("public_key_b64") or "").strip()
        if private_key and public_key:
            identity = _identity_from_keys(private_key, public_key)
            if len(identity.private_key_bytes()) == 32 and len(identity.public_key_bytes()) == 32:
                return AuthKeyPair(private_key, public_key)
    private_raw = os.urandom(32)
    public_raw = public_from_private(private_raw)
    enc = lambda data: base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    pair = AuthKeyPair(enc(private_raw), enc(public_raw))
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + f".{secrets.token_hex(4)}.tmp")
    temp.write_text(json.dumps({"private_key_b64": pair.private_key_b64, "public_key_b64": pair.public_key_b64}, indent=2), encoding="utf-8")
    os.replace(temp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    return pair


def seal_credentials(server_public_key_b64: str, *, login: str, password: str, extra: Dict[str, Any] | None = None) -> Dict[str, str]:
    payload: Dict[str, Any] = {"login": str(login), "password": str(password)}
    if extra:
        payload.update(dict(extra))
    return seal_json_for_public_key(server_public_key_b64, payload)


def open_credentials(pair: AuthKeyPair, sealed: Dict[str, str]) -> Dict[str, Any]:
    return open_json_with_private_key(_identity_from_keys(pair.private_key_b64, pair.public_key_b64), sealed)


def seal_session_for_device(device_public_key_b64: str, payload: Dict[str, Any]) -> Dict[str, str]:
    return seal_json_for_public_key(device_public_key_b64, payload)


def open_session_for_identity(identity: BridgeIdentity, sealed: Dict[str, str]) -> Dict[str, Any]:
    return open_json_with_private_key(identity, sealed)
