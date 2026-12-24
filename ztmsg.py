from __future__ import annotations

import contextlib
import hashlib
import io
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, asdict
from typing import Any

PREFIX = "ZTMSG5:"
FORMAT = "ZTMSG5"
# The current ZeroTrace text cipher is base64.  Keep the recognizer deliberately
# strict so ordinary prose around a block is never consumed by mistake.
_BLOCK_RE = re.compile(r"ZTMSG5:([A-Za-z0-9+/=]+)")
_CACHE_MAX = 1024
_CACHE_LOCK = threading.RLock()
_CACHE: "OrderedDict[tuple[str, str], ZtMessageResult]" = OrderedDict()
_AUDIT_LOCK = threading.RLock()
_AUDIT_SEEN: "OrderedDict[str, None]" = OrderedDict()
_AUDIT_MAX = 2048


@dataclass(frozen=True)
class ZtMessageResult:
    raw_text: str
    display_text: str
    is_encrypted: bool
    encryption_format: str
    decrypted: bool
    needs_key: bool
    block_count: int
    decrypted_blocks: int
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_ztmsg(text: str) -> bool:
    # The signature itself is authoritative, including malformed payloads.
    return PREFIX in str(text or "")


def strip_ztmsg_prefix(text: str) -> str:
    raw = str(text or "").strip()
    return raw[len(PREFIX):] if raw.startswith(PREFIX) else raw


def key_fingerprint(key: str) -> str:
    raw = str(key or "").strip().lower()
    if not raw:
        return "none"
    return hashlib.sha256(raw.encode("ascii", errors="ignore")).hexdigest()[:20]


def _cache_key(text: str, key: str) -> tuple[str, str]:
    digest = hashlib.sha256(str(text or "").encode("utf-8", errors="surrogatepass")).hexdigest()
    return digest, key_fingerprint(key)


def clear_decrypt_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()

def audit_ztmsg(source: str, chat_id: Any, message_id: Any, result: ZtMessageResult | dict[str, Any]) -> None:
    """Log only status/identifiers; never plaintext, ciphertext or key material."""
    try:
        if isinstance(result, dict):
            encrypted = bool(result.get("is_encrypted"))
            decrypted = bool(result.get("decrypted"))
            error = str(result.get("error") or result.get("ztmsg_error") or "")
        else:
            encrypted = bool(result.is_encrypted)
            decrypted = bool(result.decrypted)
            error = str(result.error or "")
        if not encrypted:
            return
        status = "success" if decrypted else ("needs_key" if error in {"key_required", "invalid_key"} else "failed")
        dedup = f"{source}|{chat_id}|{message_id}|{status}"
        with _AUDIT_LOCK:
            if dedup in _AUDIT_SEEN:
                return
            _AUDIT_SEEN[dedup] = None
            while len(_AUDIT_SEEN) > _AUDIT_MAX:
                _AUDIT_SEEN.popitem(last=False)
        try:
            from tgexport_core.db_repository import repository
            repository().service_log(
                "ztmsg",
                f"ZTMSG5 auto decrypt {status}; source={str(source)}; chat_id={str(chat_id)}; message_id={str(message_id)}",
                level="warning" if status == "failed" else "info",
            )
        except Exception:
            pass
    except Exception:
        pass


def _cache_get(text: str, key: str) -> ZtMessageResult | None:
    ck = _cache_key(text, key)
    with _CACHE_LOCK:
        value = _CACHE.get(ck)
        if value is not None:
            _CACHE.move_to_end(ck)
        return value


def _cache_put(text: str, key: str, value: ZtMessageResult) -> ZtMessageResult:
    ck = _cache_key(text, key)
    with _CACHE_LOCK:
        _CACHE[ck] = value
        _CACHE.move_to_end(ck)
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)
    return value


def _decrypt_payload(payload: str, key: str) -> tuple[bool, str, str]:
    clean_key = str(key or "").strip().lower()
    if not clean_key:
        return False, "", "key_required"
    try:
        from noxis_key_utils import validate_key

        valid, _error = validate_key(clean_key)
        if not valid:
            return False, "", "invalid_key"
    except Exception:
        # crypto4_core will still reject malformed keys.  This fallback keeps
        # the parser usable in small standalone ZeroTrace builds.
        pass
    try:
        from crypto4_core import decrypt

        with contextlib.redirect_stdout(io.StringIO()):
            value = decrypt(str(payload or "").strip(), clean_key)
    except Exception:
        return False, "", "decrypt_failed"
    if value in {"BROKEN DATA", "WRONG KEY OR CORRUPTED DATA"}:
        return False, "", "decrypt_failed"
    return True, value, ""


def encrypt_ztmsg(text: str, key: str) -> str:
    raw = str(text or "")
    stripped = raw.strip()
    # A caller may already have prepared a complete marked block.  Do not nest
    # ZeroTrace envelopes or duplicate the signature.
    if stripped.startswith(PREFIX) and _BLOCK_RE.fullmatch(stripped):
        return stripped
    from crypto4_core import encrypt

    with contextlib.redirect_stdout(io.StringIO()):
        payload = encrypt(raw, str(key or "").strip().lower())
    return PREFIX + payload


def decrypt_ztmsg(text: str, key: str, *, allow_legacy: bool = True) -> str:
    """Decrypt one complete ZeroTrace text value.

    New ZTMSG5 values have their marker stripped before the legacy crypto
    primitive is called.  Legacy unmarked ciphertext stays supported.
    """
    raw = str(text or "").strip()
    if raw.startswith(PREFIX):
        payload = raw[len(PREFIX):]
    elif allow_legacy:
        payload = raw
    else:
        raise ValueError("ZTMSG5 marker is missing")
    ok, value, error = _decrypt_payload(payload, key)
    if not ok:
        if error in {"key_required", "invalid_key"}:
            raise ValueError("ZeroTrace key is missing or invalid")
        raise ValueError("wrong key or corrupted ZeroTrace message")
    return value


def process_ztmsg_text(text: str, key: str = "", *, use_cache: bool = True) -> ZtMessageResult:
    """Build the display model for every ZTMSG5 block inside ``text``.

    The original text is always retained.  Failed blocks are represented by a
    compact placeholder instead of exposing a screenful of ciphertext.
    """
    raw = str(text or "")
    if use_cache:
        cached = _cache_get(raw, key)
        if cached is not None:
            return cached

    matches = list(_BLOCK_RE.finditer(raw))
    if not matches:
        if PREFIX in raw:
            result = ZtMessageResult(
                raw_text=raw,
                display_text=re.sub(r"ZTMSG5:\S*", "🔐 Не удалось расшифровать шифрованный блок", raw, count=1),
                is_encrypted=True,
                encryption_format=FORMAT,
                decrypted=False,
                needs_key=True,
                block_count=1,
                decrypted_blocks=0,
                error="invalid_payload",
            )
        else:
            result = ZtMessageResult(raw, raw, False, "", False, False, 0, 0, "")
        return _cache_put(raw, key, result) if use_cache else result

    pieces: list[str] = []
    cursor = 0
    ok_count = 0
    errors: list[str] = []
    for match in matches:
        pieces.append(raw[cursor:match.start()])
        success, plain, error = _decrypt_payload(match.group(1), key)
        if success:
            pieces.append(plain)
            ok_count += 1
        else:
            pieces.append("🔐 Зашифрованное сообщение")
            errors.append(error or "decrypt_failed")
        cursor = match.end()
    pieces.append(raw[cursor:])

    all_ok = ok_count == len(matches)
    error = "" if all_ok else ("key_required" if all(e in {"key_required", "invalid_key"} for e in errors) else "decrypt_failed")
    result = ZtMessageResult(
        raw_text=raw,
        display_text="".join(pieces),
        is_encrypted=True,
        encryption_format=FORMAT,
        decrypted=all_ok,
        needs_key=not all_ok,
        block_count=len(matches),
        decrypted_blocks=ok_count,
        error=error,
    )
    return _cache_put(raw, key, result) if use_cache else result
