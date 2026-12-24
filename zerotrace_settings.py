from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any, Dict, Optional

from crypto4_core import gen_key, normalize_key, validate_key

APP_NAME = "ZeroTrace"
SETTINGS_FILE = "settings.json"


def recommended_worker_count() -> int:
    """Aggressive default for speed-oriented local encryption.

    ZeroTrace encrypts independent chunks.  On modern CPUs a value higher than
    the physical/core count keeps the worker queue full and gives noticeably
    better throughput than the conservative old default.
    """
    cpu = max(1, os.cpu_count() or 1)
    return min(512, max(4, cpu * 4))


DEFAULT_SETTINGS: Dict[str, Any] = {
    "crypto_workers": recommended_worker_count(),
    "crypto_chunk_kb": 1024,
    "compression_enabled": True,
    "compression_mode": "auto",
    "compression_level": 3,
    "recursive": True,
    "metadata_mode": "encrypt",
    "default_encrypt_dir": "",
    "default_decrypt_dir": "",
    "temp_dir": "",
    "delete_after_encrypt_confirm": True,
    "open_after_extract": False,
    "key_storage": "none",  # none | dpapi | plain
    "encryption_key_dpapi": "",
    "encryption_key_plain": "",
}


def is_windows() -> bool:
    return os.name == "nt"


def app_data_dir() -> Path:
    if is_windows():
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = str(Path.home() / "Library" / "Application Support")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    path = Path(base) / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def settings_path() -> Path:
    return app_data_dir() / SETTINGS_FILE


def load_settings() -> Dict[str, Any]:
    path = settings_path()
    data: Dict[str, Any] = {}
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                data = raw
        except Exception:
            data = {}
    out = dict(DEFAULT_SETTINGS)
    out.update(data)
    saved_workers = _safe_int(out.get("crypto_workers"), DEFAULT_SETTINGS["crypto_workers"], 1, 512)
    recommended = recommended_worker_count()
    # Older builds often saved a low value such as 4.  New builds prefer speed
    # and automatically lift too-conservative values to the recommended level.
    out["crypto_workers"] = max(saved_workers, recommended)
    out["crypto_chunk_kb"] = _safe_int(out.get("crypto_chunk_kb"), 1024, 128, 1024 * 1024)
    out["compression_enabled"] = bool(out.get("compression_enabled", True))
    if str(out.get("compression_mode") or "auto") not in {"none", "auto", "fast", "optimal", "max"}:
        out["compression_mode"] = "auto"
    out["compression_level"] = _safe_int(out.get("compression_level"), 3, 1, 19)
    out["recursive"] = bool(out.get("recursive", True))
    if str(out.get("metadata_mode") or "encrypt") not in {"encrypt", "delete", "keep"}:
        out["metadata_mode"] = "encrypt"
    if str(out.get("key_storage") or "none") not in {"none", "dpapi", "plain"}:
        out["key_storage"] = "none"
    return out


def save_settings(data: Dict[str, Any]) -> None:
    merged = dict(DEFAULT_SETTINGS)
    merged.update(data or {})
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _safe_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        num = int(value)
    except Exception:
        num = int(default)
    return max(low, min(high, num))


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _blob_from_bytes(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    buf = ctypes.create_string_buffer(data)
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    return blob, buf


def _bytes_from_blob(blob: _DATA_BLOB) -> bytes:
    if not blob.pbData or blob.cbData <= 0:
        return b""
    try:
        return ctypes.string_at(blob.pbData, int(blob.cbData))
    finally:
        try:
            ctypes.windll.kernel32.LocalFree(blob.pbData)
        except Exception:
            pass


def dpapi_available() -> bool:
    return is_windows() and hasattr(ctypes, "windll")


def dpapi_protect(text: str) -> str:
    if not dpapi_available():
        raise RuntimeError("Windows DPAPI доступен только на Windows.")
    data = text.encode("utf-8")
    in_blob, in_buf = _blob_from_bytes(data)
    out_blob = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "ZeroTrace key",
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    _ = in_buf  # keep buffer alive until the API call has returned
    if not ok:
        raise ctypes.WinError()
    return base64.b64encode(_bytes_from_blob(out_blob)).decode("ascii")


def dpapi_unprotect(blob_b64: str) -> str:
    if not dpapi_available():
        raise RuntimeError("Windows DPAPI доступен только на Windows.")
    raw = base64.b64decode((blob_b64 or "").encode("ascii"))
    in_blob, in_buf = _blob_from_bytes(raw)
    out_blob = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    _ = in_buf
    if not ok:
        raise ctypes.WinError()
    return _bytes_from_blob(out_blob).decode("utf-8")


def get_saved_key(settings: Optional[Dict[str, Any]] = None) -> str:
    cfg = settings if settings is not None else load_settings()
    mode = str(cfg.get("key_storage") or "none")
    if mode == "dpapi":
        blob = str(cfg.get("encryption_key_dpapi") or "")
        if not blob:
            return ""
        try:
            key = normalize_key(dpapi_unprotect(blob))
            return key if validate_key(key)[0] else ""
        except Exception:
            return ""
    if mode == "plain":
        key = normalize_key(str(cfg.get("encryption_key_plain") or ""))
        return key if validate_key(key)[0] else ""
    return ""


def set_saved_key(key_hex: str, storage: str = "dpapi") -> Dict[str, Any]:
    key = normalize_key(key_hex)
    valid, err = validate_key(key)
    if not valid:
        raise ValueError(err)
    cfg = load_settings()
    storage = storage if storage in {"dpapi", "plain", "none"} else "none"
    cfg["encryption_key_dpapi"] = ""
    cfg["encryption_key_plain"] = ""
    if storage == "dpapi":
        if not dpapi_available():
            raise RuntimeError("DPAPI недоступен. Для portable-режима можно выбрать обычное хранение ключа.")
        cfg["encryption_key_dpapi"] = dpapi_protect(key)
        cfg["key_storage"] = "dpapi"
    elif storage == "plain":
        cfg["encryption_key_plain"] = key
        cfg["key_storage"] = "plain"
    else:
        cfg["key_storage"] = "none"
    save_settings(cfg)
    return cfg


def clear_saved_key() -> Dict[str, Any]:
    cfg = load_settings()
    cfg["key_storage"] = "none"
    cfg["encryption_key_dpapi"] = ""
    cfg["encryption_key_plain"] = ""
    save_settings(cfg)
    return cfg


def generate_and_store_key(storage: str = "dpapi") -> str:
    key = gen_key()
    set_saved_key(key, storage)
    return key
