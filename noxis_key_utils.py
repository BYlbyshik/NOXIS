from __future__ import annotations

"""Small dependency-free key helpers used during first-run setup."""

import os
from typing import Tuple

HEX_KEY_LEN = 64


def gen_key() -> str:
    return os.urandom(32).hex()


def normalize_key(key_hex: str) -> str:
    return (key_hex or "").strip().lower()


def validate_key(key_hex: str) -> Tuple[bool, str]:
    key = normalize_key(key_hex)
    if not key:
        return False, "Ключ не задан."
    if len(key) != HEX_KEY_LEN:
        return False, "Ключ должен содержать ровно 64 hex-символа."
    try:
        bytes.fromhex(key)
    except ValueError:
        return False, "Ключ должен состоять только из hex-символов 0-9 и a-f."
    return True, ""


__all__ = ["HEX_KEY_LEN", "gen_key", "normalize_key", "validate_key"]
