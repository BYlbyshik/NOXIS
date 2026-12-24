from __future__ import annotations

"""ChaCha20-Poly1305 compatibility layer used by NØXIS.

Desktop builds use ``cryptography`` when it is available.  Android deliberately
uses the bundled pure-Python RFC 8439 implementation because the Rust extension
shipped by the current python-for-android cryptography recipe can be compiled
successfully yet fail to load at runtime on Python 3.14 with unresolved private
CPython symbols (for example ``_Py_FalseStruct``).

The fallback implements the same small API surface that NØXIS needs from
``cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305``.
"""

import ctypes
import ctypes.util
import hmac
import os
import sys
from typing import Optional

_MASK32 = 0xFFFFFFFF
_POLY1305_P = (1 << 130) - 5
_POLY1305_R_MASK = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


class InvalidTag(ValueError):
    """Raised when a ChaCha20-Poly1305 authentication tag is invalid."""


def _is_android_runtime() -> bool:
    return (
        sys.platform == "android"
        or hasattr(sys, "getandroidapilevel")
        or bool(os.environ.get("ANDROID_ARGUMENT"))
        or bool(os.environ.get("ANDROID_PRIVATE"))
        or bool(os.environ.get("NOXIS_ANDROID_SERVICE"))
    )


def _rotl32(value: int, shift: int) -> int:
    value &= _MASK32
    return ((value << shift) & _MASK32) | (value >> (32 - shift))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)

    state[c] = (state[c] + state[d]) & _MASK32
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)

    state[a] = (state[a] + state[b]) & _MASK32
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)

    state[c] = (state[c] + state[d]) & _MASK32
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)


def _u32_words(data: bytes) -> list[int]:
    if len(data) % 4:
        raise ValueError("word data length must be a multiple of 4")
    return [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    if not 0 <= counter <= _MASK32:
        raise ValueError("ChaCha20 counter out of range")

    constants = _u32_words(b"expand 32-byte k")
    initial = constants + _u32_words(key) + [counter] + _u32_words(nonce)
    working = initial.copy()

    for _ in range(10):
        # Column rounds.
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        # Diagonal rounds.
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)

    output = bytearray()
    for value, original in zip(working, initial):
        output.extend(((value + original) & _MASK32).to_bytes(4, "little"))
    return bytes(output)


def _chacha20_xor(key: bytes, nonce: bytes, data: bytes, *, initial_counter: int = 1) -> bytes:
    if not data:
        return b""
    blocks = (len(data) + 63) // 64
    if initial_counter < 0 or initial_counter + blocks - 1 > _MASK32:
        raise ValueError("ChaCha20 message is too large for the 32-bit block counter")

    out = bytearray(len(data))
    offset = 0
    counter = initial_counter
    while offset < len(data):
        stream = _chacha20_block(key, counter, nonce)
        chunk = data[offset:offset + 64]
        # XOR a whole block as one Python big integer. This is substantially
        # faster than a per-byte Python loop on Android while producing the
        # exact same little-endian ChaCha20 byte stream.
        size = len(chunk)
        mixed = int.from_bytes(chunk, "little") ^ int.from_bytes(stream[:size], "little")
        out[offset:offset + size] = mixed.to_bytes(size, "little")
        offset += size
        counter += 1
    return bytes(out)


def _poly1305_mac(message: bytes, one_time_key: bytes) -> bytes:
    if len(one_time_key) != 32:
        raise ValueError("Poly1305 one-time key must be 32 bytes")

    r = int.from_bytes(one_time_key[:16], "little") & _POLY1305_R_MASK
    s = int.from_bytes(one_time_key[16:], "little")
    accumulator = 0

    for offset in range(0, len(message), 16):
        block = message[offset:offset + 16]
        block_value = int.from_bytes(block + b"\x01", "little")
        accumulator = ((accumulator + block_value) * r) % _POLY1305_P

    tag = (accumulator + s) & ((1 << 128) - 1)
    return tag.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    remainder = len(data) % 16
    return b"" if remainder == 0 else b"\x00" * (16 - remainder)


def _aead_tag(poly_key: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + len(aad).to_bytes(8, "little")
        + len(ciphertext).to_bytes(8, "little")
    )
    return _poly1305_mac(mac_data, poly_key)


_EVP_CTRL_AEAD_SET_IVLEN = 0x9
_EVP_CTRL_AEAD_GET_TAG = 0x10
_EVP_CTRL_AEAD_SET_TAG = 0x11


def _load_libcrypto():
    """Load an OpenSSL libcrypto exposing the EVP ChaCha20-Poly1305 API.

    python-for-android already bundles and loads ``libcrypto.so`` for CPython's
    ssl module.  Loading it through ctypes gives NØXIS native AEAD performance
    without importing the incompatible cryptography Rust extension.
    """
    candidates: list[object] = []
    explicit = (os.environ.get("NOXIS_LIBCRYPTO_PATH") or "").strip()
    if explicit:
        candidates.append(explicit)
    candidates.append("libcrypto.so")
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    candidates.extend(("libcrypto.so.3", "libcrypto3.so", "libcrypto1.1.so"))
    # If p4a has already loaded libcrypto globally, the process handle may expose
    # its EVP symbols even when Android's linker refuses a second name lookup.
    candidates.append(None)

    seen: set[str] = set()
    last_error: Exception | None = None
    for candidate in candidates:
        key = "<process>" if candidate is None else str(candidate)
        if key in seen:
            continue
        seen.add(key)
        try:
            lib = ctypes.CDLL(candidate) if candidate is not None else ctypes.CDLL(None)
            cipher_fn = getattr(lib, "EVP_chacha20_poly1305")
            cipher_fn.argtypes = []
            cipher_fn.restype = ctypes.c_void_p
            if not cipher_fn():
                continue

            lib.EVP_CIPHER_CTX_new.argtypes = []
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_CIPHER_CTX_free.restype = None
            lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            lib.EVP_EncryptInit_ex.restype = ctypes.c_int
            lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
            lib.EVP_EncryptUpdate.restype = ctypes.c_int
            lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            lib.EVP_EncryptFinal_ex.restype = ctypes.c_int
            lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            lib.EVP_DecryptInit_ex.restype = ctypes.c_int
            lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
            lib.EVP_DecryptUpdate.restype = ctypes.c_int
            lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            lib.EVP_DecryptFinal_ex.restype = ctypes.c_int
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int
            return lib
        except Exception as exc:
            last_error = exc
    if last_error is not None:
        raise RuntimeError(f"OpenSSL libcrypto with ChaCha20-Poly1305 is unavailable: {last_error}") from last_error
    raise RuntimeError("OpenSSL libcrypto with ChaCha20-Poly1305 is unavailable")


def _bytes_buffer(data: bytes):
    if not data:
        return None
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


class OpenSSLChaCha20Poly1305:
    """Native OpenSSL EVP ChaCha20-Poly1305 exposed through ctypes."""

    _lib = None

    @classmethod
    def _get_lib(cls):
        if cls._lib is None:
            cls._lib = _load_libcrypto()
        return cls._lib

    def __init__(self, key: bytes):
        key = bytes(key)
        if len(key) != 32:
            raise ValueError("ChaCha20Poly1305 key must be 32 bytes")
        self._key = key
        # Fail at construction rather than halfway through an encryption job.
        self._get_lib()

    @staticmethod
    def generate_key() -> bytes:
        return os.urandom(32)

    @staticmethod
    def _check_inputs(nonce: bytes, data: bytes, aad: bytes) -> None:
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")
        # EVP_Update accepts int lengths. NØXIS AEAD calls are chunked well below
        # this bound; fail explicitly rather than truncate on pathological input.
        if len(data) > 0x7FFFFFFF or len(aad) > 0x7FFFFFFF:
            raise ValueError("AEAD input is too large for a single OpenSSL EVP call")

    def encrypt(self, nonce: bytes, data: bytes, associated_data: Optional[bytes]) -> bytes:
        lib = self._get_lib()
        nonce = bytes(nonce)
        plaintext = bytes(data)
        aad = b"" if associated_data is None else bytes(associated_data)
        self._check_inputs(nonce, plaintext, aad)

        ctx = lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            cipher = lib.EVP_chacha20_poly1305()
            if lib.EVP_EncryptInit_ex(ctx, cipher, None, None, None) != 1:
                raise RuntimeError("EVP_EncryptInit_ex(cipher) failed")
            if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_IVLEN, len(nonce), None) != 1:
                raise RuntimeError("EVP_CTRL_AEAD_SET_IVLEN failed")

            key_buf = _bytes_buffer(self._key)
            nonce_buf = _bytes_buffer(nonce)
            if lib.EVP_EncryptInit_ex(ctx, None, None, key_buf, nonce_buf) != 1:
                raise RuntimeError("EVP_EncryptInit_ex(key/nonce) failed")

            out_len = ctypes.c_int(0)
            if aad:
                aad_buf = _bytes_buffer(aad)
                if lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad_buf, len(aad)) != 1:
                    raise RuntimeError("EVP_EncryptUpdate(AAD) failed")

            out = (ctypes.c_ubyte * (len(plaintext) + 16))()
            written = 0
            if plaintext:
                data_buf = _bytes_buffer(plaintext)
                if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(out_len), data_buf, len(plaintext)) != 1:
                    raise RuntimeError("EVP_EncryptUpdate(data) failed")
                written = int(out_len.value)

            final_len = ctypes.c_int(0)
            final_ptr = ctypes.cast(ctypes.byref(out, written), ctypes.c_void_p)
            if lib.EVP_EncryptFinal_ex(ctx, final_ptr, ctypes.byref(final_len)) != 1:
                raise RuntimeError("EVP_EncryptFinal_ex failed")
            written += int(final_len.value)

            tag = (ctypes.c_ubyte * 16)()
            if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1:
                raise RuntimeError("EVP_CTRL_AEAD_GET_TAG failed")
            return bytes(out[:written]) + bytes(tag)
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    def decrypt(self, nonce: bytes, data: bytes, associated_data: Optional[bytes]) -> bytes:
        lib = self._get_lib()
        nonce = bytes(nonce)
        combined = bytes(data)
        aad = b"" if associated_data is None else bytes(associated_data)
        if len(combined) < 16:
            raise InvalidTag("Ciphertext is shorter than the authentication tag")
        ciphertext, tag_bytes = combined[:-16], combined[-16:]
        self._check_inputs(nonce, ciphertext, aad)

        ctx = lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            cipher = lib.EVP_chacha20_poly1305()
            if lib.EVP_DecryptInit_ex(ctx, cipher, None, None, None) != 1:
                raise RuntimeError("EVP_DecryptInit_ex(cipher) failed")
            if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_IVLEN, len(nonce), None) != 1:
                raise RuntimeError("EVP_CTRL_AEAD_SET_IVLEN failed")

            key_buf = _bytes_buffer(self._key)
            nonce_buf = _bytes_buffer(nonce)
            if lib.EVP_DecryptInit_ex(ctx, None, None, key_buf, nonce_buf) != 1:
                raise RuntimeError("EVP_DecryptInit_ex(key/nonce) failed")

            out_len = ctypes.c_int(0)
            if aad:
                aad_buf = _bytes_buffer(aad)
                if lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad_buf, len(aad)) != 1:
                    raise RuntimeError("EVP_DecryptUpdate(AAD) failed")

            out = (ctypes.c_ubyte * max(1, len(ciphertext) + 16))()
            written = 0
            if ciphertext:
                ct_buf = _bytes_buffer(ciphertext)
                if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(out_len), ct_buf, len(ciphertext)) != 1:
                    raise RuntimeError("EVP_DecryptUpdate(data) failed")
                written = int(out_len.value)

            tag_buf = _bytes_buffer(tag_bytes)
            if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_TAG, 16, tag_buf) != 1:
                raise RuntimeError("EVP_CTRL_AEAD_SET_TAG failed")

            final_len = ctypes.c_int(0)
            final_ptr = ctypes.cast(ctypes.byref(out, written), ctypes.c_void_p)
            if lib.EVP_DecryptFinal_ex(ctx, final_ptr, ctypes.byref(final_len)) != 1:
                raise InvalidTag("Authentication tag mismatch")
            written += int(final_len.value)
            return bytes(out[:written])
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)


class PurePythonChaCha20Poly1305:
    """RFC 8439 ChaCha20-Poly1305 with the cryptography AEAD call shape."""

    def __init__(self, key: bytes):
        key = bytes(key)
        if len(key) != 32:
            raise ValueError("ChaCha20Poly1305 key must be 32 bytes")
        self._key = key

    @staticmethod
    def generate_key() -> bytes:
        return os.urandom(32)

    def encrypt(self, nonce: bytes, data: bytes, associated_data: Optional[bytes]) -> bytes:
        nonce = bytes(nonce)
        plaintext = bytes(data)
        aad = b"" if associated_data is None else bytes(associated_data)
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")

        poly_key = _chacha20_block(self._key, 0, nonce)[:32]
        ciphertext = _chacha20_xor(self._key, nonce, plaintext, initial_counter=1)
        tag = _aead_tag(poly_key, aad, ciphertext)
        return ciphertext + tag

    def decrypt(self, nonce: bytes, data: bytes, associated_data: Optional[bytes]) -> bytes:
        nonce = bytes(nonce)
        combined = bytes(data)
        aad = b"" if associated_data is None else bytes(associated_data)
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")
        if len(combined) < 16:
            raise InvalidTag("Ciphertext is shorter than the authentication tag")

        ciphertext, supplied_tag = combined[:-16], combined[-16:]
        poly_key = _chacha20_block(self._key, 0, nonce)[:32]
        expected_tag = _aead_tag(poly_key, aad, ciphertext)
        if not hmac.compare_digest(supplied_tag, expected_tag):
            raise InvalidTag("Authentication tag mismatch")
        return _chacha20_xor(self._key, nonce, ciphertext, initial_counter=1)


# Avoid loading the currently broken p4a cryptography Rust extension on Android.
# Prefer p4a's already-bundled OpenSSL libcrypto for native performance; retain
# the pure RFC 8439 implementation as a dependency-free last-resort backend.
_FORCE_PURE = os.environ.get("NOXIS_FORCE_PURE_PY_CRYPTO", "").strip().lower() in {
    "1", "true", "yes", "on"
}

if _FORCE_PURE:
    ChaCha20Poly1305 = PurePythonChaCha20Poly1305
    CRYPTO_BACKEND = "python-rfc8439"
elif _is_android_runtime():
    try:
        # Probe now so an unavailable libcrypto selects the fallback at import
        # time rather than failing during a user encryption operation.
        OpenSSLChaCha20Poly1305._get_lib()
        ChaCha20Poly1305 = OpenSSLChaCha20Poly1305
        CRYPTO_BACKEND = "openssl-evp"
    except Exception:
        ChaCha20Poly1305 = PurePythonChaCha20Poly1305
        CRYPTO_BACKEND = "python-rfc8439"
else:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import (  # type: ignore
            ChaCha20Poly1305 as ChaCha20Poly1305,
        )
        CRYPTO_BACKEND = "cryptography"
    except Exception:
        try:
            OpenSSLChaCha20Poly1305._get_lib()
            ChaCha20Poly1305 = OpenSSLChaCha20Poly1305
            CRYPTO_BACKEND = "openssl-evp"
        except Exception:
            ChaCha20Poly1305 = PurePythonChaCha20Poly1305
            CRYPTO_BACKEND = "python-rfc8439"

__all__ = [
    "ChaCha20Poly1305",
    "OpenSSLChaCha20Poly1305",
    "PurePythonChaCha20Poly1305",
    "InvalidTag",
    "CRYPTO_BACKEND",
]
