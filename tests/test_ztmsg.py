from __future__ import annotations

import contextlib
import io

import crypto4_core
from noxis_key_utils import gen_key
from ztmsg import PREFIX, clear_decrypt_cache, decrypt_ztmsg, encrypt_ztmsg, process_ztmsg_text


def _legacy_encrypt(text: str, key: str) -> str:
    with contextlib.redirect_stdout(io.StringIO()):
        return crypto4_core.encrypt(text, key)


def test_high_level_zero_trace_emits_marker_and_roundtrips() -> None:
    key = gen_key()
    result = crypto4_core.encrypt_with_logs("hello", key)
    assert result.ok
    assert result.value.startswith(PREFIX)
    dec = crypto4_core.decrypt_with_logs(result.value, key)
    assert dec.ok and dec.value == "hello"


def test_legacy_unmarked_ciphertext_stays_compatible() -> None:
    key = gen_key()
    legacy = _legacy_encrypt("legacy", key)
    assert not legacy.startswith(PREFIX)
    assert decrypt_ztmsg(legacy, key, allow_legacy=True) == "legacy"
    dec = crypto4_core.decrypt_with_logs(legacy, key)
    assert dec.ok and dec.value == "legacy"


def test_inline_multiple_blocks_are_processed_independently() -> None:
    key = gen_key()
    a = encrypt_ztmsg("alpha", key)
    b = encrypt_ztmsg("beta", key)
    model = process_ztmsg_text(f"before {a} middle {b} after", key, use_cache=False)
    assert model.is_encrypted
    assert model.decrypted
    assert model.block_count == 2
    assert model.decrypted_blocks == 2
    assert model.display_text == "before alpha middle beta after"
    assert a in model.raw_text and b in model.raw_text


def test_wrong_key_needs_manual_key_without_losing_raw() -> None:
    key = gen_key()
    other = gen_key()
    raw = encrypt_ztmsg("secret", key)
    model = process_ztmsg_text(raw, other, use_cache=False)
    assert model.is_encrypted and not model.decrypted and model.needs_key
    assert model.raw_text == raw
    assert raw not in model.display_text
    retry = process_ztmsg_text(raw, key, use_cache=False)
    assert retry.decrypted and retry.display_text == "secret"


def test_malformed_block_is_compact_and_safe() -> None:
    raw = "header ZTMSG5:%%%broken%%% trailer"
    model = process_ztmsg_text(raw, "", use_cache=False)
    assert model.is_encrypted and not model.decrypted and model.needs_key
    assert model.raw_text == raw
    assert "%%%broken%%%" not in model.display_text
    assert "Не удалось расшифровать" in model.display_text


def test_large_ztmsg_roundtrip_256_kib() -> None:
    key = gen_key()
    text = ("NOXIS-ZTMSG5-large-message\n" * 11000)[: 256 * 1024]
    raw = encrypt_ztmsg(text, key)
    assert raw.startswith(PREFIX)
    model = process_ztmsg_text(raw, key, use_cache=False)
    assert model.decrypted
    assert model.display_text == text


def test_decrypt_cache_is_key_fingerprint_scoped() -> None:
    clear_decrypt_cache()
    key = gen_key()
    wrong = gen_key()
    raw = encrypt_ztmsg("cache-secret", key)
    first = process_ztmsg_text(raw, wrong, use_cache=True)
    second = process_ztmsg_text(raw, key, use_cache=True)
    assert first.needs_key and not first.decrypted
    assert second.decrypted and second.display_text == "cache-secret"
