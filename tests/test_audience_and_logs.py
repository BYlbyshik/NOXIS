from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from tgexport_core.audience import extract_member_count
from tgexport_core.db_repository import repository


def test_extract_member_count_from_entity_and_full_chat() -> None:
    assert extract_member_count(SimpleNamespace(participants_count=1234)) == 1234
    wrapped = SimpleNamespace(full_chat=SimpleNamespace(participants_count=98765))
    assert extract_member_count(wrapped) == 98765
    assert extract_member_count(SimpleNamespace()) is None


def test_service_log_redacts_bot_token_and_crypto_key(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    token = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcd"
    key = "a" * 64
    repo.service_log("test", f"token={token}; key={key}; target=-1003643471680")
    with repo.connect() as con:
        row = con.execute("SELECT message FROM tg_service_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row is not None
    text = str(row["message"])
    assert token not in text
    assert key not in text
    assert text.count("[REDACTED_SECRET]") == 2
    assert "-1003643471680" in text
