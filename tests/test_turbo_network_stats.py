from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.db_repository import repository
from tgexport_core.download_queue import DownloadQueueWorker
from tgexport_core.transfer_pool import TelegramTransferPool
from tgexport_core.session_intelligence import local_session_intelligence
from tgexport_core.state import init_state_db


def run(coro):
    return asyncio.run(coro)


def test_turbo_striped_download_reassembles_exact_bytes(tmp_path: Path) -> None:
    payload = bytes((i * 17 + 3) % 256 for i in range(2 * 1024 * 1024 + 173))
    chunk = 512 * 1024

    class Client:
        def iter_download(self, _msg, *, offset, stride, chunk_size, request_size, file_size):
            assert chunk_size == chunk
            assert request_size == chunk
            assert file_size == len(payload)

            async def gen():
                pos = int(offset)
                while pos < len(payload):
                    yield payload[pos : min(pos + chunk, len(payload))]
                    pos += int(stride)

            return gen()

    part = tmp_path / "media.part"
    progress = []
    async def do_download():
        pool = TelegramTransferPool(object(), max_connections=4)
        pool._clients = [Client(), Client(), Client(), Client()]
        for idx in range(4):
            pool._available.put_nowait(idx)
        return await pool.download_striped(
            object(), part, file_size=len(payload), streams=4,
            progress_callback=lambda cur, total: progress.append((cur, total)),
        )
    saved = run(do_download())
    assert Path(saved).read_bytes() == payload
    assert progress[-1] == (len(payload), len(payload))


def test_metrics_snapshot_persists_operational_counts(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    repo.metric_add("telegram_files_downloaded", 2, session_name="main", source="test")
    repo.metric_add("telegram_bytes_downloaded", 1024 * 1024, session_name="main", source="test")
    repo.metric_add("zerotrace_text_blocks_encrypted", 3, source="test")
    snap = repo.metrics_snapshot()
    assert snap["all_time"]["telegram_files_downloaded"] == 2
    assert snap["all_time"]["telegram_bytes_downloaded"] == 1024 * 1024
    assert snap["all_time"]["zerotrace_text_blocks_encrypted"] == 3


def test_session_intelligence_never_exposes_auth_key_or_access_hash(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.session_intelligence as si

    session = tmp_path / "main.session"
    with sqlite3.connect(session) as con:
        con.executescript("""
        CREATE TABLE sessions(dc_id INTEGER PRIMARY KEY, server_address TEXT, port INTEGER, auth_key BLOB, takeout_id INTEGER);
        INSERT INTO sessions VALUES(2, '149.154.167.51', 443, X'01020304', NULL);
        CREATE TABLE entities(id INTEGER PRIMARY KEY, hash INTEGER NOT NULL, username TEXT, phone INTEGER, name TEXT, date INTEGER);
        INSERT INTO entities VALUES(123, 987654321, 'alice', 79990000000, 'Alice', 1700000000);
        """)
    monkeypatch.setattr(si, "session_path", lambda _name: session)
    data = local_session_intelligence("main")
    assert data["local"]["dc"]["auth_key_present"] is True
    dumped = repr(data).lower()
    assert "987654321" not in dumped
    assert "01020304" not in dumped
    assert "auth_key" not in repr(data["entities"]).lower()
    assert data["entities"][0]["username"] == "alice"


def test_schema_version_8_has_metrics_and_osint_tables(tmp_path: Path) -> None:
    db = init_state_db(tmp_path / "state.db")
    with sqlite3.connect(db) as con:
        version = con.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert version == "8"
    assert "noxis_metric_events" in tables
    assert "tg_osint_entities" in tables
    assert "tg_osint_edges" in tables
    assert "tg_osint_gifts" in tables
    assert "tg_osint_messages" in tables
    assert "tg_osint_media" in tables


def test_username_governor_hard_caps_and_cache_only(monkeypatch) -> None:
    import tgexport_core.rate_governor as rg

    cfg = SimpleNamespace(
        telegram_username_resolve_mode="max",
        telegram_username_resolve_per_minute=999,
        telegram_username_resolve_burst=999,
        raw={"telegram_username_resolve_per_minute": 999, "telegram_username_resolve_burst": 999},
    )
    monkeypatch.setattr(rg, "load_config", lambda: cfg)
    mode, per_minute, burst = rg._settings()
    assert mode == "max"
    assert per_minute == 45
    assert burst == 8

    cfg.telegram_username_resolve_mode = "cache_only"
    cfg.raw = {}
    async def check():
        try:
            await rg.before_username_resolve(SimpleNamespace(session=SimpleNamespace(filename="x.session")), explicit=False)
        except rg.UsernameResolveSuppressed:
            return True
        return False
    assert asyncio.run(check()) is True
