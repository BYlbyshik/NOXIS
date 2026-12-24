from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.db_repository import repository
from tgexport_core.download_queue import DownloadQueueWorker
from tgexport_core.incremental_export import _iter_new_messages


def run(coro):
    return asyncio.run(coro)


def test_export_state_persists_selection_and_cursors(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    repo.remember_export_target(
        session_name="main",
        target_ref="-1003643471680",
        chat_id=3643471680,
        chat_title="Channel",
        kind="channel",
    )
    saved = repo.set_incremental_selection(
        session_name="main",
        targets=[{"ref": "-1003643471680", "title": "Channel", "kind": "channel", "chat_id": 3643471680}],
    )
    assert saved == ["-1003643471680"]
    assert repo.incremental_selection(session_name="main") == ["-1003643471680"]

    repo.record_export_message(
        session_name="main",
        chat_id=3643471680,
        message_id=100,
        target_ref="-1003643471680",
        text="full",
        export_path="/exports/full",
        export_mode="full",
    )
    repo.record_export_message(
        session_name="main",
        chat_id=3643471680,
        message_id=105,
        target_ref="-1003643471680",
        text="new",
        export_path="/exports/_incremental/channel",
        export_mode="incremental",
    )
    row = repo.get_target_row(session_name="main", target_ref="-1003643471680")
    assert row is not None
    assert row.last_exported_message_id == 105
    assert row.last_incremental_message_id == 105
    assert repo.export_cursor(session_name="main", target_ref="-1003643471680") == 105


def test_iter_new_messages_resumes_after_network_loss() -> None:
    class Msg:
        def __init__(self, mid: int) -> None:
            self.id = mid

    class Client:
        def __init__(self) -> None:
            self.calls: list[int] = []
            self.invocations = 0

        def iter_messages(self, _entity, *, min_id: int, reverse: bool):
            assert reverse is True
            self.calls.append(min_id)
            self.invocations += 1
            inv = self.invocations

            async def gen():
                if inv == 1:
                    yield Msg(11)
                    raise ConnectionResetError("network lost")
                yield Msg(12)
                yield Msg(13)

            return gen()

        def is_connected(self):
            return True

        async def connect(self):
            return None

        async def get_me(self):
            return object()

    async def collect():
        client = Client()
        ids = []
        async for msg in _iter_new_messages(client, object(), 10):
            ids.append(msg.id)
        return ids, client.calls

    ids, calls = run(collect())
    assert ids == [11, 12, 13]
    assert calls == [10, 11]


def _queued_job(repo, tmp_path: Path) -> dict:
    repo.remember_export_target(
        session_name="s",
        target_ref="-100123",
        chat_id=123,
        chat_title="T",
        kind="channel",
    )
    repo.record_message(
        session_name="s",
        chat_id=123,
        message_id=7,
        target_ref="-100123",
        text="",
        has_media=True,
    )
    out = tmp_path / "media" / "7.bin"
    repo.queue_media_job(
        session_name="s",
        chat_id=123,
        message_id=7,
        target_ref="-100123",
        media_kind="document",
        file_name="7.bin",
        file_path=str(out),
    )
    jobs = repo.claim_download_jobs(limit=1, worker_id="test", session_name="s")
    assert len(jobs) == 1
    return jobs[0]


def test_media_specific_error_skips_after_three_attempts(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.download_queue as dq

    repo = repository(tmp_path / "state.db")
    job = _queued_job(repo, tmp_path)
    cfg = SimpleNamespace(media_retry_limit=3, media_retry_base_sec=1, network_wait_interval_sec=1, downloads_dir=tmp_path)
    monkeypatch.setattr(dq, "load_config", lambda: cfg)

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(dq.asyncio, "sleep", no_sleep)

    class Session:
        def get_input_entity(self, _value):
            raise ValueError("not cached")

    class Client:
        def __init__(self) -> None:
            self.session = Session()
            self.download_calls = 0

        async def get_entity(self, target):
            return target

        async def get_messages(self, _peer, ids):
            return SimpleNamespace(id=ids, media=object())

        async def download_media(self, _msg, *, file, progress_callback=None):
            self.download_calls += 1
            raise RuntimeError("media cannot be downloaded")

    client = Client()
    result = run(DownloadQueueWorker(repo=repo)._process_job(client, job))
    assert result == "skipped"
    assert client.download_calls == 3
    with repo.connect() as con:
        status = con.execute("SELECT status FROM tg_download_jobs WHERE id=?", (job["id"],)).fetchone()[0]
    assert status == "skipped"


def test_network_error_does_not_consume_media_attempt(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.download_queue as dq

    repo = repository(tmp_path / "state.db")
    job = _queued_job(repo, tmp_path)
    cfg = SimpleNamespace(media_retry_limit=3, media_retry_base_sec=1, network_wait_interval_sec=1, downloads_dir=tmp_path)
    monkeypatch.setattr(dq, "load_config", lambda: cfg)

    class Session:
        def get_input_entity(self, _value):
            raise ValueError("not cached")

    class Client:
        def __init__(self) -> None:
            self.session = Session()
            self.download_calls = 0

        async def get_entity(self, target):
            return target

        async def get_messages(self, _peer, ids):
            return SimpleNamespace(id=ids, media=object())

        async def download_media(self, _msg, *, file, progress_callback=None):
            self.download_calls += 1
            if self.download_calls == 1:
                raise ConnectionResetError("internet disappeared")
            Path(file).parent.mkdir(parents=True, exist_ok=True)
            Path(file).write_bytes(b"ok")
            return file

        def is_connected(self):
            return True

        async def connect(self):
            return None

        async def get_me(self):
            return object()

    client = Client()
    result = run(DownloadQueueWorker(repo=repo)._process_job(client, job))
    assert result == "downloaded"
    assert client.download_calls == 2
    with repo.connect() as con:
        row = con.execute("SELECT status,retry_count FROM tg_download_jobs WHERE id=?", (job["id"],)).fetchone()
    assert tuple(row) == ("done", 0)


def test_incremental_downloader_claims_only_selected_targets(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    for ref, chat_id, mid in (("-100111", 111, 1), ("-100222", 222, 2)):
        repo.remember_export_target(
            session_name="s",
            target_ref=ref,
            chat_id=chat_id,
            chat_title=ref,
            kind="channel",
        )
        repo.record_message(
            session_name="s",
            chat_id=chat_id,
            message_id=mid,
            target_ref=ref,
            text="",
            has_media=True,
        )
        repo.queue_media_job(
            session_name="s",
            chat_id=chat_id,
            message_id=mid,
            target_ref=ref,
            media_kind="document",
            file_name=f"{mid}.bin",
            file_path=str(tmp_path / ref / f"{mid}.bin"),
        )

    jobs = repo.claim_download_jobs(
        limit=10,
        worker_id="incremental-test",
        session_name="s",
        target_refs=("-100222",),
    )
    assert [job["target_ref"] for job in jobs] == ["-100222"]
    with repo.connect() as con:
        remaining = con.execute(
            "SELECT target_ref, status FROM tg_download_jobs ORDER BY id"
        ).fetchall()
    assert [(row["target_ref"], row["status"]) for row in remaining] == [
        ("-100111", "queued"),
        ("-100222", "downloading"),
    ]


def test_v3_state_db_migrates_before_v4_indexes(tmp_path: Path) -> None:
    """An existing v3 DB must open without failing on the new v4 index."""
    import sqlite3

    from tgexport_core.state import init_state_db

    db_path = tmp_path / "legacy-v3.db"
    with sqlite3.connect(db_path) as con:
        con.executescript(
            """
            CREATE TABLE tg_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_name TEXT NOT NULL,
                chat_id INTEGER,
                target_ref TEXT NOT NULL,
                chat_title TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL DEFAULT 'unknown',
                monitor_enabled INTEGER NOT NULL DEFAULT 0,
                download_media INTEGER NOT NULL DEFAULT 1,
                poll_interval_sec INTEGER NOT NULL DEFAULT 20,
                last_seen_message_id INTEGER NOT NULL DEFAULT 0,
                last_downloaded_message_id INTEGER NOT NULL DEFAULT 0,
                last_scan_at TEXT,
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(session_name, target_ref)
            );
            CREATE TABLE tg_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_name TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                target_ref TEXT NOT NULL DEFAULT '',
                sender_id INTEGER,
                sender_name TEXT NOT NULL DEFAULT '',
                message_date TEXT,
                text TEXT NOT NULL DEFAULT '',
                raw_json TEXT NOT NULL DEFAULT '',
                has_media INTEGER NOT NULL DEFAULT 0,
                seen_in_telegram INTEGER NOT NULL DEFAULT 1,
                stored_in_db INTEGER NOT NULL DEFAULT 1,
                deleted_in_telegram INTEGER NOT NULL DEFAULT 0,
                exported INTEGER NOT NULL DEFAULT 0,
                encrypted INTEGER NOT NULL DEFAULT 0,
                stored_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(session_name, chat_id, message_id)
            );
            """
        )

    init_state_db(db_path)

    with sqlite3.connect(db_path) as con:
        target_cols = {row[1] for row in con.execute("PRAGMA table_info(tg_targets)")}
        message_cols = {row[1] for row in con.execute("PRAGMA table_info(tg_messages)")}
        indexes = {row[1] for row in con.execute("PRAGMA index_list(tg_targets)")}
        version = con.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]

    assert {
        "last_exported_message_id",
        "last_incremental_message_id",
        "incremental_enabled",
        "last_export_path",
        "incremental_export_path",
        "last_incremental_at",
    }.issubset(target_cols)
    assert {
        "incremental_exported",
        "export_path",
        "media_path",
        "media_status",
        "export_error",
        "export_mode",
        "exported_at",
    }.issubset(message_cols)
    assert "idx_tg_incremental_targets" in indexes
    assert version == "8"
