from __future__ import annotations

import sqlite3
from pathlib import Path

from tgexport_core.db_repository import repository
from tgexport_core.state import init_state_db


def test_scanner_discovery_promotes_target_without_overwriting_flags(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    repo.upsert_target(
        session_name="main",
        target_ref="-1003643471680",
        chat_id=3643471680,
        chat_title="Old title",
        kind="channel",
        monitor_enabled=True,
        download_media=False,
        poll_interval_sec=77,
    )
    run_id = repo.create_scan_run(
        session_name="main",
        start_target="@seed",
        max_depth=4,
        limit_per_chat=500,
        max_results=100,
    )
    repo.add_discovered_chat(
        run_id=run_id,
        session_name="main",
        source_target="@seed",
        found_ref="-1003643471680",
        chat_id=3643471680,
        title="Гуль данил",
        username="gul_danil",
        kind="channel",
        member_count=18742,
        depth=2,
        via="Богемы 🎉 😻",
    )

    row = repo.get_target_row(session_name="main", target_ref="-1003643471680")
    assert row is not None
    assert row.chat_title == "Гуль данил"
    assert row.username == "gul_danil"
    assert row.kind == "channel"
    assert row.member_count == 18742
    assert row.member_count_updated_at
    assert "scanner" in row.source
    assert row.discovered_from == "@seed"
    assert row.discovered_via == "Богемы 🎉 😻"
    assert row.discovered_depth == 2
    assert row.last_scanner_run_id == run_id
    assert row.discovery_count == 1
    assert row.first_discovered_at
    assert row.last_discovered_at

    # Scanner discovery is informational and must not silently change operator flags.
    assert row.monitor_enabled is True
    assert row.download_media is False
    assert row.poll_interval_sec == 77


def test_scanner_keeps_per_run_findings_and_deduplicates_same_run(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    run1 = repo.create_scan_run(session_name="s", start_target="@a", max_depth=2, limit_per_chat=10, max_results=10)
    kwargs = dict(
        session_name="s",
        source_target="@a",
        found_ref="-1001234567890",
        chat_id=1234567890,
        title="Found",
        username="found",
        kind="channel",
        member_count=43210,
        depth=1,
        via="Seed",
    )
    repo.add_discovered_chat(run_id=run1, **kwargs)
    repo.add_discovered_chat(run_id=run1, **kwargs)

    findings1 = repo.list_scan_findings(run_id=run1, session_name="s")
    assert len(findings1) == 1
    row = repo.get_target_row(session_name="s", target_ref="-1001234567890")
    assert row is not None and row.discovery_count == 1

    run2 = repo.create_scan_run(session_name="s", start_target="@a", max_depth=2, limit_per_chat=10, max_results=10)
    repo.add_discovered_chat(run_id=run2, **kwargs)
    findings_all = repo.list_scan_findings(session_name="s")
    assert [x["run_id"] for x in findings_all] == [run1, run2]
    row2 = repo.get_target_row(session_name="s", target_ref="-1001234567890")
    assert row2 is not None and row2.discovery_count == 2 and row2.last_scanner_run_id == run2


def test_target_options_merge_live_dialogs_and_scanner_catalog(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.server_dashboard as dashboard

    repo = repository(tmp_path / "state.db")
    run_id = repo.create_scan_run(session_name="main", start_target="@seed", max_depth=2, limit_per_chat=10, max_results=10)
    repo.add_discovered_chat(
        run_id=run_id,
        session_name="main",
        source_target="@seed",
        found_ref="-1009000000001",
        chat_id=9000000001,
        title="Scanner only",
        username="scanner_only",
        kind="channel",
        member_count=43210,
        depth=1,
        via="Seed",
    )

    async def fake_dialogs(session_name: str, limit: int):
        assert session_name == "main"
        assert limit > 0
        return [
            {"ref": "123", "title": "Live contact", "kind": "user", "username": "live"},
            # Same peer is also visible in Telegram; source metadata should merge.
            {"ref": "-1009000000001", "title": "Scanner only", "kind": "channel", "username": "scanner_only", "member_count": 50000},
        ]

    monkeypatch.setattr(dashboard, "_dialogs", fake_dialogs)
    options = dashboard._target_options(repo, session_name="main", include_dialogs=True, limit=100)
    by_ref = {x["ref"]: x for x in options}
    assert set(by_ref) == {"123", "-1009000000001"}
    assert by_ref["123"]["source"] == "telegram_dialogs"
    assert "telegram_dialogs" in by_ref["-1009000000001"]["source"]
    assert "scanner" in by_ref["-1009000000001"]["source"]
    assert by_ref["-1009000000001"]["discovered_depth"] == 1
    assert by_ref["-1009000000001"]["username"] == "scanner_only"
    assert by_ref["-1009000000001"]["member_count"] == 43210


def test_v4_database_migrates_to_scanner_catalog_v5(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy-v4.db"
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
                last_exported_message_id INTEGER NOT NULL DEFAULT 0,
                last_incremental_message_id INTEGER NOT NULL DEFAULT 0,
                incremental_enabled INTEGER NOT NULL DEFAULT 0,
                last_export_path TEXT NOT NULL DEFAULT '',
                incremental_export_path TEXT NOT NULL DEFAULT '',
                last_incremental_at TEXT,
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
                incremental_exported INTEGER NOT NULL DEFAULT 0,
                export_path TEXT NOT NULL DEFAULT '',
                media_path TEXT NOT NULL DEFAULT '',
                media_status TEXT NOT NULL DEFAULT '',
                export_error TEXT NOT NULL DEFAULT '',
                export_mode TEXT NOT NULL DEFAULT '',
                exported_at TEXT,
                stored_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(session_name, chat_id, message_id)
            );
            """
        )

    init_state_db(db_path)
    with sqlite3.connect(db_path) as con:
        cols = {row[1] for row in con.execute("PRAGMA table_info(tg_targets)")}
        tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        version = con.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]

    assert {
        "source",
        "discovered_from",
        "discovered_via",
        "discovered_depth",
        "first_discovered_at",
        "last_discovered_at",
        "last_scanner_run_id",
        "discovery_count",
        "member_count",
        "member_count_updated_at",
    }.issubset(cols)
    assert "tg_scan_findings" in tables
    assert version == "8"


def test_existing_pre_v5_discovery_is_backfilled_into_target_catalog(tmp_path: Path) -> None:
    db_path = tmp_path / "backfill.db"
    init_state_db(db_path)
    with sqlite3.connect(db_path) as con:
        con.execute(
            """
            INSERT INTO tg_discovered_chats(
                run_id, session_name, source_target, found_ref, chat_id, title, username, kind, depth, via
            ) VALUES (NULL, 'main', '@seed', '-1007777777777', 7777777777, 'Legacy scan', 'legacy_scan', 'channel', 3, 'Old route')
            """
        )
        con.execute("DELETE FROM tg_targets WHERE session_name='main' AND target_ref='-1007777777777'")
        con.execute("DELETE FROM tg_scan_findings WHERE session_name='main' AND found_ref='-1007777777777'")

    init_state_db(db_path)
    repo = repository(db_path)
    row = repo.get_target_row(session_name="main", target_ref="-1007777777777")
    assert row is not None
    assert row.chat_title == "Legacy scan"
    assert "scanner" in row.source
    assert row.discovered_depth == 3
    findings = repo.list_scan_findings(session_name="main")
    assert any(x["found_ref"] == "-1007777777777" for x in findings)
