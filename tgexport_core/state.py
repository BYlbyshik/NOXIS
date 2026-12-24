from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Iterable

from .paths import get_paths

SCHEMA_RESOURCE = Path(__file__).resolve().parent.parent / "templates" / "tgexport_state_schema.sql"


def schema_sql() -> str:
    return SCHEMA_RESOURCE.read_text(encoding="utf-8")


def _ensure_column(con: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    try:
        cols = {str(r[1]) for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")
    except sqlite3.Error:
        # Old/corrupt DBs should still open far enough for the GUI to show diagnostics.
        pass


def _run_light_migrations(con: sqlite3.Connection) -> None:
    _ensure_column(con, "tg_targets", "kind", "kind TEXT NOT NULL DEFAULT 'unknown'")
    _ensure_column(con, "tg_targets", "last_downloaded_message_id", "last_downloaded_message_id INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_targets", "last_exported_message_id", "last_exported_message_id INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_targets", "last_incremental_message_id", "last_incremental_message_id INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_targets", "incremental_enabled", "incremental_enabled INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_targets", "last_export_path", "last_export_path TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_targets", "incremental_export_path", "incremental_export_path TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_targets", "last_incremental_at", "last_incremental_at TEXT")
    _ensure_column(con, "tg_targets", "source", "source TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_targets", "discovered_from", "discovered_from TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_targets", "discovered_via", "discovered_via TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_targets", "discovered_depth", "discovered_depth INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_targets", "first_discovered_at", "first_discovered_at TEXT")
    _ensure_column(con, "tg_targets", "last_discovered_at", "last_discovered_at TEXT")
    _ensure_column(con, "tg_targets", "last_scanner_run_id", "last_scanner_run_id INTEGER")
    _ensure_column(con, "tg_targets", "discovery_count", "discovery_count INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_targets", "member_count", "member_count INTEGER")
    _ensure_column(con, "tg_targets", "member_count_updated_at", "member_count_updated_at TEXT")
    _ensure_column(con, "tg_messages", "incremental_exported", "incremental_exported INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_messages", "export_path", "export_path TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_messages", "media_path", "media_path TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_messages", "media_status", "media_status TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_messages", "export_error", "export_error TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_messages", "export_mode", "export_mode TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_messages", "exported_at", "exported_at TEXT")
    _ensure_column(con, "tg_discovered_chats", "member_count", "member_count INTEGER")
    _ensure_column(con, "tg_scan_findings", "member_count", "member_count INTEGER")
    _ensure_column(con, "tg_scan_findings", "parent_ref", "parent_ref TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_scan_findings", "discovery_method", "discovery_method TEXT NOT NULL DEFAULT 'message'")
    _ensure_column(con, "tg_scan_findings", "evidence_ref", "evidence_ref TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_scan_findings", "is_new", "is_new INTEGER NOT NULL DEFAULT 0")
    _ensure_column(con, "tg_discovered_chats", "parent_ref", "parent_ref TEXT NOT NULL DEFAULT ''")
    _ensure_column(con, "tg_discovered_chats", "discovery_method", "discovery_method TEXT NOT NULL DEFAULT 'message'")
    _ensure_column(con, "tg_discovered_chats", "evidence_ref", "evidence_ref TEXT NOT NULL DEFAULT ''")


def _backfill_scanner_catalog(con: sqlite3.Connection) -> None:
    """Promote discoveries from pre-v5 databases into the reusable target catalog."""
    try:
        con.execute(
            """
            INSERT INTO tg_targets(
                session_name, target_ref, chat_id, chat_title, username, kind,
                source, discovered_from, discovered_via, discovered_depth,
                first_discovered_at, last_discovered_at, last_scanner_run_id, discovery_count,
                member_count, member_count_updated_at,
                updated_at
            )
            SELECT
                session_name, found_ref, chat_id, title, username,
                CASE WHEN kind IN ('user','group','channel','unknown') THEN kind ELSE 'unknown' END,
                'scanner', source_target, via, depth,
                first_seen_at, updated_at, run_id, 1,
                member_count, CASE WHEN member_count IS NOT NULL THEN updated_at ELSE NULL END,
                updated_at
            FROM tg_discovered_chats
            WHERE TRIM(COALESCE(found_ref, '')) != ''
            ON CONFLICT(session_name, target_ref) DO UPDATE SET
                chat_id=COALESCE(excluded.chat_id, tg_targets.chat_id),
                chat_title=CASE WHEN excluded.chat_title!='' THEN excluded.chat_title ELSE tg_targets.chat_title END,
                username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_targets.username END,
                kind=CASE WHEN excluded.kind!='unknown' THEN excluded.kind ELSE tg_targets.kind END,
                source=CASE
                    WHEN tg_targets.source='' THEN 'scanner'
                    WHEN instr(tg_targets.source, 'scanner')>0 THEN tg_targets.source
                    ELSE tg_targets.source || '+scanner'
                END,
                discovered_from=CASE WHEN tg_targets.discovered_from='' THEN excluded.discovered_from ELSE tg_targets.discovered_from END,
                discovered_via=CASE WHEN tg_targets.discovered_via='' THEN excluded.discovered_via ELSE tg_targets.discovered_via END,
                discovered_depth=CASE WHEN tg_targets.last_discovered_at IS NULL THEN excluded.discovered_depth ELSE tg_targets.discovered_depth END,
                first_discovered_at=COALESCE(tg_targets.first_discovered_at, excluded.first_discovered_at),
                last_discovered_at=COALESCE(tg_targets.last_discovered_at, excluded.last_discovered_at),
                last_scanner_run_id=COALESCE(tg_targets.last_scanner_run_id, excluded.last_scanner_run_id),
                discovery_count=MAX(tg_targets.discovery_count, excluded.discovery_count),
                member_count=COALESCE(excluded.member_count, tg_targets.member_count),
                member_count_updated_at=CASE WHEN excluded.member_count IS NOT NULL THEN excluded.member_count_updated_at ELSE tg_targets.member_count_updated_at END,
                updated_at=CASE WHEN tg_targets.updated_at > excluded.updated_at THEN tg_targets.updated_at ELSE excluded.updated_at END
            """
        )
        con.execute(
            """
            INSERT OR IGNORE INTO tg_scan_findings(
                run_id, session_name, source_target, found_ref, chat_id, title, username, kind, depth, via, member_count, found_at
            )
            SELECT run_id, session_name, source_target, found_ref, chat_id, title, username, kind, depth, via, member_count, updated_at
            FROM tg_discovered_chats
            WHERE TRIM(COALESCE(found_ref, '')) != ''
            """
        )
    except sqlite3.Error:
        # Keep startup resilient for partially damaged legacy databases; the DB
        # editor/diagnostics can still be used even when a backfill is impossible.
        pass


_INIT_LOCK = threading.RLock()
_INITIALIZED = {}

def init_state_db(path: str | Path | None = None, *, force: bool = True) -> Path:
    db_path = Path(path or get_paths().db_path).expanduser().resolve()
    with _INIT_LOCK:
        if db_path.is_file():
            stat = db_path.stat()
            signature = (stat.st_dev, stat.st_ino, SCHEMA_RESOURCE.stat().st_mtime_ns)
            if not force and stat.st_size and _INITIALIZED.get(str(db_path)) == signature:
                return db_path
        result = _initialize_state_db(db_path)
        stat = db_path.stat()
        _INITIALIZED[str(db_path)] = (stat.st_dev, stat.st_ino, SCHEMA_RESOURCE.stat().st_mtime_ns)
        return result


def _initialize_state_db(db_path: Path) -> Path:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as con:
        # Existing v2/v3/v4 databases may not yet have the current incremental/scanner columns.
        # Add those columns *before* executing the current schema because the
        # schema also creates indexes that reference them.  On a brand-new DB
        # the pre-pass is harmless: _ensure_column silently ignores missing
        # tables, then the schema creates them with the complete definition.
        _run_light_migrations(con)
        con.executescript(schema_sql())
        # Run once more for defensive compatibility with partially migrated DBs.
        _run_light_migrations(con)
        _backfill_scanner_catalog(con)
        con.commit()
    return db_path


def table_names(path: str | Path | None = None) -> list[str]:
    db_path = Path(path or get_paths().db_path).expanduser().resolve()
    if not db_path.exists():
        return []
    with sqlite3.connect(db_path) as con:
        rows: Iterable[tuple[str]] = con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        return [r[0] for r in rows]
