from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from .paths import get_paths
from .state import init_state_db


_SERVICE_SECRET_PATTERNS = (
    re.compile(r"\b\d{5,}:[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b[a-fA-F0-9]{32,128}\b"),
)


def _sanitize_service_log_text(value: Any) -> str:
    text = str(value or "")
    for pattern in _SERVICE_SECRET_PATTERNS:
        text = pattern.sub("[REDACTED_SECRET]", text)
    return text


@dataclass(slots=True)
class TargetRow:
    id: int
    session_name: str
    target_ref: str
    chat_id: int | None
    chat_title: str
    username: str
    kind: str
    source: str
    discovered_from: str
    discovered_via: str
    discovered_depth: int
    first_discovered_at: str | None
    last_discovered_at: str | None
    last_scanner_run_id: int | None
    discovery_count: int
    member_count: int | None
    member_count_updated_at: str | None
    monitor_enabled: bool
    download_media: bool
    poll_interval_sec: int
    last_seen_message_id: int
    last_downloaded_message_id: int
    last_exported_message_id: int
    last_incremental_message_id: int
    incremental_enabled: bool
    last_export_path: str
    incremental_export_path: str
    last_incremental_at: str | None
    last_scan_at: str | None
    last_error: str
    created_at: str
    updated_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "TargetRow":
        return cls(
            id=int(row["id"]),
            session_name=str(row["session_name"]),
            target_ref=str(row["target_ref"]),
            chat_id=row["chat_id"],
            chat_title=str(row["chat_title"] or ""),
            username=str(row["username"] or ""),
            kind=str(row["kind"] or "unknown") if "kind" in row.keys() else "unknown",
            source=str(row["source"] or "") if "source" in row.keys() else "",
            discovered_from=str(row["discovered_from"] or "") if "discovered_from" in row.keys() else "",
            discovered_via=str(row["discovered_via"] or "") if "discovered_via" in row.keys() else "",
            discovered_depth=int(row["discovered_depth"] or 0) if "discovered_depth" in row.keys() else 0,
            first_discovered_at=row["first_discovered_at"] if "first_discovered_at" in row.keys() else None,
            last_discovered_at=row["last_discovered_at"] if "last_discovered_at" in row.keys() else None,
            last_scanner_run_id=(int(row["last_scanner_run_id"]) if row["last_scanner_run_id"] is not None else None) if "last_scanner_run_id" in row.keys() else None,
            discovery_count=int(row["discovery_count"] or 0) if "discovery_count" in row.keys() else 0,
            member_count=(int(row["member_count"]) if row["member_count"] is not None else None) if "member_count" in row.keys() else None,
            member_count_updated_at=row["member_count_updated_at"] if "member_count_updated_at" in row.keys() else None,
            monitor_enabled=bool(row["monitor_enabled"]),
            download_media=bool(row["download_media"]),
            poll_interval_sec=int(row["poll_interval_sec"] or 20),
            last_seen_message_id=int(row["last_seen_message_id"] or 0),
            last_downloaded_message_id=int(row["last_downloaded_message_id"] or 0) if "last_downloaded_message_id" in row.keys() else 0,
            last_exported_message_id=int(row["last_exported_message_id"] or 0) if "last_exported_message_id" in row.keys() else 0,
            last_incremental_message_id=int(row["last_incremental_message_id"] or 0) if "last_incremental_message_id" in row.keys() else 0,
            incremental_enabled=bool(row["incremental_enabled"]) if "incremental_enabled" in row.keys() else False,
            last_export_path=str(row["last_export_path"] or "") if "last_export_path" in row.keys() else "",
            incremental_export_path=str(row["incremental_export_path"] or "") if "incremental_export_path" in row.keys() else "",
            last_incremental_at=row["last_incremental_at"] if "last_incremental_at" in row.keys() else None,
            last_scan_at=row["last_scan_at"],
            last_error=str(row["last_error"] or ""),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TgStateRepository:
    """Small SQLite repository for the new server/monitoring state.

    The repository intentionally uses plain sqlite3 and JSON-compatible dicts so it
    works in Termux, Windows portable builds, and headless Linux without extra ORM
    dependencies.
    """

    def __init__(self, db_path: str | os.PathLike[str] | None = None) -> None:
        self.db_path = Path(db_path).expanduser().resolve() if db_path else Path(init_state_db(force=False))
        init_state_db(str(self.db_path), force=False)

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=30)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA busy_timeout = 30000")
        return con

    def upsert_target(
        self,
        *,
        session_name: str,
        target_ref: str,
        chat_id: int | None = None,
        chat_title: str = "",
        username: str = "",
        kind: str = "unknown",
        member_count: int | None = None,
        monitor_enabled: bool = False,
        download_media: bool = True,
        poll_interval_sec: int = 20,
    ) -> TargetRow:
        session_name = session_name.strip()
        target_ref = target_ref.strip()
        if not session_name:
            raise ValueError("session_name is required")
        if not target_ref:
            raise ValueError("target_ref is required")
        poll_interval_sec = max(5, int(poll_interval_sec or 20))
        kind = str(kind or "unknown").strip().lower() or "unknown"
        if kind not in {"user", "group", "channel", "unknown"}:
            kind = "unknown"
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_targets(
                    session_name, target_ref, chat_id, chat_title, username, kind, member_count, member_count_updated_at,
                    monitor_enabled, download_media, poll_interval_sec, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, CASE WHEN ? IS NOT NULL THEN datetime('now') ELSE NULL END, ?, ?, ?, datetime('now'))
                ON CONFLICT(session_name, target_ref) DO UPDATE SET
                    chat_id=COALESCE(excluded.chat_id, tg_targets.chat_id),
                    chat_title=CASE WHEN excluded.chat_title!='' THEN excluded.chat_title ELSE tg_targets.chat_title END,
                    username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_targets.username END,
                    kind=CASE WHEN excluded.kind!='unknown' THEN excluded.kind ELSE tg_targets.kind END,
                    member_count=COALESCE(excluded.member_count, tg_targets.member_count),
                    member_count_updated_at=CASE WHEN excluded.member_count IS NOT NULL THEN datetime('now') ELSE tg_targets.member_count_updated_at END,
                    monitor_enabled=excluded.monitor_enabled,
                    download_media=excluded.download_media,
                    poll_interval_sec=excluded.poll_interval_sec,
                    updated_at=datetime('now')
                """,
                (
                    session_name,
                    target_ref,
                    chat_id,
                    chat_title,
                    username,
                    kind,
                    member_count,
                    member_count,
                    1 if monitor_enabled else 0,
                    1 if download_media else 0,
                    poll_interval_sec,
                ),
            )
            row = con.execute(
                "SELECT * FROM tg_targets WHERE session_name=? AND target_ref=?",
                (session_name, target_ref),
            ).fetchone()
            assert row is not None
            return TargetRow.from_row(row)

    def set_target_enabled(self, session_name: str, target_ref: str, enabled: bool) -> int:
        with self.connect() as con:
            cur = con.execute(
                "UPDATE tg_targets SET monitor_enabled=?, updated_at=datetime('now') WHERE session_name=? AND target_ref=?",
                (1 if enabled else 0, session_name, target_ref),
            )
            return int(cur.rowcount)

    def remove_target(self, session_name: str, target_ref: str) -> int:
        with self.connect() as con:
            cur = con.execute(
                "DELETE FROM tg_targets WHERE session_name=? AND target_ref=?",
                (session_name, target_ref),
            )
            return int(cur.rowcount)

    def list_targets(self, *, session_name: str | None = None, enabled_only: bool = False) -> list[TargetRow]:
        where: list[str] = []
        params: list[Any] = []
        if session_name:
            where.append("session_name=?")
            params.append(session_name)
        if enabled_only:
            where.append("monitor_enabled=1")
        sql = "SELECT * FROM tg_targets"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY monitor_enabled DESC, updated_at DESC, id DESC"
        with self.connect() as con:
            return [TargetRow.from_row(r) for r in con.execute(sql, params).fetchall()]

    def record_message(
        self,
        *,
        session_name: str,
        chat_id: int,
        message_id: int,
        target_ref: str = "",
        sender_id: int | None = None,
        sender_name: str = "",
        message_date: str = "",
        text: str = "",
        raw_json: str | dict[str, Any] = "",
        has_media: bool = False,
    ) -> None:
        if isinstance(raw_json, dict):
            raw_json = json.dumps(raw_json, ensure_ascii=False, sort_keys=True)
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_messages(
                    session_name, chat_id, message_id, target_ref, sender_id, sender_name,
                    message_date, text, raw_json, has_media, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
                ON CONFLICT(session_name, chat_id, message_id) DO UPDATE SET
                    target_ref=excluded.target_ref,
                    sender_id=excluded.sender_id,
                    sender_name=excluded.sender_name,
                    message_date=excluded.message_date,
                    text=excluded.text,
                    raw_json=excluded.raw_json,
                    has_media=excluded.has_media,
                    seen_in_telegram=1,
                    stored_in_db=1,
                    updated_at=datetime('now')
                """,
                (
                    session_name,
                    int(chat_id),
                    int(message_id),
                    target_ref,
                    sender_id,
                    sender_name,
                    message_date,
                    text,
                    raw_json,
                    1 if has_media else 0,
                ),
            )
            con.execute(
                """
                UPDATE tg_targets
                SET last_seen_message_id=MAX(last_seen_message_id, ?), last_scan_at=datetime('now'), last_error='', updated_at=datetime('now')
                WHERE session_name=? AND (chat_id=? OR target_ref=?)
                """,
                (int(message_id), session_name, int(chat_id), target_ref),
            )

    def queue_media_job(
        self,
        *,
        session_name: str,
        chat_id: int,
        message_id: int,
        target_ref: str = "",
        media_kind: str = "",
        file_name: str = "",
        file_path: str = "",
        file_size: int = 0,
    ) -> int:
        with self.connect() as con:
            con.execute(
                """
                INSERT OR IGNORE INTO tg_media(
                    session_name, chat_id, message_id, target_ref, media_kind, file_name, file_path, file_size, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', datetime('now'))
                """,
                (session_name, int(chat_id), int(message_id), target_ref, media_kind, file_name, file_path, int(file_size or 0)),
            )
            media = con.execute(
                "SELECT id FROM tg_media WHERE session_name=? AND chat_id=? AND message_id=? AND file_path=?",
                (session_name, int(chat_id), int(message_id), file_path),
            ).fetchone()
            media_id = int(media["id"]) if media else None
            con.execute(
                """
                INSERT INTO tg_download_jobs(session_name, chat_id, message_id, media_id, target_ref, status, updated_at)
                SELECT ?, ?, ?, ?, ?, 'queued', datetime('now')
                WHERE NOT EXISTS (
                    SELECT 1 FROM tg_download_jobs
                    WHERE session_name=? AND chat_id=? AND message_id=? AND COALESCE(media_id, -1)=COALESCE(?, -1)
                )
                """,
                (session_name, int(chat_id), int(message_id), media_id, target_ref, session_name, int(chat_id), int(message_id), media_id),
            )
            return int(media_id or 0)

    def service_set(self, name: str, *, enabled: bool | None = None, status: str | None = None, pid: int | None = None, error: str = "", config: dict[str, Any] | None = None) -> None:
        payload = json.dumps(config or {}, ensure_ascii=False, sort_keys=True)
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_services(name, enabled, status, pid, heartbeat_at, last_error, config_json, updated_at)
                VALUES (?, ?, ?, ?, datetime('now'), ?, ?, datetime('now'))
                ON CONFLICT(name) DO UPDATE SET
                    enabled=COALESCE(excluded.enabled, tg_services.enabled),
                    status=COALESCE(excluded.status, tg_services.status),
                    pid=COALESCE(excluded.pid, tg_services.pid),
                    heartbeat_at=datetime('now'),
                    last_error=excluded.last_error,
                    config_json=CASE WHEN excluded.config_json!='{}' THEN excluded.config_json ELSE tg_services.config_json END,
                    updated_at=datetime('now')
                """,
                (name, None if enabled is None else (1 if enabled else 0), status, pid, error, payload),
            )

    def service_log(self, name: str, message: str, level: str = "info") -> None:
        with self.connect() as con:
            con.execute(
                "INSERT INTO tg_service_log(service_name, level, message) VALUES (?, ?, ?)",
                (name, level, _sanitize_service_log_text(message)),
            )

    def setting_set(self, key: str, value: Any) -> None:
        clean = str(key or "").strip()
        if not clean:
            raise ValueError("setting key is required")
        if isinstance(value, (dict, list, tuple, bool, int, float)):
            encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        else:
            encoded = str(value or "")
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO tg_settings(key, value, updated_at) VALUES (?, ?, datetime('now'))
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')
                """,
                (clean, encoded),
            )

    def setting_get(self, key: str, default: Any = None) -> Any:
        clean = str(key or "").strip()
        if not clean:
            return default
        with self.connect() as con:
            row = con.execute("SELECT value FROM tg_settings WHERE key=? LIMIT 1", (clean,)).fetchone()
        if row is None:
            return default
        raw = str(row["value"] or "")
        try:
            return json.loads(raw)
        except Exception:
            return raw

    def downloads_paused(self) -> bool:
        value = self.setting_get("downloads_paused", False)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in {"1", "true", "yes", "on", "да"}

    def list_services(self) -> list[dict[str, Any]]:
        with self.connect() as con:
            rows = con.execute("SELECT * FROM tg_services ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    def queue_stats(self) -> dict[str, int]:
        with self.connect() as con:
            rows = con.execute("SELECT status, COUNT(*) AS n FROM tg_download_jobs GROUP BY status").fetchall()
        return {str(r["status"]): int(r["n"]) for r in rows}

    def retry_failed_jobs(self) -> int:
        with self.connect() as con:
            cur = con.execute(
                """
                UPDATE tg_download_jobs
                SET status='queued', last_error='', updated_at=datetime('now')
                WHERE status IN ('failed','error') AND retry_count < max_retries
                """
            )
            return int(cur.rowcount)

    def reset_stale_downloading(self, older_minutes: int = 30) -> int:
        with self.connect() as con:
            cur = con.execute(
                """
                UPDATE tg_download_jobs
                SET status='queued', locked_by='', locked_at=NULL, updated_at=datetime('now')
                WHERE status='downloading'
                  AND (locked_at IS NULL OR locked_at < datetime('now', ?))
                """,
                (f"-{int(older_minutes)} minutes",),
            )
            return int(cur.rowcount)

    def stats(self) -> dict[str, Any]:
        tables = [
            "tg_targets",
            "tg_messages",
            "tg_media",
            "tg_download_jobs",
            "tg_reconcile_reports",
            "export_jobs",
            "exported_messages",
        ]
        out: dict[str, Any] = {"db_path": str(self.db_path)}
        with self.connect() as con:
            for table in tables:
                try:
                    out[table] = int(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                except sqlite3.Error:
                    out[table] = 0
            out["targets_enabled"] = int(con.execute("SELECT COUNT(*) FROM tg_targets WHERE monitor_enabled=1").fetchone()[0])
            rows = con.execute("SELECT status, COUNT(*) AS n FROM tg_download_jobs GROUP BY status").fetchall()
            out["download_jobs_by_status"] = {str(r["status"]): int(r["n"]) for r in rows}
            rows = con.execute("SELECT status, COUNT(*) AS n FROM tg_media GROUP BY status").fetchall()
            out["media_by_status"] = {str(r["status"]): int(r["n"]) for r in rows}
        return out



    def claim_download_jobs(
        self, *, limit: int = 10, worker_id: str = "worker", session_name: str = "",
        target_refs: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        self.reset_stale_downloading(30)
        with self.connect() as con:
            where = "j.status='queued'"
            params: list[Any] = []
            if session_name:
                where += " AND j.session_name=?"
                params.append(session_name)
            refs = list(dict.fromkeys(str(x).strip() for x in (target_refs or ()) if str(x).strip()))
            if refs:
                where += " AND j.target_ref IN (" + ",".join("?" for _ in refs) + ")"
                params.extend(refs)
            params.append(max(1, int(limit)))
            rows = con.execute(
                f"""
                SELECT j.*, m.file_path, m.part_path, m.file_name, m.file_size, m.media_kind
                FROM tg_download_jobs j
                LEFT JOIN tg_media m ON m.id=j.media_id
                WHERE {where}
                ORDER BY j.priority ASC, j.id ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
            ids = [int(r["id"]) for r in rows]
            if ids:
                con.executemany(
                    "UPDATE tg_download_jobs SET status='downloading', locked_by=?, locked_at=datetime('now'), updated_at=datetime('now') WHERE id=?",
                    [(worker_id, i) for i in ids],
                )
            return [dict(r) for r in rows]

    def mark_download_job(self, job_id: int, *, status: str, error: str = "", file_path: str = "", file_size: int = 0, sha256: str = "") -> None:
        with self.connect() as con:
            row = con.execute("SELECT media_id FROM tg_download_jobs WHERE id=?", (int(job_id),)).fetchone()
            media_id = int(row["media_id"]) if row and row["media_id"] is not None else None
            media_row = None
            if media_id:
                media_row = con.execute("SELECT session_name, chat_id, message_id, target_ref FROM tg_media WHERE id=?", (media_id,)).fetchone()
            if status in {"failed", "error"}:
                con.execute(
                    """
                    UPDATE tg_download_jobs
                    SET status=?, retry_count=retry_count+1, last_error=?, locked_by='', locked_at=NULL, updated_at=datetime('now')
                    WHERE id=?
                    """,
                    (status, error, int(job_id)),
                )
            else:
                con.execute(
                    """
                    UPDATE tg_download_jobs
                    SET status=?, last_error=?, locked_by='', locked_at=NULL, updated_at=datetime('now')
                    WHERE id=?
                    """,
                    (status, error, int(job_id)),
                )
            if media_id:
                fields = ["status=?", "last_error=?", "updated_at=datetime('now')"]
                params: list[Any] = ["downloaded" if status == "done" else status, error]
                if file_path:
                    fields.append("file_path=?")
                    params.append(file_path)
                if file_size:
                    fields.append("file_size=?")
                    params.append(int(file_size))
                if sha256:
                    fields.append("sha256=?")
                    params.append(sha256)
                params.append(media_id)
                con.execute(f"UPDATE tg_media SET {', '.join(fields)} WHERE id=?", params)
                if status == "done" and media_row is not None:
                    con.execute(
                        """
                        UPDATE tg_targets
                        SET last_downloaded_message_id=MAX(COALESCE(last_downloaded_message_id,0), ?), updated_at=datetime('now')
                        WHERE session_name=? AND (chat_id=? OR target_ref=?)
                        """,
                        (int(media_row["message_id"] or 0), str(media_row["session_name"] or ""), int(media_row["chat_id"] or 0), str(media_row["target_ref"] or "")),
                    )

    def set_download_job_sha256(self, job_id: int, sha256: str) -> None:
        """Store a deferred media integrity digest without changing job state."""
        digest = str(sha256 or "").strip().lower()
        if not digest:
            return
        with self.connect() as con:
            row = con.execute("SELECT media_id FROM tg_download_jobs WHERE id=?", (int(job_id),)).fetchone()
            if not row or row["media_id"] is None:
                return
            con.execute(
                "UPDATE tg_media SET sha256=?, updated_at=datetime('now') WHERE id=?",
                (digest, int(row["media_id"])),
            )

    def reconcile_local_files(self, roots: Iterable[str | os.PathLike[str]] | None = None) -> dict[str, Any]:
        """Check DB media rows against local files and note missing files.

        This first implementation intentionally does not import Telegram; it is a
        safe local DB/filesystem scan that can run on every platform.
        """
        roots_list = [Path(p).expanduser().resolve() for p in (roots or []) if str(p).strip()]
        missing_local = 0
        checked = 0
        with self.connect() as con:
            media_rows = con.execute("SELECT id, file_path FROM tg_media WHERE file_path!=''").fetchall()
            for row in media_rows:
                checked += 1
                path = Path(str(row["file_path"])).expanduser()
                if not path.is_absolute():
                    path = get_paths().data_root / path
                if not path.exists():
                    missing_local += 1
                    con.execute(
                        "UPDATE tg_media SET status='missing_local', updated_at=datetime('now') WHERE id=?",
                        (int(row["id"]),),
                    )
            known = set(str(Path(r["file_path"]).expanduser().resolve()) for r in media_rows if str(r["file_path"] or "").strip())
            orphan_files = 0
            for root in roots_list:
                if not root.exists():
                    continue
                for item in root.rglob("*"):
                    if item.is_file() and str(item.resolve()) not in known:
                        orphan_files += 1
            report = {
                "mode": "local",
                "total_checked": checked,
                "missing_local": missing_local,
                "orphan_files": orphan_files,
                "roots": [str(p) for p in roots_list],
            }
            con.execute(
                """
                INSERT INTO tg_reconcile_reports(mode, status, total_checked, missing_local, orphan_files, report_json)
                VALUES ('local', 'done', ?, ?, ?, ?)
                """,
                (checked, missing_local, orphan_files, json.dumps(report, ensure_ascii=False, sort_keys=True)),
            )
        return report


def add_traffic_delta(self, *, bytes_delta: int, source: str = "export", job_id: int | None = None, session_name: str = "", target_ref: str = "", note: str = "") -> None:
    if int(bytes_delta or 0) <= 0:
        return
    with self.connect() as con:
        con.execute(
            """
            INSERT INTO tg_export_traffic_samples(source, bytes_delta, job_id, session_name, target_ref, note)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (source, int(bytes_delta), job_id, session_name, target_ref, note),
        )

def export_traffic_history(self, *, limit: int = 60, bucket_seconds: int = 2) -> dict[str, Any]:
    """Return export-only traffic samples for Web GUI.

    This intentionally ignores OS network counters. Only bytes explicitly
    reported by TgExport download/export jobs are included.
    """
    limit = max(5, min(300, int(limit or 60)))
    bucket_seconds = max(1, min(60, int(bucket_seconds or 2)))
    with self.connect() as con:
        rows = con.execute(
            """
            SELECT CAST(strftime('%s', created_at) AS INTEGER) / ? AS bucket,
                   MIN(created_at) AS first_at,
                   SUM(bytes_delta) AS bytes_total,
                   COUNT(*) AS events
            FROM tg_export_traffic_samples
            WHERE created_at >= datetime('now', ?)
            GROUP BY bucket
            ORDER BY bucket ASC
            """,
            (bucket_seconds, f"-{limit * bucket_seconds + 10} seconds"),
        ).fetchall()
    samples: list[dict[str, Any]] = []
    for row in rows[-limit:]:
        b = int(row["bucket"] or 0) * bucket_seconds
        bytes_total = int(row["bytes_total"] or 0)
        bps = float(bytes_total) / float(bucket_seconds)
        samples.append({
            "ts": b,
            "label": __import__('time').strftime("%H:%M:%S", __import__('time').localtime(b)),
            "bytes_delta": bytes_total,
            "rx_bps": round(bps, 2),
            "rx_human": _fmt_rate(bps),
            "events": int(row["events"] or 0),
            "available": True,
        })
    current = samples[-1] if samples else {"ts": 0, "label": "--:--:--", "bytes_delta": 0, "rx_bps": 0, "rx_human": "0 B/s", "events": 0, "available": True}
    return {"ok": True, "available": True, "source": "tgexport_export_jobs_only", "current": current, "samples": samples, "unit": "bytes_per_second"}

def create_scan_run(self, *, session_name: str, start_target: str, max_depth: int, limit_per_chat: int, max_results: int) -> int:
    with self.connect() as con:
        cur = con.execute(
            """
            INSERT INTO tg_scan_runs(session_name, start_target, status, max_depth, limit_per_chat, max_results)
            VALUES (?, ?, 'running', ?, ?, ?)
            """,
            (session_name, start_target, int(max_depth), int(limit_per_chat), int(max_results)),
        )
        return int(cur.lastrowid)

def finish_scan_run(self, run_id: int, *, status: str = "done", found_count: int = 0, error: str = "") -> None:
    with self.connect() as con:
        con.execute(
            """
            UPDATE tg_scan_runs
            SET status=?, found_count=?, last_error=?, finished_at=datetime('now')
            WHERE id=?
            """,
            (status, int(found_count), error, int(run_id)),
        )

def _scanner_target_upsert(
    con: sqlite3.Connection,
    *,
    run_id: int | None,
    session_name: str,
    source_target: str,
    found_ref: str,
    chat_id: int | None,
    title: str = "",
    username: str = "",
    kind: str = "",
    member_count: int | None = None,
    depth: int = 0,
    via: str = "",
    count_increment: int = 1,
) -> None:
    """Promote a scanner discovery into the reusable target catalog.

    Scanner writes must never change monitor/download/incremental flags. Those are
    operator choices, while discovery metadata is informational state.
    """
    session_name = str(session_name or "").strip()
    found_ref = str(found_ref or "").strip()
    if not session_name or not found_ref:
        return
    normalized_kind = str(kind or "unknown").strip().lower() or "unknown"
    if normalized_kind not in {"user", "group", "channel", "unknown"}:
        normalized_kind = "unknown"
    con.execute(
        """
        INSERT INTO tg_targets(
            session_name, target_ref, chat_id, chat_title, username, kind,
            source, discovered_from, discovered_via, discovered_depth,
            first_discovered_at, last_discovered_at, last_scanner_run_id, discovery_count,
            member_count, member_count_updated_at,
            updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'scanner', ?, ?, ?, datetime('now'), datetime('now'), ?, ?, ?, CASE WHEN ? IS NOT NULL THEN datetime('now') ELSE NULL END, datetime('now'))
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
            discovered_from=CASE WHEN excluded.discovered_from!='' THEN excluded.discovered_from ELSE tg_targets.discovered_from END,
            discovered_via=CASE WHEN excluded.discovered_via!='' THEN excluded.discovered_via ELSE tg_targets.discovered_via END,
            discovered_depth=excluded.discovered_depth,
            first_discovered_at=COALESCE(tg_targets.first_discovered_at, datetime('now')),
            last_discovered_at=datetime('now'),
            last_scanner_run_id=COALESCE(excluded.last_scanner_run_id, tg_targets.last_scanner_run_id),
            discovery_count=tg_targets.discovery_count + ?,
            member_count=COALESCE(excluded.member_count, tg_targets.member_count),
            member_count_updated_at=CASE WHEN excluded.member_count IS NOT NULL THEN datetime('now') ELSE tg_targets.member_count_updated_at END,
            updated_at=datetime('now')
        """,
        (
            session_name, found_ref, chat_id, title, username, normalized_kind,
            str(source_target or ""), str(via or ""), max(0, int(depth or 0)), run_id, max(0, int(count_increment or 0)),
            member_count, member_count,
            max(0, int(count_increment or 0)),
        ),
    )


def remember_scanner_target(
    self,
    *,
    run_id: int | None,
    session_name: str,
    source_target: str,
    found_ref: str,
    chat_id: int | None,
    title: str = "",
    username: str = "",
    kind: str = "",
    member_count: int | None = None,
    depth: int = 0,
    via: str = "",
) -> TargetRow:
    with self.connect() as con:
        _scanner_target_upsert(
            con,
            run_id=run_id,
            session_name=session_name,
            source_target=source_target,
            found_ref=found_ref,
            chat_id=chat_id,
            title=title,
            username=username,
            kind=kind,
            member_count=member_count,
            depth=depth,
            via=via,
        )
        row = con.execute(
            "SELECT * FROM tg_targets WHERE session_name=? AND target_ref=? LIMIT 1",
            (str(session_name or "").strip(), str(found_ref or "").strip()),
        ).fetchone()
        if row is None:
            raise RuntimeError("scanner target was not persisted")
        return TargetRow.from_row(row)


def add_discovered_chat(
    self, *, run_id: int | None, session_name: str, source_target: str, found_ref: str,
    chat_id: int | None, title: str = "", username: str = "", kind: str = "",
    member_count: int | None = None, depth: int = 0, via: str = "",
    parent_ref: str = "", discovery_method: str = "message", evidence_ref: str = "",
    is_new: bool | None = None,
) -> bool:
    with self.connect() as con:
        existed = con.execute(
            "SELECT 1 FROM tg_targets WHERE session_name=? AND target_ref=? LIMIT 1",
            (str(session_name or "").strip(), str(found_ref or "").strip()),
        ).fetchone() is not None
        new_flag = (not existed) if is_new is None else bool(is_new)
        finding_cur = con.execute(
            """
            INSERT OR IGNORE INTO tg_scan_findings(
                run_id, session_name, source_target, found_ref, chat_id, title, username, kind,
                member_count, depth, via, parent_ref, discovery_method, evidence_ref, is_new
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, session_name, source_target, found_ref, chat_id, title, username, kind,
             member_count, int(depth), via, str(parent_ref or ""), str(discovery_method or "message"),
             str(evidence_ref or ""), 1 if new_flag else 0),
        )
        finding_added = 1 if int(finding_cur.rowcount or 0) > 0 else 0
        con.execute(
            """
            INSERT INTO tg_discovered_chats(
                run_id, session_name, source_target, found_ref, chat_id, title, username, kind,
                member_count, depth, via, parent_ref, discovery_method, evidence_ref, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ON CONFLICT(session_name, chat_id) DO UPDATE SET
                run_id=excluded.run_id, source_target=excluded.source_target, found_ref=excluded.found_ref,
                title=CASE WHEN excluded.title!='' THEN excluded.title ELSE tg_discovered_chats.title END,
                username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_discovered_chats.username END,
                kind=CASE WHEN excluded.kind!='' THEN excluded.kind ELSE tg_discovered_chats.kind END,
                member_count=COALESCE(excluded.member_count, tg_discovered_chats.member_count),
                depth=excluded.depth, via=excluded.via, parent_ref=excluded.parent_ref,
                discovery_method=excluded.discovery_method, evidence_ref=excluded.evidence_ref,
                updated_at=datetime('now')
            """,
            (run_id, session_name, source_target, found_ref, chat_id, title, username, kind,
             member_count, int(depth), via, str(parent_ref or ""), str(discovery_method or "message"), str(evidence_ref or "")),
        )
        _scanner_target_upsert(
            con, run_id=run_id, session_name=session_name, source_target=source_target,
            found_ref=found_ref, chat_id=chat_id, title=title, username=username, kind=kind,
            member_count=member_count, depth=depth, via=via, count_increment=finding_added,
        )
        return new_flag


def list_discovered_chats(self, *, session_name: str = "", limit: int = 200) -> list[dict[str, Any]]:
    where = []
    params: list[Any] = []
    if session_name:
        where.append("session_name=?")
        params.append(session_name)
    sql = "SELECT * FROM tg_discovered_chats"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY updated_at DESC, id DESC LIMIT ?"
    params.append(max(1, min(10000, int(limit or 200))))
    with self.connect() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]

def list_scan_findings(self, *, run_id: int | None = None, session_name: str = "", limit: int = 5000) -> list[dict[str, Any]]:
    where: list[str] = []
    params: list[Any] = []
    if run_id is not None:
        where.append("run_id=?")
        params.append(int(run_id))
    if session_name:
        where.append("session_name=?")
        params.append(str(session_name))
    sql = "SELECT * FROM tg_scan_findings"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id ASC LIMIT ?"
    params.append(max(1, min(10000, int(limit or 5000))))
    with self.connect() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]

def list_scan_runs(self, *, limit: int = 50) -> list[dict[str, Any]]:
    with self.connect() as con:
        return [dict(r) for r in con.execute("SELECT * FROM tg_scan_runs ORDER BY id DESC LIMIT ?", (max(1, min(200, int(limit or 50))),)).fetchall()]

def db_tables(self) -> list[str]:
    allowed_prefixes = ("tg_", "export_", "exported_", "telegram_", "schema_meta")
    with self.connect() as con:
        rows = con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    names = [str(r["name"]) for r in rows]
    return [n for n in names if n == "schema_meta" or n.startswith(allowed_prefixes)]

def db_table_rows(self, table: str, *, limit: int = 100) -> dict[str, Any]:
    table = self._safe_table_name(table)
    if table not in self.db_tables():
        raise ValueError("table is not allowed")
    limit = max(1, min(500, int(limit or 100)))
    with self.connect() as con:
        cols = [dict(r) for r in con.execute(f"PRAGMA table_info({table})").fetchall()]
        rows = [dict(r) for r in con.execute(f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()]
    return {"table": table, "columns": cols, "rows": rows}

def db_update_cell(self, *, table: str, row_id: int, column: str, value: Any) -> None:
    table = self._safe_table_name(table)
    column = self._safe_table_name(column)
    if table not in self.db_tables():
        raise ValueError("table is not allowed")
    with self.connect() as con:
        cols = {str(r["name"]) for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols or column == "id":
            raise ValueError("column is not editable")
        con.execute(f"UPDATE {table} SET {column}=? WHERE id=?", (value, int(row_id)))

@staticmethod
def _safe_table_name(name: str) -> str:
    name = str(name or "").strip()
    if not name or not all(ch.isalnum() or ch == "_" for ch in name):
        raise ValueError("bad SQL identifier")
    return name



def list_media_for_reconcile(self, *, session_name: str = "", target_refs: list[str] | None = None, limit: int = 2000) -> list[dict[str, Any]]:
    where: list[str] = []
    params: list[Any] = []
    if session_name:
        where.append("m.session_name=?")
        params.append(session_name)
    refs = [str(x).strip() for x in (target_refs or []) if str(x).strip()]
    if refs:
        where.append("m.target_ref IN (" + ",".join("?" for _ in refs) + ")")
        params.extend(refs)
    sql = """
        SELECT m.*, t.chat_title, t.username, t.kind
        FROM tg_media m
        LEFT JOIN tg_targets t ON t.session_name=m.session_name AND (t.chat_id=m.chat_id OR t.target_ref=m.target_ref)
    """
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY m.updated_at DESC, m.id DESC LIMIT ?"
    params.append(max(1, min(10000, int(limit or 2000))))
    with self.connect() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]


def mark_media_local_status(self, media_id: int, *, exists: bool, file_size: int = 0) -> None:
    with self.connect() as con:
        if exists:
            con.execute(
                "UPDATE tg_media SET status=CASE WHEN status IN ('missing_local','queued','failed','error') THEN 'downloaded' ELSE status END, file_size=CASE WHEN ? > 0 THEN ? ELSE file_size END, updated_at=datetime('now') WHERE id=?",
                (int(file_size or 0), int(file_size or 0), int(media_id)),
            )
        else:
            con.execute(
                "UPDATE tg_media SET status='missing_local', updated_at=datetime('now') WHERE id=?",
                (int(media_id),),
            )


def mark_message_telegram_state(self, *, session_name: str, chat_id: int, message_id: int, exists: bool) -> None:
    with self.connect() as con:
        con.execute(
            """
            UPDATE tg_messages
            SET seen_in_telegram=?, deleted_in_telegram=?, updated_at=datetime('now')
            WHERE session_name=? AND chat_id=? AND message_id=?
            """,
            (1 if exists else 0, 0 if exists else 1, session_name, int(chat_id), int(message_id)),
        )
        if not exists:
            con.execute(
                "UPDATE tg_media SET status=CASE WHEN status='downloaded' THEN status ELSE 'deleted_in_telegram' END, updated_at=datetime('now') WHERE session_name=? AND chat_id=? AND message_id=?",
                (session_name, int(chat_id), int(message_id)),
            )


def requeue_media_download(self, media_id: int) -> bool:
    with self.connect() as con:
        media = con.execute("SELECT * FROM tg_media WHERE id=?", (int(media_id),)).fetchone()
        if not media:
            return False
        con.execute("UPDATE tg_media SET status='queued', last_error='', updated_at=datetime('now') WHERE id=?", (int(media_id),))
        con.execute(
            """
            INSERT INTO tg_download_jobs(session_name, chat_id, message_id, media_id, target_ref, status, updated_at)
            SELECT ?, ?, ?, ?, ?, 'queued', datetime('now')
            WHERE NOT EXISTS (
                SELECT 1 FROM tg_download_jobs
                WHERE session_name=? AND chat_id=? AND message_id=? AND COALESCE(media_id, -1)=COALESCE(?, -1) AND status IN ('queued','downloading')
            )
            """,
            (
                str(media["session_name"]), int(media["chat_id"]), int(media["message_id"]), int(media_id), str(media["target_ref"] or ""),
                str(media["session_name"]), int(media["chat_id"]), int(media["message_id"]), int(media_id),
            ),
        )
        return True


def list_messages_for_reconcile(self, *, session_name: str = "", target_refs: list[str] | None = None, limit: int = 2000) -> list[dict[str, Any]]:
    where: list[str] = []
    params: list[Any] = []
    if session_name:
        where.append("session_name=?")
        params.append(session_name)
    refs = [str(x).strip() for x in (target_refs or []) if str(x).strip()]
    if refs:
        where.append("target_ref IN (" + ",".join("?" for _ in refs) + ")")
        params.extend(refs)
    sql = "SELECT * FROM tg_messages"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY updated_at DESC, id DESC LIMIT ?"
    params.append(max(1, min(10000, int(limit or 2000))))
    with self.connect() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]


def remember_export_target(
    self,
    *,
    session_name: str,
    target_ref: str,
    chat_id: int | None = None,
    chat_title: str = "",
    username: str = "",
    kind: str = "unknown",
    member_count: int | None = None,
    export_path: str = "",
) -> TargetRow:
    """Remember a target seen by a full/incremental export without changing monitor flags."""
    session_name = str(session_name or "").strip()
    target_ref = str(target_ref or "").strip()
    if not session_name or not target_ref:
        raise ValueError("session_name and target_ref are required")
    kind = str(kind or "unknown").strip().lower() or "unknown"
    if kind not in {"user", "group", "channel", "unknown"}:
        kind = "unknown"
    with self.connect() as con:
        con.execute(
            """
            INSERT INTO tg_targets(
                session_name, target_ref, chat_id, chat_title, username, kind, member_count, member_count_updated_at,
                monitor_enabled, download_media, poll_interval_sec, last_export_path, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, CASE WHEN ? IS NOT NULL THEN datetime('now') ELSE NULL END, 0, 1, 20, ?, datetime('now'))
            ON CONFLICT(session_name, target_ref) DO UPDATE SET
                chat_id=COALESCE(excluded.chat_id, tg_targets.chat_id),
                chat_title=CASE WHEN excluded.chat_title!='' THEN excluded.chat_title ELSE tg_targets.chat_title END,
                username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_targets.username END,
                kind=CASE WHEN excluded.kind!='unknown' THEN excluded.kind ELSE tg_targets.kind END,
                member_count=COALESCE(excluded.member_count, tg_targets.member_count),
                member_count_updated_at=CASE WHEN excluded.member_count IS NOT NULL THEN datetime('now') ELSE tg_targets.member_count_updated_at END,
                last_export_path=CASE WHEN excluded.last_export_path!='' THEN excluded.last_export_path ELSE tg_targets.last_export_path END,
                updated_at=datetime('now')
            """,
            (session_name, target_ref, chat_id, chat_title, username, kind, member_count, member_count, str(export_path or "")),
        )
        row = con.execute(
            "SELECT * FROM tg_targets WHERE session_name=? AND target_ref=?",
            (session_name, target_ref),
        ).fetchone()
        assert row is not None
        return TargetRow.from_row(row)


def remember_target_metadata(
    self,
    *,
    session_name: str,
    target_ref: str,
    chat_id: int | None = None,
    chat_title: str = "",
    username: str = "",
    kind: str = "unknown",
    source: str = "telegram_dialogs",
    member_count: int | None = None,
) -> TargetRow:
    """Refresh descriptive target metadata without changing operator flags."""
    session_name = str(session_name or "").strip()
    target_ref = str(target_ref or "").strip()
    if not session_name or not target_ref:
        raise ValueError("session_name and target_ref are required")
    kind = str(kind or "unknown").strip().lower() or "unknown"
    if kind not in {"user", "group", "channel", "unknown"}:
        kind = "unknown"
    source = str(source or "").strip()
    with self.connect() as con:
        con.execute(
            """
            INSERT INTO tg_targets(
                session_name, target_ref, chat_id, chat_title, username, kind,
                source, member_count, member_count_updated_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? IS NOT NULL THEN datetime('now') ELSE NULL END, datetime('now'))
            ON CONFLICT(session_name, target_ref) DO UPDATE SET
                chat_id=COALESCE(excluded.chat_id, tg_targets.chat_id),
                chat_title=CASE WHEN excluded.chat_title!='' THEN excluded.chat_title ELSE tg_targets.chat_title END,
                username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_targets.username END,
                kind=CASE WHEN excluded.kind!='unknown' THEN excluded.kind ELSE tg_targets.kind END,
                source=CASE
                    WHEN excluded.source='' THEN tg_targets.source
                    WHEN tg_targets.source='' THEN excluded.source
                    WHEN instr(tg_targets.source, excluded.source)>0 THEN tg_targets.source
                    ELSE tg_targets.source || '+' || excluded.source
                END,
                member_count=COALESCE(excluded.member_count, tg_targets.member_count),
                member_count_updated_at=CASE WHEN excluded.member_count IS NOT NULL THEN datetime('now') ELSE tg_targets.member_count_updated_at END,
                updated_at=datetime('now')
            """,
            (
                session_name, target_ref, chat_id, chat_title, username, kind,
                source, member_count, member_count,
            ),
        )
        row = con.execute(
            "SELECT * FROM tg_targets WHERE session_name=? AND target_ref=? LIMIT 1",
            (session_name, target_ref),
        ).fetchone()
        assert row is not None
        return TargetRow.from_row(row)


def set_incremental_selection(
    self,
    *,
    session_name: str,
    targets: list[dict[str, Any]] | list[str],
) -> list[str]:
    """Persist the exact target set used by the server-side catch-up mode."""
    session_name = str(session_name or "").strip()
    if not session_name:
        raise ValueError("session_name is required")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in targets or []:
        data = item if isinstance(item, dict) else {"ref": str(item)}
        ref = str(data.get("ref") or data.get("target_ref") or "").strip()
        if not ref or ref in seen:
            continue
        seen.add(ref)
        normalized.append({
            "ref": ref,
            "chat_id": data.get("chat_id"),
            "title": str(data.get("title") or data.get("chat_title") or ""),
            "username": str(data.get("username") or ""),
            "kind": str(data.get("kind") or "unknown"),
            "member_count": data.get("member_count"),
        })
    with self.connect() as con:
        con.execute(
            "UPDATE tg_targets SET incremental_enabled=0, updated_at=datetime('now') WHERE session_name=?",
            (session_name,),
        )
        for item in normalized:
            kind = item["kind"].lower()
            if kind not in {"user", "group", "channel", "unknown"}:
                kind = "unknown"
            con.execute(
                """
                INSERT INTO tg_targets(
                    session_name, target_ref, chat_id, chat_title, username, kind, member_count, member_count_updated_at,
                    monitor_enabled, download_media, poll_interval_sec, incremental_enabled, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, CASE WHEN ? IS NOT NULL THEN datetime('now') ELSE NULL END, 0, 1, 20, 1, datetime('now'))
                ON CONFLICT(session_name, target_ref) DO UPDATE SET
                    incremental_enabled=1,
                    chat_id=COALESCE(excluded.chat_id, tg_targets.chat_id),
                    chat_title=CASE WHEN excluded.chat_title!='' THEN excluded.chat_title ELSE tg_targets.chat_title END,
                    username=CASE WHEN excluded.username!='' THEN excluded.username ELSE tg_targets.username END,
                    kind=CASE WHEN excluded.kind!='unknown' THEN excluded.kind ELSE tg_targets.kind END,
                    member_count=COALESCE(excluded.member_count, tg_targets.member_count),
                    member_count_updated_at=CASE WHEN excluded.member_count IS NOT NULL THEN datetime('now') ELSE tg_targets.member_count_updated_at END,
                    updated_at=datetime('now')
                """,
                (session_name, item["ref"], item["chat_id"], item["title"], item["username"], kind, item.get("member_count"), item.get("member_count")),
            )
    return [x["ref"] for x in normalized]


def incremental_selection(self, *, session_name: str) -> list[str]:
    with self.connect() as con:
        rows = con.execute(
            "SELECT target_ref FROM tg_targets WHERE session_name=? AND incremental_enabled=1 ORDER BY updated_at DESC, id DESC",
            (str(session_name or "").strip(),),
        ).fetchall()
    return [str(r["target_ref"]) for r in rows]


def get_target_row(self, *, session_name: str, target_ref: str) -> TargetRow | None:
    with self.connect() as con:
        row = con.execute(
            "SELECT * FROM tg_targets WHERE session_name=? AND target_ref=? LIMIT 1",
            (str(session_name or "").strip(), str(target_ref or "").strip()),
        ).fetchone()
    return TargetRow.from_row(row) if row is not None else None


def export_cursor(self, *, session_name: str, target_ref: str) -> int:
    row = self.get_target_row(session_name=session_name, target_ref=target_ref)
    if row is None:
        return 0
    return max(int(row.last_exported_message_id or 0), int(row.last_incremental_message_id or 0))


def record_export_message(
    self,
    *,
    session_name: str,
    chat_id: int,
    message_id: int,
    target_ref: str,
    sender_id: int | None = None,
    sender_name: str = "",
    message_date: str = "",
    text: str = "",
    raw_json: str | dict[str, Any] = "",
    has_media: bool = False,
    export_path: str = "",
    media_path: str = "",
    media_status: str = "",
    export_error: str = "",
    export_mode: str = "full",
    saved: bool = True,
) -> None:
    if isinstance(raw_json, dict):
        raw_json = json.dumps(raw_json, ensure_ascii=False, sort_keys=True, default=str)
    mode = "incremental" if str(export_mode).lower().startswith("inc") else "full"
    with self.connect() as con:
        con.execute(
            """
            INSERT INTO tg_messages(
                session_name, chat_id, message_id, target_ref, sender_id, sender_name,
                message_date, text, raw_json, has_media, exported, incremental_exported,
                export_path, media_path, media_status, export_error, export_mode, exported_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
            ON CONFLICT(session_name, chat_id, message_id) DO UPDATE SET
                target_ref=excluded.target_ref,
                sender_id=excluded.sender_id,
                sender_name=excluded.sender_name,
                message_date=excluded.message_date,
                text=excluded.text,
                raw_json=CASE WHEN excluded.raw_json!='' THEN excluded.raw_json ELSE tg_messages.raw_json END,
                has_media=excluded.has_media,
                seen_in_telegram=1,
                stored_in_db=1,
                exported=MAX(tg_messages.exported, excluded.exported),
                incremental_exported=MAX(tg_messages.incremental_exported, excluded.incremental_exported),
                export_path=CASE WHEN excluded.export_path!='' THEN excluded.export_path ELSE tg_messages.export_path END,
                media_path=CASE WHEN excluded.media_path!='' THEN excluded.media_path ELSE tg_messages.media_path END,
                media_status=CASE WHEN excluded.media_status!='' THEN excluded.media_status ELSE tg_messages.media_status END,
                export_error=excluded.export_error,
                export_mode=excluded.export_mode,
                exported_at=datetime('now'),
                updated_at=datetime('now')
            """,
            (
                session_name, int(chat_id), int(message_id), target_ref, sender_id, sender_name,
                message_date, text, str(raw_json or ""), 1 if has_media else 0,
                1 if saved else 0, 1 if mode == "incremental" else 0, str(export_path or ""), str(media_path or ""),
                str(media_status or ""), str(export_error or "")[:2000], mode,
            ),
        )
        if mode == "incremental":
            con.execute(
                """
                UPDATE tg_targets SET
                    last_seen_message_id=MAX(COALESCE(last_seen_message_id,0), ?),
                    last_exported_message_id=MAX(COALESCE(last_exported_message_id,0), ?),
                    last_incremental_message_id=MAX(COALESCE(last_incremental_message_id,0), ?),
                    incremental_export_path=CASE WHEN ?!='' THEN ? ELSE incremental_export_path END,
                    last_incremental_at=datetime('now'), updated_at=datetime('now')
                WHERE session_name=? AND (target_ref=? OR chat_id=?)
                """,
                (int(message_id), int(message_id), int(message_id), str(export_path or ""), str(export_path or ""), session_name, target_ref, int(chat_id)),
            )
        else:
            con.execute(
                """
                UPDATE tg_targets SET
                    last_seen_message_id=MAX(COALESCE(last_seen_message_id,0), ?),
                    last_exported_message_id=MAX(COALESCE(last_exported_message_id,0), ?),
                    last_export_path=CASE WHEN ?!='' THEN ? ELSE last_export_path END,
                    updated_at=datetime('now')
                WHERE session_name=? AND (target_ref=? OR chat_id=?)
                """,
                (int(message_id), int(message_id), str(export_path or ""), str(export_path or ""), session_name, target_ref, int(chat_id)),
            )
        # Keep the original export-history table useful for DB viewers/tools.
        if saved:
            con.execute(
                """
                INSERT INTO exported_messages(target_ref, telegram_message_id, message_date, author, text_hash, has_media, local_path)
                VALUES (?, ?, ?, ?, '', ?, ?)
                ON CONFLICT(target_ref, telegram_message_id) DO UPDATE SET
                    message_date=excluded.message_date, author=excluded.author,
                    has_media=excluded.has_media, local_path=excluded.local_path
                """,
                (target_ref, int(message_id), message_date or None, sender_name, 1 if has_media else 0, str(export_path or "")),
            )


def set_export_message_media(
    self,
    *,
    session_name: str,
    chat_id: int,
    message_id: int,
    media_path: str = "",
    media_status: str = "",
    error: str = "",
) -> None:
    with self.connect() as con:
        con.execute(
            """
            UPDATE tg_messages SET media_path=CASE WHEN ?!='' THEN ? ELSE media_path END,
                media_status=?, export_error=?,
                exported=CASE WHEN ?='downloaded' THEN 1 ELSE exported END,
                updated_at=datetime('now')
            WHERE session_name=? AND chat_id=? AND message_id=?
            """,
            (str(media_path or ""), str(media_path or ""), str(media_status or ""), str(error or "")[:2000], str(media_status or ""), session_name, int(chat_id), int(message_id)),
        )


def create_incremental_run(self, *, run_uuid: str, session_name: str, targets: list[str]) -> int:
    with self.connect() as con:
        cur = con.execute(
            """
            INSERT INTO tg_incremental_runs(run_uuid, session_name, status, targets_json)
            VALUES (?, ?, 'running', ?)
            """,
            (run_uuid, session_name, json.dumps(list(targets), ensure_ascii=False)),
        )
        return int(cur.lastrowid)


def finish_incremental_run(
    self,
    *,
    run_uuid: str,
    status: str,
    indexed_messages: int = 0,
    downloaded_media: int = 0,
    skipped_media: int = 0,
    failed_media: int = 0,
    error: str = "",
) -> None:
    with self.connect() as con:
        con.execute(
            """
            UPDATE tg_incremental_runs SET status=?, indexed_messages=?, downloaded_media=?,
                skipped_media=?, failed_media=?, last_error=?, finished_at=datetime('now')
            WHERE run_uuid=?
            """,
            (status, int(indexed_messages), int(downloaded_media), int(skipped_media), int(failed_media), str(error or "")[:4000], run_uuid),
        )


def list_incremental_runs(self, *, session_name: str = "", limit: int = 50) -> list[dict[str, Any]]:
    params: list[Any] = []
    sql = "SELECT * FROM tg_incremental_runs"
    if session_name:
        sql += " WHERE session_name=?"
        params.append(session_name)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(200, int(limit or 50))))
    with self.connect() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]

def metric_add(
    self,
    metric: str,
    value: float = 1.0,
    *,
    session_name: str = "",
    source: str = "",
    detail: str = "",
) -> None:
    name = re.sub(r"[^a-zA-Z0-9_.:-]+", "_", str(metric or "").strip())[:120]
    if not name:
        return
    safe_detail = _sanitize_service_log_text(detail)[:500]
    with self.connect() as con:
        con.execute(
            "INSERT INTO noxis_metric_events(metric,value,session_name,source,detail) VALUES(?,?,?,?,?)",
            (name, float(value or 0.0), str(session_name or "")[:120], str(source or "")[:80], safe_detail),
        )


def metrics_snapshot(self) -> dict[str, Any]:
    def grouped(con: sqlite3.Connection, where: str = "", params: tuple[Any, ...] = ()) -> dict[str, float]:
        sql = "SELECT metric, SUM(value) AS total FROM noxis_metric_events"
        if where:
            sql += " WHERE " + where
        sql += " GROUP BY metric"
        return {str(r["metric"]): float(r["total"] or 0.0) for r in con.execute(sql, params).fetchall()}

    with self.connect() as con:
        all_time = grouped(con)
        today = grouped(con, "created_at >= datetime('now','start of day')")
        day24 = grouped(con, "created_at >= datetime('now','-24 hours')")
        db_counts = {}
        for table in (
            "tg_targets", "tg_messages", "tg_media", "tg_incremental_runs", "export_jobs",
            "tg_scan_runs", "tg_scan_findings", "tg_discovered_chats",
            "tg_osint_entities", "tg_osint_edges", "tg_osint_gifts", "tg_osint_messages", "tg_osint_media",
        ):
            try:
                db_counts[table] = int(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            except sqlite3.Error:
                db_counts[table] = 0
        scanner = {
            "runs": db_counts.get("tg_scan_runs", 0),
            "findings": db_counts.get("tg_scan_findings", 0),
            "catalog": db_counts.get("tg_discovered_chats", 0),
            "new_findings": 0,
            "running": 0,
        }
        try:
            scanner["new_findings"] = int(con.execute("SELECT COUNT(*) FROM tg_scan_findings WHERE COALESCE(is_new,0)=1").fetchone()[0])
            scanner["running"] = int(con.execute("SELECT COUNT(*) FROM tg_scan_runs WHERE status='running'").fetchone()[0])
        except sqlite3.Error:
            pass
        osint = {
            "entities": db_counts.get("tg_osint_entities", 0),
            "edges": db_counts.get("tg_osint_edges", 0),
            "gifts": db_counts.get("tg_osint_gifts", 0),
            "messages": db_counts.get("tg_osint_messages", 0),
            "media": db_counts.get("tg_osint_media", 0),
            "hidden_gift_senders": 0,
            "relations": {},
        }
        try:
            osint["hidden_gift_senders"] = int(con.execute("SELECT COUNT(*) FROM tg_osint_gifts WHERE sender_hidden=1").fetchone()[0])
            osint["relations"] = {
                str(r["relation"]): int(r["n"] or 0)
                for r in con.execute(
                    "SELECT relation, COUNT(*) AS n FROM tg_osint_edges GROUP BY relation ORDER BY n DESC, relation LIMIT 20"
                ).fetchall()
            }
        except sqlite3.Error:
            pass
        try:
            row = con.execute(
                "SELECT COALESCE(SUM(bytes_delta),0) AS total FROM tg_export_traffic_samples"
            ).fetchone()
            traffic_bytes = int(row["total"] or 0)
        except sqlite3.Error:
            traffic_bytes = 0
    try:
        traffic = self.export_traffic_history(limit=120)
        samples = list(traffic.get("samples") or [])
        peak_bps = max([float(x.get("rx_bps") or 0) for x in samples] or [0.0])
        current_bps = float((traffic.get("current") or {}).get("rx_bps") or 0.0)
    except Exception:
        peak_bps = current_bps = 0.0
    return {
        "ok": True,
        "all_time": all_time,
        "today": today,
        "last_24h": day24,
        "db_counts": db_counts,
        "scanner": scanner,
        "osint": osint,
        "traffic_bytes_observed": traffic_bytes,
        "network": {"current_bps": current_bps, "peak_bps_recent": peak_bps},
    }


def repository(db_path: str | os.PathLike[str] | None = None) -> TgStateRepository:
    return TgStateRepository(db_path)


def _fmt_rate(value: float) -> str:
    units = ["B/s", "KB/s", "MB/s", "GB/s"]
    v = max(0.0, float(value or 0.0))
    for unit in units:
        if v < 1024 or unit == units[-1]:
            return f"{v:.1f} {unit}" if unit != "B/s" else f"{int(v)} {unit}"
        v /= 1024
    return f"{v:.1f} GB/s"

# Backward-compatible method injection for release patches where these helpers may
# be appended outside the original class body.
TgStateRepository.add_traffic_delta = add_traffic_delta  # type: ignore[attr-defined]
TgStateRepository.export_traffic_history = export_traffic_history  # type: ignore[attr-defined]
TgStateRepository.create_scan_run = create_scan_run  # type: ignore[attr-defined]
TgStateRepository.finish_scan_run = finish_scan_run  # type: ignore[attr-defined]
TgStateRepository.add_discovered_chat = add_discovered_chat  # type: ignore[attr-defined]
TgStateRepository.remember_scanner_target = remember_scanner_target  # type: ignore[attr-defined]
TgStateRepository.list_scan_findings = list_scan_findings  # type: ignore[attr-defined]
TgStateRepository.list_discovered_chats = list_discovered_chats  # type: ignore[attr-defined]
TgStateRepository.list_scan_runs = list_scan_runs  # type: ignore[attr-defined]
TgStateRepository.db_tables = db_tables  # type: ignore[attr-defined]
TgStateRepository.db_table_rows = db_table_rows  # type: ignore[attr-defined]
TgStateRepository.db_update_cell = db_update_cell  # type: ignore[attr-defined]
TgStateRepository.list_media_for_reconcile = list_media_for_reconcile  # type: ignore[attr-defined]
TgStateRepository.mark_media_local_status = mark_media_local_status  # type: ignore[attr-defined]
TgStateRepository.mark_message_telegram_state = mark_message_telegram_state  # type: ignore[attr-defined]
TgStateRepository.requeue_media_download = requeue_media_download  # type: ignore[attr-defined]
TgStateRepository.list_messages_for_reconcile = list_messages_for_reconcile  # type: ignore[attr-defined]
TgStateRepository._safe_table_name = staticmethod(_safe_table_name)  # type: ignore[attr-defined]

TgStateRepository.remember_export_target = remember_export_target  # type: ignore[attr-defined]
TgStateRepository.set_incremental_selection = set_incremental_selection  # type: ignore[attr-defined]
TgStateRepository.incremental_selection = incremental_selection  # type: ignore[attr-defined]
TgStateRepository.get_target_row = get_target_row  # type: ignore[attr-defined]
TgStateRepository.export_cursor = export_cursor  # type: ignore[attr-defined]
TgStateRepository.record_export_message = record_export_message  # type: ignore[attr-defined]
TgStateRepository.set_export_message_media = set_export_message_media  # type: ignore[attr-defined]
TgStateRepository.create_incremental_run = create_incremental_run  # type: ignore[attr-defined]
TgStateRepository.finish_incremental_run = finish_incremental_run  # type: ignore[attr-defined]
TgStateRepository.list_incremental_runs = list_incremental_runs  # type: ignore[attr-defined]
TgStateRepository.metric_add = metric_add  # type: ignore[attr-defined]
TgStateRepository.metrics_snapshot = metrics_snapshot  # type: ignore[attr-defined]
