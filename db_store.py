# -*- coding: utf-8 -*-
"""
SQLite-хранилище для целей/экспортов TgExport.

Задачи:
  - после Scanner: записывать найденные каналы/чаты в БД;
  - после Exporter: фиксировать факт локального экспорта + путь;
  - после Uploader: фиксировать, что архив загружен в TG-базу (message_id).

Без внешних зависимостей.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple


@dataclass(frozen=True)
class TargetInfo:
    tg_id: int
    kind: str  # user|group|channel|unknown
    username: str = ""
    title: str = ""


def _now_ts() -> int:
    return int(time.time())


def _target_key(kind: str, tg_id: int) -> str:
    k = (kind or "unknown").strip().lower() or "unknown"
    return f"{k}:{int(tg_id)}"


class DbStore:
    def __init__(self, db_path: str):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.db_path, timeout=30)
        con.execute("PRAGMA journal_mode=WAL;")
        con.execute("PRAGMA synchronous=NORMAL;")
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS targets (
                  target_key TEXT PRIMARY KEY,
                  tg_id       INTEGER NOT NULL,
                  kind        TEXT NOT NULL,
                  username    TEXT,
                  title       TEXT,
                  source      TEXT,
                  added_at    INTEGER NOT NULL,
                  updated_at  INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS exports (
                  target_key      TEXT PRIMARY KEY,
                  last_export_at  INTEGER,
                  local_path      TEXT,
                  local_status    TEXT,
                  tg_status       TEXT,
                  tg_chat_id      INTEGER,
                  tg_message_ids  TEXT,
                  export_key      TEXT,
                  cloud_error_text TEXT,
                  updated_at      INTEGER NOT NULL,
                  FOREIGN KEY(target_key) REFERENCES targets(target_key)
                );

                CREATE TABLE IF NOT EXISTS export_runs (
                  id          INTEGER PRIMARY KEY AUTOINCREMENT,
                  target_key  TEXT NOT NULL,
                  started_at  INTEGER NOT NULL,
                  finished_at INTEGER,
                  result      TEXT,
                  error_text  TEXT,
                  FOREIGN KEY(target_key) REFERENCES targets(target_key)
                );
                """
            )


            # --- migrations (safe) ---
            try:
                con.execute("ALTER TABLE exports ADD COLUMN cloud_error_text TEXT;")
            except Exception:
                pass

    def upsert_target(self, info: TargetInfo, source: str) -> str:
        tk = _target_key(info.kind, info.tg_id)
        now = _now_ts()
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO targets(target_key, tg_id, kind, username, title, source, added_at, updated_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_key) DO UPDATE SET
                  username=CASE WHEN excluded.username!='' THEN excluded.username ELSE targets.username END,
                  title=CASE WHEN excluded.title!='' THEN excluded.title ELSE targets.title END,
                  source=CASE WHEN excluded.source!='' THEN excluded.source ELSE targets.source END,
                  updated_at=excluded.updated_at;
                """,
                (
                    tk,
                    int(info.tg_id),
                    (info.kind or "unknown"),
                    info.username or "",
                    info.title or "",
                    source or "",
                    now,
                    now,
                ),
            )

            con.execute(
                """
                INSERT INTO exports(target_key, local_status, tg_status, updated_at)
                VALUES(?, 'unknown', 'unknown', ?)
                ON CONFLICT(target_key) DO NOTHING;
                """,
                (tk, now),
            )
        return tk

    def start_run(self, target_key: str) -> int:
        with self._connect() as con:
            cur = con.execute(
                "INSERT INTO export_runs(target_key, started_at, result) VALUES(?, ?, 'running');",
                (target_key, _now_ts()),
            )
            return int(cur.lastrowid)

    def finish_run_ok(self, run_id: int) -> None:
        with self._connect() as con:
            con.execute(
                "UPDATE export_runs SET finished_at=?, result='ok' WHERE id=?;",
                (_now_ts(), int(run_id)),
            )

    def finish_run_fail(self, run_id: int, error_text: str) -> None:
        with self._connect() as con:
            con.execute(
                "UPDATE export_runs SET finished_at=?, result='fail', error_text=? WHERE id=?;",
                (_now_ts(), (error_text or "")[:2000], int(run_id)),
            )

    def mark_local_export(self, target_key: str, local_path: str, export_key: str) -> None:
        now = _now_ts()
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO exports(target_key, last_export_at, local_path, local_status, export_key, updated_at)
                VALUES(?, ?, ?, 'present', ?, ?)
                ON CONFLICT(target_key) DO UPDATE SET
                  last_export_at=excluded.last_export_at,
                  local_path=excluded.local_path,
                  local_status='present',
                  export_key=excluded.export_key,
                  updated_at=excluded.updated_at;
                """,
                (target_key, now, str(local_path), str(export_key), now),
            )

    def mark_tg_uploaded(self, export_key: str, tg_chat_id: int, message_ids: list[int]) -> None:
        """Привязка делается по export_key (uploader живёт этим ключом)."""
        now = _now_ts()
        msg_s = ",".join(str(int(x)) for x in (message_ids or []) if str(x).lstrip("-").isdigit())
        with self._connect() as con:
            row = con.execute(
                "SELECT target_key FROM exports WHERE export_key=? LIMIT 1;",
                (str(export_key),),
            ).fetchone()
            if not row:
                return
            tk = str(row[0])
            con.execute(
                """
                UPDATE exports
                SET tg_status='present', tg_chat_id=?, tg_message_ids=?, updated_at=?
                WHERE target_key=?;
                """,
                (int(tg_chat_id), msg_s, now, tk),
            )


    def mark_cloud_status(self, export_key: str, status: str, tg_chat_id: int | None, message_ids: list[int], error_text: str = "") -> None:
        """Обновляет облачный (TG) статус по export_key.

        Используется db_sync.sync_cloud_index (без Telegram API).
        """
        now = _now_ts()
        msg_s = ",".join(str(int(x)) for x in (message_ids or []) if str(x).lstrip("-").isdigit())
        with self._connect() as con:
            row = con.execute(
                "SELECT target_key FROM exports WHERE export_key=? LIMIT 1;",
                (str(export_key),),
            ).fetchone()
            if not row:
                return
            tk = str(row[0])
            con.execute(
                """
                UPDATE exports
                SET tg_status=?, tg_chat_id=COALESCE(?, tg_chat_id), tg_message_ids=CASE WHEN ?!='' THEN ? ELSE tg_message_ids END,
                    cloud_error_text=?, updated_at=?
                WHERE target_key=?;
                """,
                (str(status or 'unknown'), tg_chat_id, msg_s, msg_s, (error_text or '')[:2000], now, tk),
            )

    def list_targets_brief(self, where_sql: str = "", params: Tuple = ()) -> list[sqlite3.Row]:
        q = (
            "SELECT t.target_key, t.kind, t.tg_id, t.username, t.title, "
            "e.last_export_at, e.local_status, e.tg_status "
            "FROM targets t LEFT JOIN exports e ON e.target_key=t.target_key "
        )
        if where_sql:
            q += " WHERE " + where_sql
        q += " ORDER BY COALESCE(e.last_export_at, 0) ASC, t.kind, t.tg_id;"
        with self._connect() as con:
            return list(con.execute(q, params).fetchall())
