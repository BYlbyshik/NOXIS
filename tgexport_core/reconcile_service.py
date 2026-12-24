from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .db_repository import TgStateRepository, repository
from .sessions import session_path
from .traffic import load_traffic_settings

LogCallback = Callable[[str], None]


@dataclass(slots=True)
class TelegramReconcileOptions:
    session_name: str = ""
    target_refs: list[str] = field(default_factory=list)
    limit: int = 1000
    queue_missing: bool = True
    check_messages_without_media: bool = True


class TelegramReconcileService:
    """Checks DB media/messages against local files and Telegram state.

    Order is intentionally conservative:
      1. verify local media paths;
      2. check the corresponding Telegram messages;
      3. if local file is missing but Telegram message still exists, requeue media;
      4. if Telegram message is gone, mark tg_messages.deleted_in_telegram=1 and
         leave existing local files untouched.
    """

    def __init__(self, repo: TgStateRepository | None = None, log: LogCallback | None = None) -> None:
        self.repo = repo or repository()
        self.log = log or (lambda message: None)

    def _log(self, message: str) -> None:
        self.log(message)
        try:
            self.repo.service_log("reconcile", message)
        except Exception:
            pass

    async def run(self, options: TelegramReconcileOptions) -> dict[str, Any]:
        cfg = load_config()
        validate_telegram_credentials(cfg)
        limit = max(1, min(10000, int(options.limit or 1000)))
        refs = [str(x).strip() for x in (options.target_refs or []) if str(x).strip()]
        media_rows = self.repo.list_media_for_reconcile(session_name=options.session_name or "", target_refs=refs, limit=limit)

        report: dict[str, Any] = {
            "mode": "telegram",
            "session_name": options.session_name or "",
            "target_refs": refs,
            "media_checked": 0,
            "local_missing": 0,
            "local_present": 0,
            "telegram_checked": 0,
            "telegram_present": 0,
            "telegram_deleted": 0,
            "requeued_downloads": 0,
            "errors": [],
        }

        # First pass: filesystem. This is cheap and safe.
        message_keys: dict[tuple[str, int, int], dict[str, Any]] = {}
        missing_media_ids: set[int] = set()
        for row in media_rows:
            report["media_checked"] += 1
            media_id = int(row.get("id") or 0)
            path = self._media_path(row)
            exists = bool(path and path.exists() and path.is_file() and path.stat().st_size > 0)
            if exists:
                report["local_present"] += 1
                self.repo.mark_media_local_status(media_id, exists=True, file_size=path.stat().st_size)
            else:
                report["local_missing"] += 1
                missing_media_ids.add(media_id)
                self.repo.mark_media_local_status(media_id, exists=False)
            key = (str(row.get("session_name") or ""), int(row.get("chat_id") or 0), int(row.get("message_id") or 0))
            if key[0] and key[1] and key[2]:
                message_keys.setdefault(key, row)

        if options.check_messages_without_media:
            for msg in self.repo.list_messages_for_reconcile(session_name=options.session_name or "", target_refs=refs, limit=limit):
                key = (str(msg.get("session_name") or ""), int(msg.get("chat_id") or 0), int(msg.get("message_id") or 0))
                if key[0] and key[1] and key[2]:
                    message_keys.setdefault(key, msg)

        by_session: dict[str, list[tuple[tuple[str, int, int], dict[str, Any]]]] = {}
        for key, row in message_keys.items():
            by_session.setdefault(key[0], []).append((key, row))

        traffic = load_traffic_settings()
        for sess, rows in by_session.items():
            if options.session_name and sess != options.session_name:
                continue
            spath = session_path(sess)
            if not spath.exists():
                report["errors"].append(f"session not found: {sess}")
                continue

            async def _reconcile_session(client: Any, _session: str = sess) -> None:
                if not await client.is_user_authorized():
                    report["errors"].append(f"session is not authorized: {_session}")
                    return
                for key, row in rows:
                    _row_session, chat_id, msg_id = key
                    report["telegram_checked"] += 1
                    target_ref = str(row.get("target_ref") or "")
                    msg = await self._get_message(client, target_ref, chat_id, msg_id)
                    if msg:
                        report["telegram_present"] += 1
                        self.repo.mark_message_telegram_state(session_name=_session, chat_id=chat_id, message_id=msg_id, exists=True)
                        # If local media is missing and message still exists, requeue every missing media row for this message.
                        for media in [m for m in media_rows if str(m.get("session_name") or "") == _session and int(m.get("chat_id") or 0) == chat_id and int(m.get("message_id") or 0) == msg_id]:
                            media_id = int(media.get("id") or 0)
                            if media_id in missing_media_ids and bool(options.queue_missing):
                                if self.repo.requeue_media_download(media_id):
                                    report["requeued_downloads"] += 1
                    else:
                        report["telegram_deleted"] += 1
                        self.repo.mark_message_telegram_state(session_name=_session, chat_id=chat_id, message_id=msg_id, exists=False)

            from .live_reuse import try_active_live_client
            used_live, _ = await try_active_live_client(
                sess,
                _reconcile_session,
                ready_timeout=3.0,
                operation_timeout=60 * 60.0,
                activate_if_idle=True,
            )
            if used_live:
                continue

            try:
                from telethon import TelegramClient  # type: ignore
            except Exception as exc:
                raise RuntimeError("Telethon is not installed; install requirements-server.txt first") from exc
            client_kwargs: dict[str, Any] = {
                "request_retries": traffic.request_retries,
                "connection_retries": traffic.connection_retries,
                "flood_sleep_threshold": traffic.flood_sleep_threshold,
            }
            from .telegram_client import connect_telegram_client
            from session_guard import exclusive_session
            with exclusive_session(spath, owner="reconcile", wait=True, timeout=10.0):
                client = await connect_telegram_client(
                    str(spath.with_suffix("")),
                    cfg.api_id,
                    cfg.api_hash,
                    base_kwargs=client_kwargs,
                    proxy_settings=dict(cfg.raw or {}),
                    log=self._log,
                )
                try:
                    await _reconcile_session(client, sess)
                finally:
                    await client.disconnect()

        self._save_report(report)
        self._log("telegram reconcile: " + str({k: v for k, v in report.items() if k != "errors"}))
        return report

    async def _get_message(self, client: Any, target_ref: str, chat_id: int, msg_id: int) -> Any:
        try:
            from .entity_resolver import resolve_entity

            raw = str(target_ref or "").strip()
            numeric = raw.lstrip("-").isdigit()
            primary = int(raw) if numeric else int(chat_id)
            kind = "channel" if numeric and int(raw) <= -1_000_000_000_000 else ""
            username = "" if numeric else raw.lstrip("@")
            entity = await resolve_entity(client, primary, kind=kind, username=username, log=self._log)
            return await client.get_messages(entity, ids=msg_id)
        except Exception:
            return None

    def _media_path(self, row: dict[str, Any]) -> Path | None:
        raw = str(row.get("file_path") or "").strip()
        if not raw:
            return None
        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = load_config().downloads_dir / path
        return path

    def _save_report(self, report: dict[str, Any]) -> None:
        import json
        with self.repo.connect() as con:
            con.execute(
                """
                INSERT INTO tg_reconcile_reports(mode, status, total_checked, missing_local, deleted_in_telegram, report_json)
                VALUES ('telegram', 'done', ?, ?, ?, ?)
                """,
                (
                    int(report.get("telegram_checked") or report.get("media_checked") or 0),
                    int(report.get("local_missing") or 0),
                    int(report.get("telegram_deleted") or 0),
                    json.dumps(report, ensure_ascii=False, sort_keys=True),
                ),
            )


def run_telegram_reconcile(options: TelegramReconcileOptions, log: LogCallback | None = None) -> dict[str, Any]:
    return asyncio.run(TelegramReconcileService(log=log).run(options))
