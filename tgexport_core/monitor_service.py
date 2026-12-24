from __future__ import annotations

import asyncio
import json
import os
import signal
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .db_repository import TgStateRepository, repository
from .sessions import session_path
from .traffic import load_traffic_settings

LogCallback = Callable[[str], None]


@dataclass(slots=True)
class MonitorOptions:
    session_name: str = ""
    once: bool = False
    loop_delay_sec: int = 0
    limit_per_target: int = 0
    download_media: bool = True


class MonitorService:
    """Crash-safe Telegram target monitor.

    It indexes messages into SQLite first and only then queues media downloads. That
    means a crash during large downloads does not force a full chat restart; the DB
    tells the next run exactly which messages and media jobs are still pending.
    """

    def __init__(self, repo: TgStateRepository | None = None, log: LogCallback | None = None) -> None:
        self.repo = repo or repository()
        self.log = log or (lambda message: None)
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def _log(self, message: str) -> None:
        self.log(message)
        try:
            self.repo.service_log("monitor", message)
        except Exception:
            pass

    async def run(self, options: MonitorOptions) -> dict[str, Any]:
        self.repo.service_set("monitor", enabled=True, status="running", pid=os.getpid(), config=asdict(options))
        self._log("monitor started")
        total = {"cycles": 0, "messages": 0, "targets": 0}
        try:
            while not self._stop:
                result = await self.scan_once(options)
                total["cycles"] += 1
                total["messages"] += int(result.get("messages", 0))
                total["targets"] += int(result.get("targets", 0))
                if options.once:
                    break
                traffic = load_traffic_settings()
                await asyncio.sleep(max(3, int(options.loop_delay_sec or traffic.monitor_delay_sec or 8)))
            self.repo.service_set("monitor", enabled=not options.once, status="stopped" if options.once else "idle", pid=os.getpid())
            return total
        except Exception as exc:
            self.repo.service_set("monitor", enabled=True, status="error", pid=os.getpid(), error=f"{type(exc).__name__}: {exc}")
            raise

    async def scan_once(self, options: MonitorOptions) -> dict[str, Any]:
        try:
            from telethon import TelegramClient  # type: ignore
        except Exception as exc:
            raise RuntimeError("Telethon is not installed; install requirements-server.txt first") from exc

        cfg = load_config()
        validate_telegram_credentials(cfg)
        traffic = load_traffic_settings()
        targets = self.repo.list_targets(session_name=options.session_name or None, enabled_only=True)
        if not targets:
            self._log("monitor: no enabled targets")
            return {"targets": 0, "messages": 0}

        sessions = sorted({t.session_name for t in targets})
        messages_total = 0
        for sess in sessions:
            sess_targets = [t for t in targets if t.session_name == sess]
            spath = session_path(sess)
            if not Path(spath).exists():
                self._log(f"monitor: session not found: {sess}")
                continue

            async def _scan_session(client: Any, _session: str = sess) -> int:
                if not await client.is_user_authorized():
                    self._log(f"monitor: session is not authorized: {_session}")
                    return 0
                subtotal = 0
                for target in sess_targets:
                    if self._stop:
                        break
                    subtotal += await self._scan_target(client, target, options)
                return subtotal

            from .live_reuse import try_active_live_client
            used_live, live_count = await try_active_live_client(
                sess,
                _scan_session,
                ready_timeout=3.0,
                operation_timeout=60 * 60.0,
                activate_if_idle=True,
            )
            if used_live:
                messages_total += int(live_count or 0)
                continue

            client_kwargs = {
                "request_retries": traffic.request_retries,
                "connection_retries": traffic.connection_retries,
                "flood_sleep_threshold": traffic.flood_sleep_threshold,
            }
            from .telegram_client import connect_telegram_client
            from session_guard import exclusive_session
            with exclusive_session(spath, owner="monitor/watchdog", wait=True, timeout=10.0):
                client = await connect_telegram_client(
                    str(spath.with_suffix("")),
                    cfg.api_id,
                    cfg.api_hash,
                    base_kwargs=client_kwargs,
                    proxy_settings=dict(cfg.raw or {}),
                    log=self._log,
                )
                try:
                    messages_total += await _scan_session(client, sess)
                finally:
                    await client.disconnect()
        return {"targets": len(targets), "messages": messages_total}

    async def _scan_target(self, client: Any, target: Any, options: MonitorOptions) -> int:
        last_id = int(target.last_seen_message_id or 0)
        traffic = load_traffic_settings()
        limit = max(1, int(options.limit_per_target or traffic.monitor_limit_per_target or 300))
        try:
            from .entity_resolver import marked_peer_id, resolve_entity
            entity = await resolve_entity(
                client,
                target.target_ref or target.chat_id,
                kind=str(target.kind or ""),
                username=str(target.username or ""),
                log=self._log,
            )
            chat_id = int(getattr(entity, "id", target.chat_id or 0))
            title = str(getattr(entity, "title", "") or getattr(entity, "first_name", "") or target.chat_title or "")
            username = str(getattr(entity, "username", "") or target.username or "")
            kind = self._entity_kind(entity)
            self.repo.upsert_target(
                session_name=target.session_name,
                target_ref=str(marked_peer_id(entity) or target.target_ref),
                chat_id=chat_id,
                chat_title=title,
                username=username,
                kind=kind,
                monitor_enabled=True,
                download_media=bool(target.download_media),
                poll_interval_sec=int(target.poll_interval_sec or 20),
            )
            count = 0
            async for msg in client.iter_messages(entity, min_id=last_id, reverse=True, limit=limit):
                message_id = int(getattr(msg, "id", 0) or 0)
                if not message_id:
                    continue
                raw: dict[str, Any]
                try:
                    raw = msg.to_dict()
                except Exception:
                    raw = {"id": message_id}
                has_media = bool(getattr(msg, "media", None))
                sender_id = getattr(msg, "sender_id", None)
                message_text = str(getattr(msg, "message", "") or "")
                message_date = ""
                if getattr(msg, "date", None) is not None:
                    try:
                        message_date = msg.date.isoformat()
                    except Exception:
                        message_date = str(msg.date)
                self.repo.record_message(
                    session_name=target.session_name,
                    chat_id=chat_id,
                    message_id=message_id,
                    target_ref=target.target_ref,
                    sender_id=sender_id,
                    sender_name="",
                    message_date=message_date,
                    text=message_text,
                    raw_json=raw,
                    has_media=has_media,
                )
                if has_media and bool(options.download_media) and bool(target.download_media):
                    name = self._suggest_media_name(target.target_ref, message_id, raw)
                    media_dir = Path(load_config().downloads_dir) / self._safe_name(target.target_ref)
                    media_path = media_dir / name
                    self.repo.queue_media_job(
                        session_name=target.session_name,
                        chat_id=chat_id,
                        message_id=message_id,
                        target_ref=target.target_ref,
                        media_kind=str(type(getattr(msg, "media", None)).__name__),
                        file_name=name,
                        file_path=str(media_path),
                    )
                count += 1
            self._log(f"monitor: {target.target_ref}: indexed {count} new messages")
            return count
        except Exception as exc:
            with self.repo.connect() as con:
                con.execute(
                    "UPDATE tg_targets SET last_error=?, last_scan_at=datetime('now'), updated_at=datetime('now') WHERE id=?",
                    (f"{type(exc).__name__}: {exc}", target.id),
                )
            self._log(f"monitor: {target.target_ref}: error {type(exc).__name__}: {exc}")
            return 0

    @staticmethod
    def _entity_kind(entity: Any) -> str:
        cls = type(entity).__name__
        if cls == "User":
            return "user"
        if cls == "Chat":
            return "group"
        if cls == "Channel":
            if bool(getattr(entity, "megagroup", False) or getattr(entity, "gigagroup", False)):
                return "group"
            return "channel"
        return "unknown"

    @staticmethod
    def _safe_name(value: str) -> str:
        clean = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in value.strip())
        return clean.strip("._") or "target"

    @staticmethod
    def _suggest_media_name(target_ref: str, message_id: int, raw: dict[str, Any]) -> str:
        ext = ".bin"
        text = json.dumps(raw, ensure_ascii=False).lower()
        if "photo" in text:
            ext = ".jpg"
        elif "video" in text:
            ext = ".mp4"
        elif "document" in text:
            ext = ".dat"
        return f"{MonitorService._safe_name(target_ref)}_{message_id}{ext}"


def run_monitor(options: MonitorOptions, log: LogCallback | None = None) -> dict[str, Any]:
    return asyncio.run(MonitorService(log=log).run(options))
