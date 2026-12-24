from __future__ import annotations

import asyncio
import html
import json
import os
import re
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .db_repository import TgStateRepository, repository
from .download_queue import DownloadOptions, DownloadQueueWorker
from .media_policy import media_access
from .transfer_pool import close_transfer_pool
from .entity_resolver import marked_peer_id, resolve_entity, resolve_input_peer
from .network_resilience import call_with_network_wait, is_network_error, wait_for_telegram_network
from .sessions import normalize_session_name, session_path
from .telegram_client import connect_telegram_client
from .traffic import load_traffic_settings
from .audience import extract_member_count

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, int, str], None]
PauseCallback = Callable[[], bool]
TargetEventCallback = Callable[[dict[str, Any]], None]


@dataclass(slots=True)
class IncrementalOptions:
    session_name: str
    target_refs: list[str]
    download_media: bool = True
    parallel: int = 0
    encrypt_export: bool = False
    embed_meta: bool = False


@dataclass(slots=True)
class IncrementalResult:
    ok: bool
    status: str
    run_uuid: str
    session_name: str
    targets: list[str]
    indexed_messages: int = 0
    downloaded_media: int = 0
    skipped_media: int = 0
    failed_media: int = 0
    output_paths: list[str] | None = None
    warnings: list[str] | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["output_paths"] = list(self.output_paths or [])
        data["warnings"] = list(self.warnings or [])
        return data


def _safe_component(value: str, fallback: str = "target") -> str:
    value = re.sub(r"[\\/:*?\"<>|\x00-\x1f]+", "_", str(value or "")).strip(" ._")
    value = re.sub(r"\s+", " ", value)
    return (value[:110] or fallback).strip()


def _entity_meta(entity: Any) -> tuple[str, int, str, str, str, int | None]:
    ref = str(marked_peer_id(entity) or getattr(entity, "id", "") or "")
    chat_id = int(getattr(entity, "id", 0) or 0)
    cls = type(entity).__name__
    if cls == "User":
        kind = "user"
        title = (f"{getattr(entity, 'first_name', '') or ''} {getattr(entity, 'last_name', '') or ''}").strip()
    elif cls == "Chat":
        kind = "group"
        title = str(getattr(entity, "title", "") or "")
    elif cls == "Channel":
        kind = "group" if bool(getattr(entity, "megagroup", False)) else "channel"
        title = str(getattr(entity, "title", "") or "")
    else:
        kind = "unknown"
        title = str(getattr(entity, "title", "") or "")
    username = str(getattr(entity, "username", "") or "")
    if not title:
        title = ("@" + username) if username else (ref or f"id{chat_id}")
    return ref, chat_id, title, username, kind, extract_member_count(entity)


def _sender_meta(message: Any) -> tuple[int | None, str]:
    sender = getattr(message, "sender", None)
    sender_id = getattr(sender, "id", None)
    try:
        sender_id = int(sender_id) if sender_id is not None else None
    except Exception:
        sender_id = None
    username = str(getattr(sender, "username", "") or "") if sender is not None else ""
    name = ""
    if sender is not None:
        name = (f"{getattr(sender, 'first_name', '') or ''} {getattr(sender, 'last_name', '') or ''}").strip()
    return sender_id, (("@" + username) if username else name or (f"id{sender_id}" if sender_id else "unknown"))


def _media_file_info(message: Any) -> tuple[str, str, int]:
    mid = int(getattr(message, "id", 0) or 0)
    media = getattr(message, "media", None)
    kind = type(media).__name__ if media is not None else ""
    file_obj = getattr(message, "file", None)
    name = str(getattr(file_obj, "name", "") or "") if file_obj is not None else ""
    ext = str(getattr(file_obj, "ext", "") or "") if file_obj is not None else ""
    size = int(getattr(file_obj, "size", 0) or 0) if file_obj is not None else 0
    if not name:
        name = f"{mid}{ext or '.bin'}"
    name = _safe_component(name, f"{mid}.bin")
    if not name.startswith(str(mid) + "_") and not name.startswith(str(mid) + "."):
        name = f"{mid}_{name}"
    return kind, name, size


async def _wait_if_paused(pause_callback: PauseCallback | None, log: LogCallback | None = None, context: str = "Докачка") -> None:
    announced = False
    while pause_callback is not None:
        try:
            paused = bool(pause_callback())
        except Exception:
            paused = False
        if not paused:
            break
        if not announced and log:
            log(f"{context}: ручная пауза; состояние сохранено, ожидаю Resume")
        announced = True
        await asyncio.sleep(0.35)
    if announced and log:
        log(f"{context}: продолжение после ручной паузы")


async def _connect_resilient(session_name: str, log: LogCallback | None = None, pause_callback: PauseCallback | None = None) -> Any:
    cfg = load_config()
    validate_telegram_credentials(cfg)
    traffic = load_traffic_settings()
    spath = session_path(session_name)
    kwargs = {
        "request_retries": traffic.request_retries,
        "connection_retries": traffic.connection_retries,
        "flood_sleep_threshold": traffic.flood_sleep_threshold,
        "receive_updates": False,
        "catch_up": False,
        "entity_cache_limit": 20000,
    }
    try:
        from telethon import connection  # type: ignore
        kwargs.setdefault("connection", connection.ConnectionTcpAbridged)
    except Exception:
        pass
    while True:
        await _wait_if_paused(pause_callback, log, "Докачка / подключение")
        try:
            return await connect_telegram_client(
                str(spath.with_suffix("")),
                cfg.api_id,
                cfg.api_hash,
                base_kwargs=kwargs,
                proxy_settings=dict(cfg.raw or {}),
                log=log,
            )
        except Exception as exc:
            if not is_network_error(exc):
                raise
            if log:
                log(f"Докачка: сеть недоступна при подключении ({type(exc).__name__}: {exc}); ожидаю восстановление")
            await asyncio.sleep(max(1, int(cfg.network_wait_interval_sec)))


async def _iter_new_messages(
    client: Any,
    entity: Any,
    min_id: int,
    *,
    log: LogCallback | None = None,
    pause_callback: PauseCallback | None = None,
):
    """Yield messages oldest->newest and resume after connectivity loss."""
    cfg = load_config()
    cursor = max(0, int(min_id or 0))
    transient_failures = 0
    while True:
        await _wait_if_paused(pause_callback, log, f"Докачка / история после #{cursor}")
        try:
            yielded = False
            iterator = client.iter_messages(entity, min_id=cursor, reverse=True)
            async for message in iterator:
                await _wait_if_paused(pause_callback, log, f"Докачка / сообщения после #{cursor}")
                mid = int(getattr(message, "id", 0) or 0)
                if mid <= cursor:
                    continue
                yielded = True
                cursor = mid
                transient_failures = 0
                yield message
            return
        except Exception as exc:
            if type(exc).__name__ == "FloodWaitError":
                seconds = max(1, int(getattr(exc, "seconds", 1) or 1))
                if log:
                    log(f"Докачка: Telegram FloodWait {seconds}s; ожидание без пропуска сообщений")
                await asyncio.sleep(seconds)
                continue
            if is_network_error(exc):
                if log:
                    log(f"Докачка: потеря сети после message_id={cursor}; ставлю цель на паузу")
                await wait_for_telegram_network(
                    client,
                    log=log,
                    poll_seconds=cfg.network_wait_interval_sec,
                    reason=f"{type(exc).__name__}: {exc}",
                )
                continue
            transient_failures += 1
            if transient_failures >= 3:
                raise
            if log:
                log(f"Докачка: ошибка чтения сообщений {transient_failures}/3: {type(exc).__name__}: {exc}")
            await asyncio.sleep(min(15, transient_failures * 2))


def _target_output_dir(exports_root: Path, session_name: str, title: str, target_ref: str) -> Path:
    session_part = _safe_component(session_name, "session")
    target_part = _safe_component(f"{title} [{target_ref}]", "target")
    out = exports_root / "_incremental" / session_part / target_part
    out.mkdir(parents=True, exist_ok=True)
    (out / "media").mkdir(parents=True, exist_ok=True)
    return out


def _render_incremental_html(repo: TgStateRepository, *, session_name: str, chat_id: int, output_dir: Path, title: str) -> None:
    with repo.connect() as con:
        rows = con.execute(
            """
            SELECT message_id, sender_name, message_date, text, has_media, media_path, media_status, export_error
            FROM tg_messages
            WHERE session_name=? AND chat_id=? AND incremental_exported=1
            ORDER BY message_id ASC
            """,
            (session_name, int(chat_id)),
        ).fetchall()
    path = output_dir / "index.html"
    with path.open("w", encoding="utf-8", newline="\n") as fp:
        fp.write("<!doctype html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>")
        fp.write(f"<title>{html.escape(title)}</title><style>body{{font:14px system-ui;background:#0b0e12;color:#e5e7eb;max-width:980px;margin:0 auto;padding:24px}}.msg{{background:#111827;border:1px solid #273244;border-radius:14px;padding:12px;margin:10px 0}}.meta{{color:#94a3b8;font-size:12px}}.sender{{font-weight:700}}.text{{white-space:pre-wrap;word-break:break-word;margin-top:6px}}img,video,audio{{max-width:100%;display:block;margin-top:8px;border-radius:10px}}a{{color:#7dd3fc}}.warn{{color:#fbbf24;font-size:12px;margin-top:6px}}</style></head><body>")
        fp.write(f"<h1>{html.escape(title)}</h1><p>Серверная докачка NØXIS · обновлено {html.escape(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</p>")
        for row in rows:
            fp.write("<div class='msg'>")
            fp.write(f"<div class='meta'>#{int(row['message_id'])} · {html.escape(str(row['message_date'] or ''))}</div>")
            fp.write(f"<div class='sender'>{html.escape(str(row['sender_name'] or 'unknown'))}</div>")
            if row["text"]:
                fp.write(f"<div class='text'>{html.escape(str(row['text']))}</div>")
            media_path = str(row["media_path"] or "")
            if media_path and Path(media_path).is_file():
                try:
                    rel = Path(media_path).resolve().relative_to(output_dir.resolve()).as_posix()
                except Exception:
                    rel = ""
                if rel:
                    suffix = Path(media_path).suffix.lower()
                    rel_esc = html.escape(rel, quote=True)
                    if suffix in {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}:
                        fp.write(f"<img src='{rel_esc}' loading='lazy'>")
                    elif suffix in {".mp4", ".webm", ".mov", ".mkv"}:
                        fp.write(f"<video src='{rel_esc}' controls preload='metadata'></video>")
                    elif suffix in {".mp3", ".ogg", ".oga", ".m4a", ".wav", ".flac"}:
                        fp.write(f"<audio src='{rel_esc}' controls preload='metadata'></audio>")
                    else:
                        fp.write(f"<a href='{rel_esc}' download>{html.escape(Path(media_path).name)}</a>")
            elif bool(row["has_media"]):
                status = str(row["media_status"] or "queued")
                err = str(row["export_error"] or "")
                fp.write(f"<div class='warn'>Медиа: {html.escape(status)}{(' · '+html.escape(err)) if err else ''}</div>")
            fp.write("</div>\n")
        fp.write("</body></html>")


class IncrementalExporter:
    def __init__(
        self,
        repo: TgStateRepository | None = None,
        log: LogCallback | None = None,
        progress: ProgressCallback | None = None,
        pause_callback: PauseCallback | None = None,
        target_event: TargetEventCallback | None = None,
    ) -> None:
        self.repo = repo or repository()
        self.log = log or (lambda _message: None)
        self.progress = progress or (lambda _done, _total, _message: None)
        self.pause_callback = pause_callback
        self.target_event = target_event

    def _emit_target(self, event: str, **fields: Any) -> None:
        if self.target_event is None:
            return
        try:
            self.target_event({"event": str(event), **fields})
        except Exception:
            pass

    def _log(self, message: str) -> None:
        self.log(str(message))
        try:
            self.repo.service_log("incremental", str(message))
        except Exception:
            pass

    async def run(self, options: IncrementalOptions, *, client_override: Any = None) -> IncrementalResult:
        session_name = normalize_session_name(options.session_name)
        refs = [str(x).strip() for x in options.target_refs if str(x).strip()]
        refs = list(dict.fromkeys(refs))
        if not session_name:
            raise ValueError("Для докачки выберите Telegram-сессию.")
        if not refs:
            raise ValueError("Для докачки выберите хотя бы одну цель.")

        run_uuid = secrets.token_hex(12)
        self.repo.create_incremental_run(run_uuid=run_uuid, session_name=session_name, targets=refs)
        cfg = load_config()
        output_paths: list[str] = []
        warnings: list[str] = []
        indexed = 0
        downloaded = skipped = failed = 0
        # Network work gets priority. HTML rendering, SHA-256 reads and optional
        # ZeroTrace/meta finalization are deferred until every selected target
        # has completed its Telegram phase, so target-to-target handoff is fast.
        pending_finalize: list[dict[str, Any]] = []
        prefetched_entities: dict[int, asyncio.Task[Any]] = {}
        from session_guard import exclusive_session

        try:
            # Persist the selection before work starts so a crash/restart does not
            # lose the chosen chats/channels.
            self.repo.set_incremental_selection(session_name=session_name, targets=refs)
            await _wait_if_paused(self.pause_callback, self._log, "Докачка")

            spath = session_path(session_name)
            own_client = client_override is None
            session_guard = None
            client = client_override
            await _wait_if_paused(self.pause_callback, self._log, "Докачка / Telegram session")
            if own_client:
                session_guard = exclusive_session(spath, owner="incremental-export", wait=True, timeout=30.0)
                session_guard.__enter__()
                try:
                    client = await _connect_resilient(session_name, log=self._log, pause_callback=self.pause_callback)
                except Exception:
                    session_guard.__exit__(None, None, None)
                    session_guard = None
                    raise
            if client is None:
                raise RuntimeError("Telegram client is unavailable")
            try:
                authorized = await call_with_network_wait(
                    client,
                    lambda: client.is_user_authorized(),
                    log=self._log,
                    poll_seconds=cfg.network_wait_interval_sec,
                )
                if not authorized:
                    raise RuntimeError(f"Telegram-сессия '{session_name}' не авторизована")

                traffic = load_traffic_settings()
                worker = DownloadQueueWorker(
                    repo=self.repo, log=self._log, pause_callback=self.pause_callback,
                    event_callback=lambda payload: self._emit_target(
                        "download_event", download_event=str(payload.get("event") or ""),
                        **{k: v for k, v in payload.items() if k != "event"}
                    ),
                )

                async def _resolve_selected_target(requested_ref: str) -> tuple[Any, tuple[str, int, str, str, str, int | None] | None]:
                    row = self.repo.get_target_row(session_name=session_name, target_ref=requested_ref)
                    kind = row.kind if row else ""
                    username = row.username if row else (requested_ref.lstrip("@") if requested_ref.startswith("@") else "")

                    # Hot path for a target already catalogued by NØXIS. The
                    # Telethon session stores InputPeer + access_hash locally, so
                    # history can start without a GetChannels/GetUsers round-trip.
                    # Descriptive metadata comes from our DB and can be refreshed
                    # by scanner/dialog sync independently.
                    if row is not None and row.chat_id and row.chat_title:
                        try:
                            peer = await call_with_network_wait(
                                client,
                                lambda rr=requested_ref, k=kind, u=username: resolve_input_peer(
                                    client, rr, kind=k, username=u, log=self._log
                                ),
                                log=self._log,
                                poll_seconds=cfg.network_wait_interval_sec,
                            )
                            peer_ref = str(marked_peer_id(peer) or row.target_ref or requested_ref)
                            cached_meta = (
                                peer_ref, int(row.chat_id), str(row.chat_title), str(row.username or ""),
                                str(row.kind or "unknown"), row.member_count,
                            )
                            return peer, cached_meta
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            self._log(
                                f"Докачка: быстрый InputPeer-кэш недоступен для {requested_ref}: "
                                f"{type(exc).__name__}: {exc}; использую полный resolve"
                            )

                    entity = await call_with_network_wait(
                        client,
                        lambda rr=requested_ref, k=kind, u=username: resolve_entity(
                            client, rr, kind=k, username=u, log=self._log
                        ),
                        log=self._log,
                        poll_seconds=cfg.network_wait_interval_sec,
                    )
                    return entity, None

                for target_index, requested_ref in enumerate(refs, 1):
                    await _wait_if_paused(self.pause_callback, self._log, f"Докачка / цель {target_index}/{len(refs)}")
                    self._emit_target("target_start", requested_ref=requested_ref, index=target_index, total=len(refs))
                    try:
                        prefetched_task = prefetched_entities.pop(target_index, None)
                        if prefetched_task is not None:
                            entity, cached_meta = await prefetched_task
                            self._log(f"Докачка {target_index}/{len(refs)}: Telegram-цель уже прогрета")
                        else:
                            entity, cached_meta = await _resolve_selected_target(requested_ref)
                    except Exception as exc:
                        warning = f"{requested_ref}: цель недоступна: {type(exc).__name__}: {exc}"
                        warnings.append(warning)
                        self._log(warning)
                        self._emit_target("target_error", requested_ref=requested_ref, index=target_index, total=len(refs), error=warning)
                        continue

                    if cached_meta is not None:
                        canonical_ref, chat_id, title, ent_username, ent_kind, member_count = cached_meta
                        self._log(f"Докачка {target_index}/{len(refs)}: локальный InputPeer fast-path")
                    else:
                        canonical_ref, chat_id, title, ent_username, ent_kind, member_count = _entity_meta(entity)
                    if not canonical_ref or not chat_id:
                        warning = f"{requested_ref}: не удалось определить Telegram ID цели"
                        warnings.append(warning)
                        self._log(warning)
                        self._emit_target("target_error", requested_ref=requested_ref, index=target_index, total=len(refs), error=warning)
                        continue
                    output_dir = _target_output_dir(Path(cfg.exports_dir), session_name, title, canonical_ref)
                    self.repo.remember_export_target(
                        session_name=session_name,
                        target_ref=canonical_ref,
                        chat_id=chat_id,
                        chat_title=title,
                        username=ent_username,
                        kind=ent_kind,
                        member_count=member_count,
                        export_path=str(output_dir),
                    )
                    # Resolve cursor by canonical id, then fall back to the
                    # exact selector ref for upgraded databases.
                    cursor = self.repo.export_cursor(session_name=session_name, target_ref=canonical_ref)
                    if cursor <= 0 and canonical_ref != requested_ref:
                        cursor = self.repo.export_cursor(session_name=session_name, target_ref=requested_ref)
                    self._emit_target(
                        "target_resolved", requested_ref=requested_ref, target_ref=canonical_ref,
                        index=target_index, total=len(refs), title=title, username=ent_username,
                        kind=ent_kind, member_count=member_count, output_path=str(output_dir), cursor=cursor,
                    )
                    self._log(f"Докачка {target_index}/{len(refs)}: {title} ({canonical_ref}), после message_id={cursor}")

                    target_new = 0
                    target_media = 0
                    async for msg in _iter_new_messages(
                        client, entity, cursor, log=self._log, pause_callback=self.pause_callback
                    ):
                        mid = int(getattr(msg, "id", 0) or 0)
                        if not mid:
                            continue
                        sender_id, sender_name = _sender_meta(msg)
                        dt = getattr(msg, "date", None)
                        date_text = dt.isoformat() if dt is not None else ""
                        text = str(getattr(msg, "message", None) or getattr(msg, "text", None) or "")
                        has_media = bool(getattr(msg, "media", None))
                        # Store Telegram message first, enqueue its media second,
                        # and only then advance the export cursor. This ordering
                        # makes a crash unable to silently skip an attachment.
                        self.repo.record_message(
                            session_name=session_name,
                            chat_id=chat_id,
                            message_id=mid,
                            target_ref=canonical_ref,
                            sender_id=sender_id,
                            sender_name=sender_name,
                            message_date=date_text,
                            text=text,
                            raw_json="",
                            has_media=has_media,
                        )
                        media_path = ""
                        media_status = ""
                        paid_locked = False
                        if has_media and options.download_media:
                            access = media_access(msg)
                            paid_locked = bool(access.locked)
                            if paid_locked:
                                media_status = "skipped_paid"
                                skipped += 1
                                try:
                                    self.repo.metric_add("telegram_paid_media_skipped", 1, session_name=session_name, source="incremental")
                                except Exception:
                                    pass
                                self._log(
                                    f"Докачка: message_id={mid}: платное медиа не разблокировано"
                                    f"{f' ({access.stars_amount} Stars)' if access.stars_amount else ''}; пропускаю без retry"
                                )
                            else:
                                kind_name, file_name, file_size = _media_file_info(msg)
                                media_path = str((output_dir / "media" / file_name).resolve())
                                self.repo.queue_media_job(
                                    session_name=session_name,
                                    chat_id=chat_id,
                                    message_id=mid,
                                    target_ref=canonical_ref,
                                    media_kind=kind_name,
                                    file_name=file_name,
                                    file_path=media_path,
                                    file_size=file_size,
                                )
                                media_status = "queued"
                        elif has_media:
                            media_status = "not_requested"

                        self.repo.record_export_message(
                            session_name=session_name,
                            chat_id=chat_id,
                            message_id=mid,
                            target_ref=canonical_ref,
                            sender_id=sender_id,
                            sender_name=sender_name,
                            message_date=date_text,
                            text=text,
                            raw_json="",
                            has_media=has_media,
                            export_path=str(output_dir),
                            media_path=media_path,
                            media_status=media_status,
                            export_mode="incremental",
                            saved=bool(text or not has_media),
                        )
                        indexed += 1
                        target_new += 1
                        if has_media and options.download_media and not paid_locked:
                            target_media += 1
                        self._emit_target(
                            "target_message", requested_ref=requested_ref, target_ref=canonical_ref,
                            index=target_index, title=title, message_id=mid, has_media=bool(has_media and options.download_media),
                            indexed_messages=target_new, media_total=target_media,
                        )
                        self.progress(indexed, 0, f"{title}: message_id={mid}")

                    self._emit_target(
                        "target_indexed", requested_ref=requested_ref, target_ref=canonical_ref,
                        index=target_index, title=title, indexed_messages=target_new,
                        media_total=target_media, download_media=bool(options.download_media),
                    )
                    self._log(f"Докачка: {title}: найдено новых сообщений {target_new}")
                    if target_new:
                        try:
                            self.repo.metric_add("telegram_messages_indexed", target_new, session_name=session_name, source="incremental")
                        except Exception:
                            pass

                    # While independent transfer lanes drain this target, warm only
                    # the *entity* for the next target on the control connection.
                    # We deliberately do not read its history yet: message scanning
                    # stays target-atomic, but the next handoff avoids get_entity RTT.
                    if target_index < len(refs) and (target_index + 1) not in prefetched_entities:
                        next_ref = refs[target_index]
                        prefetched_entities[target_index + 1] = asyncio.create_task(
                            _resolve_selected_target(next_ref),
                            name=f"noxis-prefetch-target-{target_index + 1}",
                        )

                    # Sequential history policy: never pre-scan the next target.
                    # Finish this target's message/media Telegram phase first.
                    # Local rendering/security work is intentionally deferred,
                    # so it cannot create a dead gap before the next target.
                    if options.download_media:
                        self._log(
                            f"Докачка {target_index}/{len(refs)}: {title}: индексация завершена -> "
                            "скачиваю ВСЕ недостающее этой цели; следующая цель пока не сканируется"
                        )
                        target_refs_for_queue = tuple(dict.fromkeys(
                            x for x in (canonical_ref, requested_ref) if str(x).strip()
                        ))
                        while True:
                            await _wait_if_paused(
                                self.pause_callback, self._log,
                                f"Докачка / {title} / очередь медиа"
                            )
                            one = await worker.process_once_with_client(client, DownloadOptions(
                                session_name=session_name,
                                once=True,
                                batch_size=traffic.download_batch_size,
                                parallel=int(options.parallel or traffic.download_parallel),
                                worker_id=f"incremental-{run_uuid[:8]}",
                                target_refs=target_refs_for_queue,
                                defer_integrity_hash=True,
                            ))
                            count = sum(int(one.get(k, 0)) for k in ("downloaded", "skipped", "failed"))
                            downloaded += int(one.get("downloaded", 0))
                            skipped += int(one.get("skipped", 0))
                            failed += int(one.get("failed", 0))
                            if count <= 0:
                                break

                    pending_finalize.append({
                        "target_ref": canonical_ref,
                        "requested_ref": requested_ref,
                        "chat_id": chat_id,
                        "title": title,
                        "output_dir": Path(output_dir),
                    })
                    self._emit_target(
                        "target_network_done", target_ref=canonical_ref, requested_ref=requested_ref,
                        index=target_index, title=title, output_path=str(output_dir),
                    )
                    self._log(
                        f"Докачка {target_index}/{len(refs)}: {title}: Telegram-фаза завершена; "
                        "мгновенно переключаюсь на следующую цель, постобработка отложена"
                    )

                # The transition-sensitive Telegram phase is over for every
                # selected target. Finish integrity and local post-processing now.
                hash_stats = await worker.flush_deferred_hashes()
                if hash_stats.get("failed"):
                    warning = f"Не удалось вычислить SHA-256 для {int(hash_stats['failed'])} медиафайл(ов)."
                    warnings.append(warning)
                    self._log(warning)

                for final_index, item in enumerate(pending_finalize, 1):
                    canonical_ref = str(item["target_ref"])
                    title = str(item["title"])
                    chat_id = int(item["chat_id"])
                    output_dir = Path(item["output_dir"])
                    self._emit_target(
                        "target_finalizing", target_ref=canonical_ref, title=title,
                        index=final_index, total=len(pending_finalize),
                        encrypt_export=bool(options.encrypt_export), embed_meta=bool(options.embed_meta),
                    )
                    await asyncio.to_thread(
                        _render_incremental_html,
                        self.repo, session_name=session_name, chat_id=chat_id,
                        output_dir=output_dir, title=title,
                    )

                    final_output = Path(output_dir)
                    if options.embed_meta or options.encrypt_export:
                        self._log(
                            f"Докачка {title}: финализация: meta={'ON' if options.embed_meta else 'OFF'}, "
                            f"ZeroTrace={'ON' if options.encrypt_export else 'OFF'}"
                        )
                        from export_runner import ExportPlan, _prepare_secure_artifact
                        plan = ExportPlan(
                            session_name=session_name,
                            target_mode="manual",
                            manual_target=canonical_ref,
                            encrypt_export=bool(options.encrypt_export),
                            embed_meta=bool(options.embed_meta),
                            meta_fields=str((cfg.raw or {}).get("export_meta_fields") or ""),
                            security_suffix=str((cfg.raw or {}).get("export_security_suffix") or "Security"),
                            auto_rename=False,
                            ignore_webp=False,
                        )
                        secure_path = await asyncio.to_thread(
                            _prepare_secure_artifact,
                            str(output_dir), dict(cfg.raw or {}), plan, run_uuid, title, self._log,
                        )
                        final_output = Path(secure_path).expanduser().resolve()
                    output_paths.append(str(final_output))
                    self._emit_target(
                        "target_done", target_ref=canonical_ref, title=title,
                        output_path=str(final_output)
                    )

            finally:
                for task in prefetched_entities.values():
                    if not task.done():
                        task.cancel()
                if prefetched_entities:
                    await asyncio.gather(*prefetched_entities.values(), return_exceptions=True)
                prefetched_entities.clear()
                if own_client:
                    try:
                        await close_transfer_pool(client)
                    except Exception:
                        pass
                    try:
                        await client.disconnect()
                    except Exception:
                        pass
                    if session_guard is not None:
                        session_guard.__exit__(None, None, None)

            status = "done" if not warnings and failed == 0 else "partial"
            self.repo.finish_incremental_run(
                run_uuid=run_uuid,
                status=status,
                indexed_messages=indexed,
                downloaded_media=downloaded,
                skipped_media=skipped,
                failed_media=failed,
                error="\n".join(warnings),
            )
            try:
                self.repo.metric_add("incremental_runs_completed", 1, session_name=session_name, source="incremental", detail=status)
            except Exception:
                pass
            return IncrementalResult(
                ok=True,
                status=status,
                run_uuid=run_uuid,
                session_name=session_name,
                targets=refs,
                indexed_messages=indexed,
                downloaded_media=downloaded,
                skipped_media=skipped,
                failed_media=failed,
                output_paths=output_paths,
                warnings=warnings,
            )
        except Exception as exc:
            self.repo.finish_incremental_run(
                run_uuid=run_uuid,
                status="error",
                indexed_messages=indexed,
                downloaded_media=downloaded,
                skipped_media=skipped,
                failed_media=failed,
                error=f"{type(exc).__name__}: {exc}",
            )
            return IncrementalResult(
                ok=False,
                status="error",
                run_uuid=run_uuid,
                session_name=session_name,
                targets=refs,
                indexed_messages=indexed,
                downloaded_media=downloaded,
                skipped_media=skipped,
                failed_media=failed,
                output_paths=output_paths,
                warnings=warnings,
                error=f"{type(exc).__name__}: {exc}",
            )


def run_incremental_sync(
    options: IncrementalOptions,
    *,
    log: LogCallback | None = None,
    progress: ProgressCallback | None = None,
    pause_callback: PauseCallback | None = None,
    target_event: TargetEventCallback | None = None,
) -> IncrementalResult:
    exporter = IncrementalExporter(
        log=log, progress=progress, pause_callback=pause_callback, target_event=target_event
    )
    clean = normalize_session_name(options.session_name)

    # Catch-up is a normal Telegram workload, not a reason to disconnect the
    # realtime transport. Reuse the selected long-lived client whenever it owns
    # this session so NewMessage/SSE stays alive while history/media is fetched.
    from .telegram_live import LiveUnavailableError, manager as _live_manager

    live = _live_manager()
    desired = normalize_session_name(live.desired_session())
    if clean and (not desired or desired == clean):
        live.ensure_session(clean)
        if live.wait_until_ready(clean, timeout=12.0):
            if log:
                log(f"Докачка: использую единый live-клиент Telegram для сессии '{clean}'.")

            async def _live_run(client: Any, _session: str) -> IncrementalResult:
                return await exporter.run(options, client_override=client)

            try:
                return live.run_with_client(
                    _live_run,
                    timeout=7 * 24 * 60 * 60,
                    session_name=clean,
                )
            except LiveUnavailableError:
                pass

    # Fallback is intentionally retained for offline/background sessions and
    # startup races. exclusive_session now queues same-process owners instead of
    # surfacing a spurious "session is busy" failure.
    return asyncio.run(exporter.run(options))
