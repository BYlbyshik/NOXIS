from __future__ import annotations

import argparse
import asyncio
import base64
import html
import hashlib
import io
import json
import mimetypes
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials, write_config_values
from .db_repository import repository
from .models import ExportProgress, ExportRequest, normalize_db_mode, normalize_format
from .paths import get_paths
from .sessions import list_sessions, require_session, session_path, normalize_session_name
from .session_manager import QrLoginRegistry, PhoneLoginRegistry
from .state import init_state_db
from .telegram_client import telethon_available

DASHBOARD_VERSION = "0.17-session-auth"

# Browser authentication never stores the user's PIN in a cookie.  The cookie
# is a short-lived, random server-side session identifier.  This prevents a
# localhost browser compromise or accidental cookie disclosure from revealing
# the persistent NØXIS PIN.
_WEB_AUTH_COOKIE = "tgexport_auth"
_WEB_AUTH_TTL_SEC = 12 * 60 * 60
_WEB_AUTH_LOCK = threading.RLock()
_WEB_AUTH_SESSIONS: dict[str, tuple[float, str]] = {}



def _fmt_duration(seconds: int) -> str:
    seconds = max(0, int(seconds or 0))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def _safe_int(value: Any, default: int = 0, min_value: int | None = None, max_value: int | None = None) -> int:
    try:
        n = int(value)
    except Exception:
        n = default
    if min_value is not None:
        n = max(min_value, n)
    if max_value is not None:
        n = min(max_value, n)
    return n


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on", "да"}


def _publish_live_event(event_type: str, **fields: Any) -> None:
    """Best-effort event bus notification for WebView/browser realtime UI."""
    try:
        from .telegram_live import HUB
        HUB.publish({"type": str(event_type), "ts": int(time.time()), **fields})
    except Exception:
        pass


def _json_default(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    return str(value)


def _run_notified_manual_task(kind: str, title: str, stage: str, fn: Callable[[], Any]) -> Any:
    """Run a synchronous dashboard operation with one indeterminate task notification."""
    task_id = f"manual:{kind}:{time.time_ns()}:{secrets.token_hex(3)}"
    manager = None
    try:
        from noxis_notifications import TASK_NOTIFICATIONS

        manager = TASK_NOTIFICATIONS
        manager.start(task_id, title, stage)
    except Exception:
        manager = None
    try:
        result = fn()
    except BaseException:
        if manager is not None:
            try:
                manager.finish(task_id, status="failed", stage=f"{title}: ошибка")
            except Exception:
                pass
        raise
    if manager is not None:
        try:
            manager.finish(task_id, status="completed", stage=f"{title}: завершено")
        except Exception:
            pass
    return result


def _noxis_qr_png(url: str) -> bytes:
    """Render a scanner-safe NØXIS-styled Telegram login QR.

    The QR keeps the requested true-black NØXIS background, but uses very
    bright violet-white modules for maximum contrast on phone cameras. High
    error correction, a wider quiet zone and a small centre mark keep login
    scanning reliable while preserving the NØXIS look.
    """
    import qrcode  # type: ignore
    from qrcode.constants import ERROR_CORRECT_H  # type: ignore
    from PIL import Image, ImageDraw  # type: ignore

    qr = qrcode.QRCode(version=None, error_correction=ERROR_CORRECT_H, box_size=13, border=5)
    qr.add_data(str(url))
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="#F0E4FF", back_color="#000000").convert("RGBA")

    root = Path(__file__).resolve().parents[1]
    logo_candidates = (
        root / "noxis_frontend" / "assets" / "noxis_icon.png",
        root / "assets" / "noxis_icon_512.png",
        root / "icon.png",
    )
    logo_path = next((item for item in logo_candidates if item.is_file()), None)
    if logo_path is not None:
        try:
            logo = Image.open(logo_path).convert("RGBA")
            target = max(28, int(qr_img.width * 0.085))
            logo.thumbnail((target, target), Image.Resampling.LANCZOS)
            pad = max(5, int(target * 0.14))
            plate_size = max(logo.width, logo.height) + pad * 2
            plate = Image.new("RGBA", (plate_size, plate_size), (0, 0, 0, 0))
            draw = ImageDraw.Draw(plate)
            draw.rounded_rectangle(
                (0, 0, plate_size - 1, plate_size - 1),
                radius=max(8, plate_size // 5),
                fill=(0, 0, 0, 255),
                outline=(188, 148, 255, 245),
                width=max(2, plate_size // 28),
            )
            plate.alpha_composite(logo, ((plate_size - logo.width) // 2, (plate_size - logo.height) // 2))
            qr_img.alpha_composite(plate, ((qr_img.width - plate_size) // 2, (qr_img.height - plate_size) // 2))
        except Exception:
            pass

    frame = max(22, int(qr_img.width * 0.04))
    canvas = Image.new("RGBA", (qr_img.width + frame * 2, qr_img.height + frame * 2), (0, 0, 0, 255))
    canvas.alpha_composite(qr_img, (frame, frame))
    draw = ImageDraw.Draw(canvas)
    draw.rounded_rectangle(
        (3, 3, canvas.width - 4, canvas.height - 4),
        radius=max(18, frame),
        outline=(122, 72, 235, 205),
        width=3,
    )
    buf = io.BytesIO()
    canvas.convert("RGB").save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _client_ip(handler: BaseHTTPRequestHandler) -> str:
    try:
        return str(handler.client_address[0])
    except Exception:
        return ""


def _parse_cookies(header: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in header.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = urllib.parse.unquote(v.strip())
    return out


_JOB_TERMINAL = {"done", "error", "failed", "skipped", "cancelled", "partial"}


def _job_target_items(repo: Any, session_name: str, refs: list[str], provided: Any = None) -> list[dict[str, Any]]:
    """Build durable, human-readable child rows for a mass Telegram task."""
    supplied: dict[str, dict[str, Any]] = {}
    if isinstance(provided, list):
        for raw in provided:
            if not isinstance(raw, dict):
                continue
            ref = str(raw.get("ref") or raw.get("target_ref") or "").strip()
            if ref:
                supplied[ref.lower()] = dict(raw)
    out: list[dict[str, Any]] = []
    for position, raw_ref in enumerate(refs, 1):
        ref = str(raw_ref or "").strip()
        if not ref:
            continue
        meta = dict(supplied.get(ref.lower()) or {})
        try:
            row = repo.get_target_row(session_name=session_name, target_ref=ref)
        except Exception:
            row = None
        if row is not None:
            row_data = row.to_dict()
            for dst, src in (("title", "chat_title"), ("username", "username"), ("kind", "kind"), ("member_count", "member_count")):
                if meta.get(dst) in (None, "") and row_data.get(src) not in (None, ""):
                    meta[dst] = row_data.get(src)
        username = str(meta.get("username") or "").strip().lstrip("@")
        title = str(meta.get("title") or meta.get("chat_title") or "").strip()
        kind = str(meta.get("kind") or "unknown").strip().lower()
        if kind not in {"user", "group", "channel"}:
            kind = "unknown"
        member_count = meta.get("member_count")
        try:
            member_count = int(member_count) if member_count not in (None, "") else None
        except Exception:
            member_count = None
        out.append({
            "position": position,
            "ref": ref,
            "canonical_ref": ref,
            "title": title or (("@" + username) if username else ref),
            "username": username,
            "kind": kind,
            "member_count": member_count,
            "status": "queued",
            "stage": "queued",
            "current": 0,
            "total": 0,
            "percent": 0,
            "indexed_messages": 0,
            "media_total": 0,
            "downloaded_media": 0,
            "skipped_media": 0,
            "failed_media": 0,
            "active_media_percent": 0,
            "last_message": "Ожидает запуска",
            "error": "",
            "output_path": "",
        })
    return out


def _find_job_item(items: list[dict[str, Any]], *, ref: str = "", username: str = "", title: str = "", index: int = 0) -> dict[str, Any] | None:
    ref_key = str(ref or "").strip().lower()
    user_key = str(username or "").strip().lstrip("@").lower()
    title_key = str(title or "").strip().lower()
    if ref_key:
        for item in items:
            keys = {str(item.get("ref") or "").lower(), str(item.get("canonical_ref") or "").lower()}
            if ref_key in keys:
                return item
    if user_key:
        for item in items:
            if str(item.get("username") or "").strip().lstrip("@").lower() == user_key:
                return item
    if index > 0 and index <= len(items):
        return items[index - 1]
    if title_key:
        for item in items:
            if str(item.get("title") or "").strip().lower() == title_key:
                return item
    for item in items:
        if str(item.get("status") or "queued") not in _JOB_TERMINAL:
            return item
    return None


def _job_percent(items: list[dict[str, Any]]) -> int:
    if not items:
        return 0
    total = 0.0
    for item in items:
        status = str(item.get("status") or "").lower()
        if status in {"done", "skipped"}:
            total += 100.0
        else:
            try:
                total += max(0.0, min(100.0, float(item.get("percent") or 0)))
            except Exception:
                pass
    return int(round(total / len(items)))


class DashboardState:
    def __init__(self, *, host: str, port: int, pin: str, data_root: Path | None = None) -> None:
        self.host = host
        self.port = port
        self.pin = pin
        self.started_at = time.time()
        self.repo = repository()
        self.data_root = data_root or get_paths().data_root
        self.runtime_flags: dict[str, Any] = {
            "monitor_requested": False,
            "downloader_requested": False,
            "watchdog_requested": False,
            "scanner_requested": False,
            "bot_requested": False,
            "export_core_restart_requested": False,
        }
        self.service_threads: dict[str, threading.Thread] = {}
        self.service_stops: dict[str, threading.Event] = {}
        self.export_jobs: dict[str, dict[str, Any]] = {}
        self.incremental_jobs: dict[str, dict[str, Any]] = {}
        self.job_pause_events: dict[str, threading.Event] = {}
        self.export_lock = threading.Lock()
        # Legacy export temporarily replaces builtins.input and owns one Telegram
        # session file. Serializing export jobs prevents cross-talk between two
        # simultaneous GUI clicks and avoids false session-lock failures.
        self.export_run_lock = threading.Lock()
        self.watchdog_seen: dict[str, float] = {}
        self.qr_logins = QrLoginRegistry()
        self.phone_logins = PhoneLoginRegistry()

    def uptime_sec(self) -> int:
        return int(time.time() - self.started_at)

    def traffic_history(self, limit: int = 60) -> dict[str, Any]:
        return self.repo.export_traffic_history(limit=limit, bucket_seconds=2)

    def service_status(self) -> dict[str, Any]:
        live: dict[str, Any] = {}
        for name, thread in self.service_threads.items():
            live[name] = {
                "alive": bool(thread.is_alive()),
                "thread": thread.name,
                "stop_requested": bool(self.service_stops.get(name).is_set()) if name in self.service_stops else False,
            }
        return {"ok": True, "uptime_sec": self.uptime_sec(), "runtime": self.runtime_flags, "threads": live, "services": self.repo.list_services(), "export_jobs": self.list_export_jobs(), "incremental_jobs": self.list_incremental_jobs()}

    def start_service(self, name: str) -> dict[str, Any]:
        if name in self.service_threads and self.service_threads[name].is_alive():
            return {"ok": True, "service": name, "status": "already_running"}
        stop_event = threading.Event()
        self.service_stops[name] = stop_event
        thread = threading.Thread(target=self._service_worker, args=(name, stop_event), daemon=True, name=f"tgexport-{name}")
        self.service_threads[name] = thread
        self.runtime_flags[f"{name}_requested"] = True
        self.repo.service_set(name, enabled=True, status="starting", pid=os.getpid())
        self.repo.service_log(name, "Служба запущена из панели управления")
        thread.start()
        if name in {"monitor", "downloader", "scanner", "watchdog"}:
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                titles = {"monitor": "Монитор Telegram", "downloader": "Загрузчик", "scanner": "Сканер", "watchdog": "Watchdog"}
                stages = {"watchdog": "Ожидание событий...", "scanner": "Сканирование...", "monitor": "Ожидание новых данных...", "downloader": "Ожидание загрузок..."}
                TASK_NOTIFICATIONS.start(f"service:{name}", titles.get(name, name), stages.get(name, "Выполняется..."))
            except Exception:
                pass
        return {"ok": True, "service": name, "status": "starting"}

    def stop_service(self, name: str) -> dict[str, Any]:
        ev = self.service_stops.get(name)
        if ev:
            ev.set()
        self.runtime_flags[f"{name}_requested"] = False
        self.repo.service_set(name, enabled=False, status="stopping", pid=os.getpid())
        self.repo.service_log(name, "Служба остановлена из панели управления")
        if name in {"monitor", "downloader", "scanner", "watchdog"}:
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                TASK_NOTIFICATIONS.finish(f"service:{name}", status="cancelled", stage="Служба остановлена")
            except Exception:
                pass
        return {"ok": True, "service": name, "status": "stopping"}

    def restart_service(self, name: str) -> dict[str, Any]:
        self.stop_service(name)
        old = self.service_threads.get(name)
        if old and old.is_alive():
            old.join(timeout=1.5)
        return self.start_service(name)

    def stop_all(self) -> dict[str, Any]:
        names = sorted(set(self.service_threads) | {"monitor", "downloader", "scanner", "watchdog", "bot"})
        results = {name: self.stop_service(name) for name in names}
        return {"ok": True, "action": "stop_all", "results": results}

    def restart_export_core(self) -> dict[str, Any]:
        self.runtime_flags["export_core_restart_requested"] = True
        results = {"monitor": self.restart_service("monitor"), "downloader": self.restart_service("downloader")}
        self.repo.service_log("webgui", "emergency export-core restart requested")
        self.runtime_flags["export_core_restart_requested"] = False
        return {"ok": True, "action": "restart_export_core", "results": results}

    def restart_all_services(self) -> dict[str, Any]:
        results = {name: self.restart_service(name) for name in ["monitor", "downloader", "scanner", "watchdog", "bot"]}
        return {"ok": True, "action": "restart_all_services", "results": results}

    def start_export_job(self, data: dict[str, Any]) -> dict[str, Any]:
        job_id = secrets.token_hex(6)
        req = ExportRequest(
            session=str(data.get("session") or ""),
            target_mode=str(data.get("target_mode") or "manual"),
            target=str(data.get("target") or ""),
            format=normalize_format(str(data.get("format") or "html-media")),
            date_from=str(data.get("date_from") or ""),
            date_to=str(data.get("date_to") or ""),
            count_range=_as_bool(data.get("count_range"), False),
            db_mode=normalize_db_mode(str(data.get("db_mode") or "all")),
            db_pick=str(data.get("db_pick") or ""),
            auto_upload=(None if "auto_upload" not in data else _as_bool(data.get("auto_upload"), False)),
            encrypt_export=_as_bool(data.get("encrypt_export"), False),
            embed_meta=_as_bool(data.get("embed_meta"), False),
            meta_fields=str(data.get("meta_fields") or ""),
            security_suffix=str(data.get("security_suffix") or ""),
            auto_rename=_as_bool(data.get("auto_rename"), False),
            ignore_webp=not _as_bool(data.get("keep_webp"), False),
        )
        # Full manual exports define the default server-side catch-up set.
        # Persist it before the worker starts so even an application crash does
        # not lose the user's chosen channels/chats.
        if req.session and req.target_mode in {"manual", "current"} and req.target:
            refs = [x.strip() for x in str(req.target).split(",") if x.strip()]
            if refs:
                try:
                    self.repo.set_incremental_selection(session_name=req.session, targets=refs)
                except Exception:
                    pass
        export_refs = [x.strip() for x in str(req.target or "").split(",") if x.strip()] if req.target_mode in {"manual", "current"} else []
        export_items = _job_target_items(self.repo, req.session, export_refs, data.get("target_items"))
        with self.export_lock:
            self.export_jobs[job_id] = {
                "id": job_id,
                "status": "queued",
                "session": req.session,
                "target": req.target,
                "target_mode": req.target_mode,
                "format": req.format,
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "finished_at": "",
                "last_message": "queued",
                "stage": "queued",
                "current": 0,
                "total": 0,
                "percent": 0,
                "error": "",
                "ok": None,
                "paused": False,
                "duration_sec": 0,
                "items": export_items,
                "target_count": len(export_items) or (len(export_refs) if export_refs else 1),
                "_active_item_ref": "",
            }
            self.job_pause_events[job_id] = threading.Event()
        try:
            from noxis_notifications import TASK_NOTIFICATIONS
            TASK_NOTIFICATIONS.start(job_id, "Экспорт", "Подготовка экспорта...")
        except Exception:
            pass
        _publish_live_event("task_changed", job_type="export", job_id=job_id, status="queued", percent=0)
        th = threading.Thread(target=self._export_worker, args=(job_id, req), daemon=True, name=f"tgexport-export-{job_id}")
        th.start()
        return {"ok": True, "job": self.export_jobs[job_id]}

    def _export_worker(self, job_id: str, req: ExportRequest) -> None:
        from .export_api import run_export
        t0 = time.time()
        pause_event = self._pause_event(job_id)
        def set_job(**updates: Any) -> None:
            snapshot: dict[str, Any] | None = None
            with self.export_lock:
                if job_id in self.export_jobs:
                    if pause_event.is_set() and updates.get("status") in {None, "queued", "running"}:
                        updates["status"] = "paused"
                        updates["paused"] = True
                    self.export_jobs[job_id].update(updates)
                    snapshot = dict(self.export_jobs[job_id])
            if snapshot is not None:
                _publish_live_event(
                    "task_changed", job_type="export", job_id=job_id,
                    status=str(snapshot.get("status") or ""), percent=int(snapshot.get("percent") or 0),
                    stage=str(snapshot.get("stage") or ""),
                )
        def update_item(payload: dict[str, Any], *, done: bool = False) -> None:
            with self.export_lock:
                job = self.export_jobs.get(job_id)
                if not job:
                    return
                items = job.get("items") if isinstance(job.get("items"), list) else []
                active_ref = str(job.get("_active_item_ref") or "")
                item = _find_job_item(
                    items,
                    ref=str(payload.get("ref") or active_ref),
                    username=str(payload.get("username") or ""),
                    title=str(payload.get("title") or ""),
                )
                if item is None:
                    return
                if payload.get("ref"):
                    item["canonical_ref"] = str(payload.get("ref"))
                for key in ("title", "username", "kind", "output_path"):
                    if payload.get(key) not in (None, ""):
                        item[key] = payload.get(key)
                job["_active_item_ref"] = str(item.get("ref") or item.get("canonical_ref") or "")
                if done:
                    item.update(status="done", stage="done", percent=100, last_message="Готово")
                    if payload.get("output_path"):
                        item["output_path"] = str(payload.get("output_path"))
                else:
                    item.update(status="running", stage="starting", last_message="Подготовка цели")
                job["percent"] = _job_percent(items)
                event_percent = int(job.get("percent") or 0)
                event_status = str(job.get("status") or "running")
            _publish_live_event(
                "task_changed", job_type="export", job_id=job_id, status=event_status,
                percent=event_percent, target_ref=str(payload.get("ref") or ""),
            )

        def log(message: str) -> None:
            text = str(message)
            if text.startswith("__NOXIS_TARGET_START__ "):
                try:
                    update_item(json.loads(text.split(" ", 1)[1]))
                except Exception:
                    pass
                return
            if text.startswith("__NOXIS_TARGET_DONE__ "):
                try:
                    update_item(json.loads(text.split(" ", 1)[1]), done=True)
                except Exception:
                    pass
                return
            low = text.lower()
            stage = None
            if "ручн" in low and "пауз" in low:
                stage = "manual_pause"
            elif ("жду сеть" in low or "ожидаю восстанов" in low or "потеря сети" in low or ("network" in low and "wait" in low)):
                stage = "waiting_network"
            set_job(last_message=text, **({"stage": stage} if stage else {}))
            with self.export_lock:
                job = self.export_jobs.get(job_id)
                if job:
                    items = job.get("items") if isinstance(job.get("items"), list) else []
                    item = _find_job_item(items, ref=str(job.get("_active_item_ref") or ""))
                    if item is not None and str(item.get("status") or "") not in _JOB_TERMINAL:
                        item["last_message"] = text
                        if stage:
                            item["stage"] = stage
            try:
                self.repo.service_log("export", text)
            except Exception:
                pass

        def progress(p: ExportProgress) -> None:
            msg = p.message or p.stage
            current = int(p.current or 0)
            total = int(p.total or 0)
            percent = int(max(0, min(100, round(current * 100 / total)))) if total > 0 else 0
            with self.export_lock:
                job = self.export_jobs.get(job_id)
                items = job.get("items") if job and isinstance(job.get("items"), list) else []
                item = _find_job_item(items, ref=str(job.get("_active_item_ref") or "")) if job else None
                if item is not None:
                    item.update(
                        status=("paused" if pause_event.is_set() else "running"),
                        stage=str(p.stage or "running"), current=current, total=total,
                        percent=percent, last_message=str(msg or ""),
                    )
                    job["percent"] = _job_percent(items)
                    overall_percent = int(job["percent"])
                else:
                    overall_percent = percent
            set_job(stage=p.stage, current=current, total=total, percent=overall_percent, last_message=msg)
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                TASK_NOTIFICATIONS.update(job_id, title="Экспорт", stage=msg or p.stage, done=current, total=total)
            except Exception:
                pass
            try:
                if current and total:
                    self.repo.service_log("export", f"{p.stage}: {current}/{total} ({percent}%) {msg}")
            except Exception:
                pass
        acquired = False
        try:
            announced_wait = False
            while pause_event.is_set():
                if not announced_wait:
                    set_job(status="paused", paused=True, stage="manual_pause", last_message="Ручная пауза до запуска экспортёра")
                    announced_wait = True
                time.sleep(0.25)
            self.export_run_lock.acquire()
            acquired = True
            while pause_event.is_set():
                set_job(status="paused", paused=True, stage="manual_pause", last_message="Ручная пауза перед Telegram-операцией")
                time.sleep(0.25)
            set_job(status="running", paused=False, stage="starting", last_message="Запуск экспортёра")
            result = run_export(
                req,
                bundle_root=Path(__file__).resolve().parent.parent,
                log_callback=log,
                progress_callback=progress,
                pause_callback=pause_event.is_set,
            )
            final_status = "done" if result.ok else "error"
            final_updates = {"status": final_status, "ok": result.ok, "error": result.error, "paused": False, "duration_sec": round(time.time() - t0, 2), "finished_at": time.strftime("%Y-%m-%d %H:%M:%S")}
            if result.ok:
                output_paths = [str(x) for x in (result.details.get("output_paths") or []) if str(x).strip()]
                final_updates.update({
                    "percent": 100,
                    "stage": "done",
                    "last_message": "Экспорт завершён",
                    "output_path": result.output_path,
                    "output_paths": output_paths or ([result.output_path] if result.output_path else []),
                    "warnings": list(result.details.get("warnings") or []),
                })
            with self.export_lock:
                job = self.export_jobs.get(job_id)
                if job and isinstance(job.get("items"), list):
                    items = job["items"]
                    if result.ok:
                        for item in items:
                            if str(item.get("status") or "") not in _JOB_TERMINAL:
                                item.update(status="skipped", stage="not_processed", last_message="Backend не обработал эту выбранную цель")
                        final_updates["percent"] = 100
                    else:
                        active = _find_job_item(items, ref=str(job.get("_active_item_ref") or ""))
                        if active is not None and str(active.get("status") or "") not in _JOB_TERMINAL:
                            active.update(status="error", stage="error", error=result.error, last_message=result.error or "Ошибка экспорта")
                    final_updates["items"] = items
            set_job(**final_updates)
            if result.ok:
                try:
                    self.repo.metric_add("full_exports_completed", 1, session_name=str(req.session_name or ""), source="export")
                except Exception:
                    pass
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                if result.ok:
                    TASK_NOTIFICATIONS.finish(job_id, status="completed", stage="Экспорт завершён")
                else:
                    TASK_NOTIFICATIONS.finish(job_id, status="failed", stage="Не удалось завершить экспорт")
            except Exception:
                pass
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
            try:
                from noxis_runtime_diagnostics import log_exception as _runtime_log_exception
                _runtime_log_exception(f"export job {job_id}", exc)
            except Exception:
                pass
            with self.export_lock:
                job = self.export_jobs.get(job_id)
                if job and isinstance(job.get("items"), list):
                    active = _find_job_item(job["items"], ref=str(job.get("_active_item_ref") or ""))
                    if active is not None and str(active.get("status") or "") not in _JOB_TERMINAL:
                        active.update(status="error", stage="error", error=error_text, last_message=error_text)
                    job["percent"] = _job_percent(job["items"])
            set_job(status="error", ok=False, paused=False, stage="error", error=error_text, duration_sec=round(time.time() - t0, 2), finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                TASK_NOTIFICATIONS.finish(job_id, status="failed", stage="Не удалось завершить экспорт")
            except Exception:
                pass
            self.repo.service_log("export", traceback.format_exc(), level="error")
        finally:
            if acquired:
                self.export_run_lock.release()

    def list_export_jobs(self) -> list[dict[str, Any]]:
        with self.export_lock:
            return sorted((dict(v) for v in self.export_jobs.values()), key=lambda x: x.get("started_at", ""), reverse=True)[:100]

    def _pause_event(self, job_id: str) -> threading.Event:
        with self.export_lock:
            event = self.job_pause_events.get(job_id)
            if event is None:
                event = threading.Event()
                self.job_pause_events[job_id] = event
            return event

    def control_job(self, job_id: str, action: str) -> dict[str, Any]:
        job_id = str(job_id or "").strip()
        action = str(action or "").strip().lower()
        if action not in {"pause", "resume"}:
            raise ValueError("action must be pause or resume")
        with self.export_lock:
            bucket = self.export_jobs if job_id in self.export_jobs else self.incremental_jobs if job_id in self.incremental_jobs else None
            if bucket is None:
                raise KeyError(f"Задача не найдена: {job_id}")
            job = bucket[job_id]
            status = str(job.get("status") or "")
            if status in {"done", "error", "cancelled", "failed", "partial"}:
                raise ValueError("Завершённую задачу нельзя поставить на паузу или продолжить.")
            event = self.job_pause_events.get(job_id)
            if event is None:
                event = threading.Event()
                self.job_pause_events[job_id] = event
            if action == "pause":
                event.set()
                job["paused"] = True
                job["status"] = "paused"
                job["stage"] = "manual_pause"
                job["last_message"] = "Ручная пауза: новые Telegram-операции остановлены после безопасной точки"
                message = f"job {job_id}: manual pause requested"
            else:
                event.clear()
                job["paused"] = False
                job["status"] = "running"
                job["stage"] = "resuming"
                job["last_message"] = "Продолжение после ручной паузы"
                message = f"job {job_id}: resume requested"
            result = dict(job)
        try:
            self.repo.service_log("tasks", message)
        except Exception:
            pass
        _publish_live_event("task_changed", job_type=("export" if job_id in self.export_jobs else "incremental"), job_id=job_id, status=str(result.get("status") or ""), percent=int(result.get("percent") or 0), stage=str(result.get("stage") or ""))
        return {"ok": True, "job": result}

    def start_incremental_job(self, data: dict[str, Any]) -> dict[str, Any]:
        session_name = str(data.get("session") or data.get("session_name") or "").strip()
        raw_targets = data.get("targets") if isinstance(data.get("targets"), list) else data.get("target_refs")
        target_items = raw_targets if isinstance(raw_targets, list) else []
        if target_items:
            refs = self.repo.set_incremental_selection(session_name=session_name, targets=target_items)
        else:
            refs = self.repo.incremental_selection(session_name=session_name)
        if not session_name:
            raise ValueError("Для докачки выберите Telegram-сессию.")
        if not refs:
            raise ValueError("Для докачки выберите хотя бы одну цель.")
        job_id = "inc-" + secrets.token_hex(6)
        incremental_items = _job_target_items(self.repo, session_name, list(refs), target_items)
        with self.export_lock:
            self.incremental_jobs[job_id] = {
                "id": job_id, "status": "queued", "session": session_name,
                "targets": list(refs), "target_count": len(refs), "indexed_messages": 0,
                "downloaded_media": 0, "skipped_media": 0, "failed_media": 0,
                "stage": "queued", "last_message": "queued", "error": "",
                "output_paths": [], "warnings": [], "paused": False,
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"), "finished_at": "",
                "items": incremental_items, "percent": 0, "_active_item_ref": "",
            }
            self.job_pause_events[job_id] = threading.Event()
        try:
            from noxis_notifications import TASK_NOTIFICATIONS
            TASK_NOTIFICATIONS.start(job_id, "Докачка Telegram", "Подготовка...")
        except Exception:
            pass
        _publish_live_event("task_changed", job_type="incremental", job_id=job_id, status="queued", percent=0)
        download_media = _as_bool(data.get("download_media"), True)
        cfg_defaults = load_config()
        encrypt_export = _as_bool(
            data.get("encrypt_export"), bool(getattr(cfg_defaults, "incremental_encrypt_enabled", False))
        )
        embed_meta = _as_bool(
            data.get("embed_meta"), bool(getattr(cfg_defaults, "incremental_meta_enabled", False))
        )
        with self.export_lock:
            self.incremental_jobs[job_id]["download_media"] = download_media
            self.incremental_jobs[job_id]["encrypt_export"] = encrypt_export
            self.incremental_jobs[job_id]["embed_meta"] = embed_meta
        th = threading.Thread(
            target=self._incremental_worker,
            args=(job_id, session_name, list(refs), download_media, encrypt_export, embed_meta),
            daemon=True, name=f"tgexport-incremental-{job_id}",
        )
        th.start()
        return {"ok": True, "job": dict(self.incremental_jobs[job_id])}

    def _incremental_worker(
        self, job_id: str, session_name: str, refs: list[str], download_media: bool,
        encrypt_export: bool = False, embed_meta: bool = False,
    ) -> None:
        from .incremental_export import IncrementalOptions, run_incremental_sync

        pause_event = self._pause_event(job_id)
        def update(**values: Any) -> None:
            snapshot: dict[str, Any] | None = None
            with self.export_lock:
                if job_id in self.incremental_jobs:
                    if pause_event.is_set() and values.get("status") in {None, "queued", "running"}:
                        values["status"] = "paused"
                        values["paused"] = True
                    self.incremental_jobs[job_id].update(values)
                    snapshot = dict(self.incremental_jobs[job_id])
            if snapshot is not None:
                _publish_live_event(
                    "task_changed", job_type="incremental", job_id=job_id,
                    status=str(snapshot.get("status") or ""), percent=int(snapshot.get("percent") or 0),
                    stage=str(snapshot.get("stage") or ""),
                )

        def log(message: str) -> None:
            text = str(message)
            low = text.lower()
            if "пауза" in low and ("ручн" in low or "пользовател" in low):
                stage = "manual_pause"
            elif "жду сеть" in low or "ожидаю восстанов" in low or "потеря сети" in low or "network" in low and "wait" in low:
                stage = "waiting_network"
            else:
                stage = "running"
            update(stage=stage, last_message=text)
            try:
                self.repo.service_log("incremental", text)
            except Exception:
                pass
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                TASK_NOTIFICATIONS.update(job_id, title="Докачка Telegram", stage=text)
            except Exception:
                pass

        def progress(done: int, total: int, message: str) -> None:
            update(indexed_messages=int(done or 0), stage="indexing", last_message=str(message or ""))
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                TASK_NOTIFICATIONS.update(job_id, title="Докачка Telegram", stage=str(message or "Индексация..."), done=int(done or 0), total=int(total or 0))
            except Exception:
                pass

        def target_event(payload: dict[str, Any]) -> None:
            event = str(payload.get("event") or "")
            requested_ref = str(payload.get("requested_ref") or "")
            target_ref = str(payload.get("target_ref") or "")
            with self.export_lock:
                job = self.incremental_jobs.get(job_id)
                if not job:
                    return
                items = job.get("items") if isinstance(job.get("items"), list) else []
                item = _find_job_item(
                    items,
                    ref=(target_ref or requested_ref or str(job.get("_active_item_ref") or "")),
                    username=str(payload.get("username") or ""),
                    title=str(payload.get("title") or ""),
                    index=int(payload.get("index") or 0),
                )
                if item is None:
                    return
                if event == "target_start":
                    job["_active_item_ref"] = str(item.get("ref") or "")
                    item.update(status="running", stage="resolving", percent=max(2, int(item.get("percent") or 0)), last_message="Разрешение Telegram-цели")
                elif event == "target_resolved":
                    if target_ref:
                        item["canonical_ref"] = target_ref
                    for key in ("title", "username", "kind", "member_count", "output_path"):
                        if payload.get(key) not in (None, ""):
                            item[key] = payload.get(key)
                    job["_active_item_ref"] = str(item.get("ref") or "")
                    item.update(status="running", stage="indexing", percent=max(5, int(item.get("percent") or 0)), last_message=f"Читаю новые сообщения после #{int(payload.get('cursor') or 0)}")
                elif event == "target_message":
                    item["indexed_messages"] = int(payload.get("indexed_messages") or item.get("indexed_messages") or 0)
                    item["media_total"] = int(payload.get("media_total") or item.get("media_total") or 0)
                    item.update(status="running", stage="indexing", percent=max(15, min(55, int(item.get("percent") or 0))), last_message=f"message_id={int(payload.get('message_id') or 0)}")
                elif event == "target_indexed":
                    item["indexed_messages"] = int(payload.get("indexed_messages") or 0)
                    item["media_total"] = int(payload.get("media_total") or 0)
                    if bool(payload.get("download_media")) and int(item.get("media_total") or 0) > 0:
                        item.update(status="running", stage="media", percent=60, last_message=f"Сообщений: {item['indexed_messages']} · медиа в очереди: {item['media_total']}")
                    else:
                        item.update(status="running", stage="finalizing", percent=90, last_message=f"Сообщений: {item['indexed_messages']} · финализация")
                elif event == "download_event":
                    download_event = str(payload.get("download_event") or "")
                    if download_event == "media_progress":
                        current = int(payload.get("current") or 0); total_bytes = int(payload.get("total") or 0)
                        file_pct = int(max(0, min(100, round(current * 100 / total_bytes)))) if total_bytes > 0 else 0
                        item["active_media_percent"] = file_pct
                        item["stage"] = "media"
                        item["last_message"] = f"Медиа message_id={int(payload.get('message_id') or 0)} · {file_pct}%"
                    elif download_event == "media_start":
                        item["active_media_percent"] = 0
                        item["stage"] = "media"
                        item["last_message"] = f"Медиа message_id={int(payload.get('message_id') or 0)}"
                    elif download_event == "media_result":
                        status = str(payload.get("status") or "")
                        key = {"downloaded": "downloaded_media", "skipped": "skipped_media", "failed": "failed_media"}.get(status)
                        if key:
                            item[key] = int(item.get(key) or 0) + 1
                        item["active_media_percent"] = 0
                    media_total = max(0, int(item.get("media_total") or 0))
                    media_done = sum(int(item.get(k) or 0) for k in ("downloaded_media", "skipped_media", "failed_media"))
                    active_fraction = (int(item.get("active_media_percent") or 0) / 100.0) if media_done < media_total else 0.0
                    if media_total > 0:
                        item["percent"] = int(max(60, min(99, round(60 + 40 * min(1.0, (media_done + active_fraction) / media_total)))))
                elif event == "target_network_done":
                    if payload.get("output_path"):
                        item["output_path"] = str(payload.get("output_path"))
                    item.update(
                        status="running", stage="postprocess_wait", percent=max(96, int(item.get("percent") or 0)),
                        active_media_percent=0,
                        last_message="Telegram готов · локальная постобработка после остальных целей",
                    )
                elif event == "target_finalizing":
                    item.update(
                        status="running", stage="finalizing", percent=max(98, int(item.get("percent") or 0)),
                        active_media_percent=0, last_message="Локальная финализация",
                    )
                elif event == "target_done":
                    if payload.get("output_path"):
                        item["output_path"] = str(payload.get("output_path"))
                    item.update(status="done", stage="done", percent=100, active_media_percent=0, last_message="Докачка цели завершена")
                elif event == "target_error":
                    error = str(payload.get("error") or "Цель недоступна")
                    item.update(status="error", stage="error", error=error, last_message=error)
                job["percent"] = _job_percent(items)
                event_percent = int(job.get("percent") or 0)
                event_status = str(job.get("status") or "running")
            _publish_live_event(
                "task_changed", job_type="incremental", job_id=job_id,
                status=event_status, percent=event_percent, target_ref=(target_ref or requested_ref),
                event=event,
            )

        acquired = False
        try:
            # Serialize with the legacy exporter. Both use the same Telethon
            # session files and a user should never receive a false lock error
            # merely because two export buttons were pressed close together.
            while pause_event.is_set():
                update(status="paused", paused=True, stage="manual_pause", last_message="Ручная пауза до запуска докачки")
                time.sleep(0.25)
            self.export_run_lock.acquire()
            acquired = True
            while pause_event.is_set():
                update(status="paused", paused=True, stage="manual_pause", last_message="Ручная пауза перед Telegram-операцией")
                time.sleep(0.25)
            update(status="running", paused=False, stage="starting", last_message="Запуск серверной докачки")
            result = run_incremental_sync(
                IncrementalOptions(
                    session_name=session_name, target_refs=refs, download_media=download_media,
                    encrypt_export=bool(encrypt_export), embed_meta=bool(embed_meta),
                ),
                log=log, progress=progress, pause_callback=pause_event.is_set, target_event=target_event,
            )
            with self.export_lock:
                job = self.incremental_jobs.get(job_id)
                if job and isinstance(job.get("items"), list):
                    for item in job["items"]:
                        if str(item.get("status") or "") not in _JOB_TERMINAL:
                            item.update(status="skipped" if result.ok else "error", stage="not_processed" if result.ok else "error", last_message="Цель не была обработана" if result.ok else (result.error or "Ошибка докачки"))
                    overall_percent = 100 if result.ok else _job_percent(job["items"])
                else:
                    overall_percent = 100 if result.ok else 0
            values = {
                "status": "done" if result.ok else "error",
                "paused": False,
                "stage": result.status,
                "percent": overall_percent,
                "indexed_messages": result.indexed_messages,
                "downloaded_media": result.downloaded_media,
                "skipped_media": result.skipped_media,
                "failed_media": result.failed_media,
                "output_paths": list(result.output_paths or []),
                "warnings": list(result.warnings or []),
                "error": result.error,
                "last_message": ("Докачка завершена" if result.ok else (result.error or "Ошибка докачки")),
                "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            update(**values)
            try:
                from noxis_notifications import TASK_NOTIFICATIONS
                TASK_NOTIFICATIONS.finish(job_id, status="completed" if result.ok else "failed", stage=values["last_message"])
            except Exception:
                pass
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
            try:
                from noxis_runtime_diagnostics import log_exception as _runtime_log_exception
                _runtime_log_exception(f"incremental job {job_id}", exc)
            except Exception:
                pass
            with self.export_lock:
                job = self.incremental_jobs.get(job_id)
                if job and isinstance(job.get("items"), list):
                    active = _find_job_item(job["items"], ref=str(job.get("_active_item_ref") or ""))
                    if active is not None and str(active.get("status") or "") not in _JOB_TERMINAL:
                        active.update(status="error", stage="error", error=error_text, last_message=error_text)
                    job["percent"] = _job_percent(job["items"])
            update(status="error", paused=False, stage="error", error=error_text, last_message=str(exc), finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
            try:
                self.repo.service_log("incremental", traceback.format_exc(), level="error")
            except Exception:
                pass
        finally:
            if acquired:
                self.export_run_lock.release()

    def list_incremental_jobs(self) -> list[dict[str, Any]]:
        with self.export_lock:
            jobs = sorted((dict(v) for v in self.incremental_jobs.values()), key=lambda x: x.get("started_at", ""), reverse=True)[:100]
        return jobs

    def _service_worker(self, name: str, stop_event: threading.Event) -> None:
        self.repo.service_set(name, enabled=True, status="running", pid=os.getpid())
        try:
            from .traffic import load_traffic_settings
            while not stop_event.is_set():
                self.repo.service_set(name, enabled=True, status="running", pid=os.getpid())
                traffic = load_traffic_settings()
                if name == "monitor":
                    from .monitor_service import MonitorOptions, run_monitor
                    run_monitor(MonitorOptions(once=True, limit_per_target=traffic.monitor_limit_per_target, loop_delay_sec=0), log=lambda m: self.repo.service_log("monitor", str(m)))
                    stop_event.wait(max(2, traffic.monitor_delay_sec))
                elif name == "downloader":
                    from .download_queue import DownloadOptions, run_downloader
                    run_downloader(DownloadOptions(once=True, batch_size=traffic.download_batch_size, parallel=traffic.download_parallel, loop_delay_sec=0, worker_id="webgui-downloader"), log=lambda m: self.repo.service_log("downloader", str(m)))
                    stop_event.wait(2)
                elif name == "scanner":
                    report = self.repo.reconcile_local_files([str(get_paths().downloads_dir), str(get_paths().exports_dir)])
                    self.repo.service_log("scanner", "local reconcile: " + json.dumps(report, ensure_ascii=False))
                    stop_event.wait(30)
                elif name == "watchdog":
                    from .monitor_service import MonitorOptions, run_monitor
                    from .download_queue import DownloadOptions, run_downloader
                    run_monitor(MonitorOptions(once=True, limit_per_target=traffic.monitor_limit_per_target, loop_delay_sec=0, download_media=True), log=lambda m: self.repo.service_log("watchdog", str(m)))
                    run_downloader(DownloadOptions(once=True, batch_size=traffic.download_batch_size, parallel=traffic.download_parallel, loop_delay_sec=0, worker_id="webgui-watchdog"), log=lambda m: self.repo.service_log("watchdog", str(m)))
                    stop_event.wait(max(5, _safe_int((load_config().raw or {}).get("watchdog_interval_sec"), traffic.monitor_delay_sec, 5, 3600)))
                elif name == "bot":
                    from .bot_control import run_bot_control
                    run_bot_control(self, stop_event, log=lambda m: self.repo.service_log("bot", str(m)))
                    break
                else:
                    break
            self.repo.service_set(name, enabled=False, status="stopped", pid=os.getpid())
        except Exception as exc:
            try:
                from noxis_runtime_diagnostics import log_exception as _runtime_log_exception
                _runtime_log_exception(f"service {name}", exc)
            except Exception:
                pass
            self.repo.service_set(name, enabled=True, status="error", pid=os.getpid(), error=f"{type(exc).__name__}: {exc}")
            try:
                self.repo.service_log(name, f"service crashed: {type(exc).__name__}: {exc}", level="error")
            except Exception:
                pass
            if name in {"monitor", "downloader", "scanner", "watchdog"}:
                try:
                    from noxis_notifications import TASK_NOTIFICATIONS
                    TASK_NOTIFICATIONS.finish(f"service:{name}", status="failed", stage="Служба завершилась с ошибкой")
                except Exception:
                    pass

    def _watchdog_tick_legacy(self) -> None:
        cfg = load_config().raw or {}
        raw_paths = cfg.get("watchdog_paths") or []
        if isinstance(raw_paths, str):
            raw_paths = [p.strip() for p in raw_paths.split(";") if p.strip()]
        if not raw_paths:
            raw_paths = [str(get_paths().downloads_dir), str(get_paths().exports_dir)]
        seen_new = 0
        for raw in raw_paths:
            root = Path(str(raw)).expanduser()
            if not root.is_absolute():
                root = get_paths().data_root / root
            if not root.exists():
                continue
            for item in root.rglob("*"):
                if not item.is_file():
                    continue
                key = str(item.resolve())
                try:
                    mtime = item.stat().st_mtime
                except OSError:
                    continue
                old = self.watchdog_seen.get(key)
                if old is None:
                    self.watchdog_seen[key] = mtime
                    seen_new += 1
                elif mtime > old:
                    self.watchdog_seen[key] = mtime
                    self.repo.service_log("watchdog", f"changed: {key}")
        self.repo.service_log("watchdog", f"watchdog tick; tracked={len(self.watchdog_seen)} new={seen_new}")


_STATE: DashboardState | None = None


def _require_state() -> DashboardState:
    if _STATE is None:
        raise RuntimeError("Dashboard state is not initialized")
    return _STATE


def _state_pin(*, refresh_from_config: bool = True) -> str:
    """Return the active PIN and recover it from config.yaml when necessary.

    Android can recreate the foreground service independently of the WebView
    activity. If the in-memory DashboardState is new while config.yaml already
    contains a completed setup, hydrate the state instead of sending the user
    back into onboarding.
    """
    state = _require_state()
    pin = str(getattr(state, "pin", "") or "").strip()
    if pin or not refresh_from_config:
        return pin
    try:
        cfg = load_config().raw or {}
        persisted = str(cfg.get("lan_pin") or cfg.get("pin") or "").strip()
        if persisted:
            state.pin = persisted
            return persisted
    except Exception:
        pass
    return ""


def _setup_required() -> bool:
    """True when no persistent local web password has been created yet."""
    return not bool(_state_pin(refresh_from_config=True))


def _secure_text_equal(left: Any, right: Any) -> bool:
    """Constant-time comparison that also supports Unicode passwords/PINs."""
    try:
        return secrets.compare_digest(str(left).encode("utf-8"), str(right).encode("utf-8"))
    except Exception:
        return False


def _auth_pin_fingerprint(pin: str) -> str:
    return hashlib.sha256(str(pin or "").encode("utf-8")).hexdigest()


def _prune_auth_sessions(now: float | None = None) -> None:
    current = float(time.time() if now is None else now)
    with _WEB_AUTH_LOCK:
        expired = [token for token, (deadline, _fp) in _WEB_AUTH_SESSIONS.items() if float(deadline) <= current]
        for token in expired:
            _WEB_AUTH_SESSIONS.pop(token, None)


def _issue_auth_session(pin: str) -> str:
    active_pin = _state_pin(refresh_from_config=True)
    if not active_pin or not _secure_text_equal(pin, active_pin):
        raise PermissionError("invalid local PIN")
    _prune_auth_sessions()
    token = secrets.token_urlsafe(32)
    with _WEB_AUTH_LOCK:
        _WEB_AUTH_SESSIONS[token] = (time.time() + _WEB_AUTH_TTL_SEC, _auth_pin_fingerprint(active_pin))
    return token


def _auth_cookie_header(token: str) -> str:
    safe = urllib.parse.quote(str(token or ""), safe="")
    return f"{_WEB_AUTH_COOKIE}={safe}; Path=/; Max-Age={_WEB_AUTH_TTL_SEC}; HttpOnly; SameSite=Strict"


def _clear_auth_cookie_header() -> str:
    return f"{_WEB_AUTH_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"


def _is_authorized(handler: BaseHTTPRequestHandler) -> bool:
    if _setup_required():
        return False
    active_pin = _state_pin(refresh_from_config=True)
    if not active_pin:
        return False
    cookie = _parse_cookies(handler.headers.get("Cookie", ""))
    token = str(cookie.get(_WEB_AUTH_COOKIE, "") or "")
    if not token:
        return False
    now = time.time()
    _prune_auth_sessions(now)
    with _WEB_AUTH_LOCK:
        record = _WEB_AUTH_SESSIONS.get(token)
        if not record:
            return False
        deadline, fingerprint = record
        if float(deadline) <= now or not secrets.compare_digest(str(fingerprint), _auth_pin_fingerprint(active_pin)):
            _WEB_AUTH_SESSIONS.pop(token, None)
            return False
        # Sliding expiry keeps an active local UI alive without ever persisting
        # the PIN or a reusable credential to disk.
        _WEB_AUTH_SESSIONS[token] = (now + _WEB_AUTH_TTL_SEC, fingerprint)
        return True


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes, content_type: str, headers: dict[str, str] | None = None) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    for k, v in (headers or {}).items():
        handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(body)


def _send_json(handler: BaseHTTPRequestHandler, obj: Any, status: int = 200, headers: dict[str, str] | None = None) -> None:
    body = json.dumps(obj, ensure_ascii=False, indent=2, default=_json_default).encode("utf-8")
    _send(handler, status, body, "application/json; charset=utf-8", headers)


def _read_json(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0:
        return {}
    raw = handler.rfile.read(length)
    if not raw:
        return {}
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def _read_form(handler: BaseHTTPRequestHandler) -> dict[str, str]:
    length = int(handler.headers.get("Content-Length") or 0)
    body = handler.rfile.read(length).decode("utf-8") if length else ""
    return {k: (v[0] if v else "") for k, v in urllib.parse.parse_qs(body).items()}


def _login_page(message: str = "") -> str:
    msg = f"<div class='error'>{html.escape(message)}</div>" if message else ""
    setup_hint = "<p><a href='/setup'>Первичная настройка доступа</a></p>" if _setup_required() else ""
    return f"""<!doctype html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>TgExport вход</title>{_style()}</head><body><main class='login'><div class='login-card'><img src='/icon.png' class='login-icon' alt='TgExport'><h1>TgExport</h1><p>Введите пароль/PIN локального сервера.</p>{msg}<form method='POST' action='/login'><input name='pin' type='password' autocomplete='current-password' placeholder='Пароль/PIN' autofocus><button>Войти</button></form>{setup_hint}</div></main></body></html>"""


def _setup_page(message: str = "") -> str:
    msg = f"<div class='error'>{html.escape(message)}</div>" if message else ""
    return f"""<!doctype html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>TgExport первый запуск</title>{_style()}</head><body><main class='login'><div class='login-card'><img src='/icon.png' class='login-icon' alt='TgExport'><h1>Первичная настройка</h1><p>Создайте пароль/PIN для входа в локальный сервер. Он будет сохранён в config.yaml и будет использоваться при следующих запусках.</p>{msg}<form method='POST' action='/setup'><input name='pin' type='password' autocomplete='new-password' placeholder='Новый пароль/PIN' autofocus><input name='pin2' type='password' autocomplete='new-password' placeholder='Повторите пароль/PIN' style='margin-top:10px'><button style='margin-top:12px'>Сохранить и войти</button></form></div></main></body></html>"""


def _style() -> str:
    return r'''
<style>
:root{--bg:#07070b;--panel:#12121a;--line:#2b1720;--text:#f4eef2;--muted:#a99ca4;--red:#e3223d;--ok:#2de38a;--bad:#ff4b68;--shadow:0 18px 60px rgba(0,0,0,.45);--side:276px}
*{box-sizing:border-box}html,body{min-width:0;max-width:100%;overflow-x:hidden}body{margin:0;background:radial-gradient(circle at 20% 0,#2a0710 0,#09090d 34%,#050507 100%);color:var(--text);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif}button,input,select,textarea{font:inherit;min-width:0}button,.button{border:1px solid rgba(227,34,61,.55);background:linear-gradient(180deg,#e3223d,#951224);color:white;border-radius:12px;padding:10px 14px;cursor:pointer;box-shadow:0 8px 20px rgba(227,34,61,.12);white-space:nowrap}button.secondary{background:#191923;border-color:#33202a;color:#f4eef2;box-shadow:none}button.ghost{background:transparent;border-color:#3b2530;color:#d8cbd2;box-shadow:none}button.danger{background:linear-gradient(180deg,#ff4b68,#821327);border-color:#ff4b68}input,select,textarea{width:100%;background:#0d0d13;border:1px solid #32202a;color:var(--text);border-radius:12px;padding:10px 12px;outline:none}textarea{min-height:220px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}input:focus,textarea:focus,select:focus{border-color:var(--red)}a{color:#ff667a}code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#ffd1d8}.app{display:grid;grid-template-columns:var(--side) minmax(0,1fr);min-height:100vh;min-width:0}.sidebar{background:rgba(10,10,16,.82);backdrop-filter:blur(14px);border-right:1px solid #2a1821;padding:18px;position:sticky;top:0;height:100vh;overflow:auto;min-width:0}.brand{display:flex;align-items:center;gap:12px;margin-bottom:18px;min-width:0}.brand-icon{width:52px;height:52px;border-radius:15px;object-fit:cover;border:1px solid #3c1c28;box-shadow:0 0 28px rgba(227,34,61,.25)}.brand h1{font-size:18px;margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.brand small{color:var(--muted)}.nav button{display:flex;width:100%;align-items:center;gap:10px;background:transparent;border:1px solid transparent;box-shadow:none;text-align:left;margin:4px 0;color:#cfc5cb;overflow:hidden}.nav button.active,.nav button:hover{background:#1a1018;border-color:#3b1e2a;color:white}.content{padding:22px;width:100%;min-width:0}.topbar{display:flex;justify-content:space-between;gap:12px;align-items:center;margin-bottom:18px;min-width:0}.topbar h2{margin:0;font-size:24px}.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid #33202a;background:#14141d;color:#d8cbd2;border-radius:999px;padding:6px 10px}.dot{width:8px;height:8px;border-radius:99px;background:var(--muted)}.dot.ok{background:var(--ok)}.grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;min-width:0}.card{grid-column:span 4;background:linear-gradient(180deg,rgba(25,25,35,.96),rgba(14,14,20,.96));border:1px solid #2d1a24;border-radius:18px;padding:16px;box-shadow:var(--shadow);min-width:0}.card.wide{grid-column:span 8}.card.half{grid-column:span 6}.card.full{grid-column:1/-1}.card h3{margin:0 0 10px}.muted{color:var(--muted)}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;min-width:0}.formgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}.module{display:none;min-width:0}.module.active{display:block}.table-wrap{width:100%;overflow:auto;border:1px solid #261721;border-radius:14px}.table{width:100%;min-width:760px;border-collapse:collapse}.table.compact{min-width:520px}.table th,.table td{padding:9px 8px;border-bottom:1px solid #281821;text-align:left;vertical-align:top}.table th{color:#bcaeb6;font-weight:600}.table td[contenteditable=true]{outline:1px dashed transparent;border-radius:7px}.table td[contenteditable=true]:focus{outline-color:#e3223d;background:#180b12}.login{min-height:100vh;display:grid;place-items:center;padding:20px}.login-card{width:min(420px,100%);background:#12121a;border:1px solid #33202a;border-radius:22px;padding:24px;box-shadow:var(--shadow);text-align:center}.login-icon{width:128px;height:128px;border-radius:28px;object-fit:cover;box-shadow:0 0 40px rgba(227,34,61,.28);border:1px solid #4a1a27;margin-bottom:14px}.error{background:#35111a;border:1px solid #7c1d30;border-radius:12px;padding:10px;margin:10px 0}.mobile-menu{display:none}.help{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;background:#09090d;border:1px solid #30202a;border-radius:14px;padding:12px;overflow:auto;white-space:pre-wrap}.oktext{color:var(--ok)}.badtext{color:var(--bad)}.traffic-canvas{width:100%;height:230px;background:linear-gradient(180deg,#0b0b11,#07070a);border:1px solid #311924;border-radius:14px;display:block}.settings-line{display:grid;grid-template-columns:minmax(160px,220px) minmax(0,1fr);gap:12px;align-items:center;margin:8px 0}.hero{display:grid;grid-template-columns:160px minmax(0,1fr);gap:18px;align-items:center}.hero img{width:160px;height:160px;border-radius:32px;object-fit:cover;border:1px solid #4a1a27;box-shadow:0 0 50px rgba(227,34,61,.25)}.home-version{font-size:34px;font-weight:900;margin:0}.toast{position:fixed;right:16px;bottom:16px;background:#170d13;border:1px solid #4d1d2b;border-radius:14px;padding:10px 14px;box-shadow:var(--shadow);z-index:40;display:none}.compression-table td,.compression-table th{white-space:nowrap}.progress-wrap{min-width:170px}.progress-track{height:14px;border:1px solid #3b1e2a;background:#09090d;border-radius:999px;overflow:hidden;position:relative}.progress-fill{height:100%;background:linear-gradient(90deg,#e3223d,#ff667a);width:0%;transition:width .25s ease}.progress-track.indeterminate .progress-fill{position:absolute;width:42%;min-width:70px;animation:ztind 1.15s linear infinite}@keyframes ztind{0%{left:-45%}100%{left:103%}}.progress-label{font-size:12px;color:var(--muted);margin-top:4px;white-space:nowrap}.chat-layout{display:grid;grid-template-columns:minmax(230px,330px) minmax(0,1fr);gap:14px}.chat-list{max-height:560px;overflow:auto}.chat-item{padding:10px;border:1px solid #2b1720;border-radius:12px;margin-bottom:8px;cursor:pointer;background:#0e0e14}.chat-item:hover,.chat-item.active{border-color:#e3223d;background:#1a1018}.msgbox{max-height:520px;overflow:auto;border:1px solid #2b1720;border-radius:14px;padding:12px;background:#09090d}.msg{padding:10px;border-radius:12px;margin:8px 0;background:#12121a}.msg.out{border-left:3px solid var(--red)}.msg.in{border-left:3px solid #34344a}.badge{display:inline-block;padding:2px 7px;border-radius:99px;border:1px solid #40202c;color:#ffcbd3;font-size:12px}.file-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}.target-box{border:1px solid #261721;border-radius:14px;padding:10px;background:#09090d}.target-box select{min-height:160px}.field-note{color:var(--muted);font-size:12px;margin-top:4px}.kv{display:grid;grid-template-columns:220px minmax(0,1fr);gap:8px;align-items:start}.kv div{padding:6px 0;border-bottom:1px solid #20131b}
@media(max-width:1100px){.card,.card.wide,.card.half{grid-column:1/-1}.topbar{align-items:flex-start;flex-direction:column}.table{min-width:680px}.chat-layout{grid-template-columns:1fr}}
.messenger-shell{display:grid;grid-template-columns:minmax(250px,340px) minmax(0,1fr);gap:12px;min-height:calc(100vh - 190px)}.messenger-sidebar,.messenger-main{background:#0e0e15;border:1px solid #281922;border-radius:16px;min-width:0;overflow:hidden;display:flex;flex-direction:column}.messenger-toolbar{display:grid;grid-template-columns:1fr auto;gap:8px;padding:10px;border-bottom:1px solid #241720;background:#11111a}.messenger-toolbar button{padding:8px 10px;border-radius:10px}.messenger-target{padding:10px;border-bottom:1px solid #241720}.target-box.compact select{min-height:116px;height:116px}.target-box.compact .row button{padding:7px 9px;border-radius:10px}.messenger-shell .chat-list{overflow:auto;min-height:120px;max-height:calc(100vh - 340px);padding:8px}.messenger-shell .msgbox{flex:1;min-height:360px;max-height:calc(100vh - 330px);overflow:auto;padding:14px}.messenger-shell .msg{max-width:76%;word-break:break-word}.messenger-shell .msg.out{margin-left:auto;background:#2a0f18;border-color:#5a2030}.messenger-shell .msg.in{margin-right:auto}.msg-meta{font-size:12px;color:var(--muted);margin-bottom:3px}.composer{display:grid;grid-template-columns:minmax(0,1fr) 170px 126px;gap:8px;padding:10px;border-top:1px solid #241720;background:#11111a}.composer textarea{min-height:46px;height:46px;max-height:150px;font-family:inherit;resize:vertical}.composer button{height:46px;padding:0 12px}.mini-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}.log-toolbar{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin-bottom:10px}.proxy-state{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}.status-chip{border:1px solid #34202a;background:#11111a;border-radius:12px;padding:10px}
@media(max-width:900px){.messenger-shell{grid-template-columns:1fr}.messenger-shell .chat-list{max-height:240px}.messenger-shell .msgbox{max-height:52vh}.composer{grid-template-columns:1fr}.composer button{width:100%}}
@media(max-width:760px){:root{--side:278px}.app{grid-template-columns:minmax(0,1fr)}.sidebar{position:fixed;z-index:20;left:calc(-1 * var(--side) - 30px);transition:.2s;width:var(--side)}.sidebar.open{left:0}.content{padding:14px;padding-top:74px}.mobile-menu{display:block;position:fixed;z-index:25;top:14px;left:14px}.grid{grid-template-columns:minmax(0,1fr)}.card,.card.wide,.card.half{grid-column:1/-1}.formgrid{grid-template-columns:minmax(0,1fr)}.settings-line,.kv{grid-template-columns:1fr}.hero{grid-template-columns:1fr;text-align:center}.hero img{margin:auto}.row button{flex:1 1 auto}.topbar h2{font-size:21px}.home-version{font-size:28px}.traffic-canvas{height:190px}.table{min-width:620px}}
@media(max-width:760px){.messenger-shell{min-height:0;gap:10px}.messenger-sidebar,.messenger-main{border-radius:14px}.messenger-toolbar{grid-template-columns:1fr;align-items:stretch}.messenger-toolbar button,.messenger-toolbar select{width:100%;min-height:44px}.messenger-target input{min-height:46px}.target-box.compact select{height:160px;min-height:160px}.messenger-shell .chat-list{max-height:32vh;padding:8px}.messenger-shell .msgbox{min-height:42vh;max-height:48vh;padding:10px}.messenger-shell .msg{max-width:92%;font-size:15px}.composer{position:sticky;bottom:0;z-index:5;background:#11111a;border-top:1px solid #3a1d29}.composer textarea{height:58px;min-height:58px}.composer button{height:50px}.chat-item{padding:12px;min-height:58px}.status-chip{white-space:pre-wrap}.proxy-state{grid-template-columns:1fr}.target-box .row{display:grid;grid-template-columns:1fr 1fr;gap:8px}.target-box .row select{grid-column:1/-1}}

/* v0.11 target cards + mobile messenger */
.target-filter-grid{display:grid;grid-template-columns:minmax(0,1fr) 142px;gap:8px;margin:8px 0}.target-card-list{max-height:310px;overflow:auto;border:1px solid #261721;border-radius:14px;background:#09090d;padding:8px}.target-card{display:flex;gap:10px;align-items:flex-start;width:100%;padding:10px;margin-bottom:8px;border:1px solid #2b1720;border-radius:13px;background:#101018;cursor:pointer}.target-card:hover{border-color:#e3223d;background:#1a1018}.target-card input{width:auto;margin-top:3px;accent-color:#e3223d}.target-card-title{font-weight:800;color:#fff;word-break:break-word}.target-card-meta{color:var(--muted);font-size:12px;word-break:break-word}.target-box.compact .target-card-list{max-height:170px}
.msg-text{white-space:pre-wrap}.msg-media-actions{margin-top:8px;display:flex;gap:8px;flex-wrap:wrap}.media-preview{margin-top:8px}.media-preview img,.media-preview video{max-width:min(100%,420px);border-radius:12px;border:1px solid #2b1720;background:#050507}.media-preview audio{width:min(100%,420px)}.zt-toggle{display:flex;align-items:center;gap:8px;padding:8px 10px;border:1px solid #38202a;border-radius:12px;background:#0d0d13}.zt-toggle input{width:auto;accent-color:#e3223d}.settings-actions{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.chat-back{display:none}.manual-target-hidden{display:none!important}.attach-strip{display:grid;grid-template-columns:minmax(0,1fr) 160px;gap:8px;padding:0 10px 10px;background:#11111a}.attach-strip input[type=file]{padding:9px}.attach-note{padding:0 10px 10px;color:var(--muted);font-size:12px}.zerotrace-only-text textarea{min-height:180px}.zt-info-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}.zt-info-chip{border:1px solid #34202a;background:#0d0d13;border-radius:14px;padding:12px}
@media(max-width:900px){.messenger-shell{display:block;min-height:calc(100vh - 150px)}.messenger-sidebar,.messenger-main{min-height:calc(100vh - 170px)}.messenger-shell:not(.chat-open) .messenger-main{display:none}.messenger-shell.chat-open .messenger-sidebar{display:none}.messenger-shell.chat-open .messenger-main{display:flex;border-radius:0;min-height:calc(100vh - 106px)}.chat-back{display:inline-flex!important}.messenger-main .messenger-toolbar{grid-template-columns:auto minmax(0,1fr) auto;align-items:center;position:sticky;top:0;z-index:3}.messenger-shell .msgbox{min-height:calc(100vh - 330px);max-height:none}.messenger-shell .chat-list{max-height:none}.composer{position:sticky;bottom:0;grid-template-columns:1fr;background:#11111a}.attach-strip{position:sticky;bottom:66px;grid-template-columns:1fr}.messenger-shell .msg{max-width:92%}.target-filter-grid{grid-template-columns:1fr}.card.full{padding:10px}.content{padding-left:8px;padding-right:8px}}

</style>
'''


def _dashboard_page() -> str:
    return f"""<!doctype html><html lang='ru'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>TgExport Server</title><link rel='icon' href='/icon.png'>{_style()}</head><body><button class='mobile-menu' onclick='toggleSide()'>☰</button><div class='app'><aside class='sidebar' id='side'><div class='brand'><img src='/icon.png' class='brand-icon' alt='TG'><div><h1>TgExport</h1><small>server · {DASHBOARD_VERSION}</small></div></div><nav class='nav' id='nav'></nav></aside><main class='content'><div class='topbar'><div><h2 id='title'>Главная</h2><div class='muted'>Управление экспортом, мониторингом, базой и ZeroTrace</div></div><div class='row'><span class='pill'><span class='dot ok'></span><span id='uptime'>online</span></span><button class='secondary' onclick='refreshAll()'>Обновить</button></div></div><section id='modules'></section></main></div><div class='toast' id='toast'></div><script>{_script()}</script></body></html>"""


def _script() -> str:
    js = r'''
const DASH_VER=__DASH_VER__;
const modules=[['home','Главная','⌂'],['server','Управление сервером','▣'],['sessions','Сессии и вход','◌'],['messenger','Мессенджер','✉'],['export','Экспорт','⇣'],['incremental','Докачка','↻'],['scanner','Сканер','⌕'],['watchdog','WatchDog','◉'],['db','DB Control','◆'],['zerotrace','ZeroTrace','▰'],['files','Проводник','▤'],['logs','Логи','☷'],['settings','Настройки','⚙']];
let APP={sessions:[],config:{},schema:[],targets:[],targetOptions:{},targetSelected:{},targetSelectionSession:{},dialogOptions:[],currentChat:null,messageCache:{},sentPlainCache:{},CURRENT_MODULE:''};try{APP.sentPlainCache=JSON.parse(localStorage.tgexportSentPlainCache||'{}')||{}}catch(_e){APP.sentPlainCache={}}
function $(id){return document.getElementById(id)}
function esc(s){return String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))}
function toast(t){let el=$('toast');el.textContent=t;el.style.display='block';setTimeout(()=>el.style.display='none',3200)}
async function api(url,opt={}){let r=await fetch(url,{credentials:'same-origin',headers:{'Content-Type':'application/json'},...opt});let t=await r.text();let j;try{j=JSON.parse(t)}catch(e){j={ok:false,error:t}}if(!r.ok)throw new Error(j.error||j.message||r.statusText);return j}
async function post(url,body={}){return api(url,{method:'POST',body:JSON.stringify(body)})}
function toggleSide(){document.getElementById('side').classList.toggle('open')}
function table(headers,rows,cls=''){return `<div class='table-wrap'><table class='table ${cls}'><thead><tr>${headers.map(h=>`<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows||`<tr><td colspan='${headers.length}' class='muted'>Нет данных</td></tr>`}</tbody></table></div>`}
function openModule(id){if(APP.CURRENT_MODULE==='settings'&&id!=='settings')saveConfigForm(true).catch(()=>{});APP.CURRENT_MODULE=id;document.querySelectorAll('.module').forEach(x=>x.classList.remove('active'));document.querySelectorAll('.nav button').forEach(x=>x.classList.remove('active'));$('m_'+id)?.classList.add('active');$('n_'+id)?.classList.add('active');$('title').textContent=(modules.find(x=>x[0]===id)||['',''])[1];localStorage.tgexportModule=id;if(innerWidth<760&&$('side').classList.contains('open'))toggleSide();refreshAll()}
function build(){let nav='';let html='';for(const [id,name,ico] of modules){nav+=`<button id='n_${id}' onclick="openModule('${id}')"><span>${ico}</span><span>${name}</span></button>`;html+=moduleHtml(id)}$('nav').innerHTML=nav;$('modules').innerHTML=html;openModule(localStorage.tgexportModule||'home')}
function sessionSelect(id,onchange=''){return `<select id='${id}' ${onchange?`onchange="${onchange}"`:''}></select>`}
function targetTools(prefix,multi=true,compact=false){return `<div class='target-box ${compact?'compact':''}' data-multi='${multi?1:0}'><div class='row'><button class='secondary' onclick="loadTargetOptionsFor('${prefix}',false)">Цели из БД</button><button class='secondary' onclick="loadTargetOptionsFor('${prefix}',true)">Диалоги Telegram</button><button class='ghost' onclick="clearTargetChecks('${prefix}')">Снять отметки</button><span id='${prefix}TargetCount' class='muted'>0 выбрано</span></div><div class='target-filter-grid'><input id='${prefix}TargetSearch' placeholder='Поиск по названию, username или id' oninput="renderTargetOptionsFor('${prefix}')"><select id='${prefix}KindFilter' onchange="renderTargetOptionsFor('${prefix}')"><option value='all'>Все</option><option value='user'>Личные</option><option value='group'>Группы</option><option value='channel'>Каналы</option><option value='unknown'>Неизвестные</option></select></div><div id='${prefix}TargetList' class='target-card-list'></div><select id='${prefix}TargetSelect' ${multi?'multiple':''} style='display:none'></select>${compact?'':`<p class='muted'>Отмечайте нужные цели галочками. Для экспорта, WatchDog и DB можно выбрать несколько сразу; вставлять выбранное в поле больше не нужно.</p>`}</div>`}
function moduleHtml(id){
if(id==='home')return `<div class='module' id='m_home'><div class='grid'><div class='card full'><div class='hero'><img src='/icon.png' alt='TgExport'><div><p class='home-version'>TgExport ${esc(DASH_VER)}</p><p class='muted'>Главная: версия, логотип и график входящего потока только export/downloader задач TgExport.</p></div></div></div><div class='card full'><h3>Входящий поток экспорта</h3><div class='muted' id='trafficNow'>ожидание данных...</div><canvas class='traffic-canvas' id='trafficCanvas' width='1200' height='260'></canvas></div></div></div>`;
if(id==='server')return `<div class='module' id='m_server'><div class='grid'><div class='card full'><h3>Управление сервером</h3><div class='row'><button onclick="serviceAction('monitor','start')">Monitor ON</button><button class='secondary' onclick="serviceAction('monitor','stop')">Monitor OFF</button><button onclick="serviceAction('downloader','start')">Downloader ON</button><button class='secondary' onclick="serviceAction('downloader','stop')">Downloader OFF</button><button onclick="serviceAction('scanner','start')">Scanner ON</button><button class='secondary' onclick="serviceAction('scanner','stop')">Scanner OFF</button><button onclick="serviceAction('watchdog','start')">WatchDog ON</button><button class='secondary' onclick="serviceAction('watchdog','stop')">WatchDog OFF</button><button onclick="serviceAction('bot','start')">Bot ON</button><button class='secondary' onclick="serviceAction('bot','stop')">Bot OFF</button><button onclick="serverCommand('status')">Проверить состояние</button><button class='secondary' onclick="serverCommand('restart-all')">Перезапуск служб</button><button class='danger' onclick="serverCommand('restart-core')">Срочный перезапуск ядра экспорта</button><button class='danger' onclick="serverCommand('stop-all')">Остановить всё</button></div></div><div class='card full'><h3>Headless / LAN доступ</h3><p class='muted'>Сервер рассчитан на запуск по SSH без монитора: bind по умолчанию 0.0.0.0, вход только через PIN/пароль. Открывайте панель с другого устройства в той же доверенной локальной сети.</p><div class='row'><button onclick='runtimeReport()'>Показать пути и LAN URL</button><button class='secondary' onclick='cleanupTempArtifacts(false)'>Очистить временные файлы</button><button class='secondary' onclick='cleanupTempArtifacts(true)'>Очистить temp + generated downloads</button></div><div id='headlessOut' class='help' style='margin-top:10px'>Команда запуска: python tgexport.py web --host 0.0.0.0 --port 8090 --pin random</div></div><div class='card full'><h3>Статус служб</h3><div id='serverStatusTable'></div></div><div class='card half'><h3>Добавить цель записи</h3><div class='formgrid'>${sessionSelect('targetSession',"loadTargetOptionsFor('server',false)")}<input id='targetRef' placeholder='@channel или ссылка'><select id='targetMedia'><option value='1'>качать медиа</option><option value='0'>только индекс</option></select><button onclick="addTargetsFrom('server',false)">Добавить выбранные</button><button onclick="startSelectedLive('server')">Добавить и начать live-запись</button><button class='secondary' onclick="pollSelectedOnce('server')">Проверить и докачать сейчас</button></div><p class='muted'>Выберите один или несколько чатов: Monitor будет опрашивать новые сообщения, Downloader скачает медиа из очереди.</p></div><div class='card half'><h3>Выбор цели</h3>${targetTools('server',true)}</div><div class='card full'><h3>Цели постоянной записи</h3><div id='targetsTable'></div></div><div class='card full'><h3>Результат действий</h3><div id='serverActionOut' class='help'>Ожидание команды.</div></div></div></div>`;

if(id==='sessions')return `<div class='module' id='m_sessions'><div class='grid'><div class='card full'><h3>Менеджер Telegram-сессий</h3><p class='muted'>Поэтапный вход Telegram: телефон → код → при необходимости 2FA. QR-вход тоже умеет останавливаться на шаге 2FA после скана, не отправляя тебя в другой сценарий.</p><div class='row'><button onclick='loadSessionManager()'>Обновить список</button><button class='secondary' onclick='renderPaths()'>Показать пути</button></div></div><div class='card half'><h3>Вход по телефону</h3><div class='kv'><div><b>Шаг 1</b></div><div>Имя session и телефон. Код придёт в Telegram/SMS.</div><div><b>Шаг 2</b></div><div>Ввод кода. Если аккаунт без 2FA — вход завершится сразу.</div><div><b>Шаг 3</b></div><div>Если Telegram запросил облачный пароль, появится отдельное поле 2FA.</div></div><div class='formgrid' style='margin-top:10px'><input id='loginSession' placeholder='имя session, например main'><input id='loginPhone' placeholder='+79990000000'><button onclick='sendLoginCode()'>1. Отправить код</button><input id='loginCode' placeholder='код из Telegram'><input id='loginCodeHash' type='hidden'><input id='loginJobId' type='hidden'><button onclick='confirmLoginCode()'>2. Подтвердить код</button></div><div id='login2faBox' style='display:none;margin-top:10px'><div class='formgrid'><input id='loginPassword' placeholder='2FA пароль Telegram' type='password'><button onclick='confirmLoginPassword()'>3. Подтвердить 2FA</button></div></div><div id='loginOut' class='help' style='margin-top:10px'>Введите имя session и телефон. После отправки кода мастер сам покажет следующий нужный шаг.</div></div><div class='card half'><h3>QR-вход</h3><p class='muted'>После скана QR Telegram может запросить 2FA. В этом случае появится отдельный шаг ввода пароля прямо здесь.</p><div class='formgrid'><input id='qrSession' placeholder='имя session, например main_qr'><input id='qrTimeout' type='number' value='120' min='20' max='300'><button onclick='startQrLogin()'>1. Создать QR</button></div><div id='qrOut' style='margin-top:10px' class='help'>Отсканируй QR в официальном Telegram: Настройки → Устройства → Подключить устройство.</div><div id='qrImageBox' style='margin-top:12px'></div><div id='qr2faBox' style='display:none;margin-top:12px'><div class='formgrid'><input id='qrPassword' placeholder='2FA пароль Telegram' type='password'><button onclick='submitQrPassword()'>2. Подтвердить 2FA</button></div><div class='field-note'>Не перезапускай QR-вход: пароль будет отправлен в текущий QR-сеанс.</div></div></div><div class='card full'><h3>Импорт из Telegram Desktop / tdata</h3><p class='muted'>Импортируйте только свою tdata. Перед импортом закройте Telegram Desktop. Режим «новая session» безопаснее для параллельной работы; режим «текущий ключ» быстрый, но не запускайте его одновременно с Desktop.</p><div class='formgrid'><input id='tdataSession' placeholder='имя session, например desktop_main'><select id='tdataMode'><option value='new'>Новая session через Telegram Desktop</option><option value='current'>Текущий ключ tdata</option></select><input id='tdataPath' placeholder='путь к папке tdata'><input id='tdataPassword' type='password' placeholder='2FA пароль, если нужен'><button onclick='importDefaultTdata()'>Войти через Telegram Desktop</button><button class='secondary' onclick='importTdataFolder()'>Импортировать tdata по пути</button><input id='tdataArchive' type='file' accept='.zip,.tar,.tgz,.tar.gz,.tar.xz'><button class='secondary' onclick='importTdataArchive()'>Загрузить архив tdata</button></div><div id='tdataOut' class='help' style='margin-top:10px'>Windows-кнопка использует стандартный путь %APPDATA%\\Telegram Desktop\\tdata. Для portable/старого Telegram Desktop укажите путь вручную: можно выбрать саму папку tdata или родительскую папку Telegram Desktop.</div></div><div class='card full'><h3>Экспорт session → Telegram Desktop tdata</h3><p class='muted'>Создаёт tdata из выбранной Telethon-session. Безопасный режим только создаёт папку в downloads. Установка в Telegram Desktop сначала делает backup старой tdata и пытается закрыть/перезапустить Desktop.</p><div class='formgrid'>${sessionSelect('tdataExportSession','')}<select id='tdataExportMode'><option value='current'>Быстро: использовать текущую session</option><option value='new'>Новая Desktop-сессия через QR-login</option></select><input id='tdataExportOutput' placeholder='папка вывода, пусто = downloads'><input id='tdataExportPassword' type='password' placeholder='2FA пароль, если нужен'><input id='tdataDesktopPath' placeholder='путь к Telegram Desktop tdata'><select id='tdataRestartDesktop'><option value='1'>перезапустить Telegram Desktop</option><option value='0'>не запускать после замены</option></select><button onclick='exportSelectedSessionTdata()'>Создать tdata в downloads</button><button class='secondary' onclick='fillDesktopTdataPath()'>Стандартный путь Desktop</button><button class='danger' onclick='installSelectedSessionTdata()'>Установить в Telegram Desktop</button><input id='tdataBackupPath' placeholder='путь backup tdata для восстановления'><button class='secondary' onclick='restoreTdataBackup()'>Восстановить backup tdata</button></div><div id='tdataExportOut' class='help' style='margin-top:10px'>Рекомендуемый порядок: сначала создать tdata в отдельную папку, затем при необходимости установить её в Telegram Desktop. После установки путь backup появится в JSON-ответе.</div></div><div class='card full'><h3>Сохранённые session-файлы</h3><div id='sessionsTable'></div></div><div class='card full'><h3>Пути</h3><div id='pathsOut'></div></div></div></div>`;

if(id==='messenger')return `<div class='module' id='m_messenger'><div class='grid'><div class='card full'><h3>Мессенджер Telegram</h3><div class='messenger-shell' id='messengerShell'><aside class='messenger-sidebar'><div class='messenger-toolbar'><div>${sessionSelect('msgSession',"onMessengerSessionChange()")}</div><button onclick='loadDialogs()'>Диалоги</button><select id='msgDialogKindFilter' onchange='renderDialogs()'><option value='all'>Все</option><option value='user'>Личные</option><option value='group'>Группы</option><option value='channel'>Каналы</option></select></div><div class='messenger-target'><input id='msgTarget' class='manual-target-hidden' placeholder='@user/@chat/id'><div style='margin-top:8px'>${targetTools('msg',false,true)}</div></div><div id='dialogsOut' class='chat-list'><p class='muted'>Загрузи диалоги или выбери цель из БД.</p></div></aside><section class='messenger-main'><div class='messenger-toolbar'><button class='ghost chat-back' onclick='backToDialogs()'>←</button><div><b id='chatTitle'>Чат не выбран</b><div class='muted' id='chatSubTitle'>Выбери чат слева.</div></div><button onclick='loadMessages(false,true)'>Обновить</button></div><div id='messagesOut' class='msgbox'><p class='muted'>Выбери чат.</p></div><div class='composer'><textarea id='sendText' placeholder='Сообщение'></textarea><label class='zt-toggle' title='Берёт ключ только из настроек'><input id='msgZtEnabled' type='checkbox' onchange='localStorage.tgexportMessengerZT=this.checked?"1":"0"'> ZeroTrace</label><button onclick='sendMessage()'>Отправить</button></div><div class='attach-strip'><input id='sendFiles' type='file' multiple><div class='muted'>Если ZeroTrace включён, шифруются и текст, и файлы. Ключ берётся только из настроек.</div></div><div class='attach-note'>Медиа скачиваются по кнопке в сообщении. Картинки, видео и голосовые показываются прямо в чате; остальные файлы отдаются браузеру для скачивания.</div></section></div></div></div></div>`;
if(id==='export')return `<div class='module' id='m_export'><div class='grid'><div class='card half'><h3>Выбор целей экспорта</h3><div class='formgrid'>${sessionSelect('exportSession',"loadTargetOptionsFor('export',false)")}<input id='exportTarget' placeholder='ручной target, если нет в списке'><select id='exportMode'><option value='manual'>Обычный экспорт выбранных целей</option><option value='db'>Экспорт из DB</option></select></div>${targetTools('export',true)}</div><div class='card half'><h3>Параметры экспорта</h3><div class='formgrid'><select id='exportFormat'><option value='html-media'>HTML + media</option><option value='html'>HTML</option><option value='txt'>TXT</option></select><input id='exportFrom' placeholder='from ДД-ММ-ГГГГ'><input id='exportTo' placeholder='to ДД-ММ-ГГГГ'><select id='exportDbMode'><option value='all'>DB: all</option><option value='missing-tg'>DB: missing-tg</option><option value='missing-local'>DB: missing-local</option><option value='pick'>DB: pick</option></select><input id='exportDbPick' placeholder='1,2,5 для pick'><select id='exportUpload'><option value='0'>без auto-upload</option><option value='1'>auto-upload</option></select><select id='exportEncrypt'><option value='0'>без шифрования</option><option value='1'>ZeroTrace encrypt</option></select><select id='exportMeta'><option value='0'>без вшития meta</option><option value='1'>вшить meta в медиа</option></select><button onclick='startExport()'>Запустить экспорт</button></div></div><div class='card full'><h3>Задачи экспорта</h3><div id='exportJobsOut'></div></div></div></div>`;
if(id==='incremental')return `<div class='module' id='m_incremental'><div class='grid'><div class='card half'><h3>Серверная докачка</h3><p class='muted'>Сохраняет набор целей и после полного/предыдущего экспорта читает только message_id новее сохранённого курсора. Недоступное медиа: 3 попытки и skip; потеря сети: ожидание без расхода попыток.</p><div class='formgrid'>${sessionSelect('incrementalSession',"loadIncrementalTargets(false)")}<input id='incrementalTarget' placeholder='ручной target, если нет в списке'><select id='incrementalMedia'><option value='1'>докачивать медиа</option><option value='0'>только сообщения/индекс</option></select><button onclick='saveIncrementalSelection()'>Сохранить набор</button><button onclick='startIncrementalCatchup()'>Докачать новое</button></div></div><div class='card half'><h3>Цели докачки</h3>${targetTools('incremental',true)}</div><div class='card full'><h3>Задачи докачки</h3><div id='incrementalJobsOut'></div></div></div></div>`;

if(id==='scanner')return `<div class='module' id='m_scanner'><div class='grid'><div class='card half'><h3>Рекурсивный сканер каналов/чатов</h3><div class='formgrid'>${sessionSelect('scanSession',"loadTargetOptionsFor('scan',false)")}<input id='scanTarget' placeholder='ручной старт @channel или https://t.me/...'><input id='scanDepth' type='number' min='1' max='5' value='2'><input id='scanLimit' type='number' min='10' max='5000' value='500'><input id='scanMaxResults' type='number' min='1' max='5000' value='100'><button onclick='scanLinks()'>Сканировать стартовую цель</button></div></div><div class='card half'><h3>Выбор стартовой цели</h3>${targetTools('scan',false)}</div><div class='card full'><h3>Найденные чаты/каналы</h3><div id='scanLinksOut'></div></div><div class='card full'><h3>Локальная сверка файлов</h3><div class='formgrid'><input id='scanRoot' placeholder='Папка для проверки, пусто = downloads/exports'><button onclick='scanLocal()'>Сверить локальные файлы с DB</button></div><div id='scanLocalOut'></div></div></div></div>`;
if(id==='watchdog')return `<div class='module' id='m_watchdog'><div class='grid'><div class='card full'><h3>WatchDog live-запись Telegram</h3><p class='muted'>Выбираешь один или несколько чатов, WatchDog циклически опрашивает их, пишет все новые сообщения в SQLite и скачивает новые медиа через очередь Downloader.</p><div class='row'><button onclick="serviceAction('watchdog','start')">Запустить WatchDog</button><button class='secondary' onclick="serviceAction('watchdog','stop')">Остановить</button><button class='secondary' onclick="pollSelectedOnce('watchdog')">Опросить выбранные сейчас</button><button onclick="startSelectedLive('watchdog')">Добавить и запустить</button></div></div><div class='card half'><h3>Выбор чатов</h3><div class='formgrid'>${sessionSelect('watchdogSession',"loadTargetOptionsFor('watchdog',false)")}<input id='watchdogTarget' placeholder='ручная цель @user/@chat/id'><input id='watchdogInterval' type='number' min='5' value='30'><button onclick='saveWatchdogSettings()'>Сохранить интервал</button></div><div style='margin-top:10px'>${targetTools('watchdog',true)}</div></div><div class='card half'><h3>Как это работает</h3><div class='help'>1. Выберите session.
2. Загрузите «Цели из БД» или «Диалоги Telegram».
3. Выберите несколько чатов.
4. Нажмите «Добавить и запустить».

WatchDog не сканирует папки: он сохраняет новые Telegram-сообщения и ставит медиа в очередь скачивания.</div></div><div class='card full'><h3>Цели постоянной записи</h3><div id='watchdogTargetsMirror'></div></div><div class='card full'><h3>Результат WatchDog</h3><div id='watchdogActionOut' class='help'>Ожидание команды.</div></div><div class='card full'><h3>Лог служб</h3><div id='watchdogLogOut'></div></div></div></div>`;
if(id==='db')return `<div class='module' id='m_db'><div class='grid'><div class='card full'><h3>DB Control</h3><div class='row'><button onclick='dbInit()'>Init/Upgrade schema</button><button onclick='dbStats()'>Stats</button><button onclick='retryFailed()'>Retry failed jobs</button><button onclick="dbReconcileLocal()">Проверить локальные файлы</button><button onclick="dbReconcileTelegram()">Проверить Telegram и докачать</button><button onclick="pollSelectedOnce('db')">Опросить выбранные сейчас</button><button onclick="runDownloaderOnce()">Скачать очередь сейчас</button></div></div><div class='card full'><h3>Выбор чатов для проверки / докачки</h3><div class='formgrid'>${sessionSelect('dbSession',"loadTargetOptionsFor('db',false)")}<input id='dbTarget' placeholder='ручная цель @user/@chat/id'><input id='dbLimit' type='number' min='1' max='10000' value='1000'></div><div style='margin-top:10px'>${targetTools('db',true)}</div></div><div class='card full'><h3>Отчёт DB Control</h3><div id='dbActionOut' class='help'>Здесь будет отчёт проверки файлов, Telegram-сообщений и очереди докачки.</div></div><div class='card full'><h3>Статистика</h3><div id='dbStatsOut'></div></div><div class='card full'><h3>Редактор таблицы</h3><div class='row'><select id='dbTableSelect' onchange='loadDbTable()'></select><button onclick='loadDbTables()'>Обновить таблицы</button></div><p class='muted'>Кликни по ячейке, измени значение и убери фокус. Колонка id не редактируется.</p><div id='dbTableOut'></div></div></div></div>`;
if(id==='zerotrace')return `<div class='module' id='m_zerotrace'><div class='grid'><div class='card full'><h3>ZeroTrace в TgExport</h3><p class='muted'>Этот экран оставлен только для текстовой проверки. Ключи, сжатие и режимы ZeroTrace теперь задаются в настройках. Файлы обрабатываются только при отправке в Messenger.</p><div class='zt-info-grid'><div class='zt-info-chip'><b>Ключ</b><div class='muted'>Настройки → ZeroTrace ключ сообщений / encryption key.</div></div><div class='zt-info-chip'><b>Сжатие</b><div class='muted'>Настройки → ZeroTrace режим и уровень сжатия.</div></div><div class='zt-info-chip'><b>Файлы</b><div class='muted'>Messenger → прикрепить файл → режим ZeroTrace.</div></div></div></div><div class='card full zerotrace-only-text'><h3>Текст</h3><div class='formgrid'><textarea id='ztTextIn' placeholder='Текст или шифротекст'></textarea><button onclick='ztTextEncrypt()'>Зашифровать текст ключом из настроек</button><button onclick='ztTextDecrypt()'>Расшифровать текст ключом из настроек</button></div><textarea id='ztTextOut' placeholder='Результат' readonly></textarea><div id='ztOutText' class='help' style='margin-top:10px'>Файловые операции удалены из этого меню.</div></div></div></div>`;
if(id==='files')return `<div class='module' id='m_files'><div class='grid'><div class='card full'><h3>Проводник</h3><div class='formgrid'><select id='fileRoot'><option value='data'>data</option><option value='exports'>exports</option><option value='downloads'>downloads</option><option value='sessions'>sessions</option><option value='zerotrace'>zerotrace</option></select><input id='filePath' placeholder='sub path'><button onclick='loadFiles()'>Открыть</button></div><div id='filesOut'></div></div></div></div>`;
if(id==='logs')return `<div class='module' id='m_logs'><div class='grid'><div class='card full'><h3>Логи</h3><p class='muted'>Фильтр, скачивание и очистка служебных логов из БД.</p><div class='log-toolbar'><select id='logService'><option value=''>все службы</option><option>webgui</option><option>bot</option><option>monitor</option><option>downloader</option><option>scanner</option><option>watchdog</option><option>export</option></select><select id='logLevel'><option value=''>любой уровень</option><option>info</option><option>warning</option><option>error</option></select><input id='logQuery' placeholder='поиск по тексту'><input id='logLimit' type='number' min='10' max='1000' value='200'><button onclick='loadLogs()'>Показать</button><button class='secondary' onclick='downloadLogs()'>Скачать</button><button class='danger' onclick='clearLogs()'>Очистить</button></div></div><div class='card full'><div id='logsOut'></div></div></div></div>`;
return `<div class='module' id='m_settings'><div class='grid'><div class='card full'><h3>Пути и совместимость AppData</h3><div id='pathsOut'></div></div><div class='card full'><h3>Прокси Telegram</h3><p class='muted'>Применяется к Messenger, Export, Monitor, Downloader и Scanner. Хранится в config.yaml.</p><div class='formgrid'><select id='proxyEnabled'><option value='0'>выключен</option><option value='1'>включен</option></select><select id='proxyMode'><option value='none'>none</option><option value='socks5'>socks5</option><option value='socks4'>socks4</option><option value='http'>http</option><option value='mtproxy'>mtproxy</option></select><input id='proxyHost' placeholder='host'><input id='proxyPort' type='number' min='0' max='65535' placeholder='port'><input id='proxyUsername' placeholder='username'><input id='proxyPassword' placeholder='password'><select id='proxyRdns'><option value='1'>rdns on</option><option value='0'>rdns off</option></select><input id='proxySecret' placeholder='MTProxy secret'><select id='proxyTransport'><option value='auto'>auto transport</option><option value='abridged'>abridged</option><option value='intermediate'>intermediate</option><option value='full'>full</option><option value='obfuscated'>obfuscated</option><option value='default'>default</option></select><input id='proxyTimeout' type='number' min='3' max='120' placeholder='timeout sec'><input id='proxyRetryDelay' type='number' min='0' max='30' placeholder='retry delay sec'>${sessionSelect('proxyTestSession','')}<button onclick='saveProxySettings()'>Сохранить прокси</button><button class='secondary' onclick='testProxy()'>Проверить TCP + Telegram</button></div><p class='muted'>Проверка Telegram использует выбранную session и перебирает transport-варианты без прямого подключения мимо прокси.</p><div id='proxyOut' class='proxy-state' style='margin-top:10px'></div></div><div class='card full'><h3>Импорт / экспорт config.yaml</h3><p class='muted'>Можно скачать текущий config или загрузить готовый файл.</p><div class='row'><button onclick='downloadConfig()'>Выгрузить config.yaml</button><input type='file' id='configFile' accept='.yaml,.yml,.txt'><button onclick='uploadConfigFile()'>Загрузить файл в TgExport</button></div></div><div class='card full'><h3>Telegram-бот управления</h3><p class='muted'>Используется тот же bot_token, что и для загрузки архивов в канал. После включения откройте бота в Telegram и отправьте /menu.</p><div class='row'><button onclick="serviceAction('bot','start')">Запустить бота</button><button class='secondary' onclick="serviceAction('bot','stop')">Остановить бота</button></div></div><div class='card full'><h3>Основные настройки с пояснениями</h3><div id='settingsHelpOut'></div></div><div class='card full'><h3>Редактирование настроек</h3><div class='settings-actions'><button onclick='generateSettingsZtKey()'>Сгенерировать ZeroTrace ключ</button><button class='secondary' onclick='saveConfigForm()'>Сохранить сейчас</button><span class='muted'>Изменения автосохраняются при смене поля и при выходе из настроек.</span></div><div id='configForm'></div></div></div></div>`}
function fillSessionSelects(sessions){APP.sessions=sessions||[];let html=(sessions||[]).map(s=>`<option value='${esc(s.name)}'>${esc(s.name)}</option>`).join('');for(const id of ['targetSession','msgSession','exportSession','scanSession','dbSession','watchdogSession','proxyTestSession','tdataExportSession']){if($(id)&&$(id).innerHTML!==html)$(id).innerHTML=html}}
function renderCompressionTable(){const rows=[['none','0','без сжатия; быстрее, но больше размер'],['auto','1-9','автоматический выбор под данные'],['fast','1-3','быстрое сжатие'],['optimal','4-9','баланс размера и скорости'],['max','10-19','максимальная плотность, медленно']].map(r=>`<tr><td>${r[0]}</td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('');if($('compressionTable'))$('compressionTable').innerHTML=table(['Режим','Уровни','Описание'],rows,'compact')}
function applyConfigToForms(cfg){APP.config=cfg||{};if($('msgZtEnabled'))$('msgZtEnabled').checked=(localStorage.tgexportMessengerZT==='1');for(const id of ['ztCompressionMode']){if($(id))$(id).value=cfg.zerotrace_compression_mode||'auto'}for(const id of ['ztCompressionLevel']){if($(id))$(id).value=cfg.zerotrace_compression_level||3}if($('watchdogPaths'))$('watchdogPaths').value=Array.isArray(cfg.watchdog_paths)?cfg.watchdog_paths.join('; '):(cfg.watchdog_paths||'');if($('watchdogInterval'))$('watchdogInterval').value=cfg.watchdog_interval_sec||30;if($('exportMeta'))$('exportMeta').value=(cfg.export_meta_enabled?'1':'0');if($('exportUpload'))$('exportUpload').value=(cfg.export_auto_upload?'1':'0');if($('proxyEnabled'))$('proxyEnabled').value=(cfg.proxy_enabled?'1':'0');if($('proxyMode'))$('proxyMode').value=cfg.proxy_mode||'none';if($('proxyHost'))$('proxyHost').value=cfg.proxy_host||'';if($('proxyPort'))$('proxyPort').value=cfg.proxy_port||'';if($('proxyUsername'))$('proxyUsername').value=cfg.proxy_username||'';if($('proxyPassword'))$('proxyPassword').value=cfg.proxy_password||'';if($('proxyRdns'))$('proxyRdns').value=(cfg.proxy_rdns===false?'0':'1');if($('proxySecret'))$('proxySecret').value=cfg.proxy_secret||'';if($('proxyTransport'))$('proxyTransport').value=cfg.proxy_transport||'auto';if($('proxyTimeout'))$('proxyTimeout').value=cfg.proxy_timeout_sec||25;if($('proxyRetryDelay'))$('proxyRetryDelay').value=cfg.proxy_retry_delay_sec||1;renderCompressionTable();renderConfigForm();renderSettingsHelp()}
function renderSettingsHelp(){if(!$('settingsHelpOut'))return;let rows=(APP.schema||[]).map(x=>`<tr><td><b>${esc(x.title)}</b><div class='muted'>${esc(x.key)}</div></td><td>${esc(x.description)}</td><td>${esc(x.variants||'')}</td></tr>`).join('');$('settingsHelpOut').innerHTML=table(['Настройка','За что отвечает','Варианты'],rows)}
let SETTINGS_SAVE_TIMER=null;
function scheduleConfigAutosave(){if(SETTINGS_SAVE_TIMER)clearTimeout(SETTINGS_SAVE_TIMER);SETTINGS_SAVE_TIMER=setTimeout(()=>saveConfigForm(true).catch(e=>toast('Ошибка автосейва: '+e.message)),650)}
function renderConfigForm(){if(!$('configForm'))return;let rows=(APP.schema||[]).map(x=>{let val=APP.config[x.key]; if(Array.isArray(val))val=val.join('; '); let common=`data-cfg='${esc(x.key)}' onchange='scheduleConfigAutosave()' onblur='scheduleConfigAutosave()'`; let input=x.options?`<select ${common}>${x.options.map(o=>`<option value='${esc(o)}' ${String(val||'')===o?'selected':''}>${esc(o)}</option>`).join('')}</select>`:`<input ${common} value='${esc(val??'')}' placeholder='${esc(x.variants||'')}'>`;return `<div class='settings-line'><label><b>${esc(x.title)}</b><div class='muted'>${esc(x.description)}</div><div class='muted'>Варианты: ${esc(x.variants||'')}</div></label>${input}</div>`}).join('');$('configForm').innerHTML=rows}
async function saveConfigForm(silent=false){let body={};document.querySelectorAll('[data-cfg]').forEach(el=>{let k=el.getAttribute('data-cfg');let v=el.value;if(k==='watchdog_paths')v=String(v).split(';').map(x=>x.trim()).filter(Boolean);else if(['api_id','concurrency','download_batch_size','download_parallel','monitor_limit_per_target','monitor_delay_sec','tg_chunk_size','request_retries','transfer_request_retries','connection_retries','flood_sleep_threshold','watchdog_interval_sec','zerotrace_compression_level','media_retry_limit','media_retry_base_sec','network_wait_interval_sec','proxy_port','proxy_timeout_sec','proxy_retry_delay_sec','log_retention_days'].includes(k))v=Number(v||0);body[k]=v});let r=await post('/api/config/update',body);APP.config=r.config||{...APP.config,...body};if(!silent)toast('Настройки сохранены')}
async function generateSettingsZtKey(){let r=await post('/api/zerotrace/key',{});let msg=document.querySelector('[data-cfg="zerotrace_message_key"]');if(msg)msg.value=r.key;let enc=document.querySelector('[data-cfg="encryption_key"]');if(enc&&!enc.value)enc.value=r.key;await saveConfigForm(true);toast('ZeroTrace ключ создан и сохранён')}
window.addEventListener('beforeunload',()=>{if(APP.CURRENT_MODULE==='settings')saveConfigForm(true).catch(()=>{})});
function normalizeTargetKind(kind){let k=String(kind||'').toLowerCase();if(['user','private','person','личные'].includes(k)||k.includes('user'))return 'user';if(['group','chat','megagroup','gigagroup','supergroup'].includes(k)||k.includes('group')||k==='chat')return 'group';if(k==='channel'||k.includes('channel')||k==='broadcast')return 'channel';return 'unknown'}
function targetKindLabel(kind){return {user:'личные',group:'группы',channel:'каналы',unknown:'неизвестно'}[normalizeTargetKind(kind)]||'неизвестно'}
function targetAudienceLabel(x){let kind=normalizeTargetKind(x?.kind);let raw=x?.member_count??x?.participants_count??x?.subscribers_count;if(kind==='user'||raw===null||raw===undefined||raw==='')return '';let n=Number(raw);if(!Number.isFinite(n))return '';return n.toLocaleString('ru-RU')+(kind==='channel'?' подписчиков':' участников')}
function jobTerminal(j){return ['done','error','cancelled','failed','partial'].includes(String(j?.status||'').toLowerCase())}
function jobControlHtml(j){if(!j||jobTerminal(j))return '';let paused=j.status==='paused'||j.paused===true;return `<button class='${paused?'':'secondary'}' onclick="controlJob('${esc(j.id)}','${paused?'resume':'pause'}')">${paused?'Продолжить':'Пауза'}</button>`}
async function controlJob(id,action){try{await post('/api/jobs/control',{id,action});toast(action==='pause'?'Задача на паузе':'Задача продолжена');await exportJobs();await incrementalJobs()}catch(e){toast(e.message)}}
function jsq(s){return JSON.stringify(String(s??''))}
function targetSessionValue(prefix){let ids={server:'targetSession',watchdog:'watchdogSession',db:'dbSession',export:'exportSession',scan:'scanSession',msg:'msgSession'};let id=ids[prefix]||(`${prefix}Session`);return $(id)?.value||''}
function targetManualValue(prefix){let ids={server:'targetRef',watchdog:'watchdogTarget',db:'dbTarget',export:'exportTarget',scan:'scanTarget',msg:'msgTarget'};let id=ids[prefix]||(`${prefix}Target`);return $(id)?.value?.trim()||''}
function targetSelection(prefix){APP.targetSelected[prefix]=APP.targetSelected[prefix]||{};return APP.targetSelected[prefix]}
function updateTargetCount(prefix){let n=Object.values(targetSelection(prefix)).filter(Boolean).length;let el=$(`${prefix}TargetCount`);if(el)el.textContent=n+' выбрано'}
function targetCheckChanged(prefix,el){let box=el.closest('.target-box');let state=targetSelection(prefix);APP.targetSelectionSession[prefix]=targetSessionValue(prefix);if(box&&box.dataset.multi!=='1'&&el.checked){state={};APP.targetSelected[prefix]=state;box.querySelectorAll('input[data-target-check]').forEach(x=>{if(x!==el)x.checked=false})}state[el.value]=!!el.checked;syncHiddenTargetSelect(prefix);updateTargetCount(prefix);if(prefix==='msg'){if(el.checked){selectDialog(el.value,el.dataset.title||el.value)}else if(($('msgTarget')?.value||'')===el.value){if($('msgTarget'))$('msgTarget').value='';APP.currentChat=null;if($('chatTitle'))$('chatTitle').textContent='Чат не выбран';if($('chatSubTitle'))$('chatSubTitle').textContent='Выбери чат слева.'}}}
function clearTargetChecks(prefix){APP.targetSelected[prefix]={};APP.targetSelectionSession[prefix]=targetSessionValue(prefix);document.querySelectorAll(`input[data-target-prefix="${prefix}"][data-target-check]`).forEach(x=>x.checked=false);if(prefix==='msg'){if($('msgTarget'))$('msgTarget').value='';APP.currentChat=null;if($('chatTitle'))$('chatTitle').textContent='Чат не выбран';if($('chatSubTitle'))$('chatSubTitle').textContent='Выбери чат слева.'}syncHiddenTargetSelect(prefix);updateTargetCount(prefix)}
function syncHiddenTargetSelect(prefix){let sel=$(`${prefix}TargetSelect`);if(!sel)return;let state=targetSelection(prefix);let checked=Object.keys(state).filter(k=>state[k]);sel.innerHTML=checked.map(v=>`<option selected value='${esc(v)}'>${esc(v)}</option>`).join('')}
function renderTargetOptionsFor(prefix){let list=$(`${prefix}TargetList`);let sel=$(`${prefix}TargetSelect`);if(!list&&!sel)return;let filter=$(`${prefix}KindFilter`)?.value||'all';let q=String($(`${prefix}TargetSearch`)?.value||'').trim().toLowerCase();let items=APP.targetOptions[prefix]||[];let state=targetSelection(prefix);let filtered=items.filter(x=>x.ref).filter(x=>filter==='all'||normalizeTargetKind(x.kind)===filter).filter(x=>!q||String((x.title||'')+' '+(x.ref||'')+' '+(x.username||'')+' '+(x.source||'')).toLowerCase().includes(q));if(list){list.innerHTML=filtered.map((x,i)=>{let u=String(x.username||'').replace(/^@/,'');let audience=targetAudienceLabel(x);let meta=[x.ref,u?('@'+u):'',targetKindLabel(x.kind),audience,x.source||''].filter(Boolean).join(' · ');return `<label class='target-card'><input type='checkbox' ${state[x.ref]?'checked':''} data-target-check data-target-prefix='${esc(prefix)}' data-title='${esc(x.title||x.ref)}' value='${esc(x.ref)}' onchange="targetCheckChanged('${prefix}',this)"><span><div class='target-card-title'>${esc(x.title||x.ref)}</div><div class='target-card-meta'>${esc(meta)}</div></span></label>`}).join('')||'<p class=muted>Нет целей под выбранный фильтр</p>'}syncHiddenTargetSelect(prefix);updateTargetCount(prefix)}
async function loadTargetOptionsFor(prefix,dialogs=false){let session=targetSessionValue(prefix);let list=$(`${prefix}TargetList`);let sel=$(`${prefix}TargetSelect`);if(APP.targetSelectionSession[prefix]!==undefined&&APP.targetSelectionSession[prefix]!==session)APP.targetSelected[prefix]={};APP.targetSelectionSession[prefix]=session;if(list)list.innerHTML='<p class=muted>Загрузка...</p>';if(sel)sel.innerHTML='';try{let r=await api('/api/targets/options?session='+encodeURIComponent(session)+'&dialogs='+(dialogs?'1':'0')+'&limit=300');APP.targets=r.options||[];APP.targetOptions[prefix]=r.options||[];let allowed=new Set((APP.targetOptions[prefix]||[]).map(x=>String(x.ref||'')).filter(Boolean));let state=targetSelection(prefix);Object.keys(state).forEach(ref=>{if(!allowed.has(ref))delete state[ref]});renderTargetOptionsFor(prefix)}catch(e){if(list)list.innerHTML=`<p class=badtext>${esc(e.message)}</p>`;else if(sel)sel.innerHTML=`<option value=''>${esc(e.message)}</option>`}}
function selectedTargets(prefix){let session=targetSessionValue(prefix);if(APP.targetSelectionSession[prefix]!==undefined&&APP.targetSelectionSession[prefix]!==session)APP.targetSelected[prefix]={};APP.targetSelectionSession[prefix]=session;let vals=Object.keys(targetSelection(prefix)).filter(k=>APP.targetSelected[prefix][k]);let manual=targetManualValue(prefix);if(manual)vals.push(manual);return [...new Set(vals.filter(Boolean))]}
async function refreshAll(){try{let st=await api('/api/status');$('uptime').textContent='online '+st.uptime_human;fillSessionSelects(st.sessions||[]);APP.config=st.config||{};try{let sc=await api('/api/config/schema');APP.schema=sc.schema||[]}catch(e){}if((APP.CURRENT_MODULE||localStorage.tgexportModule)!=='settings'||!$('configForm')||!$('configForm').innerHTML){applyConfigToForms(APP.config)}await refreshTrafficChart();let mod=localStorage.tgexportModule||'home';if(mod!=='home'){await serviceStatus();await loadTargets();await dbStats();await loadDbTables(false);await loadScanResults();await exportJobs();await incrementalJobs();await loadServiceLog();await renderPaths();await loadFiles(false);await loadSessionManager()}}catch(e){console.error(e)}}
async function serviceAction(name,action){await post('/api/service/'+action,{name});toast(name+' '+action);await serviceStatus()}
async function serverCommand(action){let url=action==='status'?'/api/server/status':'/api/server/'+action;await post(url,{});toast(action);await serviceStatus()}
async function runtimeReport(){let out=$('headlessOut');try{let r=await api('/api/system/runtime-report');let urls=(r.lan_ips||[]).map(ip=>'http://'+ip+':'+(r.port||location.port||8090)+'/').join('\n');let text='PID: '+r.pid+'\nBundle: '+r.bundle_root+'\nData: '+r.data_root+'\nSessions: '+r.sessions_dir+'\nDownloads: '+r.downloads_dir+'\nConfig: '+r.config_path+'\nTemp: '+r.temp_dir+'\n\nLAN URL:\n'+urls+'\n\n'+(r.note||'');if(out)out.textContent=text;toast('Headless paths loaded')}catch(e){if(out)out.textContent=e.message;toast(e.message)}}
async function cleanupTempArtifacts(removeDownloads=false){let msg=removeDownloads?'Удалить временные файлы и сгенерированные tdata/session transfer файлы из downloads? Session-файлы и Telegram Desktop tdata не трогаются.':'Удалить только временные файлы TgExport? Session-файлы, tdata и папка программы не трогаются.';if(!confirm(msg))return;let out=$('headlessOut');try{let r=await post('/api/system/cleanup-temp',{remove_download_exports:!!removeDownloads});if(out)out.textContent=JSON.stringify(r,null,2);toast(r.ok?'Очистка выполнена':'Очистка завершена с ошибками')}catch(e){if(out)out.textContent=e.message;toast(e.message)}}
async function serviceStatus(){if(!$('serverStatusTable'))return;let r=await api('/api/service/status');let rows=(r.services||[]).map(s=>`<tr><td>${esc(s.name)}</td><td>${s.enabled?'ON':'OFF'}</td><td>${esc(s.status)}</td><td>${esc(s.pid||'')}</td><td>${esc(s.heartbeat_at||'')}</td><td>${esc(s.last_error||'')}</td></tr>`).join('');$('serverStatusTable').innerHTML=table(['Service','Enabled','Status','PID','Heartbeat','Error'],rows)}
async function loadTargets(){if(!$('targetsTable')&&!$('watchdogTargetsMirror'))return;try{let r=await api('/api/targets/list');let rows=(r.targets||[]).map(t=>`<tr><td>${esc(t.session_name)}</td><td>${esc(t.target_ref)}<div class='muted'>${esc(t.chat_title||'')} ${t.username?'@'+esc(t.username):''}</div></td><td>${esc(targetKindLabel(t.kind))}</td><td>${esc(targetAudienceLabel(t)||'—')}</td><td>${t.monitor_enabled?'<span class=oktext>ON</span>':'OFF'}</td><td>${t.download_media?'media':'index'}</td><td>${t.last_seen_message_id||0}</td><td>${t.last_downloaded_message_id||0}</td><td>${esc(t.last_error||'')}</td><td><button class='ghost' onclick="targetEnable('${esc(t.session_name)}','${esc(t.target_ref)}',${!t.monitor_enabled})">${t.monitor_enabled?'off':'on'}</button> <button class='ghost' onclick="targetRemove('${esc(t.session_name)}','${esc(t.target_ref)}')">del</button></td></tr>`).join('');let headers=['Session','Target','Kind','Audience','Monitor','Media','Last seen','Last downloaded','Error',''];if($('targetsTable'))$('targetsTable').innerHTML=table(headers,rows);if($('watchdogTargetsMirror'))$('watchdogTargetsMirror').innerHTML=table(headers,rows)}catch(e){if($('targetsTable'))$('targetsTable').textContent=e.message;if($('watchdogTargetsMirror'))$('watchdogTargetsMirror').textContent=e.message}}
async function addTargetsFrom(prefix='server',startLive=false){let session=targetSessionValue(prefix);let targets=selectedTargets(prefix);if(targets.length===0){toast('Выбери хотя бы одну цель');return []}let mediaEl=$('targetMedia');let downloadMedia=mediaEl?mediaEl.value==='1':true;let added=[];let out=$(`${prefix}ActionOut`)||$('serverActionOut')||$('dbActionOut');if(out)out.textContent='Добавляю целей: '+targets.length;for(const target_ref of targets){let r=await post('/api/targets/add',{session_name:session,target_ref,download_media:downloadMedia,monitor_enabled:true});added.push(r.target||{target_ref})}toast('Добавлено целей: '+added.length);await loadTargets();await loadTargetOptionsFor(prefix,false);if(startLive){if(prefix==='watchdog'){await post('/api/service/start',{name:'watchdog'});toast('WatchDog live-запись запущена')}else{await post('/api/service/start',{name:'monitor'});await post('/api/service/start',{name:'downloader'});toast('Live-запись запущена')}await serviceStatus()}if(out)out.textContent=JSON.stringify({added,startLive},null,2);return added}
async function addTarget(){return addTargetsFrom('server',false)}
async function startSelectedLive(prefix='server'){return addTargetsFrom(prefix,true)}
async function pollSelectedOnce(prefix='server'){let session=targetSessionValue(prefix);let targets=selectedTargets(prefix);if(targets.length){await addTargetsFrom(prefix,false)}let out=$(`${prefix}ActionOut`)||$('serverActionOut')||$('dbActionOut');if(out)out.textContent='Опрос Telegram и докачка...';let scan=await post('/api/monitor/scan-once',{session_name:session,target_refs:targets});let down=await post('/api/downloader/run-once',{session_name:session});let report={scan,downloader:down};if(out)out.textContent=JSON.stringify(report,null,2);toast('Проверка завершена');await dbStats();await loadTargets();return report}
async function targetEnable(session_name,target_ref,enabled){await post('/api/targets/enable',{session_name,target_ref,enabled});await loadTargets()}
async function targetRemove(session_name,target_ref){await post('/api/targets/remove',{session_name,target_ref});await loadTargets()}

async function loadSessionManager(){if(!$('sessionsTable'))return;try{let r=await api('/api/sessions/list');let rows=(r.sessions||[]).map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.size)}</td><td>${esc(s.path)}</td><td><button class='ghost' onclick="checkSession('${esc(s.name)}')">проверить</button> <button class='secondary' onclick="selectSessionForTdataExport('${esc(s.name)}')">в tdata</button> <button class='danger' onclick="deleteSession('${esc(s.name)}')">удалить</button></td></tr>`).join('');$('sessionsTable').innerHTML=table(['Session','Size','Path','Действия'],rows)}catch(e){$('sessionsTable').textContent=e.message}}
function selectSessionForTdataExport(name){if($('tdataExportSession'))$('tdataExportSession').value=name;toast('Выбрана session для tdata: '+name)}
async function checkSession(name){try{let r=await api('/api/session/check?session='+encodeURIComponent(name));toast(r.message||r.status);await loadSessionManager();if($('loginOut'))$('loginOut').textContent=JSON.stringify(r,null,2)}catch(e){toast('Session error: '+e.message)}}
async function renderTdataResult(promise){let out=$('tdataOut');if(out)out.textContent='Импорт tdata запущен...';try{let r=await promise;if(out)out.textContent=JSON.stringify(r,null,2);toast(r.ok?'Session импортирована':(r.error||r.message||'Ошибка импорта'));await loadSessionManager();await refreshAll()}catch(e){if(out)out.textContent=e.message;toast('tdata: '+e.message)}}
function tdataImportBody(){return {session:$('tdataSession')?.value||'',mode:$('tdataMode')?.value||'new',tdata_path:$('tdataPath')?.value||'',password:$('tdataPassword')?.value||''}}
async function importDefaultTdata(){let r=await api('/api/session/tdata/default-path');if($('tdataPath'))$('tdataPath').value=r.path||'';let body=tdataImportBody();body.tdata_path=r.path||body.tdata_path;return renderTdataResult(post('/api/session/tdata/import',body))}
async function importTdataFolder(){return renderTdataResult(post('/api/session/tdata/import',tdataImportBody()))}
async function importTdataArchive(){let f=$('tdataArchive')?.files?.[0];if(!f){toast('Выбери архив tdata');return}let data=await new Promise((resolve,reject)=>{let reader=new FileReader();reader.onerror=()=>reject(reader.error||new Error('file read failed'));reader.onload=()=>resolve(String(reader.result||''));reader.readAsDataURL(f)});let body=tdataImportBody();body.archive={name:f.name,size:f.size,data_url:data};return renderTdataResult(post('/api/session/tdata/import',body))}

async function fillDesktopTdataPath(){let r=await api('/api/session/tdata/default-path');if($('tdataDesktopPath'))$('tdataDesktopPath').value=r.path||'';toast(r.exists?'Путь найден':'Путь подставлен, но папка может не существовать')}
function tdataExportBody(){return {session:$('tdataExportSession')?.value||'',mode:$('tdataExportMode')?.value||'current',output_dir:$('tdataExportOutput')?.value||'',password:$('tdataExportPassword')?.value||'',desktop_tdata_path:$('tdataDesktopPath')?.value||'',restart_desktop:($('tdataRestartDesktop')?.value||'1')==='1'}}
async function renderTdataExportResult(promise){let out=$('tdataExportOut');if(out)out.textContent='Экспорт session в tdata запущен...';try{let r=await promise;if(out)out.textContent=JSON.stringify(r,null,2);toast(r.ok?(r.installed?'tdata установлена':'tdata создана'):(r.error||r.message||'Ошибка экспорта tdata'));await loadSessionManager();await refreshAll()}catch(e){if(out)out.textContent=e.message;toast('session→tdata: '+e.message)}}
async function exportSelectedSessionTdata(){let body=tdataExportBody();body.install_desktop=false;return renderTdataExportResult(post('/api/session/tdata/export',body))}
async function installSelectedSessionTdata(){let body=tdataExportBody();body.install_desktop=true;if(!body.desktop_tdata_path){await fillDesktopTdataPath();body=tdataExportBody();body.install_desktop=true}let ok=confirm('Заменить Telegram Desktop tdata выбранной session? Будет создан backup старой tdata. Telegram Desktop будет закрыт.');if(!ok)return;return renderTdataExportResult(post('/api/session/tdata/export',body))}
async function restoreTdataBackup(){let backup=$('tdataBackupPath')?.value||'';if(!backup){toast('Укажи путь backup tdata');return}let body={backup_path:backup,desktop_tdata_path:$('tdataDesktopPath')?.value||'',restart_desktop:($('tdataRestartDesktop')?.value||'1')==='1'};let ok=confirm('Восстановить backup tdata в Telegram Desktop? Текущая tdata будет перенесена в отдельную папку.');if(!ok)return;return renderTdataExportResult(post('/api/session/tdata/restore',body))}
let QR_JOB_ID='';
function renderPhoneState(r){let lines=[];lines.push(phoneStatusLabel(r.status));if(r.message)lines.push(r.message);if(r.session)lines.push('Session: '+r.session);if(r.phone)lines.push('Phone: '+r.phone);if(r.status)lines.push('Status: '+r.status);if(r.code_error)lines.push('Код: '+r.code_error);if(r.password_error)lines.push('2FA: '+r.password_error);if(r.error)lines.push('Error: '+r.error);$('loginOut').textContent=lines.filter(Boolean).join('\n');let box=$('login2faBox');if(box){box.style.display=['password_required','password_invalid','password_submitted'].includes(r.status)?'block':'none'}if(r.id)$('loginJobId').value=r.id;if(r.phone_code_hash)$('loginCodeHash').value=r.phone_code_hash}
function phoneStatusLabel(status){return {starting:'Подключение',code_sent:'Код отправлен',code_submitted:'Проверяю код',code_invalid:'Неверный код',code_expired:'Код истёк',password_required:'Нужен пароль 2FA',password_invalid:'Неверный 2FA пароль',password_submitted:'Проверяю 2FA',authorized:'Вход выполнен',already_authorized:'Уже авторизовано',expired:'Время ожидания истекло',error:'Ошибка'}[status]||status||'неизвестно'}
async function pollPhoneLogin(){let id=$('loginJobId').value;if(!id)return;try{let r=await api('/api/session/login/status?id='+encodeURIComponent(id));renderPhoneState(r);if(['authorized','already_authorized'].includes(r.status)){toast('Вход выполнен');await loadSessionManager();await refreshAll();return}if(['expired','error','code_expired'].includes(r.status)){toast(r.message||r.status);return}setTimeout(pollPhoneLogin,1200)}catch(e){$('loginOut').textContent=e.message}}
async function sendLoginCode(){let box=$('login2faBox');if(box)box.style.display='none';$('loginJobId').value='';$('loginCodeHash').value='';let body={session:$('loginSession').value,phone:$('loginPhone').value};let r=await post('/api/session/send-code',body);renderPhoneState(r);toast(r.message||'Код отправлен');setTimeout(pollPhoneLogin,1200)}
async function confirmLoginCode(){let box=$('login2faBox');if(box)box.style.display='none';let body={id:$('loginJobId').value,session:$('loginSession').value,phone:$('loginPhone').value,code:$('loginCode').value,phone_code_hash:$('loginCodeHash').value};let r=await post('/api/session/confirm-code',body);renderPhoneState(r);if(r.status==='password_required'){if(box)box.style.display='block';toast('Код принят, нужен пароль 2FA');return}toast(r.message||r.status);setTimeout(pollPhoneLogin,800)}
async function confirmLoginPassword(){let body={id:$('loginJobId').value,session:$('loginSession').value,password:$('loginPassword').value};let r=await post('/api/session/confirm-password',body);renderPhoneState(r);toast(r.message||r.status);setTimeout(pollPhoneLogin,800)}
let QR_TIMER=null;
function qrStatusLabel(status){return {starting:'Запуск QR',waiting:'Ожидание скана',password_required:'Нужен пароль 2FA',password_invalid:'Неверный 2FA пароль',password_submitted:'Проверяю 2FA',authorized:'Готово',expired:'QR истёк',error:'Ошибка'}[status]||status||'неизвестно'}
function renderQrState(r){let proxy=r.proxy||{};let lines=[];lines.push(qrStatusLabel(r.status));if(r.message)lines.push(r.message);if(r.session)lines.push('Session: '+r.session);if(r.status)lines.push('Status: '+r.status);if(proxy.label)lines.push('Proxy: '+proxy.label);if(proxy.config_path)lines.push('Config: '+proxy.config_path);if(r.password_error)lines.push('2FA: '+r.password_error);if(r.error)lines.push('Error: '+r.error);$('qrOut').textContent=lines.filter(Boolean).join('\n');let box=$('qr2faBox');if(box){let need=['password_required','password_invalid','password_submitted'].includes(r.status);box.style.display=need?'block':'none'}if(r.url&&$('qrImageBox').innerHTML.indexOf('/api/session/qr/image')<0){$('qrImageBox').innerHTML=`<img src='/api/session/qr/image?id=${encodeURIComponent(QR_JOB_ID)}' alt='QR login' style='width:280px;max-width:100%;height:auto;background:#05050a;padding:0;border:1px solid #6040a8;border-radius:20px;box-shadow:0 18px 44px #0007'><p class='muted'>Можно также открыть URL вручную: <code>${esc(r.url)}</code></p>`}}
async function startQrLogin(){QR_JOB_ID='';let box=$('qr2faBox');if(box)box.style.display='none';if($('qrPassword'))$('qrPassword').value='';$('qrImageBox').innerHTML='<p class=muted>Создаю QR...</p>';let r=await post('/api/session/qr/start',{session:$('qrSession').value,timeout_sec:Number($('qrTimeout').value||120)});if(!r.id){renderQrState({...r,status:r.status||'error',message:r.error||r.message||'QR job не создан'});return}QR_JOB_ID=r.id;renderQrState(r);if(QR_TIMER)clearInterval(QR_TIMER);QR_TIMER=setInterval(()=>pollQrLogin(QR_JOB_ID),1200);await pollQrLogin(QR_JOB_ID)}
async function submitQrPassword(){if(!QR_JOB_ID){toast('QR-сеанс не найден');return}let pass=$('qrPassword').value;if(!pass){toast('Введи пароль 2FA');return}let r=await post('/api/session/qr/password',{id:QR_JOB_ID,password:pass});renderQrState(r);toast(r.message||r.status);if(QR_TIMER)clearInterval(QR_TIMER);QR_TIMER=setInterval(()=>pollQrLogin(QR_JOB_ID),1000);await pollQrLogin(QR_JOB_ID)}
async function pollQrLogin(id){if(!id)return;try{let r=await api('/api/session/qr/status?id='+encodeURIComponent(id));renderQrState(r);if(['authorized','expired','error'].includes(r.status)){if(QR_TIMER)clearInterval(QR_TIMER);await loadSessionManager();await refreshAll()}}catch(e){$('qrOut').textContent=e.message;if(QR_TIMER)clearInterval(QR_TIMER)}}


function onMessengerSessionChange(){APP.messageCache={};APP.currentChat=null;if($('messagesOut'))$('messagesOut').innerHTML='<p class=muted>Выбери чат.</p>';if($('chatTitle'))$('chatTitle').textContent='Чат не выбран';if($('chatSubTitle'))$('chatSubTitle').textContent='Выбери чат слева.';loadTargetOptionsFor('msg',false).catch(()=>{})}
function currentMsgKey(){let session=$('msgSession')?.value||'';let target=$('msgTarget')?.value||APP.currentChat||'';return session+'|'+target}
function sentPlainKey(session,target,id){return String(session||'')+'|'+String(target||'')+'|'+String(id||'')}
function saveSentPlainCache(){try{let keys=Object.keys(APP.sentPlainCache||{});if(keys.length>800){keys.sort((a,b)=>(APP.sentPlainCache[a].ts||0)-(APP.sentPlainCache[b].ts||0));for(const k of keys.slice(0,keys.length-800))delete APP.sentPlainCache[k]}localStorage.tgexportSentPlainCache=JSON.stringify(APP.sentPlainCache||{})}catch(_e){}}
function cacheSentPlain(session,target,ids,text,files,encrypted){let clean=String(text||'');let fileNames=(files||[]).map(f=>f.name).filter(Boolean);let label=clean||(fileNames.length?('📎 '+fileNames.join(', ')):'');for(const id of (ids||[])){if(Number(id)>0){APP.sentPlainCache[sentPlainKey(session,target,id)]={text:label,encrypted:!!encrypted,ts:Date.now()}}}saveSentPlainCache()}
function applySentPlain(session,target,m){let saved=APP.sentPlainCache[sentPlainKey(session,target,m.id)];if(saved&&m.out){m.text=saved.text||m.text||'';m.encrypted=!!saved.encrypted;m.decrypted=false;m.local_plain=true}return m}
function ztEnabled(){return !!$('msgZtEnabled')?.checked}
function ztKeyConfigured(){return !!(APP.config.zerotrace_message_key||APP.config.encryption_key)}
function renderDialogs(){let out=$('dialogsOut');if(!out)return;let filter=$('msgDialogKindFilter')?.value||'all';let items=APP.dialogOptions||[];let filtered=items.filter(d=>filter==='all'||normalizeTargetKind(d.kind)===filter);out.innerHTML=filtered.map(d=>{let u=String(d.username||'').replace(/^@/,'');let meta=[d.ref,u?('@'+u):'',targetKindLabel(d.kind),targetAudienceLabel(d),`${d.unread||0} unread`].filter(Boolean).join(' · ');return `<div class='chat-item' data-ref='${esc(d.ref)}' onclick='selectDialog(${jsq(d.ref)},${jsq(d.title||d.ref)})'><b>${esc(d.title||d.ref)}</b><div class='muted'>${esc(meta)}</div></div>`}).join('')||'<p class=muted>Нет чатов под выбранный фильтр</p>'}
async function loadDialogs(){let out=$('dialogsOut');if(!out)return;out.innerHTML='<p class=muted>Загрузка...</p>';try{let r=await api('/api/messenger/dialogs?session='+encodeURIComponent($('msgSession').value)+'&limit=300');APP.dialogOptions=r.dialogs||[];renderDialogs()}catch(e){out.innerHTML=`<p class=badtext>${esc(e.message)}</p>`}}
function backToDialogs(){let sh=$('messengerShell');if(sh)sh.classList.remove('chat-open')}
function selectDialog(ref,title=''){APP.currentChat=ref;if($('msgTarget'))$('msgTarget').value=ref;if($('chatTitle'))$('chatTitle').textContent=title||ref;if($('chatSubTitle'))$('chatSubTitle').textContent=ref;document.querySelectorAll('.chat-item').forEach(x=>x.classList.toggle('active',x.getAttribute('data-ref')===ref));let sh=$('messengerShell');if(sh)sh.classList.add('chat-open');loadMessages(false,false).catch(e=>{if($('messagesOut'))$('messagesOut').innerHTML=`<p class=badtext>${esc(e.message)}</p>`})}
function messageMediaHtml(m){if(!m.has_media)return '';let label=m.media_name||m.mime||'media';return `<div class='msg-media-actions'><button class='secondary' onclick='downloadMessageMedia(${Number(m.id)||0})'>Скачать/показать медиа</button><span class='muted'>${esc(label)} ${m.media_size_human?('· '+esc(m.media_size_human)):''}</span></div><div class='media-preview' id='media_${Number(m.id)||0}'></div>`}
function renderMessages(key){let box=$('messagesOut');if(!box)return;let messages=Object.values(APP.messageCache[key]||{}).sort((a,b)=>(Number(a.id)||0)-(Number(b.id)||0));let rows=messages.map(m=>`<div class='msg ${m.out?'out':'in'}' id='msg_${Number(m.id)||0}'><div class='msg-meta'>${esc(m.out?'Вы':(m.sender||''))} · ${esc(m.date||'')} ${m.encrypted?'<span class=badge>шифр</span>':''} ${m.decrypted?'<span class=badge>дешифровано</span>':''} ${m.has_media?'<span class=badge>media</span>':''}</div><div class='msg-text'>${esc(m.text||'')}</div>${messageMediaHtml(m)}</div>`).join('');box.innerHTML=rows||'<p class=muted>Нет сообщений</p>';box.scrollTop=box.scrollHeight}
async function loadMessages(incremental=false,force=false){let target=$('msgTarget')?.value||selectedTargets('msg')[0]||APP.currentChat;if(!target){toast('Выбери чат');return}if($('msgTarget'))$('msgTarget').value=target;let key=currentMsgKey();if(force)delete APP.messageCache[key];if(!APP.messageCache[key])APP.messageCache[key]={};let ids=Object.keys(APP.messageCache[key]).map(Number).filter(Boolean);let minId=incremental&&ids.length?Math.max(...ids):0;if($('messagesOut')&&!incremental)$('messagesOut').innerHTML='<p class=muted>Загружаю сообщения...</p>';try{let url='/api/messenger/messages?session='+encodeURIComponent($('msgSession').value)+'&target='+encodeURIComponent(target)+'&limit='+(incremental?80:80)+'&min_id='+encodeURIComponent(minId);let r=await api(url);for(let m of (r.messages||[])){m=applySentPlain($('msgSession').value,target,m);APP.messageCache[key][String(m.id)]=m}renderMessages(key)}catch(e){if(!incremental)$('messagesOut').innerHTML=`<p class=badtext>${esc(e.message)}</p>`;throw e}}
async function readAttachFiles(){let inp=$('sendFiles');let files=[...(inp?.files||[])];let out=[];for(const f of files){let data=await new Promise((resolve,reject)=>{let r=new FileReader();r.onerror=()=>reject(r.error||new Error('file read failed'));r.onload=()=>resolve(String(r.result||''));r.readAsDataURL(f)});out.push({name:f.name,type:f.type||'application/octet-stream',size:f.size,data_url:data})}return out}
async function sendMessage(){let files=await readAttachFiles();let encrypt=ztEnabled();if(encrypt&&!ztKeyConfigured()){toast('В настройках не задан ZeroTrace ключ');return}let session=$('msgSession').value;let target=$('msgTarget').value;let plainText=$('sendText').value;let body={session,target,text:plainText,encrypt,files,files_mode:encrypt?'zerotrace':'raw'};let r=await post('/api/messenger/send',body);let ids=(r.ids&&r.ids.length)?r.ids:(r.id?[r.id]:[]);cacheSentPlain(session,target,ids,plainText,files,encrypt);$('sendText').value='';if($('sendFiles'))$('sendFiles').value='';toast(files.length?'Отправлено сообщение/файлы':'Отправлено');await loadMessages(true,false)}
async function downloadMessageMedia(messageId){let target=$('msgTarget')?.value||APP.currentChat||'';let out=$('media_'+messageId);if(out)out.innerHTML='<span class=muted>Скачиваю...</span>';try{let r=await post('/api/messenger/media',{session:$('msgSession').value,target,message_id:messageId});let url=r.url;let name=esc(r.name||'file');let html='';if(r.kind==='image')html=`<a href='${esc(url)}' target='_blank'><img src='${esc(url)}' alt='${name}'></a>`;else if(r.kind==='video')html=`<video controls src='${esc(url)}'></video>`;else if(r.kind==='audio')html=`<audio controls src='${esc(url)}'></audio>`;else html=`<a class='button secondary' href='${esc(url)}' download='${name}'>Скачать ${name}</a>`;if(r.decrypted)html=`<span class='badge'>дешифровано</span>`+html;else if(r.decrypt_attempted)html=`<span class='badge'>ZeroTrace</span><span class='badtext'>Не расшифровано: ${esc(r.decrypt_error||'ключ не подошёл')}</span><br>`+html;if(out)out.innerHTML=html;else window.open(url,'_blank')}catch(e){if(out)out.innerHTML=`<span class=badtext>${esc(e.message)}</span>`;else toast(e.message)}}
async function startExport(){let targets=selectedTargets('export');if($('exportMode').value==='db'&&targets.length===0)targets=[''];if(targets.length===0){toast('Выбери хотя бы одну цель или введи вручную');return}for(const target of targets){let body={session:$('exportSession').value,target,target_mode:$('exportMode').value,format:$('exportFormat').value,date_from:$('exportFrom').value,date_to:$('exportTo').value,db_mode:$('exportDbMode').value,db_pick:$('exportDbPick').value,auto_upload:$('exportUpload').value==='1',encrypt_export:$('exportEncrypt').value==='1',embed_meta:$('exportMeta')?.value==='1'};await post('/api/export/start',body)}toast('Запущено задач экспорта: '+targets.length);await exportJobs()}
function exportProgressHtml(j){let total=Number(j.total||0),cur=Number(j.current||0);let pct=Number(j.percent||0);if(total>0)pct=Math.max(0,Math.min(100,Math.round(cur*100/total)));else if(j.status==='done')pct=100;let running=['queued','running'].includes(String(j.status||''));let ind=running&&total<=0;let label=total>0?`${cur}/${total} · ${pct}%`:(running?'работает…':(pct?`${pct}%`:''));return `<div class='progress-wrap'><div class='progress-track ${ind?'indeterminate':''}'><div class='progress-fill' style='width:${ind?42:pct}%'></div></div><div class='progress-label'>${esc(label||'—')}</div></div>`}
async function exportJobs(){if(!$('exportJobsOut'))return;let r=await api('/api/export/jobs');let rows=(r.jobs||[]).map(j=>`<tr><td>${esc(j.id)}</td><td>${esc(j.status)}</td><td>${exportProgressHtml(j)}</td><td>${esc(j.session)}</td><td>${esc(j.target||j.target_mode)}</td><td>${esc(j.format)}</td><td>${esc(j.stage||'')}</td><td>${esc(j.last_message)}</td><td>${esc(j.error)}</td><td>${esc(j.duration_sec||'')}</td><td>${jobControlHtml(j)}</td></tr>`).join('');$('exportJobsOut').innerHTML=table(['ID','Status','Progress','Session','Target','Format','Stage','Message','Error','Sec','Control'],rows)}
async function loadIncrementalTargets(dialogs=false){let session=targetSessionValue('incremental');if(!session)return;await loadTargetOptionsFor('incremental',dialogs);try{let saved=await api('/api/incremental/selection?session='+encodeURIComponent(session));let state=targetSelection('incremental');for(let k of Object.keys(state))delete state[k];for(let ref of (saved.targets||[]))state[String(ref)]=true;APP.targetSelectionSession.incremental=session;renderTargetOptionsFor('incremental');await incrementalJobs()}catch(e){toast('Докачка: '+e.message)}}
function incrementalTargetItems(){let refs=selectedTargets('incremental');let opts=APP.targetOptions.incremental||[];return refs.map(ref=>{let x=opts.find(o=>String(o.ref)===String(ref))||{};return {ref,title:x.title||ref,kind:x.kind||'unknown',username:x.username||''}})}
async function saveIncrementalSelection(silent=false){let session=targetSessionValue('incremental');if(!session){if(!silent)toast('Выбери session');return []}let targets=incrementalTargetItems();if(!targets.length){if(!silent)toast('Выбери хотя бы одну цель');return []}let r=await post('/api/incremental/selection',{session,targets});if(!silent)toast('Набор докачки сохранён: '+(r.targets||[]).length);return r.targets||[]}
async function startIncrementalCatchup(){let session=targetSessionValue('incremental');let targets=incrementalTargetItems();if(!session||!targets.length){toast('Выбери session и цели');return}await post('/api/incremental/start',{session,targets,download_media:$('incrementalMedia')?.value!=='0'});toast('Серверная докачка запущена');await incrementalJobs()}
async function incrementalJobs(){if(!$('incrementalJobsOut'))return;let session=targetSessionValue('incremental');try{let r=await api('/api/incremental/jobs?session='+encodeURIComponent(session||''));let rows=(r.jobs||[]).map(j=>`<tr><td>${esc(j.started_at||'')}</td><td>${esc(j.status||'')}</td><td>${esc((j.targets||[]).join(', '))}</td><td>${Number(j.indexed_messages||0)}</td><td>${Number(j.downloaded_media||0)}</td><td>${Number(j.skipped_media||0)}</td><td>${esc(j.last_message||j.error||'')}</td><td>${jobControlHtml(j)}</td></tr>`).join('');$('incrementalJobsOut').innerHTML=table(['Start','Status','Targets','Messages','Downloaded','Skipped','State','Control'],rows)}catch(e){$('incrementalJobsOut').textContent=e.message}}
async function scanLinks(){let targets=selectedTargets('scan');if(targets.length===0){toast('Выбери или введи стартовую цель');return}let out=$('scanLinksOut');out.innerHTML='<p class=muted>Сканирование запущено...</p>';for(const start_target of targets){let body={session_name:$('scanSession').value,start_target,max_depth:Number($('scanDepth').value||2),limit_per_chat:Number($('scanLimit').value||500),max_results:Number($('scanMaxResults').value||100)};await post('/api/scanner/links',body)}toast('Сканирование завершено: '+targets.length);await loadScanResults()}
async function loadScanResults(){if(!$('scanLinksOut'))return;try{let session=$('scanSession')?.value||'';let r=await api('/api/scanner/discovered?limit=500&session='+encodeURIComponent(session));let rows=(r.items||[]).map(x=>{let u=String(x.username||'').replace(/^@/,'');let link=u?`<a class='button secondary' href='https://t.me/${encodeURIComponent(u)}' target='_blank' rel='noopener'>t.me/${esc(u)}</a>`:`<span class='muted'>private</span>`;return `<tr><td>${esc(x.session_name)}</td><td>${esc(x.found_ref)}</td><td>${esc(x.title)}</td><td>${u?'@'+esc(u):''}</td><td>${esc(x.kind)}</td><td>${esc(targetAudienceLabel(x)||'—')}</td><td>${esc(x.depth)}</td><td>${esc(x.via)}</td><td>${link}</td></tr>`}).join('');$('scanLinksOut').innerHTML=table(['Session','Ref','Title','Username','Kind','Audience','Depth','Via','Public link'],rows)}catch(e){$('scanLinksOut').textContent=e.message}}
function renderReport(outId,report){let out=$(outId);if(!out)return;out.textContent=JSON.stringify(report,null,2)}
async function scanLocal(){let root=$('scanRoot').value;let r=await post('/api/reconcile/local',{roots:root?[root]:[]});let rows=Object.entries(r.report||{}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(Array.isArray(v)?v.join(', '):v)}</td></tr>`).join('');$('scanLocalOut').innerHTML=table(['Поле','Значение'],rows,'compact');await dbStats()}
async function dbReconcileLocal(){let r=await post('/api/reconcile/local',{});renderReport('dbActionOut',r.report||r);toast('Локальная проверка завершена');await dbStats();await loadDbTable()}
async function dbReconcileTelegram(){let session=$('dbSession')?.value||'';let targets=selectedTargets('db');let limit=Number($('dbLimit')?.value||1000);let out=$('dbActionOut');if(out)out.textContent='Проверяю файлы, потом Telegram-сообщения...';let r=await post('/api/reconcile/telegram',{session_name:session,target_refs:targets,limit});renderReport('dbActionOut',r.report||r);toast('Telegram-проверка завершена');await dbStats();await loadDbTable()}
async function runDownloaderOnce(){let session=$('dbSession')?.value||$('targetSession')?.value||'';let r=await post('/api/downloader/run-once',{session_name:session});renderReport('dbActionOut',r);toast('Очередь докачки обработана');await dbStats();await loadDbTable()}
async function dbInit(){let r=await post('/api/db/init',{});toast('DB init: '+r.db_path);await dbStats();await loadDbTables()}
async function dbStats(){if(!$('dbStatsOut'))return;try{let r=await api('/api/db/stats');let rows=Object.entries({...r.stats,...r.queue}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('');$('dbStatsOut').innerHTML=table(['Metric','Value'],rows,'compact')}catch(e){$('dbStatsOut').textContent=e.message}}
async function retryFailed(){let r=await post('/api/queue/retry_failed',{});toast('Requeued: '+r.requeued);await dbStats()}
async function loadDbTables(force=true){if(!$('dbTableSelect'))return;try{let current=$('dbTableSelect').value;let r=await api('/api/db/tables');let opts=(r.tables||[]).map(t=>`<option value='${esc(t)}'>${esc(t)}</option>`).join('');if($('dbTableSelect').innerHTML!==opts){$('dbTableSelect').innerHTML=opts;if(current)$('dbTableSelect').value=current}if(force)await loadDbTable()}catch(e){console.error(e)}}
async function loadDbTable(){let t=$('dbTableSelect').value;if(!t)return;let r=await api('/api/db/table?name='+encodeURIComponent(t)+'&limit=100');let cols=(r.columns||[]).map(c=>c.name);let rows=(r.rows||[]).map(row=>`<tr>${cols.map(c=>`<td ${c!=='id'?'contenteditable=true':''} onblur="saveCell('${esc(t)}','${esc(row.id)}','${esc(c)}',this.textContent)" onkeydown="if(event.key==='Enter'){event.preventDefault();this.blur()}">${esc(row[c]??'')}</td>`).join('')}</tr>`).join('');$('dbTableOut').innerHTML=table(cols,rows)}
async function saveCell(tableName,rowId,column,value){if(column==='id'||!rowId)return;try{await post('/api/db/update',{table:tableName,row_id:Number(rowId),column,value});toast('DB saved')}catch(e){toast('DB error: '+e.message)}}
async function saveZeroTraceCompression(){let body={mode:$('ztCompressionMode').value,level:Number($('ztCompressionLevel').value||3)};await post('/api/config/zerotrace-compression',body);toast('ZeroTrace config saved');APP.config={...APP.config,...body}}
async function ztKeyGen(){let r=await post('/api/zerotrace/key',{});$('ztKey').value=r.key;toast('Ключ создан')}
async function ztTextEncrypt(){let r=await post('/api/zerotrace/text-encrypt',{text:$('ztTextIn').value,key:(APP.config.zerotrace_message_key||APP.config.encryption_key||'')});$('ztTextOut').value=r.text||''}
async function ztTextDecrypt(){let r=await post('/api/zerotrace/text-decrypt',{text:$('ztTextIn').value,key:(APP.config.zerotrace_message_key||APP.config.encryption_key||'')});$('ztTextOut').value=r.text||''}
async function ztFileEncrypt(){let r=await post('/api/zerotrace/encrypt',{source:$('ztSource').value,out:$('ztOut').value,key:$('ztKey').value,compression:$('ztCompressionMode').value,level:Number($('ztCompressionLevel').value||3)});$('ztOutText').innerHTML=table(['Поле','Значение'],Object.entries(r).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(typeof v==='object'?JSON.stringify(v):v)}</td></tr>`).join(''),'compact')}
async function ztFileDecrypt(){let r=await post('/api/zerotrace/decrypt',{container:$('ztRestoreSource').value,out:$('ztRestore').value,key:$('ztKey').value});$('ztOutText').innerHTML=table(['Поле','Значение'],Object.entries(r).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(typeof v==='object'?JSON.stringify(v):v)}</td></tr>`).join(''),'compact')}
async function saveWatchdogSettings(){let interval=Number($('watchdogInterval')?.value||30);await post('/api/config/update',{watchdog_interval_sec:interval});toast('WatchDog interval saved')}
async function loadServiceLog(){await loadLogs()}
async function loadLogs(){if(!$('logsOut')&&!$('watchdogLogOut'))return;let service=$('logService')?.value||'';let level=$('logLevel')?.value||'';let q=$('logQuery')?.value||'';let limit=$('logLimit')?.value||80;let r=await api('/api/service/log?limit='+encodeURIComponent(limit)+'&service='+encodeURIComponent(service)+'&level='+encodeURIComponent(level)+'&q='+encodeURIComponent(q));let rows=(r.items||[]).map(x=>`<tr><td>${esc(x.created_at)}</td><td>${esc(x.service_name)}</td><td>${esc(x.level)}</td><td>${esc(x.message)}</td></tr>`).join('');let html=table(['Time','Service','Level','Message'],rows);if($('logsOut'))$('logsOut').innerHTML=html;if($('watchdogLogOut'))$('watchdogLogOut').innerHTML=html}
function downloadLogs(){let service=$('logService')?.value||'';let level=$('logLevel')?.value||'';let q=$('logQuery')?.value||'';window.location='/api/logs/download?service='+encodeURIComponent(service)+'&level='+encodeURIComponent(level)+'&q='+encodeURIComponent(q)}
async function clearLogs(){if(!confirm('Очистить служебные логи?'))return;await post('/api/logs/clear',{});toast('Логи очищены');await loadLogs()}
function proxyFormBody(){return {proxy_enabled:$('proxyEnabled').value==='1',proxy_mode:$('proxyMode').value,proxy_host:$('proxyHost').value,proxy_port:Number($('proxyPort').value||0),proxy_username:$('proxyUsername').value,proxy_password:$('proxyPassword').value,proxy_rdns:$('proxyRdns').value==='1',proxy_secret:$('proxySecret').value,proxy_transport:$('proxyTransport')?.value||'auto',proxy_timeout_sec:Number($('proxyTimeout')?.value||25),proxy_retry_delay_sec:Number($('proxyRetryDelay')?.value||1),session_name:$('proxyTestSession')?.value||$('msgSession')?.value||''}}
async function saveProxySettings(){let body=proxyFormBody();delete body.session_name;let r=await post('/api/config/update',body);APP.config=r.config||{...APP.config,...body};toast('Прокси сохранён')}
async function testProxy(){let out=$('proxyOut');if(out)out.innerHTML='<div class=status-chip>Проверяю TCP и Telegram...</div>';let r=await post('/api/proxy/test',proxyFormBody());if(out)out.innerHTML=Object.entries(r).map(([k,v])=>`<div class='status-chip'><b>${esc(k)}</b><div class='muted'>${esc(typeof v==='object'?JSON.stringify(v,null,2):v)}</div></div>`).join('')}
async function loadFullConfig(){let r=await api('/api/config/export');$('configText').value=r.text||''}
async function saveFullConfig(){let text=$('configText').value||'';await post('/api/config/import',{text});toast('config.yaml saved');await refreshAll()}
async function uploadConfigFile(){let f=$('configFile').files[0];if(!f){toast('Выбери файл config.yaml');return}let text=await f.text();await post('/api/config/upload',{filename:f.name,text});toast('config file uploaded');await refreshAll()}
function downloadConfig(){window.location='/api/config/download'}
function drawTraffic(samples){let c=$('trafficCanvas');if(!c)return;let ctx=c.getContext('2d');let dpr=window.devicePixelRatio||1;let rect=c.getBoundingClientRect();if(rect.width>0){c.width=Math.floor(rect.width*dpr);c.height=Math.floor(rect.height*dpr);ctx.scale(dpr,dpr)}let w=rect.width||c.width,h=rect.height||c.height;ctx.clearRect(0,0,w,h);ctx.fillStyle='#08080c';ctx.fillRect(0,0,w,h);ctx.strokeStyle='rgba(227,34,61,.18)';ctx.lineWidth=1;for(let i=0;i<6;i++){let y=22+i*(h-46)/5;ctx.beginPath();ctx.moveTo(44,y);ctx.lineTo(w-18,y);ctx.stroke()}let vals=(samples||[]).map(x=>Number(x.rx_bps||0));let max=Math.max(1,...vals);ctx.fillStyle='#9d919a';ctx.font='13px ui-monospace,Consolas,monospace';ctx.fillText(formatRate(max),48,18);ctx.fillText('0 B/s',48,h-10);ctx.fillText('TgExport RX',10,36);if(vals.length<2)return;ctx.strokeStyle='#ff3652';ctx.lineWidth=3;ctx.beginPath();vals.forEach((v,i)=>{let x=44+i*(w-68)/Math.max(1,vals.length-1);let y=h-24-(v/max)*(h-56);if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y)});ctx.stroke();ctx.lineTo(w-24,h-24);ctx.lineTo(44,h-24);ctx.closePath();ctx.fillStyle='rgba(227,34,61,.13)';ctx.fill()}
function formatRate(v){let u=['B/s','KB/s','MB/s','GB/s'];let n=Number(v||0),i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return (i? n.toFixed(1):Math.round(n))+' '+u[i]}
async function refreshTrafficChart(){try{let r=await api('/api/traffic/history?limit=60');let cur=r.current||{};$('trafficNow')&&($('trafficNow').textContent='сейчас: '+(cur.rx_human||formatRate(cur.rx_bps))+' · источник: только TgExport export/downloader jobs');drawTraffic(r.samples||[])}catch(e){console.error(e)}}
async function renderPaths(){try{let st=await api('/api/status');let rows=Object.entries(st.paths||{}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('');$('pathsOut')&&($('pathsOut').innerHTML=table(['Путь','Значение'],rows,'compact'))}catch(e){}}
async function loadFiles(force=true){if(!$('filesOut'))return;try{let root=$('fileRoot')?.value||'data';let path=$('filePath')?.value||'';let r=await api('/api/files/list?root='+encodeURIComponent(root)+'&path='+encodeURIComponent(path));let rows=(r.items||[]).map(x=>`<tr><td>${x.is_dir?'📁':'📄'}</td><td>${esc(x.name)}</td><td>${esc(x.size_human||'')}</td><td>${esc(x.modified||'')}</td></tr>`).join('');$('filesOut').innerHTML=table(['','Name','Size','Modified'],rows)}catch(e){$('filesOut').textContent=e.message}}
window.addEventListener('resize',()=>refreshTrafficChart());build();renderPaths();setInterval(refreshAll,5000);setInterval(()=>{if((APP.CURRENT_MODULE||localStorage.tgexportModule)==='export')exportJobs().catch(()=>{});if((APP.CURRENT_MODULE||localStorage.tgexportModule)==='incremental')incrementalJobs().catch(()=>{})},1500);

'''
    return js.replace("__DASH_VER__", json.dumps(DASHBOARD_VERSION))


class _GuardedTelegramClient:
    """Delegate Telethon while owning one tokenized NØXIS session lease.

    ``exclusive_session`` coordinates with the unified live connection itself,
    so releasing this wrapper can only release the exact pause lease created for
    this request. A stale request from an old account can never resume a newly
    selected Telegram session.
    """

    def __init__(self, client: Any, guard: Any) -> None:
        self._client = client
        self._guard = guard
        self._released = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    async def disconnect(self) -> None:
        if self._released:
            return
        try:
            await self._client.disconnect()
        finally:
            self._released = True
            self._guard.__exit__(None, None, None)


async def _telegram_client(session_name: str):
    try:
        import telethon  # noqa: F401
    except Exception as exc:
        raise RuntimeError(f"Telethon не установлен: {exc}") from exc
    cfg = load_config()
    validate_telegram_credentials(cfg)
    clean_session = require_session(session_name)
    session_file = session_path(clean_session)

    guard = None
    client = None
    try:
        from session_guard import exclusive_session
        from .telegram_client import connect_telegram_client

        # The guard acquires an exact per-session live pause lease before the OS
        # lock. No separate pause/resume counter exists here anymore.
        guard = exclusive_session(session_file, owner="NØXIS Telegram request", wait=True, timeout=8.0, coordinate_live=True)
        guard.__enter__()
        client = await connect_telegram_client(
            str(session_file.with_suffix("")),
            cfg.api_id,
            cfg.api_hash,
            proxy_settings=dict(cfg.raw or {}),
            log=lambda m: _require_state().repo.service_log("telegram", m),
        )
        if not await client.is_user_authorized():
            raise RuntimeError(f"Telegram session is not authorized: {clean_session} ({session_file})")
        return _GuardedTelegramClient(client, guard)
    except Exception as exc:
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass
        if guard is not None:
            try:
                guard.__exit__(None, None, None)
            except Exception:
                pass
        raise RuntimeError(f"Telegram connect failed for session {clean_session}: {type(exc).__name__}: {exc}") from exc


def _run_async(coro):
    return asyncio.run(coro)


async def _proxy_telegram_probe(session_name: str, settings: dict[str, Any]) -> dict[str, Any]:
    cfg = load_config()
    validate_telegram_credentials(cfg)
    clean_session = require_session(session_name)
    spath = session_path(clean_session)
    from .telegram_client import connect_telegram_client
    from session_guard import exclusive_session

    attempts: list[str] = []
    with exclusive_session(spath, owner="NØXIS Telegram proxy probe", wait=True, timeout=10.0):
        client = await connect_telegram_client(
            str(spath.with_suffix("")),
            cfg.api_id,
            cfg.api_hash,
            proxy_settings=settings,
            log=lambda m: attempts.append(str(m)),
        )
        try:
            authorized = bool(await client.is_user_authorized())
            user = {}
            if authorized:
                me = await client.get_me()
                user = {
                    "id": getattr(me, "id", ""),
                    "username": getattr(me, "username", "") or "",
                    "first_name": getattr(me, "first_name", "") or "",
                    "phone": getattr(me, "phone", "") or "",
                }
            return {
                "ok": True,
                "session": clean_session,
                "authorized": authorized,
                "user": user,
                "transport_label": getattr(client, "_tgexport_proxy_label", ""),
                "attempts": attempts[-12:],
            }
        finally:
            await client.disconnect()


def _kind_from_entity(ent: Any) -> str:
    cls = type(ent).__name__
    if cls == "User":
        return "user"
    if cls == "Chat":
        return "group"
    if cls == "Channel":
        if bool(getattr(ent, "megagroup", False) or getattr(ent, "gigagroup", False)):
            return "group"
        return "channel"
    return "unknown"


def _title_from_entity(ent: Any, fallback: str = "") -> str:
    title = str(getattr(ent, "title", "") or "").strip()
    if title:
        return title
    first = str(getattr(ent, "first_name", "") or "").strip()
    last = str(getattr(ent, "last_name", "") or "").strip()
    name = (first + " " + last).strip()
    if name:
        return name
    username = str(getattr(ent, "username", "") or "").strip()
    if username:
        return "@" + username
    return fallback or str(getattr(ent, "id", "") or "")


async def _resolve_target_meta(session_name: str, target_ref: str) -> dict[str, Any]:
    async def _work(client: Any, _session: str) -> dict[str, Any]:
        from .entity_resolver import marked_peer_id, resolve_entity

        ent = await resolve_entity(client, _entity_ref(target_ref), log=lambda m: _require_state().repo.service_log("telegram_resolve", m))
        username = str(getattr(ent, "username", "") or "").strip()
        ref = str(marked_peer_id(ent) or target_ref or getattr(ent, "id", ""))
        return {
            "target_ref": ref,
            "peer_id": int(marked_peer_id(ent) or 0) or None,
            "chat_id": int(getattr(ent, "id", 0) or 0) or None,
            "chat_title": _title_from_entity(ent, target_ref),
            "username": username,
            "kind": _kind_from_entity(ent),
        }

    used_live, value = await _run_on_live_client(session_name, _work, timeout=45.0)
    if used_live:
        return dict(value or {})

    client = await _telegram_client(session_name)
    try:
        return await _work(client, normalize_session_name(session_name))
    finally:
        await client.disconnect()


async def _run_on_live_client(
    session_name: str,
    callback,
    *,
    timeout: float = 90.0,
    fallback_on_callback_error: bool = True,
) -> tuple[bool, Any]:
    """Prefer the one long-lived Telegram client without opening another session.

    For read-only operations, callback errors may fall back to a guarded client.
    Send operations disable that behavior so a partially completed RPC is never
    repeated on a second transport.
    """
    from .telegram_live import LiveUnavailableError, manager as _live_manager

    live = _live_manager()
    clean = require_session(session_name)
    live.ensure_session(clean)
    ready = await asyncio.to_thread(live.wait_until_ready, clean, min(4.0, max(0.5, float(timeout))))
    if not ready:
        return False, None
    try:
        value = await asyncio.to_thread(live.run_with_client, callback, timeout=timeout, session_name=clean)
        return True, value
    except LiveUnavailableError:
        return False, None
    except Exception:
        if fallback_on_callback_error:
            return False, None
        raise


async def _dialogs_from_client(client: Any, limit: int) -> list[dict[str, Any]]:
    from .entity_resolver import marked_peer_id
    from .audience import extract_member_count

    out: list[dict[str, Any]] = []
    async for d in client.iter_dialogs(limit=max(1, min(1000, int(limit or 80)))):
        ent = d.entity
        username = getattr(ent, "username", "") or ""
        ref = str(marked_peer_id(ent) or getattr(ent, "id", ""))
        kind = _kind_from_entity(ent)
        member_count = extract_member_count(ent)
        # Dialog list is on the startup critical path. Never serialize dozens of
        # GetFullChannel/GetFullChat calls here just to decorate audience counts;
        # use the entity/cache value and let scanner/catalog enrichment fill it
        # later. This keeps first paint close to an ordinary Telegram client.
        out.append({
            "id": getattr(ent, "id", ""),
            "peer_id": marked_peer_id(ent),
            "ref": ref,
            "username": username,
            "title": d.name or _title_from_entity(ent, ref),
            "kind": kind,
            "unread": getattr(d, "unread_count", 0),
            "member_count": member_count,
        })
    return out


async def _dialogs(session_name: str, limit: int = 80) -> list[dict[str, Any]]:
    async def _live_work(client: Any, _session: str) -> list[dict[str, Any]]:
        return await _dialogs_from_client(client, limit)

    used_live, value = await _run_on_live_client(session_name, _live_work, timeout=90.0)
    if used_live:
        dialogs = list(value or [])
    else:
        client = await _telegram_client(session_name)
        try:
            dialogs = await _dialogs_from_client(client, limit)
        finally:
            await client.disconnect()
    try:
        repo = _require_state().repo
        for item in dialogs:
            repo.remember_target_metadata(
                session_name=session_name,
                target_ref=str(item.get("ref") or ""),
                chat_id=(int(item.get("id")) if str(item.get("id") or "").lstrip("-").isdigit() else None),
                chat_title=str(item.get("title") or ""),
                username=str(item.get("username") or ""),
                kind=str(item.get("kind") or "unknown"),
                source="telegram_dialogs",
                member_count=item.get("member_count"),
            )
    except Exception:
        pass
    return dialogs


async def _contacts_from_client(client: Any, limit: int) -> list[dict[str, Any]]:
    from telethon import functions  # type: ignore
    from .entity_resolver import marked_peer_id

    result = await client(functions.contacts.GetContactsRequest(hash=0))
    out: list[dict[str, Any]] = []
    for user in list(getattr(result, "users", []) or [])[: max(1, min(5000, int(limit or 1000)))]:
        ref = str(marked_peer_id(user) or getattr(user, "id", "") or "")
        if not ref:
            continue
        out.append({
            "id": getattr(user, "id", ""),
            "peer_id": marked_peer_id(user),
            "ref": ref,
            "username": str(getattr(user, "username", "") or ""),
            "title": _title_from_entity(user, ref),
            "kind": "user",
        })
    return out


async def _contacts(session_name: str, limit: int = 1000) -> list[dict[str, Any]]:
    async def _live_work(client: Any, _session: str) -> list[dict[str, Any]]:
        return await _contacts_from_client(client, limit)

    used_live, value = await _run_on_live_client(session_name, _live_work, timeout=90.0)
    if used_live:
        return list(value or [])
    client = await _telegram_client(session_name)
    try:
        return await _contacts_from_client(client, limit)
    finally:
        await client.disconnect()


def _zt_auto_decrypt_enabled() -> bool:
    raw = (load_config().raw or {}).get("ztmsg_auto_decrypt", True)
    return raw if isinstance(raw, bool) else str(raw).strip().lower() in {"1", "true", "yes", "on", "да"}


def _zt_message_model(text: str, key: str = "") -> dict[str, Any]:
    from ztmsg import is_ztmsg, process_ztmsg_text

    raw = str(text or "")
    if not is_ztmsg(raw):
        return process_ztmsg_text(raw, "").to_dict()
    if not _zt_auto_decrypt_enabled():
        return process_ztmsg_text(raw, "").to_dict()
    fallback = None
    for candidate in _zt_keys(key):
        result = process_ztmsg_text(raw, candidate)
        if fallback is None:
            fallback = result
        if result.decrypted:
            return result.to_dict()
    return (fallback or process_ztmsg_text(raw, "")).to_dict()


def _try_decrypt_ztmsg(text: str, key: str = "") -> tuple[str, bool, bool]:
    model = _zt_message_model(text, key)
    return str(model.get("display_text") or ""), bool(model.get("is_encrypted")), bool(model.get("decrypted"))


def _message_media_info(m: Any) -> dict[str, Any]:
    if not getattr(m, "media", None):
        return {"has_media": False, "media_kind": ""}
    file = getattr(m, "file", None)
    name = ""
    size = 0
    mime = ""
    try:
        name = str(getattr(file, "name", "") or "")
        size = int(getattr(file, "size", 0) or 0)
        mime = str(getattr(file, "mime_type", "") or "")
        ext = str(getattr(file, "ext", "") or "")
        if not name and ext:
            name = f"media_{int(getattr(m, 'id', 0) or 0)}{ext}"
    except Exception:
        pass
    if getattr(m, "photo", None):
        mime = mime or "image/jpeg"
        name = name or f"photo_{int(getattr(m, 'id', 0) or 0)}.jpg"
    kind = "file"
    if mime.startswith("image/"):
        kind = "image"
    elif mime.startswith("video/"):
        kind = "video"
    elif mime.startswith("audio/"):
        kind = "audio"
    elif name:
        kind = _file_kind(Path(name))
    return {
        "has_media": True,
        "media_name": name or f"media_{int(getattr(m, 'id', 0) or 0)}",
        "media_size": size,
        "media_size_human": _human_size(size),
        "mime": mime,
        "media_kind": kind,
    }


async def _messages_from_client(client: Any, target: str, limit: int, key: str, min_id: int) -> list[dict[str, Any]]:
    from .entity_resolver import resolve_entity

    entity = await resolve_entity(client, _entity_ref(target), log=lambda m: _require_state().repo.service_log("telegram_resolve", m))
    out: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {"limit": max(1, min(500, int(limit or 80)))}
    if int(min_id or 0) > 0:
        kwargs["min_id"] = int(min_id)
    async for m in client.iter_messages(entity, **kwargs):
        raw_text = str(m.message or "")
        model = _zt_message_model(raw_text, key)
        if model.get("is_encrypted"):
            try:
                from ztmsg import audit_ztmsg
                audit_ztmsg("telegram", target, getattr(m, "id", 0), model)
            except Exception:
                pass
        row = {
            "id": m.id,
            "date": str(m.date),
            "out": bool(m.out),
            "sender": str(getattr(m, "sender_id", "") or ""),
            "text": str(model.get("display_text") or ""),
            "display_text": str(model.get("display_text") or ""),
            "raw_text": raw_text,
            "encrypted": bool(model.get("is_encrypted")),
            "is_encrypted": bool(model.get("is_encrypted")),
            "encryption_format": str(model.get("encryption_format") or ""),
            "decrypted": bool(model.get("decrypted")),
            "needs_key": bool(model.get("needs_key")),
            "ztmsg_error": str(model.get("error") or ""),
        }
        row.update(_message_media_info(m))
        out.append(row)
    return out


async def _messages(session_name: str, target: str, limit: int = 80, key: str = "", min_id: int = 0) -> list[dict[str, Any]]:
    async def _live_work(client: Any, _session: str) -> list[dict[str, Any]]:
        return await _messages_from_client(client, target, limit, key, min_id)

    used_live, value = await _run_on_live_client(session_name, _live_work, timeout=120.0)
    if used_live:
        return list(value or [])
    client = await _telegram_client(session_name)
    try:
        return await _messages_from_client(client, target, limit, key, min_id)
    finally:
        await client.disconnect()


def _entity_ref(target: str) -> Any:
    raw = str(target or "").strip()
    if re.fullmatch(r"-?\d+", raw):
        try:
            return int(raw)
        except Exception:
            return raw
    return raw


def _safe_upload_filename(name: str) -> str:
    raw = Path(str(name or "file.bin")).name
    cleaned = re.sub(r"[^0-9A-Za-zА-Яа-яЁё_. @()\-]+", "_", raw).strip(" ._")
    return cleaned or "file.bin"


def _decode_data_url(data_url: str) -> bytes:
    raw = str(data_url or "")
    if "," in raw and raw.lower().startswith("data:"):
        raw = raw.split(",", 1)[1]
    return base64.b64decode(raw, validate=False)


def _zt_keys(extra: str = "") -> list[str]:
    cfg_raw = load_config().raw or {}
    vals = [extra, str(cfg_raw.get("zerotrace_message_key") or ""), str(cfg_raw.get("encryption_key") or "")]
    out: list[str] = []
    for v in vals:
        v = str(v or "").strip()
        if v and v not in out:
            out.append(v)
    return out


def _looks_like_zt_text(raw: str) -> bool:
    from ztmsg import is_ztmsg
    return is_ztmsg(str(raw or ""))


def _file_kind(path: Path) -> str:
    mime, _enc = mimetypes.guess_type(str(path))
    mime = mime or ""
    if mime.startswith("image/"):
        return "image"
    if mime.startswith("video/"):
        return "video"
    if mime.startswith("audio/"):
        return "audio"
    return "file"


def _messenger_download_root() -> Path:
    # Telegram media is durable user content, not a disposable runtime file.
    # Respect the configured storage_root so Gallery/Explorer and downloaders
    # always point at the same physical tree.
    root = load_config().downloads_dir / "Telegram"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _media_token(path: Path) -> str:
    root = _messenger_download_root()
    rel = Path(path).resolve().relative_to(root)
    return base64.urlsafe_b64encode(str(rel).encode("utf-8")).decode("ascii").rstrip("=")


def _path_from_media_token(token: str) -> Path:
    raw = str(token or "")
    raw += "=" * (-len(raw) % 4)
    rel = base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8")
    root = _messenger_download_root()
    path = (root / rel).resolve()
    if path != root and root not in path.parents:
        raise PermissionError("bad media token")
    if not path.exists() or not path.is_file():
        raise FileNotFoundError("media file not found")
    return path


def _pick_download_result(path: Path) -> Path:
    path = Path(path)
    if path.is_file():
        return path
    files = [x for x in path.rglob("*") if x.is_file()]
    files.sort(key=lambda x: (0 if _file_kind(x) != "file" else 1, str(x).lower()))
    if not files:
        raise FileNotFoundError("decrypted container is empty")
    return files[0]


def _cached_message_media(root: Path) -> tuple[Path | None, bool]:
    root = Path(root)
    if not root.exists():
        return None, False
    decrypted_root = root / "decrypted"
    if decrypted_root.exists():
        decrypted = [p for p in decrypted_root.rglob("*") if p.is_file() and not p.name.endswith((".part", ".tmp"))]
        decrypted.sort(key=lambda p: (0 if _file_kind(p) == "image" else 1, str(p).lower()))
        if decrypted:
            return decrypted[0], True
    direct = [p for p in root.iterdir() if p.is_file() and not p.name.endswith((".part", ".tmp"))]
    direct.sort(key=lambda p: (0 if _file_kind(p) == "image" else 1, str(p).lower()))
    if direct:
        return direct[0], False
    return None, False


def _looks_like_zt_container_file(path: Path) -> bool:
    """Best-effort ZeroTrace container detector for Telegram media.

    Telegram/proxy clients may strip or rename the original .zerotrace extension,
    so relying on the suffix alone makes encrypted photos/videos appear as an
    ordinary downloadable blob.  We inspect the first bytes and known text
    headers before deciding whether to auto-decrypt.
    """
    try:
        p = Path(path)
        if not p.exists() or not p.is_file():
            return False
        if p.suffix.lower() in {".zerotrace", ".zt", ".zt5"}:
            return True
        head = p.read_bytes()[:128]
        if head.startswith(b"ZEROTRACE5\x00"):
            return True
        for marker in (b"ZEROTRACE4", b"ZEROTRACE3"):
            if head.startswith(marker) or head.startswith(marker + b"\n"):
                return True
        # Some transfer layers may add UTF-8 BOM or whitespace around legacy text containers.
        txt = head.decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n")
        return txt.startswith("ZEROTRACE4") or txt.startswith("ZEROTRACE3")
    except Exception:
        return False


def _media_response_for_path(path: Path, *, decrypted: bool = False, decrypt_attempted: bool = False, decrypt_error: str = "", encrypted_source: str = "") -> dict[str, Any]:
    path = Path(path).resolve()
    mime, _ = mimetypes.guess_type(str(path))
    token = _media_token(path)
    quoted_token = urllib.parse.quote(token)
    quoted_name = urllib.parse.quote(path.name)
    return {
        "ok": True,
        "name": path.name,
        "size": path.stat().st_size,
        "size_human": _human_size(path.stat().st_size),
        "kind": _file_kind(path),
        "mime": mime or "application/octet-stream",
        "url": "/api/messenger/file?token=" + quoted_token,
        "download_url": "/api/messenger/file?download=1&name=" + quoted_name + "&token=" + quoted_token,
        "gallery": True,
        "decrypted": bool(decrypted),
        "decrypt_attempted": bool(decrypt_attempted),
        "decrypt_error": str(decrypt_error or ""),
        "encrypted_source": str(encrypted_source or ""),
    }


async def _download_message_media(session_name: str, target: str, message_id: int) -> dict[str, Any]:
    root = _messenger_download_root() / normalize_session_name(session_name) / re.sub(r"[^0-9A-Za-z_.-]+", "_", str(target or "chat")) / str(int(message_id))
    root.mkdir(parents=True, exist_ok=True)
    cached, cached_decrypted = _cached_message_media(root)
    if cached is not None:
        return _media_response_for_path(cached, decrypted=cached_decrypted, decrypt_attempted=cached_decrypted)

    async def _work(client: Any, _session: str) -> dict[str, Any]:
        from .entity_resolver import resolve_entity
        entity = await resolve_entity(client, _entity_ref(target), log=lambda m: _require_state().repo.service_log("telegram_resolve", m))
        msg = await client.get_messages(entity, ids=int(message_id))
        if not msg or not getattr(msg, "media", None):
            raise ValueError("В этом сообщении нет медиа")
        from .media_policy import media_access, purchased_media_candidates
        access = media_access(msg)
        if access.locked:
            stars = f" ({access.stars_amount} Stars)" if access.stars_amount else ""
            raise PermissionError(f"Платное медиа Telegram не куплено{stars}; скачивание пропущено")

        errors: list[str] = []
        path = None
        try:
            path = await client.download_media(msg, file=str(root))
        except Exception as exc:
            errors.append(f"message: {type(exc).__name__}: {exc}")
        if not path:
            candidates = purchased_media_candidates(msg)
            if len(candidates) == 1:
                try:
                    path = await client.download_media(candidates[0], file=str(root))
                except Exception as exc:
                    errors.append(f"paid-inner: {type(exc).__name__}: {exc}")
        if not path:
            document = getattr(getattr(msg, "media", None), "document", None) or getattr(msg, "document", None)
            if document is not None:
                try:
                    fallback = root / (str(getattr(getattr(msg, "file", None), "name", None) or f"message-{int(message_id)}.bin"))
                    path = await client.download_file(document, file=str(fallback))
                except Exception as exc:
                    errors.append(f"document: {type(exc).__name__}: {exc}")
        if not path:
            photo = getattr(getattr(msg, "media", None), "photo", None) or getattr(msg, "photo", None)
            if photo is not None:
                try:
                    path = await client.download_media(photo, file=str(root))
                except Exception as exc:
                    errors.append(f"photo: {type(exc).__name__}: {exc}")
        if not path:
            raise RuntimeError("Telegram media fallback исчерпан: " + " | ".join(errors[-4:]))
        out = Path(path).resolve()
        encrypted_source = str(out)
        decrypt_error = ""

        if _looks_like_zt_container_file(out):
            keys = _zt_keys()
            if keys:
                dec_root = root / "decrypted"
                dec_root.mkdir(parents=True, exist_ok=True)
                for key in keys:
                    # Keep attempts isolated: if one key is wrong, the next key should not
                    # collide with partial output from the previous attempt.
                    key_root = dec_root / (str(abs(hash(key)))[:12] or "key")
                    key_root.mkdir(parents=True, exist_ok=True)
                    try:
                        from crypto4_core import decrypt_container_to_path
                        # ZeroTrace decryption is CPU/file heavy. Never execute it on
                        # the realtime Telethon loop or incoming NewMessage events can
                        # stall while a large attachment is being opened.
                        res = await asyncio.to_thread(
                            decrypt_container_to_path,
                            str(out),
                            str(key_root),
                            key,
                            workers=max(1, min(4, os.cpu_count() or 1)),
                        )
                        if getattr(res, "ok", False):
                            dec_path = _pick_download_result(Path(getattr(res, "output_path", "") or key_root))
                            return _media_response_for_path(
                                dec_path,
                                decrypted=True,
                                decrypt_attempted=True,
                                encrypted_source=encrypted_source,
                            )
                        decrypt_error = str(getattr(res, "error", "")) or "wrong key or corrupted container"
                    except Exception as exc:
                        decrypt_error = f"{type(exc).__name__}: {exc}"
            else:
                decrypt_error = "ZeroTrace key is not configured"

            # Required behavior: only offer the encrypted container when auto-decrypt
            # was impossible or the key did not match. Do not raise a hard error.
            return _media_response_for_path(
                out,
                decrypted=False,
                decrypt_attempted=True,
                decrypt_error=decrypt_error or "wrong key or corrupted container",
                encrypted_source=encrypted_source,
            )

        return _media_response_for_path(out)

    used_live, value = await _run_on_live_client(session_name, _work, timeout=30 * 60.0)
    if used_live:
        return dict(value or {})

    client = await _telegram_client(session_name)
    try:
        return await _work(client, normalize_session_name(session_name))
    finally:
        await client.disconnect()


async def _send_message(session_name: str, target: str, text: str, encrypt_msg: bool = False, key: str = "", files: list[dict[str, Any]] | None = None, files_mode: str = "raw") -> dict[str, Any]:
    temp_paths: list[Path] = []

    async def _send_on_client(client: Any) -> dict[str, Any]:
        payload = str(text or "")
        encrypted = False
        if encrypt_msg:
            if not key:
                raise ValueError("Для ZTMSG5 нужен ключ в настройках")
            from ztmsg import encrypt_ztmsg
            payload = encrypt_ztmsg(payload, key)
            encrypted = True
        from .entity_resolver import resolve_entity
        entity = await resolve_entity(client, _entity_ref(target), log=lambda m: _require_state().repo.service_log("telegram_resolve", m))
        sent: list[int] = []
        raw_files = files or []
        if payload and not raw_files:
            msg = await client.send_message(entity, payload)
            sent.append(int(getattr(msg, "id", 0) or 0))
        elif not payload and not raw_files:
            raise ValueError("Нет текста или файлов для отправки.")
        if raw_files:
            upload_root = get_paths().data_root / "runtime" / "messenger_uploads" / f"{os.getpid()}_{int(time.time()*1000)}"
            upload_root.mkdir(parents=True, exist_ok=True)
            send_paths: list[Path] = []
            cfg = load_config()
            cfg_key = str((cfg.raw or {}).get("zerotrace_message_key") or (cfg.raw or {}).get("encryption_key") or "")
            file_key = key or cfg_key
            for idx, item in enumerate(raw_files[:20]):
                fname = _safe_upload_filename(str(item.get("name") or f"file_{idx}.bin"))
                dst = upload_root / fname
                dst.write_bytes(_decode_data_url(str(item.get("data_url") or item.get("data") or "")))
                temp_paths.append(dst)
                if str(files_mode or "raw").lower() == "zerotrace":
                    if not file_key:
                        raise ValueError("Для ZeroTrace-вложения нужен ключ в настройках.")
                    from crypto4_core import encrypt_path_to_container
                    enc_dir = upload_root / "encrypted"
                    enc_dir.mkdir(parents=True, exist_ok=True)
                    res = encrypt_path_to_container(
                        str(dst), str(enc_dir), file_key,
                        workers=max(1, min(4, os.cpu_count() or 1)),
                        compression_mode=str(cfg.zerotrace_compression_mode),
                        compression_level=int(cfg.zerotrace_compression_level),
                    )
                    if not getattr(res, "ok", False):
                        raise RuntimeError(getattr(res, "error", "ZeroTrace encrypt failed"))
                    enc_path = Path(str(getattr(res, "output_path", "")))
                    temp_paths.append(enc_path)
                    send_paths.append(enc_path)
                else:
                    send_paths.append(dst)
            sent_obj = await client.send_file(entity, [str(x) for x in send_paths], caption=(payload or None), force_document=True)
            if isinstance(sent_obj, list):
                sent.extend(int(getattr(x, "id", 0) or 0) for x in sent_obj)
            else:
                sent.append(int(getattr(sent_obj, "id", 0) or 0))
        return {
            "id": sent[0] if sent else 0,
            "ids": [x for x in sent if x],
            "encrypted": encrypted,
            "files": len(raw_files),
            "files_mode": files_mode,
        }

    try:
        async def _live_work(client: Any, _session: str) -> dict[str, Any]:
            return await _send_on_client(client)

        used_live, value = await _run_on_live_client(
            session_name, _live_work, timeout=180.0, fallback_on_callback_error=False
        )
        if used_live:
            result = dict(value or {})
            result["transport"] = "unified_live"
            return result

        client = await _telegram_client(session_name)
        try:
            result = await _send_on_client(client)
            result["transport"] = "guarded_fallback"
            return result
        finally:
            await client.disconnect()
    finally:
        for tp in temp_paths:
            try:
                tp.unlink(missing_ok=True)
            except Exception:
                pass


def _safe_file_root(root_name: str) -> Path:
    paths = get_paths()
    root_name = str(root_name or "data").strip().lower()
    if root_name in {"exports", "downloads", "zerotrace"}:
        # Keep the headless/legacy file browser on the same configurable roots
        # as NØXIS and the exporters.  In particular, a custom export_root must
        # not make finished exports disappear from the server-side explorer.
        try:
            from storage_paths import export_root, downloads_root, zerotrace_root
            resolver = {
                "exports": export_root,
                "downloads": downloads_root,
                "zerotrace": zerotrace_root,
            }[root_name]
            return Path(resolver(create=True)).expanduser().resolve()
        except Exception:
            pass
    roots = {
        "data": paths.data_root,
        "exports": paths.exports_dir,
        "downloads": paths.downloads_dir,
        "sessions": paths.sessions_dir,
        "zerotrace": paths.data_root / "zerotrace",
    }
    if root_name not in roots:
        raise ValueError("bad root")
    root = roots[root_name].expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe_join(root: Path, sub: str) -> Path:
    p = (root / str(sub or "")).expanduser().resolve()
    if p != root and root not in p.parents:
        raise PermissionError("path escapes root")
    return p


def _human_size(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    v = float(n or 0)
    for u in units:
        if v < 1024 or u == units[-1]:
            return f"{int(v)} {u}" if u == "B" else f"{v:.1f} {u}"
        v /= 1024
    return f"{v:.1f} TB"


def _resolved_config(cfg: Any) -> dict[str, Any]:
    raw = dict(cfg.raw or {})
    resolved = {
        "zerotrace_compression_mode": cfg.zerotrace_compression_mode,
        "zerotrace_compression_level": cfg.zerotrace_compression_level,
        "zerotrace_metadata_mode": cfg.zerotrace_metadata_mode,
        "traffic_profile": cfg.traffic_profile,
        "concurrency": cfg.concurrency,
        "download_batch_size": cfg.download_batch_size,
        "download_parallel": cfg.download_parallel,
        "turbo_download_enabled": cfg.turbo_download_enabled,
        "turbo_media_threshold_mb": cfg.turbo_media_threshold_mb,
        "turbo_media_streams": cfg.turbo_media_streams,
        "turbo_stream_budget": cfg.turbo_stream_budget,
        "telegram_username_resolve_mode": cfg.telegram_username_resolve_mode,
        "telegram_username_resolve_per_minute": cfg.telegram_username_resolve_per_minute,
        "telegram_username_resolve_burst": cfg.telegram_username_resolve_burst,
        "media_retry_limit": cfg.media_retry_limit,
        "media_retry_base_sec": cfg.media_retry_base_sec,
        "network_wait_interval_sec": cfg.network_wait_interval_sec,
        "monitor_limit_per_target": cfg.monitor_limit_per_target,
        "monitor_delay_sec": cfg.monitor_delay_sec,
        "tg_chunk_size": cfg.tg_chunk_size,
        "request_retries": cfg.request_retries,
        "transfer_request_retries": cfg.transfer_request_retries,
        "connection_retries": cfg.connection_retries,
        "flood_sleep_threshold": cfg.flood_sleep_threshold,
        "watchdog_paths": raw.get("watchdog_paths", []),
        "watchdog_interval_sec": raw.get("watchdog_interval_sec", 30),
        "zerotrace_message_key": raw.get("zerotrace_message_key", ""),
        "export_auto_upload": _as_bool(raw.get("export_auto_upload"), False),
        "export_meta_enabled": raw.get("export_meta_enabled", False),
        "incremental_encrypt_enabled": raw.get("incremental_encrypt_enabled", False),
        "incremental_meta_enabled": raw.get("incremental_meta_enabled", False),
        "export_meta_fields": raw.get("export_meta_fields", "exported_at,exported_target,export_session,telegram_queued_at,file_name,file_path"),
        "bot_control_enabled": raw.get("bot_control_enabled", False),
        "bot_admin_ids": raw.get("bot_admin_ids", ""),
        "proxy_enabled": bool(raw.get("proxy_enabled", False)),
        "proxy_mode": raw.get("proxy_mode", "none"),
        "proxy_host": raw.get("proxy_host", ""),
        "proxy_port": raw.get("proxy_port", 0),
        "proxy_username": raw.get("proxy_username", ""),
        "proxy_password": raw.get("proxy_password", ""),
        "proxy_rdns": raw.get("proxy_rdns", True),
        "proxy_secret": raw.get("proxy_secret", ""),
        "proxy_transport": raw.get("proxy_transport", "auto"),
        "proxy_timeout_sec": raw.get("proxy_timeout_sec", 25),
        "proxy_retry_delay_sec": raw.get("proxy_retry_delay_sec", 1),
        "log_level": raw.get("log_level", "info"),
        "log_retention_days": raw.get("log_retention_days", 30),
        "telegram_id_first": raw.get("telegram_id_first", True),
        "telegram_username_network_fallback": raw.get("telegram_username_network_fallback", False),
        "noxis_quick_background": __import__("noxis_quick").enabled(raw),
        "messenger_notifications": raw.get("messenger_notifications", True),
        "task_notifications": raw.get("task_notifications", True),
        "ztmsg_auto_decrypt": raw.get("ztmsg_auto_decrypt", True),
    }
    raw.update({k: v for k, v in resolved.items() if k not in raw})
    return raw

def _config_schema() -> list[dict[str, Any]]:
    """Human-readable settings metadata for the Web GUI settings screen."""
    return [
        {"key": "api_id", "title": "Telegram API ID", "type": "int", "variants": "число из my.telegram.org", "description": "Идентификатор приложения Telegram. Нужен для входа и работы с Telegram."},
        {"key": "api_hash", "title": "Telegram API hash", "type": "text", "variants": "32 hex-символа", "description": "Секрет приложения Telegram. Хранить приватно."},
        {"key": "bot_token", "title": "Bot token", "type": "text", "variants": "токен BotFather", "description": "Один бот используется для загрузки архивов в канал и для удалённого управления сервером TgExport."},
        {"key": "bot_control_enabled", "title": "Запускать Telegram-бот управления", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Если true, бот управления стартует вместе с сервером. В Telegram используйте /menu: бот пошагово спросит session, цель из избранного или ручной ввод, параметры и подтверждение."},
        {"key": "bot_admin_ids", "title": "Telegram ID администраторов бота", "type": "text", "variants": "ID через запятую", "description": "Кто может управлять сервером через бота. Лучше указать свой Telegram ID; если поле пустое, бот доступен любому, кто ему напишет."},
        {"key": "channel_id", "title": "Канал по умолчанию", "type": "text", "variants": "@channel, ссылка или numeric id", "description": "Цель по умолчанию для старых режимов и автозагрузки, если модуль её использует."},
        {"key": "noxis_vk_group_id", "title": "VK ID сообщества NØXIS", "type": "int", "variants": "положительный numeric id", "description": "ID сообщества/диалога VK, через который NØXIS подключается к своему серверу. Значение хранится в пользовательских настройках и не вшивается в клиент."},
        {"key": "ai_provider_mode", "title": "AI provider", "type": "select", "variants": "auto, endpoint, lmstudio, ollama", "options": ["auto", "endpoint", "lmstudio", "ollama"], "description": "Remote-only режим AI. NØXIS подключается к внешнему OpenAI-compatible API и не запускает inference локально."},
        {"key": "ai_endpoint_url", "title": "AI endpoint URL", "type": "text", "variants": "OpenAI-compatible /v1 URL", "description": "Ручной адрес внешнего AI API. Если пусто и выбран auto, NØXIS пробует LM Studio и Ollama."},
        {"key": "ai_endpoint_model", "title": "AI model", "type": "text", "variants": "ID модели", "description": "Имя/ID модели, опубликованной внешним AI runtime."},
        {"key": "ai_lmstudio_url", "title": "LM Studio URL", "type": "text", "variants": "обычно http://127.0.0.1:1234/v1", "description": "Адрес LM Studio для автодетекта. На Android можно указать LAN-адрес ПК."},
        {"key": "ai_ollama_url", "title": "Ollama URL", "type": "text", "variants": "обычно http://127.0.0.1:11434/v1", "description": "OpenAI-compatible адрес Ollama для автодетекта. На Android можно указать LAN-адрес ПК."},
        {"key": "export_root", "title": "Папка экспорта", "type": "text", "variants": "абсолютный или относительный путь", "description": "Куда складывать обычные экспорты и серверную докачку. Если пусто, используется storage_root/exports или стандартная папка exports."},
        {"key": "export_auto_upload", "title": "Автопереадресация экспортных пакетов", "type": "select", "variants": "true/false", "options": ["false", "true"], "description": "Если включено, новый полный экспорт по умолчанию отправляет готовый пакет в настроенный channel_id. В карточке экспорта это можно отключить для конкретного запуска."},
        {"key": "traffic_profile", "title": "Профиль трафика", "type": "select", "variants": "safe, balanced, fast, max", "options": ["safe", "balanced", "fast", "max"], "description": "Общий профиль скорости: влияет на параллельность скачивания, размер очереди и задержки мониторинга."},
        {"key": "concurrency", "title": "Параллельность экспорта", "type": "int", "variants": "1-32; обычно 5-8", "description": "Сколько медиа-задач старое ядро экспорта может вести параллельно. Слишком большие значения могут вызвать лимиты Telegram."},
        {"key": "download_batch_size", "title": "Размер пачки downloader", "type": "int", "variants": "1-200; обычно 12", "description": "Сколько задач докачки берётся из БД за один проход очереди."},
        {"key": "download_parallel", "title": "Параллельность downloader", "type": "int", "variants": "1-16; обычно 3", "description": "Сколько файлов очередь докачки может скачивать одновременно."},
        {"key": "turbo_download_enabled", "title": "Turbo media transfer", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Для крупных файлов использует несколько параллельных 512 KiB MTProto потоков одного файла. Desktop/server рекомендуется включить."},
        {"key": "turbo_media_threshold_mb", "title": "Turbo: порог размера", "type": "int", "variants": "1-4096 MiB", "description": "Файлы меньше порога скачиваются обычным Telethon download_media; крупные — striped downloader."},
        {"key": "turbo_media_streams", "title": "Turbo: потоков на файл", "type": "int", "variants": "1-16", "description": "Максимум параллельных MTProto диапазонов для одного большого файла."},
        {"key": "turbo_stream_budget", "title": "Turbo: transfer connections", "type": "int", "variants": "1-8 рекомендуется; выше 8 ограничивается NØXIS", "description": "Максимум независимых MTProto media-соединений. Полосы больше не складываются в один sender; общий пул выдаёт отдельное соединение каждой активной полосе."},
        {"key": "telegram_username_resolve_mode", "title": "Жёсткость username resolver", "type": "select", "variants": "cache_only, conservative, balanced, aggressive, max", "options": ["cache_only", "conservative", "balanced", "aggressive", "max"], "description": "Ограничивает дорогие ResolveUsername RPC. ID/entity-cache всегда предпочитаются. max остаётся ограниченным и учитывает FloodWait."},
        {"key": "telegram_username_resolve_per_minute", "title": "Username resolves / minute", "type": "int", "variants": "1-45", "description": "Жёсткий предел сетевых username-resolve. Даже max не превышает 45/min; shared cooldown после FloodWait применяется ко всем операциям с этой session."},
        {"key": "telegram_username_resolve_burst", "title": "Username resolve burst", "type": "int", "variants": "1-8", "description": "Сколько resolve-запросов разрешено коротким всплеском до плавного token-bucket ожидания; верхняя граница намеренно ограничена антифлудом."},
        {"key": "media_retry_limit", "title": "Попытки проблемного медиа", "type": "int", "variants": "1-10; рекомендуется 3", "description": "Сколько раз повторять ошибку конкретного файла. После лимита файл помечается skipped, а экспорт продолжается. Сетевая ошибка этот счётчик не расходует."},
        {"key": "media_retry_base_sec", "title": "Пауза между повторами медиа", "type": "int", "variants": "1-60 секунд", "description": "Базовая задержка между повторными попытками скачать недоступный файл."},
        {"key": "network_wait_interval_sec", "title": "Проверка восстановления сети", "type": "int", "variants": "1-60 секунд", "description": "Как часто проверять Telegram при потере сети. Интернет-сбой ставит загрузку на паузу без пропуска файлов."},
        {"key": "monitor_limit_per_target", "title": "Лимит сообщений monitor", "type": "int", "variants": "1-5000; обычно 300", "description": "Сколько последних сообщений проверяется за один проход на каждую выбранную цель."},
        {"key": "monitor_delay_sec", "title": "Пауза monitor", "type": "int", "variants": "2-3600 секунд", "description": "Задержка между проходами постоянной записи чатов."},
        {"key": "tg_chunk_size", "title": "Размер сетевого чанка", "type": "int", "variants": "байты; минимум 65536", "description": "Размер блоков чтения/записи при сетевых операциях, где это поддерживает backend."},
        {"key": "request_retries", "title": "Повторы запросов", "type": "int", "variants": "0-20", "description": "Сколько раз повторять временно упавшие обычные Telegram/API операции."},
        {"key": "transfer_request_retries", "title": "Повторы GetFile внутри Telethon", "type": "int", "variants": "0-3; рекомендуется 1", "description": "Внутренние повторы одного file-part RPC до возврата ошибки NØXIS. Большое значение здесь вредно Turbo: один зависший GetFile блокирует адаптивное снижение параллельности и печатает серию одинаковых TimeoutError."},
        {"key": "connection_retries", "title": "Повторы подключения", "type": "int", "variants": "0-20", "description": "Сколько раз пытаться восстановить подключение Telegram при сетевых ошибках."},
        {"key": "flood_sleep_threshold", "title": "Flood-wait threshold", "type": "int", "variants": "0-86400 секунд", "description": "Порог ожидания FloodWait. Если Telegram просит ждать дольше, операция считается ошибочной/отложенной."},
        {"key": "watchdog_interval_sec", "title": "Интервал WatchDog", "type": "int", "variants": "5-3600 секунд", "description": "Как часто WatchDog проверяет выбранные чаты и докачивает новые медиа."},
        {"key": "zerotrace_compression_mode", "title": "ZeroTrace режим сжатия", "type": "select", "variants": "none, auto, fast, optimal, max", "options": ["none", "auto", "fast", "optimal", "max"], "description": "Как TgExport сжимает данные перед шифрованием файлов через встроенный ZeroTrace."},
        {"key": "zerotrace_compression_level", "title": "ZeroTrace уровень сжатия", "type": "int", "variants": "1-19; fast=1-3, optimal=4-9, max=10-19", "description": "Цифровой уровень сжатия. Чем выше, тем медленнее, но потенциально меньше итоговый файл."},
        {"key": "export_meta_enabled", "title": "Вшивать meta экспорта", "type": "select", "variants": "true/false", "options": ["false", "true"], "description": "Если включено, TgExport записывает дату, цель, session и путь файла внутрь экспортированных медиа."},
        {"key": "incremental_encrypt_enabled", "title": "Докачка: шифровать результат", "type": "select", "variants": "true/false", "options": ["false", "true"], "description": "Значение по умолчанию для галочки докачки. После обновления цели создаётся актуальный ZeroTrace-контейнер, рабочая папка остаётся для следующего запуска."},
        {"key": "incremental_meta_enabled", "title": "Докачка: встраивать метаданные", "type": "select", "variants": "true/false", "options": ["false", "true"], "description": "Значение по умолчанию для встройки TgExport/ZeroTrace метаданных при докачке."},
        {"key": "export_meta_fields", "title": "Поля meta экспорта", "type": "text", "variants": "поля через запятую", "description": "Какие поля записывать в meta: exported_at, exported_target, export_session, telegram_queued_at, file_name, file_path."},
        {"key": "encryption_key", "title": "ZeroTrace общий ключ", "type": "text", "variants": "64 hex-символа", "description": "Общий ключ ZeroTrace. Messenger берёт ключ из zerotrace_message_key, а если он пустой — из encryption_key."},
        {"key": "proxy_enabled", "title": "Прокси включён", "type": "select", "variants": "true/false", "options": ["false", "true"], "description": "Включает прокси для Telegram-подключений: Messenger, Export, Monitor, Downloader и Scanner."},
        {"key": "proxy_mode", "title": "Тип прокси", "type": "select", "variants": "none, socks5, socks4, http, mtproxy", "options": ["none", "socks5", "socks4", "http", "mtproxy"], "description": "Тип прокси. Для MTProxy обязательно заполнить proxy_secret."},
        {"key": "proxy_host", "title": "Прокси host", "type": "text", "variants": "IP или домен", "description": "Адрес прокси-сервера без схемы."},
        {"key": "proxy_port", "title": "Прокси port", "type": "int", "variants": "1-65535", "description": "Порт прокси-сервера."},
        {"key": "proxy_username", "title": "Прокси username", "type": "text", "variants": "пусто или логин", "description": "Логин для SOCKS/HTTP прокси, если нужен."},
        {"key": "proxy_password", "title": "Прокси password", "type": "text", "variants": "пусто или пароль", "description": "Пароль для SOCKS/HTTP прокси, если нужен."},
        {"key": "proxy_rdns", "title": "Прокси RDNS", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Если true, DNS-имена разрешаются через прокси. Обычно лучше оставить true."},
        {"key": "proxy_secret", "title": "MTProxy secret", "type": "text", "variants": "пусто или secret", "description": "Секрет MTProxy. Для SOCKS/HTTP не используется."},
        {"key": "proxy_transport", "title": "Proxy transport", "type": "select", "variants": "auto, abridged, intermediate, full, obfuscated, default", "options": ["auto", "abridged", "intermediate", "full", "obfuscated", "default"], "description": "Какой MTProto transport пробовать через SOCKS/HTTP. auto перебирает несколько вариантов и обычно лучше для нестабильных прокси."},
        {"key": "proxy_timeout_sec", "title": "Proxy timeout", "type": "int", "variants": "3-120 секунд", "description": "Таймаут подключения Telegram через прокси."},
        {"key": "proxy_retry_delay_sec", "title": "Proxy retry delay", "type": "int", "variants": "0-30 секунд", "description": "Пауза между перебором transport-вариантов прокси."},
        {"key": "log_level", "title": "Уровень логов", "type": "select", "variants": "debug, info, warning, error", "options": ["debug", "info", "warning", "error"], "description": "Минимальный уровень логирования для будущих файловых логов и фильтрации."},
        {"key": "log_retention_days", "title": "Хранить логи дней", "type": "int", "variants": "1-3650", "description": "Сколько дней хранить служебные записи при будущей автоочистке."},
        {"key": "zerotrace_message_key", "title": "ZeroTrace ключ сообщений", "type": "text", "variants": "пусто или HEX-ключ", "description": "Ключ для ZTMSG5-сообщений в модуле Messenger. Лучше задавать отдельный ключ на чат/контакт."},
        {"key": "telegram_id_first", "title": "Telegram ID-first", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Сначала использовать известные entity/input peer и Telegram ID, не выполнять лишний ResolveUsername."},
        {"key": "telegram_username_network_fallback", "title": "Telegram username network fallback", "type": "select", "variants": "true/false", "options": ["false", "true"], "description": "Разрешить сетевой @username fallback для сохранённых целей, если ID/cache не сработал. Явно введённый @username разрешён всегда."},
        {"key":"noxis_quick_background","title":"Быстрый запуск в фоне","type":"select","options":["true","false"],"description":"Windows: ядро без окна при входе в систему. Android: готовое ядро для открытия и обмена файлами."},
        {"key": "messenger_notifications", "title": "Уведомления NØXIS Messenger", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Системные уведомления только для внутреннего NØXIS Messenger и только когда приложение в background."},
        {"key": "task_notifications", "title": "Уведомления задач", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Progress/final системные уведомления длительных задач в background. В foreground они скрыты."},
        {"key": "ztmsg_auto_decrypt", "title": "Авторасшифровка ZTMSG5", "type": "select", "variants": "true/false", "options": ["true", "false"], "description": "Автоматически расшифровывать ZTMSG5 в чатах текущим ZeroTrace ключом. Ручной ключ сообщения никогда не сохраняется."},
    ]


def _target_options(
    repo: Any,
    *,
    session_name: str = "",
    include_dialogs: bool = False,
    include_contacts: bool = False,
    include_local: bool = False,
    limit: int = 300,
) -> list[dict[str, Any]]:
    """Collect Telegram dialogs plus durable targets discovered by Scanner/export.

    Dialogs are loaded first when requested, then the SQLite catalog supplements
    them. Duplicate refs are merged rather than one source hiding the other.
    """
    limit = max(1, min(5000, int(limit or 300)))
    out: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def source_groups(source: str) -> list[str]:
        raw = str(source or "").lower()
        groups: list[str] = []
        if "telegram_dialogs" in raw or "dialog" in raw:
            groups.append("dialogs")
        if "contact" in raw:
            groups.append("contacts")
        if "local_session" in raw or "session_cache" in raw:
            groups.append("local")
        if "scanner" in raw or "scan" in raw:
            groups.append("scanner")
        if raw and not groups:
            groups.append("catalog")
        return groups

    def add(
        ref: str,
        title: str = "",
        source: str = "",
        session: str = "",
        kind: str = "",
        username: str = "",
        **meta: Any,
    ) -> None:
        ref = str(ref or "").strip()
        if not ref:
            return
        ses = str(session or session_name or "")
        key = (ses, ref.lower())
        existing = by_key.get(key)
        if existing is None:
            item = {
                "ref": ref,
                "title": title or ref,
                "source": source,
                "session_name": ses,
                "kind": kind or "unknown",
                "username": username or "",
                "source_groups": source_groups(source),
            }
            item.update({k: v for k, v in meta.items() if v not in (None, "")})
            by_key[key] = item
            out.append(item)
            return
        if (not existing.get("title") or existing.get("title") == existing.get("ref")) and title:
            existing["title"] = title
        if str(existing.get("kind") or "unknown") == "unknown" and kind:
            existing["kind"] = kind
        if not existing.get("username") and username:
            existing["username"] = username
        sources = [x for x in str(existing.get("source") or "").split("+") if x]
        if source and source not in sources:
            sources.append(source)
        existing["source"] = "+".join(sources)
        groups = list(existing.get("source_groups") or [])
        for group in source_groups(source):
            if group not in groups:
                groups.append(group)
        existing["source_groups"] = groups
        for k, v in meta.items():
            if v not in (None, ""):
                existing[k] = v

    if include_dialogs and session_name:
        try:
            for d in _run_async(_dialogs(session_name, min(limit, 1000))):
                add(
                    d.get("ref", ""),
                    d.get("title", "") or d.get("ref", ""),
                    "telegram_dialogs",
                    session_name,
                    d.get("kind", ""),
                    d.get("username", ""),
                member_count=d.get("member_count"),
                )
        except Exception:
            # Keep durable DB targets usable even while Telegram is offline.
            pass

    if include_contacts and session_name:
        try:
            for d in _run_async(_contacts(session_name, min(limit, 5000))):
                add(
                    d.get("ref", ""),
                    d.get("title", "") or d.get("ref", ""),
                    "telegram_contacts",
                    session_name,
                    "user",
                    d.get("username", ""),
                )
        except Exception:
            pass

    if include_local and session_name:
        try:
            from .session_intelligence import local_session_intelligence

            local = local_session_intelligence(session_name, entity_limit=limit)
            for ent in list(local.get("entities") or [])[:limit]:
                ref = str(ent.get("id") or "").strip()
                if not ref:
                    continue
                username = str(ent.get("username") or "").strip()
                title = str(ent.get("name") or "").strip() or (("@" + username) if username else ref)
                add(ref, title, "local_session_cache", session_name, "unknown", username)
        except Exception:
            pass

    try:
        for t in repo.list_targets(session_name=session_name or None)[:limit]:
            d = t.to_dict()
            source = str(d.get("source") or "targets_db")
            add(
                d.get("target_ref", ""),
                d.get("chat_title", "") or d.get("target_ref", ""),
                source,
                d.get("session_name", ""),
                d.get("kind", "unknown"),
                d.get("username", ""),
                discovered_from=d.get("discovered_from", ""),
                discovered_via=d.get("discovered_via", ""),
                discovered_depth=d.get("discovered_depth", 0),
                last_discovered_at=d.get("last_discovered_at", ""),
                discovery_count=d.get("discovery_count", 0),
                member_count=d.get("member_count"),
                member_count_updated_at=d.get("member_count_updated_at", ""),
            )
    except Exception:
        pass

    # Compatibility catalog for databases created before v5. These entries are
    # also promoted to tg_targets by new scans, but old discoveries remain usable.
    try:
        for d in repo.list_discovered_chats(session_name=session_name or "", limit=limit):
            add(
                d.get("found_ref", ""),
                d.get("title", "") or d.get("found_ref", ""),
                "scanner_db",
                d.get("session_name", ""),
                d.get("kind", ""),
                d.get("username", ""),
                discovered_from=d.get("source_target", ""),
                discovered_via=d.get("via", ""),
                discovered_depth=d.get("depth", 0),
                last_discovered_at=d.get("updated_at", ""),
                member_count=d.get("member_count"),
            )
    except Exception:
        pass

    return out[:limit]


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "TgExport/0.5"

    def log_message(self, fmt: str, *args: Any) -> None:
        try:
            _require_state().repo.service_log("webgui", fmt % args)
        except Exception:
            pass

    @staticmethod
    def _is_client_disconnect(exc: BaseException) -> bool:
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return True
        return isinstance(exc, OSError) and getattr(exc, "winerror", None) in {10053, 10054}

    def _safe_error_json(self, exc: BaseException) -> None:
        if self._is_client_disconnect(exc):
            return
        try:
            _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
        except Exception as send_exc:
            if not self._is_client_disconnect(send_exc):
                raise

    def do_GET(self) -> None:
        try:
            self._handle_get()
        except Exception as exc:
            self._safe_error_json(exc)

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except Exception as exc:
            self._safe_error_json(exc)

    def _handle_get(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if path == "/setup":
            if not _setup_required():
                return _send(self, 303, b"", "text/plain", {"Location": "/login"})
            return _send(self, 200, _setup_page().encode("utf-8"), "text/html; charset=utf-8")
        if path == "/login":
            if _setup_required():
                return _send(self, 303, b"", "text/plain", {"Location": "/setup"})
            return _send(self, 200, _login_page().encode("utf-8"), "text/html; charset=utf-8")
        if path == "/icon.png":
            icon = Path(__file__).resolve().parent.parent / "icon.png"
            if not icon.exists():
                icon = Path(__file__).resolve().parent.parent / "assets" / "noxis_icon_512.png"
            return _send(self, 200, icon.read_bytes(), "image/png")
        if path == "/":
            if _setup_required():
                return _send(self, 303, b"", "text/plain", {"Location": "/setup"})
            if not _is_authorized(self):
                return _send(self, 200, _login_page().encode("utf-8"), "text/html; charset=utf-8")
            return _send(self, 200, _dashboard_page().encode("utf-8"), "text/html; charset=utf-8")
        if path.startswith("/api/") and not _is_authorized(self):
            if _setup_required():
                return _send_json(self, {"ok": False, "error": "first-run password setup required", "setup_required": True}, 403)
            return _send_json(self, {"ok": False, "error": "PIN required"}, 403)
        state = _require_state()
        repo = state.repo
        if path == "/api/status":
            return self._api_status()
        if path == "/api/traffic/history":
            return _send_json(self, state.traffic_history(limit=_safe_int((qs.get("limit") or [60])[0], 60, 5, 300)))
        if path == "/api/service/status":
            return _send_json(self, state.service_status())
        if path == "/api/service/log":
            limit = _safe_int((qs.get("limit") or [80])[0], 80, 1, 1000)
            service = (qs.get("service") or [""])[0].strip()
            level = (qs.get("level") or [""])[0].strip()
            q = (qs.get("q") or [""])[0].strip()
            raw_mode = str((qs.get("raw") or ["0"])[0]).strip().lower() in {"1", "true", "yes", "on"}
            where = []
            params: list[Any] = []
            if service:
                where.append("service_name = ?")
                params.append(service)
            if level:
                where.append("level = ?")
                params.append(level)
            if q:
                where.append("message LIKE ?")
                params.append(f"%{q}%")
            if not raw_mode:
                # The web UI itself can generate several access records per second.
                # Keep the operator console focused on Telegram and meaningful
                # subsystem activity; web/API warnings and errors remain visible.
                where.append("(lower(service_name) NOT IN ('webgui','http','api') OR lower(level) IN ('warning','warn','error','critical'))")
            sql = "SELECT * FROM tg_service_log" + ((" WHERE " + " AND ".join(where)) if where else "") + " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            with repo.connect() as con:
                rows = [dict(r) for r in con.execute(sql, params).fetchall()]
            return _send_json(self, {"ok": True, "items": rows})
        if path == "/api/logs/download":
            service = (qs.get("service") or [""])[0].strip()
            level = (qs.get("level") or [""])[0].strip()
            q = (qs.get("q") or [""])[0].strip()
            raw_mode = str((qs.get("raw") or ["0"])[0]).strip().lower() in {"1", "true", "yes", "on"}
            where = []
            params: list[Any] = []
            if service:
                where.append("service_name = ?")
                params.append(service)
            if level:
                where.append("level = ?")
                params.append(level)
            if q:
                where.append("message LIKE ?")
                params.append(f"%{q}%")
            if not raw_mode:
                where.append("(lower(service_name) NOT IN ('webgui','http','api') OR lower(level) IN ('warning','warn','error','critical'))")
            sql = "SELECT created_at,service_name,level,message FROM tg_service_log" + ((" WHERE " + " AND ".join(where)) if where else "") + " ORDER BY id DESC LIMIT 5000"
            with repo.connect() as con:
                rows = con.execute(sql, params).fetchall()
            text = "\n".join(f"[{r['created_at']}] [{r['level']}] {r['service_name']}: {r['message']}" for r in rows)
            return _send(self, 200, text.encode("utf-8"), "text/plain; charset=utf-8", {"Content-Disposition": "attachment; filename=tgexport_logs.txt"})
        if path == "/api/proxy/effective":
            try:
                from proxy_support import proxy_summary
                return _send_json(self, {"ok": True, "proxy": proxy_summary()})
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
        if path == "/api/sessions/list":
            return _send_json(self, {"ok": True, "sessions": [{"name": s.name, "path": str(s.path), "size": s.size} for s in list_sessions()]})
        if path == "/api/session/intelligence":
            from .session_intelligence import local_session_intelligence, live_session_intelligence
            session_name = (qs.get("session") or [""])[0]
            live = _as_bool((qs.get("live") or ["0"])[0], False)
            dialog_limit = _safe_int((qs.get("dialog_limit") or [1000])[0], 1000, 1, 5000)
            entity_limit = _safe_int((qs.get("entity_limit") or [1000])[0], 1000, 1, 5000)
            try:
                data = _run_async(live_session_intelligence(session_name, dialog_limit=dialog_limit, entity_limit=entity_limit)) if live else local_session_intelligence(session_name, entity_limit=entity_limit)
                return _send_json(self, data)
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/statistics":
            return _send_json(self, repo.metrics_snapshot())
        if path == "/api/session/tdata/default-path":
            from .tdata_importer import default_tdata_path
            path_value = default_tdata_path()
            return _send_json(self, {"ok": True, "path": path_value, "exists": Path(path_value).exists()})
        if path == "/api/session/check":
            from .session_manager import check_session_async
            session_name = (qs.get("session") or [""])[0]
            try:
                return _send_json(self, _run_async(check_session_async(session_name)).to_dict())
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/session/login/status":
            job_id = (qs.get("id") or [""])[0]
            return _send_json(self, state.phone_logins.get(job_id))
        if path == "/api/session/qr/status":
            job_id = (qs.get("id") or [""])[0]
            return _send_json(self, state.qr_logins.get(job_id))
        if path == "/api/session/qr/image":
            job_id = (qs.get("id") or [""])[0]
            job = state.qr_logins.get(job_id)
            url = str(job.get("url") or "")
            if not url:
                return _send_json(self, {"ok": False, "error": "QR URL ещё не готов"}, 404)
            try:
                return _send(self, 200, _noxis_qr_png(url), "image/png")
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"qrcode unavailable: {type(exc).__name__}: {exc}", "url": url}, 500)
        if path == "/api/targets/list":
            targets = [t.to_dict() for t in repo.list_targets(session_name=(qs.get("session") or [""])[0] or None)]
            return _send_json(self, {"ok": True, "targets": targets})
        if path == "/api/targets/options":
            session = (qs.get("session") or [""])[0]
            include_dialogs = _as_bool((qs.get("dialogs") or [""])[0], False)
            include_contacts = _as_bool((qs.get("contacts") or [""])[0], False)
            include_local = _as_bool((qs.get("local") or [""])[0], False)
            limit = _safe_int((qs.get("limit") or [300])[0], 300, 1, 5000)
            return _send_json(self, {
                "ok": True,
                "options": _target_options(
                    repo,
                    session_name=session,
                    include_dialogs=include_dialogs,
                    include_contacts=include_contacts,
                    include_local=include_local,
                    limit=limit,
                ),
            })
        if path == "/api/db/stats":
            return _send_json(self, {"ok": True, "stats": repo.stats(), "queue": repo.queue_stats()})
        if path == "/api/db/tables":
            return _send_json(self, {"ok": True, "tables": repo.db_tables()})
        if path == "/api/db/table":
            return _send_json(self, {"ok": True, **repo.db_table_rows((qs.get("name") or [""])[0], limit=_safe_int((qs.get("limit") or [100])[0], 100, 1, 500))})
        if path == "/api/config/export":
            cfg_path = get_paths().config_path
            return _send_json(self, {"ok": True, "path": str(cfg_path), "text": cfg_path.read_text(encoding="utf-8") if cfg_path.exists() else ""})
        if path == "/api/config/schema":
            return _send_json(self, {"ok": True, "schema": _config_schema(), "config": _resolved_config(load_config())})
        if path == "/api/config/download":
            cfg_path = get_paths().config_path
            body = cfg_path.read_bytes() if cfg_path.exists() else b""
            return _send(self, 200, body, "application/x-yaml; charset=utf-8", {"Content-Disposition": "attachment; filename=config.yaml"})
        if path == "/api/messenger/dialogs":
            session = (qs.get("session") or [""])[0]
            limit = _safe_int((qs.get("limit") or [80])[0], 80, 1, 1000)
            return _send_json(self, {"ok": True, "dialogs": _run_async(_dialogs(session, limit))})
        if path == "/api/messenger/messages":
            session = (qs.get("session") or [""])[0]
            target = (qs.get("target") or [""])[0]
            limit = _safe_int((qs.get("limit") or [80])[0], 80, 1, 500)
            key = (qs.get("key") or [""])[0] or str((load_config().raw or {}).get("zerotrace_message_key") or "")
            min_id = _safe_int((qs.get("min_id") or [0])[0], 0, 0, 2_147_483_647)
            return _send_json(self, {"ok": True, "messages": _run_async(_messages(session, target, limit, key, min_id))})
        if path == "/api/messenger/file":
            try:
                file_path = _path_from_media_token((qs.get("token") or [""])[0])
                mime, _ = mimetypes.guess_type(str(file_path))
                download = (qs.get("download") or [""])[0] == "1"
                requested_name = urllib.parse.unquote((qs.get("name") or [file_path.name])[0]) or file_path.name
                fallback = re.sub(r"[^0-9A-Za-z_. -]+", "_", requested_name).strip(" .") or "noxis_media.bin"
                disposition = ("attachment" if download else "inline") + f"; filename=\"{fallback}\"; filename*=UTF-8''{urllib.parse.quote(requested_name, safe='')}"
                return _send(self, 200, file_path.read_bytes(), mime or "application/octet-stream", {"Content-Disposition": disposition})
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 404)
        if path == "/api/incremental/selection":
            session = (qs.get("session") or [""])[0]
            return _send_json(self, {"ok": True, "session": session, "targets": repo.incremental_selection(session_name=session)})
        if path == "/api/incremental/jobs":
            session = (qs.get("session") or [""])[0]
            jobs = state.list_incremental_jobs()
            if session:
                jobs = [j for j in jobs if str(j.get("session") or "") == session]
            return _send_json(self, {"ok": True, "jobs": jobs, "runs": repo.list_incremental_runs(session_name=session, limit=50)})
        if path == "/api/export/jobs":
            return _send_json(self, {"ok": True, "jobs": state.list_export_jobs()})
        if path == "/api/system/runtime-report":
            from .headless_tools import runtime_report
            report = runtime_report().to_dict()
            report["host"] = state.host
            report["port"] = state.port
            return _send_json(self, report)
        if path == "/api/scanner/discovered":
            return _send_json(self, {"ok": True, "items": repo.list_discovered_chats(session_name=(qs.get("session") or [""])[0], limit=_safe_int((qs.get("limit") or [200])[0], 200, 1, 10000)), "runs": repo.list_scan_runs()})
        if path == "/api/files/list":
            root = _safe_file_root((qs.get("root") or ["data"])[0])
            folder = _safe_join(root, (qs.get("path") or [""])[0])
            items = []
            for item in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))[:500]:
                st = item.stat()
                items.append({"name": item.name, "is_dir": item.is_dir(), "size": st.st_size if item.is_file() else 0, "size_human": _human_size(st.st_size if item.is_file() else 0), "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
            return _send_json(self, {"ok": True, "root": str(root), "path": str(folder), "items": items})
        return _send_json(self, {"ok": False, "error": "not found"}, 404)

    def _handle_post(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/setup":
            if not _setup_required():
                return _send(self, 303, b"", "text/plain", {"Location": "/login"})
            data = _read_form(self)
            pin = (data.get("pin") or "").strip()
            pin2 = (data.get("pin2") or "").strip()
            if len(pin) < 4:
                return _send(self, 400, _setup_page("Пароль/PIN должен быть не короче 4 символов.").encode("utf-8"), "text/html; charset=utf-8")
            if pin != pin2:
                return _send(self, 400, _setup_page("Пароли/PIN не совпадают.").encode("utf-8"), "text/html; charset=utf-8")
            write_config_values({"lan_pin": pin})
            _require_state().pin = pin
            token = _issue_auth_session(pin)
            return _send(self, 303, b"", "text/plain", {"Location": "/", "Set-Cookie": _auth_cookie_header(token)})
        if path == "/login":
            if _setup_required():
                return _send(self, 303, b"", "text/plain", {"Location": "/setup"})
            data = _read_form(self)
            pin = data.get("pin", "")
            if _secure_text_equal(pin, _require_state().pin):
                token = _issue_auth_session(pin)
                return _send(self, 303, b"", "text/plain", {"Location": "/", "Set-Cookie": _auth_cookie_header(token)})
            return _send(self, 403, _login_page("Неверный пароль/PIN").encode("utf-8"), "text/html; charset=utf-8")
        if path.startswith("/api/") and not _is_authorized(self):
            if _setup_required():
                return _send_json(self, {"ok": False, "error": "first-run password setup required", "setup_required": True}, 403)
            return _send_json(self, {"ok": False, "error": "PIN required"}, 403)
        data = _read_json(self)
        state = _require_state()
        repo = state.repo
        if path == "/api/session/send-code":
            try:
                result = state.phone_logins.start(str(data.get("session") or ""), str(data.get("phone") or ""))
                return _send_json(self, result, 200 if result.get("ok") else 400)
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/session/confirm-code":
            try:
                result = state.phone_logins.submit_code(str(data.get("id") or ""), str(data.get("code") or ""))
                return _send_json(self, result, 200 if (result.get("ok") or result.get("status") in {"password_required", "code_submitted", "code_invalid"}) else 400)
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/session/confirm-password":
            try:
                result = state.phone_logins.submit_password(str(data.get("id") or ""), str(data.get("password") or ""))
                return _send_json(self, result, 200 if (result.get("ok") or result.get("status") in {"password_submitted", "password_invalid", "missing_password"}) else 400)
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/session/qr/start":
            return _send_json(self, state.qr_logins.start(str(data.get("session") or ""), _safe_int(data.get("timeout_sec"), 120, 20, 300)))
        if path == "/api/session/qr/password":
            return _send_json(self, state.qr_logins.submit_password(str(data.get("id") or ""), str(data.get("password") or "")))
        if path == "/api/session/delete":
            from .session_manager import delete_session_files
            return _send_json(self, delete_session_files(str(data.get("session") or "")))
        if path == "/api/session/tdata/import":
            from .tdata_importer import extract_tdata_archive_to_temp, find_tdata_dir, import_tdata_sync
            tmp = None
            try:
                archive = data.get("archive") if isinstance(data.get("archive"), dict) else None
                tdata_path = str(data.get("tdata_path") or "").strip()
                if archive:
                    tmp = extract_tdata_archive_to_temp(str(archive.get("name") or "tdata.zip"), str(archive.get("data_url") or ""))
                    tdata_path = str(find_tdata_dir(tmp.name))
                result = import_tdata_sync(
                    session_name=str(data.get("session") or ""),
                    tdata_path=tdata_path,
                    mode=str(data.get("mode") or "new"),
                    password=str(data.get("password") or ""),
                ).to_dict()
                return _send_json(self, result, 200 if result.get("ok") else 400)
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
            finally:
                if tmp is not None:
                    try:
                        tmp.cleanup()
                    except Exception:
                        pass
        if path == "/api/session/tdata/restore":
            from .tdata_exporter import restore_tdata_backup_sync
            try:
                result = restore_tdata_backup_sync(
                    backup_path=str(data.get("backup_path") or ""),
                    desktop_tdata_path=str(data.get("desktop_tdata_path") or ""),
                    restart_desktop=_as_bool(data.get("restart_desktop"), True),
                ).to_dict()
                return _send_json(self, result, 200 if result.get("ok") else 400)
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/session/tdata/export":
            from .tdata_exporter import export_session_to_tdata_sync
            try:
                result = export_session_to_tdata_sync(
                    session_name=str(data.get("session") or ""),
                    output_dir=str(data.get("output_dir") or ""),
                    mode=str(data.get("mode") or "current"),
                    password=str(data.get("password") or ""),
                    install_desktop=_as_bool(data.get("install_desktop"), False),
                    desktop_tdata_path=str(data.get("desktop_tdata_path") or ""),
                    restart_desktop=_as_bool(data.get("restart_desktop"), False),
                ).to_dict()
                return _send_json(self, result, 200 if result.get("ok") else 400)
            except Exception as exc:
                return _send_json(self, {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/db/init":
            return _send_json(self, {"ok": True, "db_path": str(init_state_db())})
        if path == "/api/db/update":
            repo.db_update_cell(table=str(data.get("table") or ""), row_id=int(data.get("row_id") or 0), column=str(data.get("column") or ""), value=data.get("value"))
            return _send_json(self, {"ok": True})
        if path in {"/api/config/import", "/api/config/upload"}:
            text = str(data.get("text") or "")
            cfg_path = get_paths().config_path
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(text, encoding="utf-8")
            return _send_json(self, {"ok": True, "config_path": str(cfg_path), "filename": data.get("filename", "")})
        if path == "/api/config/update":
            path_written = write_config_values(dict(data))
            return _send_json(self, {"ok": True, "config_path": str(path_written), "config": _resolved_config(load_config())})
        if path == "/api/config/zerotrace-compression":
            mode = str(data.get("mode") or "auto").strip().lower()
            if mode not in {"none", "auto", "fast", "optimal", "max"}:
                return _send_json(self, {"ok": False, "error": "bad compression mode"}, 400)
            level = _safe_int(data.get("level"), 3, 1, 19)
            path_written = write_config_values({"zerotrace_compression_mode": mode, "zerotrace_compression_level": level})
            return _send_json(self, {"ok": True, "config_path": str(path_written), "zerotrace_compression_mode": mode, "zerotrace_compression_level": level})
        if path == "/api/targets/add":
            session_name = str(data.get("session_name") or "")
            target_ref = str(data.get("target_ref") or "")
            meta: dict[str, Any] = {}
            resolve_error = ""
            if session_name and target_ref:
                try:
                    meta = _run_async(_resolve_target_meta(session_name, target_ref))
                except Exception as exc:
                    resolve_error = f"{type(exc).__name__}: {exc}"
            row = repo.upsert_target(
                session_name=session_name,
                target_ref=str(meta.get("target_ref") or target_ref),
                chat_id=meta.get("chat_id"),
                chat_title=str(meta.get("chat_title") or ""),
                username=str(meta.get("username") or ""),
                kind=str(meta.get("kind") or "unknown"),
                monitor_enabled=_as_bool(data.get("monitor_enabled"), True),
                download_media=_as_bool(data.get("download_media"), True),
                poll_interval_sec=_safe_int(data.get("poll_interval_sec"), 20, 5, 3600),
            )
            return _send_json(self, {"ok": True, "target": row.to_dict(), "resolve_error": resolve_error})
        if path == "/api/targets/remove":
            return _send_json(self, {"ok": True, "removed": repo.remove_target(str(data.get("session_name") or ""), str(data.get("target_ref") or ""))})
        if path == "/api/targets/enable":
            return _send_json(self, {"ok": True, "updated": repo.set_target_enabled(str(data.get("session_name") or ""), str(data.get("target_ref") or ""), _as_bool(data.get("enabled")))})
        if path == "/api/proxy/test":
            settings = {
                "proxy_enabled": _as_bool(data.get("proxy_enabled"), False),
                "proxy_mode": str(data.get("proxy_mode") or "none"),
                "proxy_host": str(data.get("proxy_host") or "").strip(),
                "proxy_port": _safe_int(data.get("proxy_port"), 0, 0, 65535),
                "proxy_username": str(data.get("proxy_username") or ""),
                "proxy_password": str(data.get("proxy_password") or ""),
                "proxy_rdns": _as_bool(data.get("proxy_rdns"), True),
                "proxy_secret": str(data.get("proxy_secret") or ""),
                "proxy_transport": str(data.get("proxy_transport") or "auto"),
                "proxy_timeout_sec": _safe_int(data.get("proxy_timeout_sec"), 25, 3, 120),
                "proxy_retry_delay_sec": _safe_int(data.get("proxy_retry_delay_sec"), 1, 0, 30),
            }
            try:
                from proxy_support import tcp_probe, normalize_proxy_cfg, candidate_telethon_client_kwargs
                normalized = normalize_proxy_cfg(settings)
                tcp = tcp_probe(settings, timeout=7)
                candidates = []
                try:
                    candidates = [label for label, _kw in candidate_telethon_client_kwargs({}, settings)]
                except Exception as cand_exc:
                    candidates = [f"candidate error: {type(cand_exc).__name__}: {cand_exc}"]
                result: dict[str, Any] = {"ok": bool(tcp.get("ok")), "tcp": tcp, "normalized": {k: ("***" if k in {"password", "secret"} and v else v) for k, v in normalized.items()}, "candidates": candidates}
                session_name = str(data.get("session_name") or "").strip()
                if session_name and normalized.get("enabled"):
                    try:
                        result["telegram"] = _run_async(_proxy_telegram_probe(session_name, settings))
                        result["ok"] = bool(result["telegram"].get("ok"))
                    except Exception as tg_exc:
                        result["ok"] = False
                        result["telegram"] = {"ok": False, "error": f"{type(tg_exc).__name__}: {tg_exc}"}
                return _send_json(self, result, 200)
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/logs/clear":
            with repo.connect() as con:
                con.execute("DELETE FROM tg_service_log")
                con.commit()
            return _send_json(self, {"ok": True})
        if path.startswith("/api/service/"):
            action = path.rsplit("/", 1)[-1]
            name = str(data.get("name") or "")
            if name not in {"monitor", "downloader", "watchdog", "scanner", "bot"}:
                return _send_json(self, {"ok": False, "error": "unknown service"}, 400)
            if action == "start":
                return _send_json(self, state.start_service(name))
            if action == "stop":
                return _send_json(self, state.stop_service(name))
            if action == "restart":
                return _send_json(self, state.restart_service(name))
            return _send_json(self, {"ok": False, "error": "unknown service action"}, 400)
        if path == "/api/system/cleanup-temp":
            from .headless_tools import cleanup_temporary_artifacts
            result = cleanup_temporary_artifacts(remove_download_exports=_as_bool(data.get("remove_download_exports"), False)).to_dict()
            return _send_json(self, result, 200 if result.get("ok") else 207)
        if path.startswith("/api/server/"):
            action = path.rsplit("/", 1)[-1]
            if action == "status":
                return _send_json(self, state.service_status())
            if action == "stop-all":
                return _send_json(self, state.stop_all())
            if action == "restart-all":
                return _send_json(self, state.restart_all_services())
            if action == "restart-core":
                return _send_json(self, state.restart_export_core())
            return _send_json(self, {"ok": False, "error": "unknown server action"}, 400)
        if path == "/api/queue/retry_failed":
            n = repo.retry_failed_jobs()
            return _send_json(self, {"ok": True, "requeued": n, "stats": repo.queue_stats()})
        if path == "/api/monitor/scan-once":
            from .monitor_service import MonitorOptions, run_monitor
            session_name = str(data.get("session_name") or "")
            target_refs = [str(x).strip() for x in (data.get("target_refs") or []) if str(x).strip()]
            for ref in target_refs:
                meta: dict[str, Any] = {}
                try:
                    if session_name:
                        meta = _run_async(_resolve_target_meta(session_name, ref))
                except Exception:
                    meta = {}
                repo.upsert_target(
                    session_name=session_name,
                    target_ref=str(meta.get("target_ref") or ref),
                    chat_id=meta.get("chat_id"),
                    chat_title=str(meta.get("chat_title") or ""),
                    username=str(meta.get("username") or ""),
                    kind=str(meta.get("kind") or "unknown"),
                    monitor_enabled=True,
                    download_media=True,
                    poll_interval_sec=20,
                )
            result = _run_notified_manual_task(
                "monitor", "Монитор Telegram", "Проверка новых сообщений...",
                lambda: run_monitor(MonitorOptions(session_name=session_name, once=True, limit_per_target=_safe_int(data.get("limit_per_target"), 0, 0, 10000), loop_delay_sec=0, download_media=True), log=lambda m: repo.service_log("monitor", str(m))),
            )
            return _send_json(self, {"ok": True, "result": result})
        if path == "/api/downloader/run-once":
            from .download_queue import DownloadOptions, run_downloader
            result = _run_notified_manual_task(
                "downloader", "Скачивание медиа", "Обработка очереди...",
                lambda: run_downloader(DownloadOptions(session_name=str(data.get("session_name") or ""), once=True, batch_size=_safe_int(data.get("batch_size"), 0, 0, 10000), parallel=_safe_int(data.get("parallel"), 0, 0, 100), loop_delay_sec=0, worker_id="webgui-manual"), log=lambda m: repo.service_log("downloader", str(m))),
            )
            return _send_json(self, {"ok": True, "result": result, "queue": repo.queue_stats()})
        if path == "/api/reconcile/telegram":
            from .reconcile_service import TelegramReconcileOptions, run_telegram_reconcile
            target_refs = [str(x).strip() for x in (data.get("target_refs") or []) if str(x).strip()]
            report = _run_notified_manual_task(
                "reconcile", "Сверка Telegram", "Проверка сообщений и медиа...",
                lambda: run_telegram_reconcile(
                    TelegramReconcileOptions(
                        session_name=str(data.get("session_name") or ""),
                        target_refs=target_refs,
                        limit=_safe_int(data.get("limit"), 1000, 1, 10000),
                        queue_missing=_as_bool(data.get("queue_missing"), True),
                        check_messages_without_media=_as_bool(data.get("check_messages_without_media"), True),
                    ),
                    log=lambda m: repo.service_log("reconcile", str(m)),
                ),
            )
            return _send_json(self, {"ok": True, "report": report, "queue": repo.queue_stats()})
        if path == "/api/reconcile/local":
            roots = data.get("roots") or []
            if not roots:
                roots = [str(get_paths().downloads_dir), str(get_paths().exports_dir)]
            report = repo.reconcile_local_files(roots)
            return _send_json(self, {"ok": True, "report": report})
        if path == "/api/scanner/links":
            from .chat_scanner import ScannerOptions, run_scanner
            session_name = str(data.get("session_name") or "")
            result = _run_notified_manual_task(
                "scanner", "Telegram Scanner", "Поиск связанных чатов...",
                lambda: run_scanner(
                    ScannerOptions(
                        session_name=session_name,
                        start_target=str(data.get("start_target") or ""),
                        max_depth=_safe_int(data.get("max_depth"), 2, 1, 8),
                        limit_per_chat=_safe_int(data.get("limit_per_chat"), 500, 1, 10000),
                        max_results=_safe_int(data.get("max_results"), 100, 1, 10000),
                        scan_messages=_as_bool(data.get("scan_messages"), True),
                        scan_gifts=_as_bool(data.get("scan_gifts"), False),
                        gift_depth=_safe_int(data.get("gift_depth"), 1, 1, 20),
                        gift_max_results=_safe_int(data.get("gift_max_results"), data.get("max_results") or 100, 1, 10000),
                        gift_max_users=_safe_int(data.get("gift_max_users"), 500, 1, 10000),
                        index_messages=_as_bool(data.get("index_messages"), True),
                        index_media=_as_bool(data.get("index_media"), False),
                        max_media_mb=_safe_int(data.get("max_media_mb"), 25, 1, 2048),
                        auto_profile_links=_as_bool(data.get("auto_profile_links"), True),
                    ),
                    log=lambda m: repo.service_log("scanner", str(m)),
                ),
            )
            run_id = int(result.get("run_id") or 0) if isinstance(result, dict) else 0
            # A run may traverse already-known entities before it reaches the requested
            # number of *new* discoveries, so the provenance report is intentionally
            # not clipped to max_results.
            items = repo.list_scan_findings(run_id=run_id or None, session_name=session_name, limit=10000)
            return _send_json(self, {"ok": True, "result": result, "items": items, "catalog_size": len(repo.list_discovered_chats(session_name=session_name, limit=10000))})
        if path == "/api/messenger/media":
            result = _run_async(_download_message_media(str(data.get("session") or ""), str(data.get("target") or ""), int(data.get("message_id") or 0)))
            return _send_json(self, result)
        if path == "/api/messenger/send":
            cfg_raw = load_config().raw or {}
            cfg_key = str(cfg_raw.get("zerotrace_message_key") or cfg_raw.get("encryption_key") or "")
            session_name = str(data.get("session") or "")
            encrypt_flag = _as_bool(data.get("encrypt"))
            result = _run_async(_send_message(
                session_name,
                str(data.get("target") or ""),
                str(data.get("text") or ""),
                encrypt_flag,
                str(data.get("key") or cfg_key),
                files=data.get("files") if isinstance(data.get("files"), list) else [],
                files_mode=str(data.get("files_mode") or "raw"),
            ))
            try:
                repo.metric_add("telegram_messages_sent", 1, session_name=session_name, source="messenger")
                if encrypt_flag:
                    repo.metric_add("zerotrace_text_blocks_encrypted", 1, session_name=session_name, source="messenger")
            except Exception:
                pass
            return _send_json(self, {"ok": True, "message": result})
        if path == "/api/incremental/selection":
            session = str(data.get("session") or data.get("session_name") or "").strip()
            targets = data.get("targets") if isinstance(data.get("targets"), list) else []
            try:
                refs = repo.set_incremental_selection(session_name=session, targets=targets)
                return _send_json(self, {"ok": True, "session": session, "targets": refs})
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/incremental/start":
            try:
                return _send_json(self, state.start_incremental_job(data))
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/jobs/control":
            try:
                return _send_json(self, state.control_job(str(data.get("id") or data.get("job_id") or ""), str(data.get("action") or "")))
            except KeyError as exc:
                return _send_json(self, {"ok": False, "error": str(exc)}, 404)
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/export/start":
            return _send_json(self, state.start_export_job(data))
        if path == "/api/zerotrace/key":
            from noxis_key_utils import gen_key
            return _send_json(self, {"ok": True, "key": gen_key()})
        if path == "/api/zerotrace/text-encrypt":
            from ztmsg import encrypt_ztmsg
            key = str(data.get("key") or "")
            text = str(data.get("text") or "")
            if not key:
                return _send_json(self, {"ok": False, "error": "key is required"}, 400)
            try:
                return _send_json(self, {"ok": True, "text": encrypt_ztmsg(text, key)})
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": str(exc) or "encryption failed"}, 400)
        if path == "/api/zerotrace/text-decrypt":
            from ztmsg import decrypt_ztmsg
            key = str(data.get("key") or "")
            text = str(data.get("text") or "")
            if not key:
                return _send_json(self, {"ok": False, "error": "key is required"}, 400)
            try:
                return _send_json(self, {"ok": True, "text": decrypt_ztmsg(text, key, allow_legacy=True)})
            except Exception as exc:
                return _send_json(self, {"ok": False, "error": str(exc) or "decryption failed"}, 400)
        if path == "/api/zerotrace/self-test":
            if getattr(sys, "frozen", False):
                try:
                    from crypto4_core import self_test
                    self_test()
                    return _send_json(self, {"ok": True, "returncode": 0, "stdout": "ZeroTrace self-test OK", "stderr": ""})
                except Exception as exc:
                    return _send_json(self, {"ok": False, "returncode": 1, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"})
            cmd = [sys.executable, str(Path(__file__).resolve().parent.parent / "tgexport.py"), "zerotrace", "self-test"]
            proc = subprocess.run(cmd, cwd=str(Path(__file__).resolve().parent.parent), text=True, capture_output=True, timeout=120)
            return _send_json(self, {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr})
        if path == "/api/zerotrace/encrypt":
            from crypto4_core import encrypt_path_to_container
            cfg = load_config()
            res = encrypt_path_to_container(str(data.get("source") or ""), str(data.get("out") or ""), str(data.get("key") or ""), workers=max(1, os.cpu_count() or 1), compression_mode=str(data.get("compression") or cfg.zerotrace_compression_mode), compression_level=_safe_int(data.get("level"), cfg.zerotrace_compression_level, 1, 19))
            return _send_json(self, {"ok": bool(res.ok), "result": getattr(res, "__dict__", str(res)), "output_path": getattr(res, "output_path", ""), "error": getattr(res, "error", "")})
        if path == "/api/zerotrace/decrypt":
            from crypto4_core import decrypt_container_to_path
            res = decrypt_container_to_path(str(data.get("container") or ""), str(data.get("out") or ""), str(data.get("key") or ""), workers=max(1, os.cpu_count() or 1))
            return _send_json(self, {"ok": bool(res.ok), "result": getattr(res, "__dict__", str(res)), "output_path": getattr(res, "output_path", ""), "error": getattr(res, "error", "")})
        if path == "/api/zerotrace/list":
            from crypto4_core import list_container_entries
            res = list_container_entries(str(data.get("container") or ""), str(data.get("key") or ""))
            entries = [getattr(e, "__dict__", str(e)) for e in getattr(res, "entries", [])]
            return _send_json(self, {"ok": bool(res.ok), "header": getattr(res, "header", {}), "entries": entries, "error": getattr(res, "error", "")})
        return _send_json(self, {"ok": False, "error": "not found"}, 404)

    def _api_status(self) -> None:
        state = _require_state()
        paths = get_paths()
        ok_tel, tel_info = telethon_available()
        sessions = [{"name": s.name, "path": str(s.path), "size": s.size} for s in list_sessions()]
        cfg = load_config()
        payload = {
            "ok": True,
            "version": DASHBOARD_VERSION,
            "host": state.host,
            "port": state.port,
            "client_ip": _client_ip(self),
            "uptime_sec": state.uptime_sec(),
            "uptime_human": _fmt_duration(state.uptime_sec()),
            "paths": {
                "bundle_root": str(paths.bundle_root),
                "data_root": str(paths.data_root),
                "config_path": str(paths.config_path),
                "sessions_dir": str(paths.sessions_dir),
                "exports_dir": str(paths.exports_dir),
                "downloads_dir": str(paths.downloads_dir),
                "db_path": str(paths.db_path),
                "windows_appdata_default": str(Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming")) / "TgExportGUI") if os.name == "nt" else "",
            },
            "telegram": {"telethon": ok_tel, "info": tel_info, "api_id_set": bool(cfg.api_id), "api_hash_set": bool(cfg.api_hash)},
            "sessions": sessions,
            "runtime": state.runtime_flags,
            "stats": state.repo.stats(),
            "traffic": __import__("tgexport_core.traffic", fromlist=["load_traffic_settings"]).load_traffic_settings().to_dict(),
            "config": _resolved_config(cfg),
        }
        _send_json(self, payload)


def _guess_lan_ips() -> list[str]:
    ips = {"127.0.0.1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if ":" not in ip:
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def resolve_pin(pin: str | None = None) -> str:
    raw_pin = str(pin or "").strip()
    if raw_pin and raw_pin.lower() not in {"random", "auto", "generate"}:
        return raw_pin
    env_pin = os.environ.get("TGEXPORT_PIN") or ""
    if env_pin:
        return env_pin
    try:
        cfg = load_config().raw or {}
        cfg_pin = str(cfg.get("lan_pin") or cfg.get("pin") or "").strip()
        if cfg_pin:
            return cfg_pin
    except Exception:
        pass
    # Empty value means first-run setup is required. The user will create
    # a persistent password/PIN in the browser and it will be saved to config.yaml.
    if raw_pin.lower() in {"random", "generate"}:
        return f"{secrets.randbelow(10000):04d}"
    return ""


def run_dashboard(host: str = "0.0.0.0", port: int = 8090, pin: str | None = None) -> None:
    global _STATE
    pin_value = resolve_pin(pin)
    _STATE = DashboardState(host=host, port=int(port), pin=pin_value)
    _STATE.repo.service_set("webgui", enabled=True, status="running", pid=os.getpid(), config={"host": host, "port": port})
    try:
        cfg_raw = load_config().raw or {}
        if _as_bool(cfg_raw.get("bot_control_enabled"), False) and str(cfg_raw.get("bot_token") or "").strip():
            _STATE.start_service("bot")
    except Exception as exc:
        _STATE.repo.service_log("bot", f"Не удалось автоматически запустить бота: {type(exc).__name__}: {exc}", level="error")
    server = ThreadingHTTPServer((host, int(port)), DashboardHandler)
    urls = [f"http://{ip}:{port}/" for ip in _guess_lan_ips()]
    print("TgExport server started", flush=True)
    print(f"  bind : {host}:{port}", flush=True)
    if pin_value:
        print(f"  PIN  : {pin_value}", flush=True)
    else:
        print("  PIN  : first-run setup required in browser", flush=True)
    for url in urls:
        print(f"  URL  : {url}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping TgExport server...", flush=True)
    finally:
        try:
            _STATE.stop_all()
        except Exception:
            pass
        _STATE.repo.service_set("webgui", enabled=False, status="stopped", pid=os.getpid())
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="TgExport server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--pin", default="")
    ns = parser.parse_args()
    run_dashboard(ns.host, ns.port, ns.pin or None)
