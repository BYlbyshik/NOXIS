from __future__ import annotations

import hashlib
import os
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

try:
    from project_layout import RUNTIME_DIR
except Exception:  # pragma: no cover - standalone fallback
    RUNTIME_DIR = Path.home() / ".noxis" / "runtime"

_MESSAGE_CHANNEL = "noxis_messages"
_TASK_CHANNEL = "noxis_tasks"
_MESSAGE_CHANNEL_NAME = "NØXIS Messenger"
_TASK_CHANNEL_NAME = "NØXIS tasks"
_USER_NOTIFICATION_MIN_ID = 0x24000000
_DEDUP_TTL_SEC = 7 * 24 * 3600
_DEDUP_MAX = 4096


def _is_android() -> bool:
    return bool(os.environ.get("ANDROID_ARGUMENT") or os.environ.get("ANDROID_PRIVATE")) or sys.platform == "android"


def _bool_setting(name: str, default: bool) -> bool:
    try:
        from tgexport_core.config import load_config

        raw = load_config().raw or {}
        value = raw.get(name, default)
    except Exception:
        value = default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on", "да"}


def _safe_text(value: Any, limit: int = 360) -> str:
    text = " ".join(str(value or "").replace("\x00", "").split())
    return text[:limit]


def _stable_id(namespace: str, value: str) -> int:
    digest = hashlib.blake2s(f"{namespace}:{value}".encode("utf-8", errors="ignore"), digest_size=4).digest()
    # Keep user notifications well away from the small IDs normally used by
    # python-for-android's technical foreground-service notification.
    return _USER_NOTIFICATION_MIN_ID + (int.from_bytes(digest, "big") & 0x0FFFFFFF)


class AppLifecycleState:
    """Cross-thread foreground state shared by all user notification paths."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._foreground = False
        self._updated_at = 0.0
        self._marker = Path(RUNTIME_DIR) / "activity_foreground.flag"

    @property
    def marker_path(self) -> Path:
        return self._marker

    def set_foreground(self, foreground: bool, *, persist: bool = True) -> bool:
        changed = False
        with self._lock:
            value = bool(foreground)
            changed = value != self._foreground
            self._foreground = value
            self._updated_at = time.monotonic()
        if persist:
            try:
                self._marker.parent.mkdir(parents=True, exist_ok=True)
                self._marker.write_text(f"{'1' if foreground else '0'}|{int(time.time())}\n", encoding="ascii")
            except Exception:
                pass
        return changed

    def _read_android_marker(self) -> bool | None:
        if not _is_android():
            return None
        try:
            raw = self._marker.read_text(encoding="ascii", errors="ignore").strip()
            flag, _, ts_raw = raw.partition("|")
            ts = int(ts_raw or 0)
            # A stale true marker must not suppress notifications forever after
            # a hard process/activity termination.
            if flag == "1" and ts > 0 and time.time() - ts > 180:
                return False
            return flag == "1"
        except Exception:
            return None

    def is_foreground(self) -> bool:
        marker = self._read_android_marker()
        if marker is not None:
            with self._lock:
                self._foreground = marker
            return marker
        with self._lock:
            return self._foreground


class _NotificationBackend:
    def show(
        self,
        notification_id: int,
        title: str,
        text: str,
        *,
        channel: str,
        ongoing: bool = False,
        progress: int | None = None,
        indeterminate: bool = False,
    ) -> None:
        raise NotImplementedError

    def cancel(self, notification_id: int) -> None:
        raise NotImplementedError


class _NullBackend(_NotificationBackend):
    def show(self, notification_id: int, title: str, text: str, **kwargs: Any) -> None:
        return

    def cancel(self, notification_id: int) -> None:
        return


class _DesktopBackend(_NotificationBackend):
    """Best-effort native desktop notifications through Plyer.

    Plyer has no portable progress-update primitive.  Task progress is therefore
    intentionally quiet on desktop; final task states and Messenger messages
    are still delivered.  Android gets the full updating progress notification.
    """

    def __init__(self) -> None:
        try:
            from plyer import notification  # type: ignore

            self._notification = notification
        except Exception:
            self._notification = None
        self._last_task_emit: dict[int, float] = {}

    def show(
        self,
        notification_id: int,
        title: str,
        text: str,
        *,
        channel: str,
        ongoing: bool = False,
        progress: int | None = None,
        indeterminate: bool = False,
    ) -> None:
        if self._notification is None:
            return
        if channel == _TASK_CHANNEL and ongoing:
            # Avoid a stream of separate Windows/Linux toasts for 1%, 2%, 3%...
            return
        try:
            self._notification.notify(title=_safe_text(title, 96), message=_safe_text(text, 360), app_name="NØXIS", timeout=6)
        except Exception:
            pass

    def cancel(self, notification_id: int) -> None:
        # Plyer exposes no cross-platform cancellation API.
        return


class _AndroidBackend(_NotificationBackend):
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ready = False
        self._context = None
        self._manager = None
        self._NotificationBuilder = None
        self._NotificationChannel = None
        self._Context = None
        self._init()

    def _init(self) -> None:
        try:
            from jnius import autoclass  # type: ignore

            PythonService = autoclass("org.kivy.android.PythonService")
            PythonActivity = autoclass("org.kivy.android.PythonActivity")
            context = getattr(PythonService, "mService", None) or getattr(PythonActivity, "mActivity", None)
            if context is None:
                return
            Context = autoclass("android.content.Context")
            NotificationBuilder = autoclass("android.app.Notification$Builder")
            NotificationChannel = autoclass("android.app.NotificationChannel")
            manager = context.getSystemService(Context.NOTIFICATION_SERVICE)
            if manager is None:
                return
            self._context = context
            self._manager = manager
            self._NotificationBuilder = NotificationBuilder
            self._NotificationChannel = NotificationChannel
            self._Context = Context
            self._ensure_channel(_MESSAGE_CHANNEL, _MESSAGE_CHANNEL_NAME, 3)
            self._ensure_channel(_TASK_CHANNEL, _TASK_CHANNEL_NAME, 2)
            self._ready = True
        except Exception:
            self._ready = False

    def _ensure_channel(self, channel_id: str, name: str, importance: int) -> None:
        if self._manager is None or self._NotificationChannel is None:
            return
        try:
            channel = self._NotificationChannel(channel_id, name, int(importance))
            channel.setDescription(name)
            self._manager.createNotificationChannel(channel)
        except Exception:
            pass

    def show(
        self,
        notification_id: int,
        title: str,
        text: str,
        *,
        channel: str,
        ongoing: bool = False,
        progress: int | None = None,
        indeterminate: bool = False,
    ) -> None:
        with self._lock:
            if not self._ready:
                self._init()
            if not self._ready or self._context is None or self._manager is None or self._NotificationBuilder is None:
                return
            try:
                builder = self._NotificationBuilder(self._context, channel)
                builder.setSmallIcon(int(self._context.getApplicationInfo().icon))
                builder.setContentTitle(_safe_text(title, 96))
                builder.setContentText(_safe_text(text, 360))
                builder.setOnlyAlertOnce(bool(ongoing))
                builder.setAutoCancel(not ongoing)
                builder.setOngoing(bool(ongoing))
                if ongoing:
                    if indeterminate or progress is None:
                        builder.setProgress(100, 0, True)
                    else:
                        builder.setProgress(100, max(0, min(100, int(progress))), False)
                self._manager.notify(int(notification_id), builder.build())
            except Exception:
                pass

    def cancel(self, notification_id: int) -> None:
        with self._lock:
            if not self._ready:
                self._init()
            if self._manager is not None:
                try:
                    self._manager.cancel(int(notification_id))
                except Exception:
                    pass


def _build_backend() -> _NotificationBackend:
    if _is_android():
        return _AndroidBackend()
    return _DesktopBackend()


@dataclass(frozen=True)
class TaskState:
    task_id: str
    title: str
    stage: str
    progress: int | None
    status: str
    started_at: float
    updated_at: float


class NotificationManager:
    """One policy gate for every user-visible NØXIS system notification."""

    def __init__(self, *, lifecycle: AppLifecycleState | None = None, backend: _NotificationBackend | None = None) -> None:
        self.lifecycle = lifecycle or AppLifecycleState()
        self.backend = backend or _build_backend()
        self._lock = threading.RLock()
        self._seen: "OrderedDict[str, float]" = OrderedDict()
        self._task_manager: TaskNotificationManager | None = None

    def attach_task_manager(self, manager: "TaskNotificationManager") -> None:
        self._task_manager = manager

    def set_foreground(self, foreground: bool, *, persist: bool = True) -> bool:
        changed = self.lifecycle.set_foreground(foreground, persist=persist)
        if self._task_manager is not None:
            self._task_manager.on_lifecycle_changed(bool(foreground))
        return changed

    def _prune_seen(self, now: float) -> None:
        cutoff = now - _DEDUP_TTL_SEC
        while self._seen:
            key, ts = next(iter(self._seen.items()))
            if ts >= cutoff and len(self._seen) <= _DEDUP_MAX:
                break
            self._seen.pop(key, None)

    def _mark_once(self, dedup_key: str) -> bool:
        key = str(dedup_key or "").strip()
        if not key:
            return True
        now = time.time()
        with self._lock:
            self._prune_seen(now)
            if key in self._seen:
                self._seen.move_to_end(key)
                return False
            self._seen[key] = now
            self._prune_seen(now)
            return True

    def notify_message(
        self,
        *,
        source: str,
        session_id: str,
        chat_id: str,
        message_id: str,
        sender: str,
        text: str,
        encrypted: bool = False,
        decrypted: bool = False,
    ) -> bool:
        # Hard lower-level policy: Telegram is never a NØXIS notification
        # source, even if a future caller accidentally tries to use it.
        if str(source or "").strip().lower() != "noxis_messenger":
            return False
        if not _bool_setting("messenger_notifications", True):
            return False
        dedup = "|".join(("message", str(session_id), str(chat_id), str(message_id)))
        if not self._mark_once(dedup):
            return False
        # Foreground messages are deliberately marked as processed before this
        # gate, so minimizing the app cannot replay already-seen notifications.
        if self.lifecycle.is_foreground():
            return False
        body = _safe_text(text, 300)
        if encrypted and not decrypted:
            body = "🔐 Зашифрованное сообщение"
        if not body:
            body = "Новое сообщение"
        title = _safe_text(sender, 80) or "NØXIS"
        nid = _stable_id("message", dedup)
        self.backend.show(nid, title, body, channel=_MESSAGE_CHANNEL)
        return True


class TaskNotificationManager:
    def __init__(self, owner: NotificationManager) -> None:
        self.owner = owner
        self.owner.attach_task_manager(self)
        self._lock = threading.RLock()
        self._tasks: dict[str, TaskState] = {}
        self._last_android_emit: dict[str, float] = {}
        self._max_tasks = 512

    @staticmethod
    def _normalize_progress(done: int | float | None, total: int | float | None, progress: int | float | None) -> int | None:
        if progress is not None:
            try:
                return max(0, min(100, int(round(float(progress)))))
            except Exception:
                return None
        try:
            d = float(done or 0)
            t = float(total or 0)
        except Exception:
            return None
        if t <= 0:
            return None
        return max(0, min(100, int(round(d * 100.0 / t))))

    def _notification_id(self, task_id: str) -> int:
        return _stable_id("task", task_id)

    def _prune_tasks_locked(self) -> None:
        if len(self._tasks) <= self._max_tasks:
            return
        finished = sorted(
            (state for state in self._tasks.values() if state.status not in {"queued", "running"}),
            key=lambda state: state.updated_at,
        )
        for state in finished:
            if len(self._tasks) <= self._max_tasks:
                break
            self._tasks.pop(state.task_id, None)
            self._last_android_emit.pop(state.task_id, None)

    def _emit(self, state: TaskState, *, force: bool = False) -> None:
        nid = self._notification_id(state.task_id)
        if self.owner.lifecycle.is_foreground() or not _bool_setting("task_notifications", True):
            self.owner.backend.cancel(nid)
            return
        now = time.monotonic()
        if state.status in {"queued", "running"}:
            last = self._last_android_emit.get(state.task_id, 0.0)
            if not force and now - last < 0.35:
                return
            self._last_android_emit[state.task_id] = now
            label = state.stage or "Выполняется..."
            if state.progress is not None:
                label = f"{label} — {state.progress}%"
            self.owner.backend.show(
                nid,
                state.title,
                label,
                channel=_TASK_CHANNEL,
                ongoing=True,
                progress=state.progress,
                indeterminate=state.progress is None,
            )
            return
        title = {
            "completed": "Готово",
            "failed": "Ошибка",
            "cancelled": "Отменено",
        }.get(state.status, state.title)
        self.owner.backend.show(nid, title, state.stage or state.title, channel=_TASK_CHANNEL, ongoing=False)
        self._last_android_emit.pop(state.task_id, None)

    def start(self, task_id: str, title: str, stage: str = "Подготовка...") -> TaskState:
        now = time.time()
        state = TaskState(str(task_id), _safe_text(title, 96), _safe_text(stage, 220), None, "running", now, now)
        with self._lock:
            self._tasks[state.task_id] = state
            self._prune_tasks_locked()
        self._emit(state, force=True)
        return state

    def update(
        self,
        task_id: str,
        *,
        title: str | None = None,
        stage: str | None = None,
        done: int | float | None = None,
        total: int | float | None = None,
        progress: int | float | None = None,
    ) -> TaskState:
        key = str(task_id)
        with self._lock:
            current = self._tasks.get(key)
            now = time.time()
            if current is None:
                current = TaskState(
                    key,
                    _safe_text(title or "NØXIS", 96),
                    _safe_text(stage or "Выполняется...", 220),
                    None,
                    "running",
                    now,
                    now,
                )
            pct = self._normalize_progress(done, total, progress)
            state = replace(
                current,
                title=_safe_text(title, 96) if title is not None else current.title,
                stage=_safe_text(stage, 220) if stage is not None else current.stage,
                progress=pct,
                status="running",
                updated_at=now,
            )
            self._tasks[key] = state
            self._prune_tasks_locked()
        self._emit(state)
        return state

    def finish(self, task_id: str, *, status: str, stage: str) -> TaskState | None:
        key = str(task_id)
        with self._lock:
            current = self._tasks.get(key)
            if current is None:
                return None
            normalized = status if status in {"completed", "failed", "cancelled"} else "completed"
            state = replace(
                current,
                stage=_safe_text(stage, 220),
                progress=100 if normalized == "completed" else current.progress,
                status=normalized,
                updated_at=time.time(),
            )
            self._tasks[key] = state
            self._prune_tasks_locked()
        self._emit(state, force=True)
        return state

    def cancel_notification(self, task_id: str) -> None:
        self.owner.backend.cancel(self._notification_id(str(task_id)))

    def on_lifecycle_changed(self, foreground: bool) -> None:
        with self._lock:
            states = list(self._tasks.values())
        if foreground:
            for state in states:
                self.cancel_notification(state.task_id)
            return
        # App was minimized: active tasks immediately expose their current
        # state, without replaying already-finished foreground-only results.
        for state in states:
            if state.status in {"queued", "running"}:
                self._emit(state, force=True)

    def snapshot(self) -> list[TaskState]:
        with self._lock:
            return list(self._tasks.values())


NOTIFICATIONS = NotificationManager()
TASK_NOTIFICATIONS = TaskNotificationManager(NOTIFICATIONS)


def set_app_foreground(foreground: bool, *, persist: bool = True) -> bool:
    return NOTIFICATIONS.set_foreground(bool(foreground), persist=persist)
