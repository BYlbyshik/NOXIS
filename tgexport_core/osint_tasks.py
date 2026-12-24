from __future__ import annotations

import asyncio
import copy
import threading
import time
import uuid
from typing import Any


class OsintTaskManager:
    """Small in-process task registry for long OSINT/scanner operations.

    It deliberately stores only operational progress/result metadata. Durable
    OSINT data itself remains in SQLite through OsintStore.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tasks: dict[str, dict[str, Any]] = {}

    def _public(self, task: dict[str, Any]) -> dict[str, Any]:
        out = {k: copy.deepcopy(v) for k, v in task.items() if not k.startswith("_")}
        return out

    def _update(self, task_id: str, **updates: Any) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return
            if "counters" in updates and isinstance(updates["counters"], dict):
                merged = dict(task.get("counters") or {})
                merged.update(updates.pop("counters"))
                task["counters"] = merged
            task.update(updates)
            task["updated_at"] = time.time()

    def progress(self, task_id: str, payload: dict[str, Any] | None = None, **updates: Any) -> None:
        data = dict(payload or {})
        data.update(updates)
        if "percent" in data:
            try:
                data["percent"] = max(0, min(100, int(float(data["percent"]))))
            except Exception:
                data["percent"] = 0
        self._update(task_id, **data)

    def start(self, task_type: str, params: dict[str, Any]) -> dict[str, Any]:
        kind = str(task_type or "").strip().lower()
        if kind not in {"scanner", "corpus", "profile", "gifts"}:
            raise ValueError("Unsupported OSINT task type")
        session = str(params.get("session") or params.get("session_name") or "").strip()
        if not session:
            raise ValueError("Telegram session is required")

        with self._lock:
            # Running two Telegram-heavy jobs on the same user session creates
            # needless contention and increases FloodWait risk.
            for existing in self._tasks.values():
                if str(existing.get("session") or "") == session and existing.get("status") in {"queued", "running"}:
                    raise RuntimeError("For this Telegram session an OSINT task is already running")
            task_id = uuid.uuid4().hex[:12]
            now = time.time()
            task = {
                "id": task_id,
                "type": kind,
                "session": session,
                "status": "queued",
                "percent": 0,
                "stage": "queued",
                "detail": "",
                "counters": {},
                "result": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": 0,
                "params": {k: v for k, v in params.items() if k not in {"password", "token", "api_hash"}},
                "_params": dict(params),
            }
            self._tasks[task_id] = task
            # Keep the registry bounded.
            if len(self._tasks) > 120:
                finished = sorted(
                    (t for t in self._tasks.values() if t.get("status") in {"done", "error"}),
                    key=lambda x: float(x.get("updated_at") or 0),
                )
                for old in finished[: max(0, len(self._tasks) - 100)]:
                    self._tasks.pop(str(old.get("id") or ""), None)

        th = threading.Thread(target=self._worker, args=(task_id,), daemon=True, name=f"noxis-osint-{kind}-{task_id}")
        th.start()
        return self.get(task_id) or {}

    def get(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            task = self._tasks.get(str(task_id or ""))
            return self._public(task) if task else None

    def list(self, *, session: str = "", limit: int = 30) -> list[dict[str, Any]]:
        clean = str(session or "").strip()
        with self._lock:
            values = list(self._tasks.values())
            if clean:
                values = [t for t in values if str(t.get("session") or "") == clean]
            values.sort(key=lambda x: float(x.get("created_at") or 0), reverse=True)
            return [self._public(t) for t in values[: max(1, min(100, int(limit or 30)))]]

    def _worker(self, task_id: str) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return
            kind = str(task["type"])
            params = dict(task.get("_params") or {})
            session = str(task.get("session") or "")
        self._update(task_id, status="running", stage="starting", detail="Preparing Telegram session", percent=1)

        def progress(payload: dict[str, Any] | None = None, **updates: Any) -> None:
            self.progress(task_id, payload, **updates)

        def log(message: str) -> None:
            text = str(message or "")
            if text:
                self._update(task_id, detail=text[-500:])

        try:
            if kind == "scanner":
                from .chat_scanner import ScannerOptions, run_scanner

                result = run_scanner(
                    ScannerOptions(
                        session_name=session,
                        start_target=str(params.get("target") or params.get("start_target") or ""),
                        max_depth=int(params.get("max_depth") or 2),
                        limit_per_chat=int(params.get("limit_per_chat") or 500),
                        max_results=int(params.get("max_results") or 100),
                        scan_messages=bool(params.get("scan_messages", True)),
                        scan_gifts=bool(params.get("scan_gifts", False)),
                        gift_depth=int(params.get("gift_depth") or 1),
                        gift_max_results=int(params.get("gift_max_results") or params.get("max_results") or 100),
                        gift_max_users=int(params.get("gift_max_users") or 500),
                        index_messages=bool(params.get("index_messages", True)),
                        index_media=bool(params.get("index_media", False)),
                        max_media_mb=int(params.get("max_media_mb") or 25),
                        auto_profile_links=bool(params.get("auto_profile_links", True)),
                    ),
                    log=log,
                    progress=progress,
                )
            elif kind == "corpus":
                from .osint_service import index_session_messages

                result = asyncio.run(index_session_messages(
                    session_name=session,
                    date_from=str(params.get("date_from") or ""),
                    max_per_chat=int(params.get("max_per_chat") or 1000),
                    include_media=bool(params.get("include_media", False)),
                    max_media_mb=int(params.get("max_media_mb") or 25),
                    log=log,
                    progress=progress,
                ))
            elif kind == "profile":
                from .osint_service import inspect_profile

                result = asyncio.run(inspect_profile(
                    session_name=session,
                    target=str(params.get("target") or ""),
                    log=log,
                ))
                progress(percent=95, stage="profile", detail="Profile relation stored")
            else:
                from .gifts_service import PUBLIC_LOOKUP, lookup_gifts

                result = asyncio.run(lookup_gifts(
                    session_name=session,
                    target=str(params.get("target") or ""),
                    mode=str(params.get("mode") or PUBLIC_LOOKUP),
                    force=bool(params.get("force", False)),
                    ttl_sec=int(params.get("ttl_sec") or 180),
                    page_limit=int(params.get("page_limit") or 100),
                    log=log,
                ))
                gifts = len((result or {}).get("gifts") or []) if isinstance(result, dict) else 0
                progress(percent=95, stage="gifts", counters={"gifts": gifts})

            self._update(
                task_id,
                status="done",
                percent=100,
                stage="done",
                detail="Completed",
                result=result,
                finished_at=time.time(),
            )
        except Exception as exc:
            retry_after = int(getattr(exc, "retry_after", 0) or getattr(exc, "seconds", 0) or 0)
            self._update(
                task_id,
                status="error",
                stage="error",
                detail=str(exc) or type(exc).__name__,
                error=f"{type(exc).__name__}: {exc}",
                retry_after=retry_after,
                finished_at=time.time(),
            )


_MANAGER = OsintTaskManager()


def task_manager() -> OsintTaskManager:
    return _MANAGER
