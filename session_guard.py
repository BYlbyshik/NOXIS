# -*- coding: utf-8 -*-
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import IO, Any, Optional

try:
    from project_layout import RUNTIME_DIR
except Exception:  # pragma: no cover
    RUNTIME_DIR = Path(__file__).resolve().parent / "runtime"

_LOCK_DIR = Path(RUNTIME_DIR) / "session_locks"
_LOCK_DIR.mkdir(parents=True, exist_ok=True)
_HELD: dict[str, dict[str, Any]] = {}
_HELD_LOCK = threading.RLock()
_HELD_COND = threading.Condition(_HELD_LOCK)


class SessionInUseError(RuntimeError):
    pass


def _lock_path_for(session_path: str | os.PathLike[str]) -> Path:
    p = Path(session_path).expanduser().resolve()
    key = hashlib.sha256(str(p).encode("utf-8", errors="ignore")).hexdigest()[:16]
    stem = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in p.stem) or "session"
    return _LOCK_DIR / f"{stem}_{key}.lock"


def _prepare_lock_file(fp: IO[str]) -> None:
    """Ensure Windows has at least one byte available for msvcrt.locking()."""
    try:
        fp.seek(0, os.SEEK_END)
        if fp.tell() <= 0:
            fp.write(" ")
            fp.flush()
        fp.seek(0)
    except Exception:
        pass


def _try_platform_lock(fp: IO[str]) -> bool:
    _prepare_lock_file(fp)
    if os.name == "nt":
        try:
            import msvcrt  # type: ignore

            fp.seek(0)
            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    try:
        import fcntl  # type: ignore

        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock_platform(fp: IO[str]) -> None:
    if os.name == "nt":
        try:
            import msvcrt  # type: ignore

            fp.seek(0)
            msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
        except Exception:
            pass
        return
    try:
        import fcntl  # type: ignore

        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass


def _owner_record(session_path: Path, owner: str) -> dict[str, Any]:
    return {
        "pid": os.getpid(),
        "thread": threading.current_thread().name,
        "thread_ident": int(threading.get_ident()),
        "owner": str(owner or "Telegram tool")[:160],
        "session": session_path.stem,
        "acquired_at": int(time.time()),
    }


def _write_owner_record(fp: IO[str], record: dict[str, Any]) -> None:
    try:
        fp.seek(0)
        fp.truncate()
        fp.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        fp.flush()
        with contextlib.suppress(Exception):
            os.fsync(fp.fileno())
    except Exception:
        pass


def _read_owner_hint(lock_path: Path) -> str:
    try:
        raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            return ""
        data = json.loads(raw)
        if not isinstance(data, dict):
            return ""
        owner = str(data.get("owner") or "").strip()
        pid = str(data.get("pid") or "").strip()
        if owner and pid:
            return f" Владелец блокировки: {owner}, PID {pid}."
        if owner:
            return f" Владелец блокировки: {owner}."
    except Exception:
        return ""
    return ""


def session_lock_status(session_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Return non-secret local lock diagnostics for UI/debugging."""
    p = Path(session_path).expanduser().resolve()
    lp = _lock_path_for(p)
    lock_id = str(lp)
    with _HELD_LOCK:
        local = dict(_HELD.get(lock_id) or {})
    return {
        "session": p.stem,
        "lock_path": str(lp),
        "held_in_process": bool(local),
        "owner": str(local.get("owner") or ""),
        "pid": int(local.get("pid") or 0),
        "thread": str(local.get("thread") or ""),
        "acquired_at": int(local.get("acquired_at") or 0),
    }


def _is_unified_live_owner(record: dict[str, Any]) -> bool:
    return str(record.get("owner") or "").startswith("NØXIS unified Telegram live")


@contextlib.contextmanager
def exclusive_session(
    session_path: str | os.PathLike[str],
    owner: str = "",
    *,
    wait: bool = False,
    timeout: float = 0.0,
    coordinate_live: bool = True,
):
    """Exclusively own one Telethon ``.session`` across threads/processes.

    Protection is two-layered:
      1. a tokenized per-session pause lease prevents the unified live client
         from reconnecting while this tool owns or waits for the session;
      2. an OS file lock prevents a second NØXIS process/tool from using the
         same SQLite/auth_key concurrently.

    The pause token is released exactly once.  It is impossible for a delayed
    release from session A to unpause session B after an account switch.
    """
    session_path = Path(session_path).expanduser().resolve()
    lp = _lock_path_for(session_path)
    lock_id = str(lp)
    label = owner or "Telegram tool"

    # Same-process contention is a queue, not a user-visible failure.  The old
    # behavior raised immediately even when callers explicitly requested
    # wait=True, which made background downloader/scanner jobs randomly break
    # foreground Telegram operations.  wait=False remains a strict probe.
    while True:
        with _HELD_COND:
            held = dict(_HELD.get(lock_id) or {})
            can_coordinate_live = bool(held and coordinate_live and _is_unified_live_owner(held))
            if not held or can_coordinate_live:
                break
            if not wait:
                held_owner = str(held.get("owner") or "другой инструмент")
                raise SessionInUseError(
                    f"Сессия '{session_path.stem}' уже используется в этом процессе ({held_owner})."
                )
            # Do not apply the external-process timeout to our own queue.  A
            # safe SQLite session must never be stolen from a live thread.
            _HELD_COND.wait(timeout=0.25)

    pause_token = ""
    if coordinate_live:
        try:
            from tgexport_core.telegram_live import manager as _live_manager

            pause_token = _live_manager().acquire_pause(session_path.stem, owner=label, timeout=5.0)
        except Exception:
            pause_token = ""

    # _disconnect_current clears live state before client.disconnect()/guard
    # release completes. Give that short tail a bounded handoff window so the
    # next OS lock attempt cannot race the old live guard.
    handoff_deadline = time.monotonic() + 5.0
    while True:
        with _HELD_LOCK:
            held_after_pause = dict(_HELD.get(lock_id) or {})
        if not held_after_pause:
            break
        if not _is_unified_live_owner(held_after_pause):
            if wait:
                with _HELD_COND:
                    if _HELD.get(lock_id):
                        _HELD_COND.wait(timeout=0.20)
                continue
            held_owner = str(held_after_pause.get("owner") or "другой инструмент")
            if pause_token:
                try:
                    from tgexport_core.telegram_live import manager as _live_manager
                    _live_manager().release_pause(session_path.stem, pause_token)
                except Exception:
                    pass
                pause_token = ""
            raise SessionInUseError(
                f"Сессия '{session_path.stem}' уже используется в этом процессе ({held_owner})."
            )
        if time.monotonic() >= handoff_deadline:
            if pause_token:
                try:
                    from tgexport_core.telegram_live import manager as _live_manager
                    _live_manager().release_pause(session_path.stem, pause_token)
                except Exception:
                    pass
                pause_token = ""
            raise SessionInUseError(
                f"Live-клиент не успел безопасно освободить сессию '{session_path.stem}'. "
                "Повторите операцию после завершения переключения/переподключения."
            )
        time.sleep(0.03)

    deadline = time.monotonic() + max(0.0, float(timeout or 0.0))
    fp: Optional[IO[str]] = None
    record = _owner_record(session_path, label)
    acquired = False
    try:
        while True:
            lp.parent.mkdir(parents=True, exist_ok=True)
            fp = lp.open("a+", encoding="utf-8")
            if _try_platform_lock(fp):
                conflict = False
                with _HELD_COND:
                    # A second thread may have acquired between our first check
                    # and the OS lock attempt. Queue behind it when requested.
                    if lock_id in _HELD:
                        conflict = True
                    else:
                        _HELD[lock_id] = dict(record)
                        _HELD_COND.notify_all()
                if conflict:
                    _unlock_platform(fp)
                    fp.close()
                    fp = None
                    if not wait:
                        raise SessionInUseError(
                            f"Сессия '{session_path.stem}' уже занята другим потоком NØXIS."
                        )
                    with _HELD_COND:
                        if _HELD.get(lock_id):
                            _HELD_COND.wait(timeout=0.20)
                    continue
                acquired = True
                _write_owner_record(fp, record)
                break
            fp.close()
            fp = None
            if not wait or time.monotonic() >= deadline:
                hint = _read_owner_hint(lp)
                raise SessionInUseError(
                    f"Сессия '{session_path.stem}' уже используется другим процессом/инструментом."
                    f"{hint} Остановите параллельный запуск; один auth_key нельзя безопасно использовать одновременно."
                )
            time.sleep(0.20)
        yield
    finally:
        if acquired:
            with _HELD_COND:
                _HELD.pop(lock_id, None)
                _HELD_COND.notify_all()
        if fp is not None:
            _unlock_platform(fp)
            with contextlib.suppress(Exception):
                fp.close()
        if pause_token:
            try:
                from tgexport_core.telegram_live import manager as _live_manager

                _live_manager().release_pause(session_path.stem, pause_token)
            except Exception:
                pass


def is_auth_key_duplicated(exc: BaseException) -> bool:
    return type(exc).__name__ == "AuthKeyDuplicatedError" or "AuthKeyDuplicatedError" in repr(exc)


def auth_key_duplicated_text(session_name: str = "") -> str:
    tail = f" '{session_name}'" if session_name else ""
    return (
        f"Telegram отозвал ключ сессии{tail}: этот .session/auth_key использовался параллельно "
        "с разных IP/устройств. Эту сессию уже нельзя надёжно восстановить: удалите её и войдите заново. "
        "Не копируйте .session между ПК/Android; для каждого устройства создавайте отдельную сессию."
    )
