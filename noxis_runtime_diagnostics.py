from __future__ import annotations

import faulthandler
import logging
import os
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import TextIO

_LOCK = threading.RLock()
_STARTED = False
_LAST_UI_HEARTBEAT = 0.0
_LAST_DUMP = 0.0
_BOOT_MONOTONIC = time.monotonic()
_RUNTIME_FP: TextIO | None = None
_HANG_FP: TextIO | None = None


def _logs_dir() -> Path:
    try:
        from project_layout import LOGS_DIR
        root = Path(LOGS_DIR)
    except Exception:
        base = Path(os.environ.get("APPDATA") or os.environ.get("LOCALAPPDATA") or Path.home())
        root = base / "Noxis" / "logs"
    root.mkdir(parents=True, exist_ok=True)
    return root


def runtime_log_path() -> Path:
    return _logs_dir() / "desktop_runtime.log"


def hang_log_path() -> Path:
    return _logs_dir() / "desktop_hang.log"


def latest_log_path() -> Path:
    """Human-friendly log for the current NØXIS launch only."""
    return _logs_dir() / "latest.log"


def _stamp() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def log(message: str, *, level: str = "INFO") -> None:
    line = f"{_stamp()} [{str(level or 'INFO').upper()}] {str(message)}\n"
    try:
        with _LOCK:
            for path in (runtime_log_path(), latest_log_path()):
                try:
                    with path.open("a", encoding="utf-8", errors="replace") as fp:
                        fp.write(line)
                except Exception:
                    pass
    except Exception:
        pass


def log_exception(source: str, exc: BaseException) -> None:
    try:
        details = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    except Exception:
        details = f"{type(exc).__name__}: {exc}"
    log(f"{source}: {details.rstrip()}", level="ERROR")


def ui_heartbeat(source: str = "ui") -> None:
    global _LAST_UI_HEARTBEAT
    with _LOCK:
        _LAST_UI_HEARTBEAT = time.monotonic()
    # Do not write every heartbeat to disk. The watchdog only needs the timestamp.


def ui_heartbeat_age() -> float | None:
    with _LOCK:
        value = _LAST_UI_HEARTBEAT
    if value <= 0.0:
        return None
    return max(0.0, time.monotonic() - value)


def has_recent_ui_heartbeat(max_age: float = 8.0) -> bool:
    age = ui_heartbeat_age()
    return age is not None and age <= max(0.5, float(max_age))


def _watchdog() -> None:
    global _LAST_DUMP
    while True:
        time.sleep(3.0)
        now = time.monotonic()
        with _LOCK:
            heartbeat = _LAST_UI_HEARTBEAT
            last_dump = _LAST_DUMP
        # Allow WebView/server startup to settle. If no lifecycle heartbeat ever
        # arrives, or it stops for a long time, capture every Python thread. This
        # is intentionally diagnostic-only and does not terminate the app.
        age = now - _BOOT_MONOTONIC
        stale = (heartbeat <= 0.0 and age >= 15.0) or (heartbeat > 0.0 and now - heartbeat >= 20.0)
        if not stale or now - last_dump < 30.0:
            continue
        try:
            with _LOCK:
                _LAST_DUMP = now
                path = hang_log_path()
                with path.open("a", encoding="utf-8", errors="replace") as fp:
                    fp.write(f"\n===== NØXIS THREAD DUMP {_stamp()} heartbeat_age={0 if heartbeat <= 0 else now-heartbeat:.1f}s =====\n")
                    faulthandler.dump_traceback(file=fp, all_threads=True)
                    fp.write("===== END THREAD DUMP =====\n")
            log("UI heartbeat is stale; Python thread dump written to desktop_hang.log", level="WARNING")
        except Exception as exc:
            log(f"watchdog dump failed: {type(exc).__name__}: {exc}", level="WARNING")


def start_runtime_diagnostics(*, reset_latest: bool = True) -> None:
    """Enable persistent diagnostics early enough for frozen GUI builds.

    PyInstaller --windowed executables normally have no visible console, so a
    startup freeze used to leave almost no evidence. This keeps a small runtime
    log and a hang/thread-dump log in the normal NØXIS data directory. Browser,
    Linux and Android source launches can use the same files without depending on
    Windows-only APIs.
    """
    global _STARTED, _RUNTIME_FP, _HANG_FP
    with _LOCK:
        if _STARTED:
            return
        _STARTED = True
        runtime = runtime_log_path()
        hang = hang_log_path()
        latest = latest_log_path()
        # The visible process resets latest.log once per application launch.
        # Android's foreground service is a second process sharing the same data
        # directory, so it must append instead of erasing the activity's startup
        # diagnostics when it comes online a moment later.
        if reset_latest:
            try:
                latest.write_text("", encoding="utf-8")
            except Exception:
                pass
        try:
            _RUNTIME_FP = runtime.open("a", encoding="utf-8", errors="replace", buffering=1)
            _HANG_FP = hang.open("a", encoding="utf-8", errors="replace", buffering=1)
        except Exception:
            _RUNTIME_FP = None
            _HANG_FP = None

        # Capture warnings/errors from Telethon, the HTTP backend and optional UI
        # runtimes into both persistent and current-run logs.
        try:
            root = logging.getLogger()
            for target, marker in ((runtime, "_noxis_runtime_handler"), (latest, "_noxis_latest_handler")):
                if any(getattr(h, marker, False) for h in root.handlers):
                    continue
                handler = logging.FileHandler(target, encoding="utf-8")
                handler.setLevel(logging.INFO)
                handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s"))
                setattr(handler, marker, True)
                root.addHandler(handler)
            if root.level > logging.INFO:
                root.setLevel(logging.INFO)
            # Keep NØXIS diagnostics detailed without serializing every MTProto
            # media chunk/connect event to disk. Telethon warnings and errors
            # remain visible (timeouts, FloodWaits, disconnect failures).
            for noisy_name in (
                "telethon",
                "telethon.client",
                "telethon.client.downloads",
                "telethon.network",
                "telethon.network.mtprotosender",
                "telethon.crypto",
                "asyncio",
            ):
                logging.getLogger(noisy_name).setLevel(logging.WARNING)
        except Exception:
            pass

        previous_sys_hook = sys.excepthook
        def _sys_hook(exc_type, exc, tb):
            if exc is not None:
                log_exception("uncaught main-thread exception", exc)
            try:
                if previous_sys_hook:
                    previous_sys_hook(exc_type, exc, tb)
            except Exception:
                pass
        sys.excepthook = _sys_hook

        if hasattr(threading, "excepthook"):
            previous_thread_hook = threading.excepthook
            def _thread_hook(args):
                try:
                    if getattr(args, "exc_value", None) is not None:
                        name = getattr(getattr(args, "thread", None), "name", "thread")
                        log_exception(f"uncaught thread exception [{name}]", args.exc_value)
                finally:
                    try:
                        previous_thread_hook(args)
                    except Exception:
                        pass
            threading.excepthook = _thread_hook

        try:
            if _HANG_FP is not None:
                faulthandler.enable(file=_HANG_FP, all_threads=True)
        except Exception:
            pass

    log(
        "runtime diagnostics started "
        f"frozen={bool(getattr(sys, 'frozen', False))} platform={sys.platform} pid={os.getpid()}"
    )
    threading.Thread(target=_watchdog, name="noxis-ui-watchdog", daemon=True).start()
