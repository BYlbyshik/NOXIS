from __future__ import annotations

import faulthandler
import os
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import TextIO

_LOCK = threading.RLock()
_HANDLE: TextIO | None = None
_LOG_PATH: Path | None = None
_VERBOSE = False


def _resolve_log_path() -> Path:
    try:
        from project_layout import LOGS_DIR
        root = Path(LOGS_DIR)
    except Exception:
        if os.name == "nt":
            base = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
            root = base / "Noxis" / "logs"
        else:
            root = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")) / "Noxis" / "logs"
    root.mkdir(parents=True, exist_ok=True)
    return root / "desktop_runtime.log"


def _rotate(path: Path, max_bytes: int = 8 * 1024 * 1024) -> None:
    try:
        if not path.exists() or path.stat().st_size < max_bytes:
            return
        backup = path.with_suffix(path.suffix + ".1")
        try:
            backup.unlink(missing_ok=True)
        except Exception:
            pass
        path.replace(backup)
    except Exception:
        pass


def _write_raw(text: str) -> None:
    global _HANDLE
    if not text:
        return
    with _LOCK:
        handle = _HANDLE
        if handle is None:
            return
        try:
            handle.write(text)
            if not text.endswith("\n"):
                handle.write("\n")
            handle.flush()
        except Exception:
            pass


def log(source: str, message: str, *, level: str = "INFO") -> None:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    _write_raw(f"{stamp} [{str(source or 'SYSTEM').upper()}] [{str(level or 'INFO').upper()}] {message}")


def log_exception(source: str, exc: BaseException, *, context: str = "") -> None:
    prefix = f"{context}: " if context else ""
    log(source, f"{prefix}{type(exc).__name__}: {exc}", level="ERROR")
    try:
        _write_raw("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
    except Exception:
        pass


def dump_threads(reason: str = "manual") -> Path | None:
    path = _LOG_PATH or _resolve_log_path()
    log("diagnostics", f"Python thread dump requested: {reason}", level="WARNING")
    with _LOCK:
        handle = _HANDLE
        if handle is None:
            return None
        try:
            faulthandler.dump_traceback(file=handle, all_threads=True)
            handle.flush()
            return path
        except Exception as exc:
            log_exception("diagnostics", exc, context="thread dump failed")
            return None


class _FileFallback:
    """File-like fallback for windowed PyInstaller builds where stdout/stderr are None."""

    encoding = "utf-8"

    def write(self, value: object) -> int:
        text = str(value or "")
        _write_raw(text.rstrip("\n"))
        return len(text)

    def flush(self) -> None:
        with _LOCK:
            if _HANDLE is not None:
                try:
                    _HANDLE.flush()
                except Exception:
                    pass

    def isatty(self) -> bool:
        return False


def install(*, verbose: bool = False) -> Path:
    """Install crash/freeze diagnostics early enough for a windowed frozen build.

    This is intentionally stdlib-only apart from the optional project path import.
    It never performs network I/O and is safe on machines without Telegram access.
    """
    global _HANDLE, _LOG_PATH, _VERBOSE
    with _LOCK:
        if _HANDLE is not None and _LOG_PATH is not None:
            return _LOG_PATH
        path = _resolve_log_path()
        _rotate(path)
        handle = path.open("a", encoding="utf-8", buffering=1)
        _HANDLE = handle
        _LOG_PATH = path
        _VERBOSE = bool(verbose)

    log("bootstrap", "=" * 72)
    log(
        "bootstrap",
        f"NØXIS desktop diagnostics started pid={os.getpid()} frozen={bool(getattr(sys, 'frozen', False))} "
        f"python={sys.version.split()[0]} executable={sys.executable}",
    )

    # Windowed PyInstaller executables commonly have stdout/stderr=None.
    if sys.stdout is None:
        sys.stdout = _FileFallback()  # type: ignore[assignment]
    if sys.stderr is None:
        sys.stderr = _FileFallback()  # type: ignore[assignment]

    try:
        faulthandler.enable(file=handle, all_threads=True)
    except Exception as exc:
        log_exception("diagnostics", exc, context="faulthandler.enable")

    old_excepthook = sys.excepthook

    def _sys_hook(exc_type, exc_value, exc_tb):
        try:
            exc = exc_value if isinstance(exc_value, BaseException) else RuntimeError(str(exc_value))
            log("unhandled", f"{getattr(exc_type, '__name__', exc_type)}: {exc}", level="ERROR")
            _write_raw("".join(traceback.format_exception(exc_type, exc_value, exc_tb)))
        except Exception:
            pass
        try:
            old_excepthook(exc_type, exc_value, exc_tb)
        except Exception:
            pass

    sys.excepthook = _sys_hook

    old_thread_hook = getattr(threading, "excepthook", None)

    def _thread_hook(args):
        try:
            log("thread", f"Unhandled exception in {getattr(args.thread, 'name', '?')}: {args.exc_type.__name__}: {args.exc_value}", level="ERROR")
            _write_raw("".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback)))
        except Exception:
            pass
        if old_thread_hook is not None:
            try:
                old_thread_hook(args)
            except Exception:
                pass

    if hasattr(threading, "excepthook"):
        threading.excepthook = _thread_hook  # type: ignore[assignment]

    if verbose:
        # Only explicit diagnostic mode emits periodic all-thread snapshots.
        try:
            faulthandler.dump_traceback_later(30.0, repeat=True, file=handle)
            log("diagnostics", "Verbose mode: automatic Python stack dump every 30 seconds enabled", level="WARNING")
        except Exception as exc:
            log_exception("diagnostics", exc, context="dump_traceback_later")
    return path


def log_path() -> Path:
    return _LOG_PATH or _resolve_log_path()
