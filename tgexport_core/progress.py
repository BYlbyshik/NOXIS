from __future__ import annotations

from typing import Callable, Optional

from .models import ExportProgress

ProgressCallback = Optional[Callable[[ExportProgress], None]]
LogCallback = Optional[Callable[[str], None]]


def emit_log(callback: LogCallback, message: str) -> None:
    if not callback:
        return
    try:
        callback(str(message))
    except Exception:
        pass


def bridge_progress(callback: ProgressCallback):
    if not callback:
        return None

    def _inner(current: int, total: int, message: str) -> None:
        try:
            callback(ExportProgress(stage=str(message or "export"), current=int(current or 0), total=int(total or 0), message=str(message or "")))
        except Exception:
            pass

    return _inner
