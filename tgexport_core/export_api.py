from __future__ import annotations

from pathlib import Path
from time import time
from typing import Optional

from .errors import ExportCancelledError, TgExportError
from .models import ExportRequest, ExportResult
from .progress import LogCallback, ProgressCallback, bridge_progress, emit_log


def run_export(
    request: ExportRequest,
    *,
    bundle_root: Optional[Path] = None,
    log_callback: LogCallback = None,
    progress_callback: ProgressCallback = None,
    pause_callback=None,
) -> ExportResult:
    """Run an export job."""
    logs: list[str] = []
    started = time()

    def log(message: str) -> None:
        text = str(message)
        logs.append(text)
        emit_log(log_callback, text)

    try:
        from legacy_backend.tgexport_legacy_adapter import run_legacy_export
        log("Запуск экспорта.")
        payload = run_legacy_export(
            request,
            bundle_root=bundle_root,
            log=log,
            progress=bridge_progress(progress_callback),
            pause_callback=pause_callback,
        )
        details = payload if isinstance(payload, dict) else {}
        output_paths = [str(x) for x in (details.get("output_paths") or []) if str(x).strip()]
        output_path = output_paths[0] if output_paths else ""
        if not output_path:
            raise TgExportError("Экспорт завершился без выходного файла или папки.")
        return ExportResult(ok=True, output_path=output_path, details=details, logs=logs, started_at=started).finish()
    except KeyboardInterrupt:
        return ExportResult(ok=False, cancelled=True, error="Операция прервана.", logs=logs, started_at=started).finish()
    except ExportCancelledError as exc:
        return ExportResult(ok=False, cancelled=True, error=str(exc), logs=logs, started_at=started).finish()
    except TgExportError as exc:
        return ExportResult(ok=False, error=str(exc), logs=logs, started_at=started).finish()
    except Exception as exc:
        return ExportResult(ok=False, error=f"{type(exc).__name__}: {exc}", logs=logs, started_at=started).finish()


def run_export_or_raise(request: ExportRequest, **kwargs) -> ExportResult:
    result = run_export(request, **kwargs)
    if not result.ok:
        raise TgExportError(result.error or "Экспорт завершился ошибкой.")
    return result
