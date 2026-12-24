from __future__ import annotations

from pathlib import Path
from typing import Optional

from tgexport_core.errors import LegacyBackendError
from tgexport_core.models import ExportRequest
from tgexport_core.sessions import require_session


def _to_export_plan(request: ExportRequest):
    from export_runner import ExportPlan
    session = require_session(request.session)
    mode = request.normalized_target_mode()
    if mode == "manual" and not str(request.target or "").strip():
        raise LegacyBackendError("Для manual-экспорта обязателен target.")
    db_code = request.normalized_db_mode_code()
    if db_code == "5" and not str(request.db_pick or "").strip():
        raise LegacyBackendError("DB-режим pick требует db_pick, например '1,2,5'.")
    return ExportPlan(
        session_name=session,
        target_mode=mode,
        manual_target=str(request.target or "").strip(),
        fmt=request.normalized_format_code(),
        time_mode=request.time_mode_code(),
        date_from=str(request.date_from or "").strip(),
        date_to=str(request.date_to or "").strip(),
        count_in_range=bool(request.count_range),
        db_submode=db_code,
        db_pick=str(request.db_pick or "").strip(),
        auto_upload=request.auto_upload,
        encrypt_export=request.encrypt_export,
        embed_meta=request.embed_meta,
        meta_fields=str(request.meta_fields or ""),
        security_suffix=str(request.security_suffix or ""),
        auto_rename=request.auto_rename,
        ignore_webp=request.ignore_webp,
    )


def run_legacy_export(request: ExportRequest, *, bundle_root: Optional[Path] = None, log=None, progress=None, pause_callback=None):
    from export_runner import run_export_sync
    plan = _to_export_plan(request)
    root = Path(bundle_root or Path(__file__).resolve().parent.parent)
    return run_export_sync(plan, root, log=log, progress=progress, pause_callback=pause_callback)
