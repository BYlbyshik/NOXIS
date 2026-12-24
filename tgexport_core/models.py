from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from time import time
from typing import Any, Dict, List, Optional

FORMAT_ALIASES: Dict[str, str] = {
    "txt": "1", "text": "1", "1": "1",
    "html-media": "2", "html_media": "2", "media": "2", "full": "2", "2": "2",
    "html": "3", "html-text": "3", "html_text": "3", "text-html": "3", "3": "3",
}

DB_MODE_ALIASES: Dict[str, str] = {
    "all": "1", "1": "1",
    "never": "2", "not-exported": "2", "not_exported": "2", "2": "2",
    "missing-tg": "3", "missing_tg": "3", "not-in-tg": "3", "3": "3",
    "missing-local": "4", "missing_local": "4", "not-local": "4", "4": "4",
    "pick": "5", "select": "5", "5": "5",
}

FORMAT_LABELS = {"1": "txt", "2": "html-media", "3": "html"}
DB_MODE_LABELS = {"1": "all", "2": "not-exported", "3": "missing-tg", "4": "missing-local", "5": "pick"}


def normalize_format(value: str) -> str:
    key = str(value or "html-media").strip().lower()
    if key not in FORMAT_ALIASES:
        raise ValueError(f"Неизвестный формат экспорта: {value!r}. Используйте txt, html-media или html.")
    return FORMAT_ALIASES[key]


def normalize_db_mode(value: str) -> str:
    key = str(value or "all").strip().lower()
    if key not in DB_MODE_ALIASES:
        raise ValueError("Неизвестный DB-режим. Используйте all, never, missing-tg, missing-local или pick.")
    return DB_MODE_ALIASES[key]


def time_mode_for(date_from: str = "", date_to: str = "") -> str:
    has_from = bool((date_from or "").strip())
    has_to = bool((date_to or "").strip())
    if has_from and has_to:
        return "3"
    if has_from:
        return "1"
    if has_to:
        return "2"
    return "0"


@dataclass(frozen=True)
class ExportRequest:
    """Stable request object for CLI/Web/GUI export calls.

    This is the public boundary of the cleaned export core.  The current release
    still routes the request through a legacy adapter internally, but callers no
    longer need to know about input() substitution or old backend globals.
    """

    session: str
    target_mode: str = "manual"       # manual | db | current
    target: str = ""                  # @name / t.me link / numeric id for manual mode
    format: str = "html-media"        # txt | html-media | html
    date_from: str = ""               # dd-mm-yyyy
    date_to: str = ""                 # dd-mm-yyyy
    count_range: bool = False
    db_mode: str = "all"              # all | never | missing-tg | missing-local | pick
    db_pick: str = ""
    auto_upload: Optional[bool] = None
    encrypt_export: Optional[bool] = None
    embed_meta: Optional[bool] = None
    meta_fields: str = ""
    security_suffix: str = ""
    auto_rename: Optional[bool] = None
    ignore_webp: Optional[bool] = True

    def normalized_session(self) -> str:
        name = str(self.session or "").strip()
        return name[:-8] if name.endswith(".session") else name

    def normalized_format_code(self) -> str:
        return normalize_format(self.format)

    def normalized_db_mode_code(self) -> str:
        return normalize_db_mode(self.db_mode)

    def normalized_target_mode(self) -> str:
        mode = str(self.target_mode or "manual").strip().lower()
        if mode not in {"manual", "db", "current"}:
            raise ValueError("target_mode должен быть manual, db или current")
        return mode

    def time_mode_code(self) -> str:
        return time_mode_for(self.date_from, self.date_to)


@dataclass
class ExportProgress:
    stage: str
    current: int = 0
    total: int = 0
    message: str = ""


@dataclass
class ExportResult:
    ok: bool
    cancelled: bool = False
    output_path: str = ""
    error: str = ""
    logs: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    started_at: float = field(default_factory=time)
    finished_at: float = 0.0

    def finish(self) -> "ExportResult":
        self.finished_at = time()
        return self

    @property
    def duration_sec(self) -> float:
        end = self.finished_at or time()
        return max(0.0, end - self.started_at)


@dataclass(frozen=True)
class SessionInfo:
    name: str
    path: Path
    size: int = 0
    mtime: float = 0.0


@dataclass(frozen=True)
class TgExportPaths:
    bundle_root: Path
    data_root: Path
    config_path: Path
    sessions_dir: Path
    exports_dir: Path
    downloads_dir: Path
    db_path: Path
