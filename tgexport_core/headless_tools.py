from __future__ import annotations

import os
import shutil
import socket
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .paths import get_paths

_TEMP_PREFIXES = (
    'tgexport_tdata_',
    'tgexport_bridge_',
    'tgexport_session_bridge_',
    'tgexport_upload_',
)

_DOWNLOAD_PREFIXES = (
    'tdata_export_',
    'sessions_transfer_',
)


@dataclass
class HeadlessReport:
    ok: bool
    pid: int
    cwd: str
    bundle_root: str
    data_root: str
    sessions_dir: str
    downloads_dir: str
    config_path: str
    lan_ips: list[str]
    temp_dir: str
    note: str = ''

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CleanupResult:
    ok: bool
    removed: list[str]
    skipped: list[str]
    errors: list[str]
    message: str = ''

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _lan_ips() -> list[str]:
    ips = {'127.0.0.1'}
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None):
            ip = str(info[4][0])
            if ':' not in ip:
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def runtime_report() -> HeadlessReport:
    paths = get_paths()
    bundle_root = Path(__file__).resolve().parent.parent
    return HeadlessReport(
        ok=True,
        pid=os.getpid(),
        cwd=str(Path.cwd()),
        bundle_root=str(bundle_root),
        data_root=str(paths.data_root),
        sessions_dir=str(paths.sessions_dir),
        downloads_dir=str(paths.downloads_dir),
        config_path=str(paths.config_path),
        lan_ips=_lan_ips(),
        temp_dir=tempfile.gettempdir(),
        note='LAN mode is intended for your own trusted local network. Keep PIN enabled.',
    )


def _safe_remove_path(path: Path) -> tuple[bool, str]:
    try:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        return True, ''
    except Exception as exc:
        return False, f'{type(exc).__name__}: {exc}'


def cleanup_temporary_artifacts(*, remove_download_exports: bool = False) -> CleanupResult:
    """Remove only TgExport-created temporary artifacts.

    This intentionally does not delete Telegram Desktop tdata, session files,
    the portable program folder, system folders, or arbitrary user paths.
    """
    removed: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []

    tmp_root = Path(tempfile.gettempdir())
    try:
        for item in tmp_root.iterdir():
            if any(item.name.startswith(prefix) for prefix in _TEMP_PREFIXES):
                ok, err = _safe_remove_path(item)
                if ok:
                    removed.append(str(item))
                else:
                    errors.append(f'{item}: {err}')
    except Exception as exc:
        errors.append(f'{tmp_root}: {type(exc).__name__}: {exc}')

    paths = get_paths()
    runtime_dir = Path(paths.runtime_dir)
    for name in ('outgoing', 'tmp', 'temp'):
        p = runtime_dir / name
        if p.exists():
            ok, err = _safe_remove_path(p)
            if ok:
                removed.append(str(p))
                p.mkdir(parents=True, exist_ok=True)
            else:
                errors.append(f'{p}: {err}')
        else:
            skipped.append(str(p))

    if remove_download_exports:
        downloads = Path(paths.downloads_dir)
        try:
            for item in downloads.iterdir():
                if any(item.name.startswith(prefix) for prefix in _DOWNLOAD_PREFIXES):
                    ok, err = _safe_remove_path(item)
                    if ok:
                        removed.append(str(item))
                    else:
                        errors.append(f'{item}: {err}')
        except Exception as exc:
            errors.append(f'{downloads}: {type(exc).__name__}: {exc}')

    return CleanupResult(
        ok=not errors,
        removed=removed,
        skipped=skipped,
        errors=errors,
        message='Temporary artifacts cleaned. Sessions, tdata and program files were not removed.',
    )
