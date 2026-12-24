from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import yaml

from project_layout import PROJECT_ROOT, EXPORTS_DIR, DOWNLOADS_DIR, RUNTIME_DIR, CONFIG_PATH
from network_storage import ensure_smb_connected, storage_connection_status


def _load_cfg() -> Dict[str, Any]:
    try:
        if CONFIG_PATH.exists():
            data = yaml.safe_load(CONFIG_PATH.read_text(encoding='utf-8')) or {}
            return data if isinstance(data, dict) else {}
    except Exception:
        pass
    return {}


def _first(cfg: Dict[str, Any], *keys: str, default: Any = '') -> Any:
    for key in keys:
        for k in (key, key.lower(), key.upper()):
            if k in cfg and cfg[k] not in (None, ''):
                return cfg[k]
    return default


def _resolve_path(raw: str | os.PathLike[str] | None, *, base: Path = PROJECT_ROOT) -> Path:
    text = str(raw or '').strip()
    if not text:
        return base.resolve()
    p = Path(text).expanduser()
    if not p.is_absolute():
        p = (base / p)
    return p.resolve()


def storage_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path | None:
    cfg = _load_cfg() if cfg is None else cfg
    raw = str(_first(cfg, 'storage_root', 'big_storage_root', default='') or '').strip()
    if not raw:
        return None
    root = _resolve_path(raw)
    if create:
        conn = ensure_smb_connected(cfg, str(root))
        if conn.get('used') and not conn.get('ok'):
            raise RuntimeError(conn.get('message') or conn.get('stderr') or 'SMB connection failed')
        root.mkdir(parents=True, exist_ok=True)
    return root


def has_storage_root(cfg: Dict[str, Any] | None = None) -> bool:
    return storage_root(cfg, create=False) is not None


def big_data_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    if root is not None:
        return root
    if create:
        PROJECT_ROOT.mkdir(parents=True, exist_ok=True)
    return PROJECT_ROOT.resolve()


def export_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    cfg = _load_cfg() if cfg is None else cfg
    # An explicitly configured export_root is authoritative.  This lets users
    # keep general NØXIS storage on one disk/share while directing Telegram
    # exports to another location.  If it is empty, preserve the historical
    # storage_root/exports layout.
    raw = str(_first(cfg, 'export_root', 'exports_root', default='') or '').strip()
    if raw:
        p = _resolve_path(raw)
    else:
        root = storage_root(cfg, create=create)
        p = (root / 'exports') if root is not None else EXPORTS_DIR.resolve()
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def downloads_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    p = (root / 'downloads') if root is not None else DOWNLOADS_DIR.resolve()
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def zerotrace_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    p = (root / 'zerotrace') if root is not None else (PROJECT_ROOT / 'zerotrace')
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def scanner_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    p = (root / 'scanner') if root is not None else export_root(cfg, create=create)
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def watchdog_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    p = (root / 'watchdog') if root is not None else export_root(cfg, create=create)
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def upload_parts_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    p = (root / 'upload_parts') if root is not None else (RUNTIME_DIR / 'upload_parts')
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def big_temp_root(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Path:
    root = storage_root(cfg, create=create)
    p = (root / 'temp') if root is not None else (RUNTIME_DIR / 'temp_big')
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def storage_layout(cfg: Dict[str, Any] | None = None, *, create: bool = True) -> Dict[str, str]:
    cfg = _load_cfg() if cfg is None else cfg
    return {
        'project_root': str(PROJECT_ROOT.resolve()),
        'storage_root': str(storage_root(cfg, create=create) or ''),
        'exports': str(export_root(cfg, create=create)),
        'downloads': str(downloads_root(cfg, create=create)),
        'zerotrace': str(zerotrace_root(cfg, create=create)),
        'scanner': str(scanner_root(cfg, create=create)),
        'watchdog': str(watchdog_root(cfg, create=create)),
        'upload_parts': str(upload_parts_root(cfg, create=create)),
        'temp': str(big_temp_root(cfg, create=create)),
    }


def test_storage_config(cfg_or_root: Dict[str, Any] | str) -> Dict[str, Any]:
    if isinstance(cfg_or_root, dict):
        cfg = dict(cfg_or_root)
        raw_root = str(_first(cfg, 'storage_root', 'big_storage_root', default='') or '').strip()
    else:
        raw_root = str(cfg_or_root or '').strip()
        cfg = {'storage_root': raw_root}
    root = _resolve_path(raw_root)
    result: Dict[str, Any] = {'ok': False, 'root': str(root), 'checks': []}
    checks = result['checks']
    try:
        conn = storage_connection_status(cfg, str(root))
        result['connection'] = conn
        # FTP mode can be tested, but it is not a direct filesystem backend.
        if str(cfg.get('storage_mode') or '').lower() == 'ftp':
            result['ftp_note'] = 'FTP is available only as a remote mirror/fallback. Direct exports still need a local or SMB storage_root path.'
            if not conn.get('ftp', {}).get('ok'):
                result['error'] = conn.get('ftp', {}).get('message') or 'FTP connection failed'
                return result
            # Continue if local storage_root is also provided, otherwise report FTP ok.
            if not raw_root:
                result['ok'] = True
                result['checks'].append('ftp ok')
                return result
        elif conn.get('smb', {}).get('used') and not conn.get('smb', {}).get('ok'):
            result['error'] = conn.get('smb', {}).get('stderr') or conn.get('smb', {}).get('message') or 'SMB connection failed'
            return result
        root.mkdir(parents=True, exist_ok=True)
        checks.append('mkdir ok')
        test_dir = root / '.tgexport_access_test'
        test_file = test_dir / 'rw_test.txt'
        test_dir.mkdir(parents=True, exist_ok=True)
        checks.append('test dir ok')
        payload = 'tgexport storage test'
        test_file.write_text(payload, encoding='utf-8')
        checks.append('write ok')
        if test_file.read_text(encoding='utf-8') != payload:
            raise RuntimeError('readback mismatch')
        checks.append('read ok')
        test_file.unlink(missing_ok=True)
        test_dir.rmdir()
        checks.append('delete ok')
        for sub in ('exports', 'downloads', 'zerotrace', 'scanner', 'watchdog', 'upload_parts', 'temp'):
            (root / sub).mkdir(parents=True, exist_ok=True)
        result['ok'] = True
        result['layout'] = storage_layout({'storage_root': str(root)}, create=True)
        return result
    except Exception as exc:
        result['error'] = f'{type(exc).__name__}: {exc}'
        return result


def test_storage_root(raw_root: str) -> Dict[str, Any]:
    return test_storage_config({'storage_root': raw_root})

def _dir_size_count(path: Path) -> Tuple[int, int]:
    if not path.exists():
        return 0, 0
    if path.is_file():
        return 1, int(path.stat().st_size)
    count = 0
    size = 0
    for p in path.rglob('*'):
        if p.is_file():
            count += 1
            with open(p, 'rb') as f:
                pass
            size += int(p.stat().st_size)
    return count, size


def _copytree_merge(src: Path, dst: Path) -> Tuple[int, int]:
    if not src.exists() or src.resolve() == dst.resolve():
        return 0, 0
    copied = 0
    bytes_total = 0
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return 1, int(dst.stat().st_size)
    for item in src.rglob('*'):
        rel = item.relative_to(src)
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and target.stat().st_size == item.stat().st_size:
                continue
            shutil.copy2(item, target)
            copied += 1
            bytes_total += int(target.stat().st_size)
    return copied, bytes_total


def migrate_big_data(new_storage_root: str, *, delete_source: bool = False, cfg_updates: Dict[str, Any] | None = None) -> Dict[str, Any]:
    current = _load_cfg()
    test_cfg = dict(current)
    if cfg_updates:
        test_cfg.update(cfg_updates)
    test_cfg['storage_root'] = str(new_storage_root or '').strip()
    test = test_storage_config(test_cfg)
    if not test.get('ok'):
        return test
    old_cfg = dict(current)
    old_cfg.pop('storage_root', None)
    old_cfg.pop('big_storage_root', None)
    new_cfg = dict(current)
    if cfg_updates:
        new_cfg.update(cfg_updates)
    new_cfg['storage_root'] = str(_resolve_path(new_storage_root))

    sources = {
        'exports': export_root(old_cfg, create=True),
        'downloads': downloads_root(old_cfg, create=True),
        'zerotrace': zerotrace_root(old_cfg, create=True),
        # Scanner/watchdog used to live in exports before storage_root; from now on
        # they get dedicated folders. Old reports inside exports are preserved by the
        # exports copy, so we do not duplicate them here.
        'upload_parts': upload_parts_root(old_cfg, create=True),
        'temp': big_temp_root(old_cfg, create=True),
    }
    destinations = {
        'exports': export_root(new_cfg, create=True),
        'downloads': downloads_root(new_cfg, create=True),
        'zerotrace': zerotrace_root(new_cfg, create=True),
        'upload_parts': upload_parts_root(new_cfg, create=True),
        'temp': big_temp_root(new_cfg, create=True),
    }
    moved: List[Dict[str, Any]] = []
    for name, src in sources.items():
        dst = destinations[name]
        if src.resolve() == dst.resolve():
            moved.append({'name': name, 'src': str(src), 'dst': str(dst), 'copied_files': 0, 'copied_bytes': 0, 'skipped': 'same path'})
            continue
        copied_files, copied_bytes = _copytree_merge(src, dst)
        moved.append({'name': name, 'src': str(src), 'dst': str(dst), 'copied_files': copied_files, 'copied_bytes': copied_bytes})
        if delete_source and copied_files and src.exists() and src.is_dir():
            # Only remove when explicitly requested.  The UI defaults to keeping
            # old data to avoid destructive mistakes on disks with unusual ACLs.
            shutil.rmtree(src, ignore_errors=True)
    if cfg_updates:
        current.update(cfg_updates)
    current['storage_root'] = str(_resolve_path(new_storage_root))
    current['exports_root'] = str(destinations['exports'])
    current['export_root'] = str(destinations['exports'])
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(yaml.safe_dump(current, allow_unicode=True, sort_keys=False), encoding='utf-8')
    return {'ok': True, 'storage_root': current['storage_root'], 'layout': storage_layout(current, create=True), 'migrated': moved, 'delete_source': bool(delete_source)}
