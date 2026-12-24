from __future__ import annotations

"""NØXIS Direct Merge v1: explicitly authorized Android -> desktop data union.

A dedicated TCP listener is only opened by the desktop after fresh local-PIN
confirmation. Application data travels in authenticated encrypted frames; the
existing privileged WebView HTTP server remains bound to loopback.

The receiver never modifies live NØXIS databases. Its complete, verified inbox
is merged on the next desktop startup, before the SQLite services open.
"""

import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from noxis_crypto_aead import ChaCha20Poly1305

PROTOCOL = 'noxis-direct-merge-v1'
CHUNK = 1024 * 1024
MAX_BODY = CHUNK + 65536
DEFAULT_PORT = 39473
MAX_FILES = 500000
MAX_FILE_SIZE = 256 * 1024 ** 3
ROOT_KEY = '.noxis_merge_inbox'
_IGNORED_DIRS = frozenset({
    '__pycache__', 'cache', 'logs', 'runtime', 'tmp', 'temp', '.git', '.venv',
    'vk_web_profile', 'webenginecache', 'httpcache', 'code cache', 'gpu cache',
    'crashpad', 'transfer_out', '.noxis_transfer_pending', '.noxis_transfer_rollback',
    ROOT_KEY, '.noxis_merge_rollback', 'models',
})
_IGNORED_FILES = frozenset({'desktop_core.lock', 'integration_server.json', '.ds_store', 'thumbs.db'})
# A device authentication identity or biometric credential cannot safely be cloned.
_DEVICE_IDENTITIES = frozenset({'identity.json', 'device_identity.json', 'device_id.json', 'device_token.json'})
_SQLITE_SUFFIXES = frozenset({'.db', '.sqlite', '.sqlite3', '.session'})
_RELOCATE_COLUMNS = frozenset({
    'local_path', 'file_path', 'part_path', 'session_path', 'output_path',
    'export_path', 'media_path', 'last_export_path', 'incremental_export_path',
    'local_file_path', 'download_path', 'path', 'attachment_path',
})
_CONFIG_SKIP = frozenset({
    'noxis_pin', 'pin', 'local_pin', 'lan_pin', 'noxis_biometric_enabled',
    'noxis_biometric_requested', 'noxis_biometric_secret_hash',
    'device_id', 'device_token', 'noxis_vk_profile_dir',
    'big_storage_root', 'storage_root', 'export_root', 'exports_root',
    'active_session', 'proxy_host', 'proxy_port', 'proxy_password', 'proxy_secret',
    'noxis_quick_background',
})


class MergeError(ValueError):
    pass


def _is_android() -> bool:
    return bool(os.environ.get('ANDROID_ARGUMENT') or os.environ.get('ANDROID_PRIVATE') or hasattr(sys, 'getandroidapilevel'))


def _json(data: Any) -> bytes:
    return json.dumps(data, separators=(',', ':'), sort_keys=True, ensure_ascii=False).encode('utf-8')


def _sha(path: Path, progress: Callable[[int], None] | None = None) -> str:
    digest = hashlib.sha256()
    done = 0
    next_report = 8 * CHUNK
    with path.open('rb') as fp:
        for block in iter(lambda: fp.read(2 * CHUNK), b''):
            digest.update(block)
            done += len(block)
            if progress and done >= next_report:
                progress(done)
                next_report = done + 8 * CHUNK
    if progress:
        progress(done)
    return digest.hexdigest()


def _atomic_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.' + secrets.token_hex(6) + '.tmp')
    with tmp.open('wb') as fp:
        fp.write(_json(data))
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(tmp, path)


def _safe_rel(value: str) -> Path:
    if not isinstance(value, str) or not value or '\\' in value or '\x00' in value or ':' in value:
        raise MergeError('Недопустимое имя файла в пакете переноса.')
    posix = PurePosixPath(value)
    if posix.is_absolute() or len(posix.parts) == 0 or any(p in ('..', '.', '') for p in posix.parts):
        raise MergeError('Обнаружен выход за пределы папки данных.')
    if any(part.endswith(('.', ' ')) or len(part) > 245 for part in posix.parts):
        raise MergeError('Имя не подходит для файловой системы Windows.')
    if any(p.upper().split('.')[0] in {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))} for p in posix.parts):
        raise MergeError('Недопустимое служебное имя Windows.')
    return Path(*posix.parts)


def _file_id(scope: str, rel: str, size: int, mtime_ns: int) -> str:
    return hashlib.sha256(_json([scope, rel, int(size), int(mtime_ns)])).hexdigest()[:40]


def _sqlite(path: Path) -> bool:
    # Incoming verified objects have the extension .bin or .part, not .db.
    # Test the SQLite header instead of the staging filename.
    with path.open('rb') as fp:
        return fp.read(16) == b'SQLite format 3\x00'


def _sqlite_quick_check(path: Path) -> None:
    uri = path.resolve().as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=10)) as con:
        result = con.execute('PRAGMA quick_check').fetchone()
        if not result or result[0] != 'ok':
            raise MergeError(f'Повреждена база SQLite: {path.name} ({str(result)[:120]}).')


def _snapshot_sqlite(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    uri = source.resolve().as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=15)) as origin:
        with contextlib.closing(sqlite3.connect(destination, timeout=15)) as target:
            origin.backup(target, pages=512, sleep=0.03)
    _sqlite_quick_check(destination)


def _read_config(root: Path) -> dict[str, Any]:
    try:
        import yaml
        value = yaml.safe_load((root / 'config.yaml').read_text(encoding='utf-8'))
        return value if isinstance(value, dict) else {}
    except (ImportError, OSError, ValueError):
        return {}


def _source_roots(root: Path) -> list[tuple[str, Path]]:
    roots = [('data', root)]
    cfg = _read_config(root)
    for name, key in (('external_exports', 'export_root'), ('external', 'storage_root')):
        raw = str(cfg.get(key) or (cfg.get('exports_root') if key == 'export_root' else cfg.get('big_storage_root')) or '').strip()
        if not raw:
            continue
        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = root / path
        path = path.resolve()
        if not path.is_dir() or any(path == other or path in other.parents or other in path.parents for _, other in roots):
            continue
        roots.append((name, path))
    return roots


def _source_inventory(root: Path, progress: Callable[[dict[str, Any]], None] | None = None) -> tuple[list[dict[str, Any]], dict[str, str]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[int, int]] = set()
    roots = _source_roots(root)
    for scope, base in roots:
        for directory, subdirs, files in os.walk(base, followlinks=False):
            current = Path(directory)
            subdirs[:] = sorted(d for d in subdirs if d.lower() not in _IGNORED_DIRS and not (current / d).is_symlink())
            for name in sorted(files):
                path = current / name
                if name.lower() in _IGNORED_FILES or name.endswith(('-wal', '-shm', '-journal')) or path.is_symlink() or not path.is_file():
                    continue
                rel = path.relative_to(base)
                if any(part in _IGNORED_DIRS for part in (p.lower() for p in rel.parts)):
                    continue
                if name.lower() in _DEVICE_IDENTITIES and ('noxis_messenger' in rel.parts or 'noxis_bridge' in rel.parts):
                    continue
                if len(result) >= MAX_FILES:
                    raise MergeError('Слишком много файлов для одного переноса.')
                stat = path.stat()
                if stat.st_size > MAX_FILE_SIZE:
                    raise MergeError('Файл превышает установленный лимит: ' + name)
                key = (stat.st_dev, stat.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                name_posix = rel.as_posix()
                _safe_rel(name_posix)
                result.append({'scope': scope, 'rel': name_posix, 'size': stat.st_size, 'mtime_ns': stat.st_mtime_ns, 'path': str(path)})
                if progress and len(result) % 200 == 0:
                    progress({'stage': 'inventory', 'files_total': len(result)})
    return result, {scope: str(path) for scope, path in roots}


def _dest_roots(root: Path) -> dict[str, Path]:
    roots = {'data': root, 'external': root / 'imported_android_storage', 'external_exports': root / 'exports'}
    try:
        from storage_paths import export_root, storage_root
        target = Path(export_root(create=False)).expanduser().resolve()
        # Automatic import is intentionally local-only; a remote SMB share is
        # not permitted to become an implicit high-privilege write target.
        if str(target) and not str(target).startswith('\\\\'):
            roots['external_exports'] = target
        big_root = storage_root(create=False)
        if big_root:
            big_root = Path(big_root).expanduser().resolve()
            if not str(big_root).startswith('\\\\'):
                # Android downloads and export state then enter the active PC
                # storage root rather than an inaccessible side directory.
                roots['external'] = big_root
    except Exception:
        pass
    return roots


def _rolling_bps(samples: deque[tuple[float, int]], now: float, total: int) -> int:
    """Smoothed throughput over a short window; returns zero for a stalled link."""
    if not samples:
        return 0
    if now - samples[-1][0] >= 4.5:
        return 0
    while len(samples) > 2 and now - samples[0][0] > 5:
        samples.popleft()
    start_t, start_bytes = samples[0]
    elapsed = max(0.05, now - start_t)
    return max(0, round((total - start_bytes) / elapsed))


def _format_bytes(value: int) -> str:
    n = float(value)
    for suffix in ('Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ'):
        if n < 1024 or suffix == 'ТиБ':
            return f'{n:.1f} {suffix}'
        n /= 1024
    return str(value)


def _copy_atomic(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + '.' + secrets.token_hex(6) + '.nxpart')
    try:
        with src.open('rb') as origin, tmp.open('wb') as out:
            shutil.copyfileobj(origin, out, 2 * CHUNK)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


def _distinct_path(target: Path, suffix: str) -> Path:
    if not target.exists():
        return target
    index = 0
    while True:
        postfix = f' (Android {suffix}' + (f' {index}' if index else '') + ')'
        candidate = target.with_name(target.stem + postfix + target.suffix)
        if not candidate.exists():
            return candidate
        index += 1


def _table_info(con: sqlite3.Connection, name: str) -> list[sqlite3.Row]:
    return list(con.execute('PRAGMA table_info("' + name.replace('"', '""') + '")'))


def _sql_ident(s: str) -> str:
    if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', s):
        raise MergeError('Некорректное имя таблицы SQLite.')
    return '"' + s + '"'


def _natural_keys(con: sqlite3.Connection, table: str, columns: set[str]) -> list[tuple[str, ...]]:
    keys: list[tuple[str, ...]] = []
    for idx in con.execute(f'PRAGMA index_list({_sql_ident(table)})'):
        if not idx[2] or idx[4]:  # no partial indexes
            continue
        names = tuple(str(item[2]) for item in con.execute(f'PRAGMA index_info({_sql_ident(str(idx[1]))})') if item[2])
        if names and set(names).issubset(columns):
            keys.append(names)
    names = [str(col[1]) for col in sorted(_table_info(con, table), key=lambda x: x[5]) if col[5] > 0]
    if names and not (len(names) == 1 and names[0] == 'id') and set(names).issubset(columns):
        keys.append(tuple(names))
    return keys


def _merge_sqlite(source: Path, destination: Path, *, path_mapper: Callable[[str], str]) -> dict[str, int]:
    """Union rows into a disposable copy of destination; remap INTEGER FK IDs.

    Conflicts are preserved on disk in the incoming source DB and reported;
    unknown schemas never replace a destination table/schema.
    """
    _sqlite_quick_check(source)
    _sqlite_quick_check(destination)
    counts = {'inserted': 0, 'existing': 0, 'deferred': 0}
    with contextlib.closing(sqlite3.connect(destination)) as dst:
        with contextlib.closing(sqlite3.connect(source.resolve().as_uri() + '?mode=ro', uri=True)) as src:
            src.row_factory = sqlite3.Row
            dst.row_factory = sqlite3.Row
            src_tables = {str(row[0]) for row in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            dst_tables = {str(row[0]) for row in dst.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            known = sorted(src_tables & dst_tables)
            # Respect declared FK dependencies where available; cyclic or
            # implicit relationships are preserved in the sidecar DB.
            deps: dict[str, set[str]] = {}
            for table in known:
                deps[table] = {str(row[2]) for row in dst.execute(f'PRAGMA foreign_key_list({_sql_ident(table)})') if str(row[2]) in known and str(row[2]) != table}
            order: list[str] = []
            remaining = set(known)
            while remaining:
                ready = sorted(t for t in remaining if deps[t].isdisjoint(remaining))
                if not ready:
                    break
                order.extend(ready)
                remaining.difference_update(ready)
            # Unknown cycles are NOT merged under potentially broken FKs.
            counts['deferred'] += len(remaining)
            id_maps: dict[str, dict[int, int]] = {}
            dst.execute('PRAGMA foreign_keys=OFF')
            dst.execute('BEGIN IMMEDIATE')
            try:
                for table in order:
                    source_info = _table_info(src, table)
                    dest_info = _table_info(dst, table)
                    available = {str(c[1]) for c in source_info} & {str(c[1]) for c in dest_info}
                    if not available:
                        counts['deferred'] += 1
                        continue
                    dest_cols = {str(c[1]): c for c in dest_info}
                    pk = next((str(col[1]) for col in dest_info if col[5] == 1 and str(col[2]).upper() == 'INTEGER' and len([x for x in dest_info if x[5]]) == 1), None)
                    keys = _natural_keys(dst, table, available)
                    fk_list = list(dst.execute(f'PRAGMA foreign_key_list({_sql_ident(table)})'))
                    fk_refs = {str(row[3]): (str(row[2]), str(row[4])) for row in fk_list if str(row[3]) in available}
                    select_cols = sorted(available)
                    query = f'SELECT {",".join(_sql_ident(c) for c in select_cols)} FROM {_sql_ident(table)}'
                    mapping: dict[int, int] = {}
                    for row in src.execute(query):
                        data = dict(row)
                        original_id = data.pop(pk, None) if pk else None
                        for col in tuple(data):
                            if col in _RELOCATE_COLUMNS and isinstance(data[col], str):
                                data[col] = path_mapper(data[col])
                        bad_fk = False
                        for fk_col, (ref_table, ref_col) in fk_refs.items():
                            if data.get(fk_col) is None or ref_col != 'id':
                                continue
                            value = int(data[fk_col])
                            if value not in id_maps.get(ref_table, {}):
                                bad_fk = True
                                break
                            data[fk_col] = id_maps[ref_table][value]
                        if bad_fk:
                            counts['deferred'] += 1
                            continue
                        # Device-specific state and running locks cannot be
                        # resumed as if they belonged to this Windows process.
                        if table in {'tg_download_jobs', 'export_jobs', 'tg_media'} and str(data.get('status') or '').lower() in {'running', 'downloading', 'in_progress'}:
                            data['status'] = 'queued'
                        for lock_key in ('locked_by', 'locked_at'):
                            if lock_key in data:
                                data[lock_key] = '' if lock_key == 'locked_by' else None
                        col_names = list(data)
                        if not col_names:
                            continue
                        cur = dst.execute(
                            f'INSERT OR IGNORE INTO {_sql_ident(table)} ({",".join(_sql_ident(k) for k in col_names)}) VALUES ({",".join("?" for _ in col_names)})',
                            [data[k] for k in col_names],
                        )
                        if cur.rowcount:
                            counts['inserted'] += 1
                            new_id = int(cur.lastrowid or 0)
                        else:
                            counts['existing'] += 1
                            new_id = 0
                            for fields in keys:
                                if any(data.get(k) is None for k in fields):
                                    continue
                                search = ' AND '.join(_sql_ident(k) + '=?' for k in fields)
                                found = dst.execute(
                                    f'SELECT {_sql_ident(pk)} FROM {_sql_ident(table)} WHERE {search} LIMIT 1' if pk else
                                    f'SELECT 1 FROM {_sql_ident(table)} WHERE {search} LIMIT 1',
                                    [data[k] for k in fields],
                                ).fetchone()
                                if found:
                                    new_id = int(found[0]) if pk else 0
                                    break
                        if pk and original_id is not None and new_id:
                            mapping[int(original_id)] = new_id
                    if pk:
                        id_maps[table] = mapping
                if dst.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                    raise MergeError('Нарушена целостность объединённой базы.')
                fk_error = dst.execute('PRAGMA foreign_key_check').fetchone()
                if fk_error:
                    raise MergeError('Обнаружены неразрешённые связи между таблицами SQLite.')
                dst.commit()
            except Exception:
                dst.rollback()
                raise
    return counts


def _merge_config(source: Path, target: Path) -> dict[str, int]:
    try:
        import yaml
    except ImportError as exc:
        raise MergeError('Для объединения конфигурации необходим PyYAML.') from exc
    incoming = yaml.safe_load(source.read_text(encoding='utf-8')) or {}
    desktop = yaml.safe_load(target.read_text(encoding='utf-8')) if target.is_file() else {}
    if not isinstance(incoming, dict) or not isinstance(desktop, dict):
        raise MergeError('Повреждён config.yaml.')
    added = 0
    for key, value in incoming.items():
        if key in _CONFIG_SKIP or str(key).startswith(('android_', 'biometric_', 'device_')):
            continue
        if key not in desktop or desktop[key] in ('', None):
            desktop[key] = value
            added += 1
    target.write_text(yaml.safe_dump(desktop, sort_keys=False, allow_unicode=True), encoding='utf-8')
    return {'config_added': added}


def _merge_json(source: Path, target: Path, path_mapper: Callable[[str], str] | None = None) -> bool:
    # Merge only dictionaries without dropping existing user values. Lists are
    # de-duplicated by canonical JSON, not index.
    try:
        older = json.loads(target.read_text(encoding='utf-8'))
        newer = json.loads(source.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    if not isinstance(older, dict) or not isinstance(newer, dict):
        return False
    def relocate_data(data: Any) -> Any:
        if isinstance(data, dict):
            return {key: (path_mapper(value) if path_mapper and key in _RELOCATE_COLUMNS and isinstance(value, str)
                          else relocate_data(value)) for key, value in data.items()}
        if isinstance(data, list):
            return [relocate_data(item) for item in data]
        return data
    newer = relocate_data(newer)
    def join(a: Any, b: Any) -> Any:
        if isinstance(a, dict) and isinstance(b, dict):
            return {**a, **{k: join(a[k], value) if k in a else value for k, value in b.items()}}
        if isinstance(a, list) and isinstance(b, list):
            seen = {_json(item) for item in a}
            result = list(a)
            for entry in b:
                packed = _json(entry)
                if packed not in seen:
                    result.append(entry)
                    seen.add(packed)
            return result
        return a
    _atomic_json(target, join(older, newer))
    return True


def apply_pending_merge(root: Path) -> dict[str, Any]:
    """Offline verified non-destructive union; never called from an HTTP request."""
    root = Path(root).expanduser().resolve()
    inbox = root / ROOT_KEY
    if not inbox.is_dir():
        return {'applied': False}
    done_jobs = []
    for job in sorted(inbox.iterdir()):
        marker = job / 'ready.json'
        if not job.is_dir() or not marker.is_file():
            continue
        # Per-job completion is idempotent across process restarts.
        if (job / 'applied.json').exists():
            continue
        rollback = root / '.noxis_merge_rollback' / job.name
        if rollback.exists():
            raise MergeError(f'Найдена незавершённая операция с резервной копией: {rollback}. Нужна ручная проверка.')
        ready = json.loads(marker.read_text('utf-8'))
        if ready.get('protocol') != PROTOCOL or not isinstance(ready.get('items'), list):
            raise MergeError('Недопустимый манифест объединения.')
        items = ready['items']
        roots = _dest_roots(root)
        original_roots = {k: str(v) for k, v in (ready.get('source_roots') or {}).items()}
        lookup: dict[tuple[str, str], str] = {}
        operations: list[tuple[str, Path, Path]] = []
        # Planning must not replace any desktop path. Existing different files
        # are placed side-by-side with an Android origin suffix.
        reserved: set[str] = set()
        for item in items:
            scope, rel = str(item['scope']), _safe_rel(str(item['rel']))
            if scope not in roots:
                raise MergeError('Неизвестный корень файлов при объединении.')
            digest = str(item['sha256'])
            if not re.fullmatch('[a-f0-9]{64}', digest):
                raise MergeError('Отсутствует контрольная сумма файла.')
            source = job / 'objects' / (str(item['id']) + '.bin')
            if not source.is_file() or source.stat().st_size != int(item['size']) or _sha(source) != digest:
                raise MergeError('Данные переноса повреждены: ' + rel.name)
            if _sqlite(source):
                _sqlite_quick_check(source)
            dest = (roots[scope] / rel).resolve()
            if not dest.is_relative_to(roots[scope].resolve()) or dest.is_symlink():
                raise MergeError('Небезопасный путь назначения.')
            if dest.is_file() and _sha(dest) == digest:
                lookup[(scope, rel.as_posix())] = str(dest)
                operations.append(('same', source, dest))
                continue
            if dest.exists() and (
                (dest.suffix.lower() == '.session' and _sqlite(source))
                or (dest.suffix.lower() in _SQLITE_SUFFIXES and not _sqlite(dest))
                or (dest.suffix.lower() not in _SQLITE_SUFFIXES and dest.name != 'config.yaml' and dest.suffix.lower() != '.json')
            ):
                dest = _distinct_path(dest, job.name[:8])
            key = os.path.normcase(str(dest)).casefold()
            if key in reserved:
                dest = _distinct_path(dest, job.name[:8] + '_' + str(len(reserved)))
            reserved.add(os.path.normcase(str(dest)).casefold())
            lookup[(scope, rel.as_posix())] = str(dest)
            typ = 'database' if _sqlite(source) else ('config' if rel.name == 'config.yaml' and scope == 'data' else ('json' if dest.suffix.lower() == '.json' else 'file'))
            operations.append((typ, source, dest))
        def relocate(value: str) -> str:
            if not value or not isinstance(value, str):
                return value
            norm = value.replace('\\', '/')
            for scope, old in original_roots.items():
                head = old.replace('\\', '/').rstrip('/') + '/'
                if norm.startswith(head):
                    target = lookup.get((scope, norm[len(head):]))
                    return target if target else value
            return value
        rollback.mkdir(parents=True, exist_ok=False)
        report: dict[str, Any] = {'files_added': 0, 'files_existing': 0, 'conflicts_copied': 0, 'db_rows_inserted': 0, 'db_rows_existing': 0, 'db_deferred': 0, 'config_added': 0, 'errors': []}
        changes: list[tuple[Path, Path | None]] = []
        try:
            # Merge destination copies in the temporary workspace first.
            prepared: list[tuple[Path, Path]] = []
            for idx, (typ, source, dest) in enumerate(operations):
                if typ == 'same':
                    report['files_existing'] += 1
                    continue
                pending = rollback / 'prepared' / f'{idx:08d}.bin'
                pending.parent.mkdir(parents=True, exist_ok=True)
                if typ == 'database' and dest.exists() and _sqlite(dest):
                    _snapshot_sqlite(dest, pending)
                    rows = _merge_sqlite(source, pending, path_mapper=relocate)
                    report['db_rows_inserted'] += rows['inserted']
                    report['db_rows_existing'] += rows['existing']
                    report['db_deferred'] += rows['deferred']
                elif typ == 'config' and dest.exists():
                    _copy_atomic(dest, pending)
                    report['config_added'] += _merge_config(source, pending)['config_added']
                elif typ == 'json' and dest.exists():
                    _copy_atomic(dest, pending)
                    if not _merge_json(source, pending, path_mapper=relocate):
                        # Unknown JSON schema; keep both instead of overwriting.
                        dest = _distinct_path(dest, job.name[:8])
                        _copy_atomic(source, pending)
                        report['conflicts_copied'] += 1
                else:
                    _copy_atomic(source, pending)
                prepared.append((pending, dest))
            # Keep full source SQLite snapshots in separate, explicitly named
            # recovery copies so every deferred/unknown table is recoverable.
            for idx, (typ, source, dest) in enumerate(operations):
                if typ == 'database' and dest.exists() and _sqlite(dest):
                    saved = root / 'merge_imports' / job.name / 'databases' / f'{idx:06d}-{dest.name}'
                    _copy_atomic(source, saved)
            # Commit after every validation succeeded. Original replacements are
            # retained in rollback until all files have been installed.
            for idx, (pending, dest) in enumerate(prepared):
                for parent in [dest, *dest.parents]:
                    if parent == root.parent or parent == dest.anchor:
                        break
                    if parent.is_symlink():
                        raise MergeError('Путь назначения содержит ссылку.')
                dest.parent.mkdir(parents=True, exist_ok=True)
                old = None
                if dest.exists():
                    old = rollback / 'originals' / f'{idx:08d}.bak'
                    old.parent.mkdir(parents=True, exist_ok=True)
                    # SQLite WAL sidecars are removed only during cold startup;
                    # keep originals until replacement succeeds.
                    if dest.suffix.lower() in _SQLITE_SUFFIXES:
                        for ext in ('-wal', '-shm', '-journal'):
                            side = Path(str(dest) + ext)
                            if side.exists():
                                _copy_atomic(side, rollback / 'originals' / f'{idx:08d}{ext}')
                                side.unlink()
                    os.replace(dest, old)
                try:
                    os.replace(pending, dest)
                except Exception:
                    if old is not None:
                        os.replace(old, dest)
                    raise
                changes.append((dest, old))
                report['files_added'] += 1
            _atomic_json(job / 'applied.json', {'protocol': PROTOCOL, 'report': report, 'applied_at': int(time.time())})
            # Import snapshots retained on disk, rollback copies no longer needed.
            shutil.rmtree(rollback)
            done_jobs.append({'job': job.name, **report})
        except Exception:
            for dest, old in reversed(changes):
                with contextlib.suppress(OSError):
                    dest.unlink(missing_ok=True)
                    if old:
                        os.replace(old, dest)
            # Persistent rollback folder indicates interrupted/partial apply;
            # do not automatically destroy evidence or original copies.
            raise
    return {'applied': bool(done_jobs), 'jobs': done_jobs}


def merge_history(root: Path, limit: int = 8) -> list[dict[str, Any]]:
    """Reports completed and pending transfers, with no pairing credentials."""
    inbox = Path(root) / ROOT_KEY
    if not inbox.is_dir():
        return []
    items = []
    for job in sorted(inbox.iterdir(), reverse=True):
        if not job.is_dir():
            continue
        applied = job / 'applied.json'
        ready = job / 'ready.json'
        try:
            if applied.is_file():
                data = json.loads(applied.read_text(encoding='utf-8'))
                items.append({'job_id': job.name, 'stage': 'merged', 'report': data.get('report') or {},
                              'applied_at': data.get('applied_at')})
            elif ready.is_file():
                header = json.loads(ready.read_text(encoding='utf-8'))
                items.append({'job_id': job.name, 'stage': 'waiting_restart',
                              'files_total': header.get('files_total'), 'bytes_total': header.get('bytes_total')})
        except (OSError, ValueError):
            continue
        if len(items) >= max(1, min(40, limit)):
            break
    return items


class _EncryptedPeer:
    def __init__(self, pairing_hex: str):
        if not re.fullmatch(r'[0-9a-fA-F]{64}', str(pairing_hex)):
            raise MergeError('Ключ сопряжения должен содержать 64 hex-символа.')
        self._key = hashlib.sha256(b'NOXIS-DIRECT-MERGE-2026-V1\x00' + bytes.fromhex(pairing_hex)).digest()
        self.box = ChaCha20Poly1305(self._key)

    def seal(self, path: str, data: bytes, response: bool = False) -> bytes:
        nonce = secrets.token_bytes(12)
        aad = (PROTOCOL + '|' + path + ('|response' if response else '|request')).encode()
        return nonce + self.box.encrypt(nonce, data, aad)

    def open(self, path: str, wire: bytes, response: bool = False) -> tuple[bytes, bytes]:
        if len(wire) < 12 + 16:
            raise MergeError('Пакет передачи слишком короткий.')
        nonce, ct = wire[:12], wire[12:]
        aad = (PROTOCOL + '|' + path + ('|response' if response else '|request')).encode()
        try:
            return nonce, self.box.decrypt(nonce, ct, aad)
        except Exception as exc:
            raise MergeError('Не удалось подтвердить ключ сопряжения или целостность пакета.') from exc


class _Receiver:
    def __init__(self, root: Path, mode: str, port: int, *, start_network: bool = True):
        if mode not in ('wifi', 'usb'):
            raise MergeError('Неизвестный режим подключения.')
        self.root = Path(root).resolve()
        self.port = int(port)
        self.mode = mode
        self.pair_key = secrets.token_hex(32)
        self.crypto = _EncryptedPeer(self.pair_key)
        self.job_id = time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(4)
        self.work = self.root / ROOT_KEY / self.job_id
        self.work.mkdir(parents=True, exist_ok=False)
        (self.work / 'objects').mkdir()
        self.lock = threading.RLock()
        self.seen: dict[bytes, float] = {}
        self.records: dict[str, dict[str, Any]] = {}
        self._hashers: dict[str, Any] = {}
        self._hasher_sizes: dict[str, int] = {}
        self.cancelled = False
        self.ready = False
        self.source_roots: dict[str, str] = {}
        self.received_bytes = 0
        self._rate_samples: deque[tuple[float, int]] = deque([(time.monotonic(), 0)], maxlen=4096)
        self.files_done = 0
        self.files_total = 0
        self.bytes_total = 0
        self.started = time.monotonic()
        self.last_activity = time.monotonic()
        self.error = ''
        self.stage = 'waiting'
        self.current_file = ''
        self.adb_serial = ''
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        if start_network:
            host = '0.0.0.0' if mode == 'wifi' else '127.0.0.1'
            try:
                self.server = ThreadingHTTPServer((host, self.port), _DirectReceiverHandler)
                self.server.daemon_threads = True
                self.server.timeout = 1
                self.server.receiver = self  # type: ignore[attr-defined]
            except OSError as exc:
                raise MergeError('Не удалось открыть порт ПК. Проверьте брандмауэр и запущенные приложения: ' + str(exc)) from exc
            self.thread = threading.Thread(target=self.server.serve_forever, name='noxis-merge-receive', daemon=True)
            self.thread.start()

    def stop(self) -> None:
        with self.lock:
            self.cancelled = True
            if not self.ready:
                self.stage = 'cancelled'
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        if self.adb_serial:
            with contextlib.suppress(Exception):
                adb = _adb_executable()
                subprocess.run([adb, '-s', self.adb_serial, 'reverse', '--remove', f'tcp:{self.port}'], timeout=5, capture_output=True)

    def inspect(self, *, reveal_pair: bool = False) -> dict[str, Any]:
        with self.lock:
            duration = max(.001, time.monotonic() - self.started)
            idle = round(time.monotonic() - self.last_activity, 1) if self.stage == 'receiving' else 0
            value = {
                'job_id': self.job_id, 'mode': self.mode, 'port': self.port,
                'stage': self.stage, 'files_total': self.files_total,
                'files_done': self.files_done, 'bytes_total': self.bytes_total,
                'bytes_done': self.received_bytes, 'current_file': self.current_file,
                'bytes_per_second': _rolling_bps(self._rate_samples, time.monotonic(), self.received_bytes), 'elapsed': round(duration, 1),
                'idle_seconds': idle, 'error': self.error, 'ready': self.ready,
                'percent': round(100 * self.received_bytes / self.bytes_total, 1) if self.bytes_total else 0,
                'adb_serial': self.adb_serial,
            }
            if reveal_pair:
                value['pair_key'] = self.pair_key
            return value

    def dispatch(self, path: str, payload: bytes) -> bytes:
        with self.lock:
            if self.cancelled:
                raise MergeError('Приём отменён на компьютере.')
            self.last_activity = time.monotonic()
            if path == '/v1/chunk':
                if len(payload) < 4:
                    raise MergeError('Пакет файла повреждён.')
                ml = struct.unpack('>I', payload[:4])[0]
                if not 8 <= ml <= 4096 or 4 + ml > len(payload):
                    raise MergeError('Некорректные метаданные фрагмента.')
                data = json.loads(payload[4:4+ml].decode('utf-8'))
                return _json(self._chunk(data, payload[4+ml:]))
            data = json.loads(payload.decode('utf-8'))
            if not isinstance(data, dict):
                raise MergeError('Ожидался объект JSON.')
            if path == '/v1/hello':
                return _json({'ok': True, 'protocol': PROTOCOL, 'job': self.job_id, 'mode': self.mode})
            if path == '/v1/begin':
                if self.ready:
                    raise MergeError('Перенос уже завершён.')
                if self.source_roots and self.source_roots != data.get('source_roots'):
                    raise MergeError('К этому приёмнику уже подключён другой источник данных.')
                roots = data.get('source_roots')
                if not isinstance(roots, dict) or 'data' not in roots or len(roots) > 3:
                    raise MergeError('Некорректный список исходных папок.')
                self.source_roots = {str(k): str(v) for k, v in roots.items()}
                self.bytes_total = max(0, int(data.get('bytes_total') or 0))
                count = int(data.get('files_total') or 0)
                if count <= 0 or count > MAX_FILES or self.bytes_total > MAX_FILES * MAX_FILE_SIZE:
                    raise MergeError('Недопустимый размер или число файлов.')
                self.files_total = count
                free_bytes = shutil.disk_usage(self.work).free
                if free_bytes < self.bytes_total + min(512 * 1024 ** 2, max(16 * CHUNK, self.bytes_total // 100)):
                    raise MergeError('Недостаточно места на ПК для проверенного приёма данных. Передача не начата.')
                self.stage = 'receiving'
                return _json({'ok': True, 'job': self.job_id})
            if path == '/v1/total':
                adjustment = int(data.get('delta') or 0)
                if abs(adjustment) > MAX_FILE_SIZE or self.stage != 'receiving':
                    raise MergeError('Некорректное обновление размера данных.')
                if self.bytes_total + adjustment < self.received_bytes:
                    raise MergeError('Неверный итоговый размер после корректировки.')
                self.bytes_total += adjustment
                return _json({'ok': True, 'bytes_total': self.bytes_total})
            if path == '/v1/prepare':
                return _json(self._prepare(data))
            if path == '/v1/file_end':
                return _json(self._end_file(data))
            if path == '/v1/complete':
                if not self.source_roots or not self.records:
                    raise MergeError('Не получены данные с телефона.')
                missing = [name for name, item in self.records.items() if item.get('status') != 'complete']
                if missing or self.files_done != self.files_total:
                    raise MergeError(f'Перенос не завершён: {len(missing)} непроверенных файлов, получено {self.files_done}/{self.files_total}.')
                items = list(self.records.values())
                _atomic_json(self.work / 'ready.json', {
                    'protocol': PROTOCOL, 'created_at': int(time.time()), 'source_roots': self.source_roots,
                    'items': items, 'files_total': self.files_total, 'bytes_total': self.bytes_total,
                })
                self.ready = True
                self.stage = 'ready_restart'
                return _json({'ok': True, 'restart_required': True, 'files': self.files_done})
            raise MergeError('Неизвестная команда передачи.')

    def _prepare(self, data: dict[str, Any]) -> dict[str, Any]:
        if self.stage != 'receiving':
            raise MergeError('Сначала подтвердите начало передачи.')
        scope, rel = str(data.get('scope') or ''), str(data.get('rel') or '')
        if scope not in {'data', 'external_exports', 'external'} or scope not in self.source_roots:
            raise MergeError('Недопустимый тип источника.')
        _safe_rel(rel)
        size, mtime_ns = int(data.get('size')), int(data.get('mtime_ns'))
        digest = str(data.get('sha256') or '')
        if not 0 <= size <= MAX_FILE_SIZE or not re.fullmatch(r'[a-f0-9]{64}', digest):
            raise MergeError('Неверный размер или SHA-256 файла.')
        file_id = _file_id(scope, rel, size, mtime_ns)
        if str(data.get('id') or '') != file_id:
            raise MergeError('Несовпадение идентификатора файла.')
        existing = self.records.get(file_id)
        if existing and any(existing.get(k) != v for k, v in (('scope', scope), ('rel', rel), ('size', size), ('sha256', digest))):
            raise MergeError('Идентификатор файла используется повторно для других данных.')
        if existing is None and len(self.records) >= self.files_total:
            raise MergeError('Получено больше файлов, чем объявлено в начале передачи.')
        record = existing or {'id': file_id, 'scope': scope, 'rel': rel, 'size': size, 'sha256': digest, 'status': 'incoming'}
        self.records[file_id] = record
        self.current_file = rel
        complete = self.work / 'objects' / (file_id + '.bin')
        if record['status'] == 'complete' and complete.is_file() and complete.stat().st_size == size and _sha(complete) == digest:
            return {'ok': True, 'offset': size, 'skip': True}
        part = self.work / 'objects' / (file_id + '.part')
        have = part.stat().st_size if part.is_file() else 0
        if have > size:
            raise MergeError('Временный файл превышает заявленный размер.')
        # Verify the existing prefix once when resuming. New chunks are hashed
        # incrementally, so a 30 GiB file does not require a second full read
        # while the UI appears to be frozen.
        if file_id not in self._hashers or self._hasher_sizes.get(file_id) != have:
            hasher = hashlib.sha256()
            if have:
                with part.open('rb') as fp:
                    for chunk in iter(lambda: fp.read(2 * CHUNK), b''):
                        hasher.update(chunk)
            self._hashers[file_id] = hasher
            self._hasher_sizes[file_id] = have
        return {'ok': True, 'offset': have, 'skip': False}

    def _chunk(self, data: dict[str, Any], bytes_data: bytes) -> dict[str, Any]:
        if not 0 < len(bytes_data) <= CHUNK:
            raise MergeError('Размер фрагмента вне допустимых границ.')
        file_id = str(data.get('id') or '')
        record = self.records.get(file_id)
        if not record or record['status'] != 'incoming':
            raise MergeError('Передача неизвестного файла.')
        part = self.work / 'objects' / (file_id + '.part')
        offset = int(data.get('offset') or 0)
        have = part.stat().st_size if part.is_file() else 0
        if offset != have:
            # A lost HTTP response can be retried through prepare and resume.
            raise MergeError(f'Позиция фрагмента не совпадает: ожидается {have}, получено {offset}.')
        if offset + len(bytes_data) > int(record['size']):
            raise MergeError('Фрагмент выходит за границы объявленного файла.')
        with part.open('ab') as fp:
            fp.write(bytes_data)
        hasher = self._hashers.get(file_id)
        if hasher is None or self._hasher_sizes.get(file_id) != have:
            raise MergeError('Проверка фрагментов потеряла начальное состояние.')
        hasher.update(bytes_data)
        self._hasher_sizes[file_id] = offset + len(bytes_data)
        self.received_bytes += len(bytes_data)
        self._rate_samples.append((time.monotonic(), self.received_bytes))
        self.current_file = str(record['rel'])
        return {'ok': True, 'offset': offset + len(bytes_data)}

    def _end_file(self, data: dict[str, Any]) -> dict[str, Any]:
        file_id = str(data.get('id') or '')
        record = self.records.get(file_id)
        if not record:
            raise MergeError('Неизвестный файл при проверке.')
        if record['status'] == 'complete':
            return {'ok': True, 'verified': True}
        part = self.work / 'objects' / (file_id + '.part')
        if not part.is_file() and record['size'] == 0:
            part.touch()
        if not part.is_file() or part.stat().st_size != int(record['size']):
            raise MergeError('Неполный файл: ' + record['rel'])
        hasher = self._hashers.get(file_id)
        if hasher is not None and self._hasher_sizes.get(file_id) == int(record['size']):
            digest = hasher.hexdigest()
        else:
            # Conservative fallback if the hasher state was interrupted.
            digest = _sha(part)
        if digest != record['sha256']:
            raise MergeError('SHA-256 не совпал: ' + record['rel'])
        if _sqlite(part):
            _sqlite_quick_check(part)
        # The file has been closed after its last append. fsync the writable
        # handle (Windows cannot flush a read-only file descriptor reliably).
        with part.open('r+b') as fp:
            os.fsync(fp.fileno())
        os.replace(part, self.work / 'objects' / (file_id + '.bin'))
        record['status'] = 'complete'
        self._hashers.pop(file_id, None)
        self._hasher_sizes.pop(file_id, None)
        self.files_done += 1
        _atomic_json(self.work / 'state.json', {
            'protocol': PROTOCOL, 'items': list(self.records.values()),
            'files_done': self.files_done, 'source_roots': self.source_roots,
        })
        return {'ok': True, 'verified': True}


class _DirectReceiverHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, format: str, *args: Any) -> None:
        # A pairing key or private path must never enter an HTTP access log.
        return

    def do_GET(self) -> None:
        self.send_error(404)

    def do_POST(self) -> None:
        receiver: _Receiver = self.server.receiver  # type: ignore[attr-defined]
        path = self.path
        try:
            if path not in ('/v1/hello', '/v1/begin', '/v1/total', '/v1/prepare', '/v1/chunk', '/v1/file_end', '/v1/complete'):
                raise MergeError('Неизвестный маршрут передачи.')
            length = int(self.headers.get('Content-Length') or 0)
            if not 28 <= length <= MAX_BODY:
                raise MergeError('Неверная длина зашифрованного пакета.')
            wire = self.rfile.read(length)
            if len(wire) != length:
                raise MergeError('Соединение оборвалось при приёме пакета.')
            nonce, decoded = receiver.crypto.open(path, wire)
            with receiver.lock:
                if nonce in receiver.seen:
                    raise MergeError('Повторный криптографический nonce отклонён.')
                receiver.seen[nonce] = time.monotonic()
                if len(receiver.seen) > 60000:
                    for old in list(receiver.seen)[:10000]:
                        receiver.seen.pop(old, None)
            result = receiver.dispatch(path, decoded)
            self._response(200, receiver.crypto.seal(path, result, response=True))
        except Exception as exc:
            msg = str(exc) if isinstance(exc, MergeError) else type(exc).__name__
            # Authenticated peers see meaningful errors; unauthenticated peers
            # only see a generic denial, without any local paths or secrets.
            if isinstance(exc, MergeError) and 'Не удалось подтвердить ключ' in msg:
                self._response(403, b'')
            else:
                self._response(400, receiver.crypto.seal(path, _json({'ok': False, 'error': msg}), response=True))

    def _response(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(body)


_RECEIVER_LOCK = threading.RLock()
_RECEIVER: _Receiver | None = None
_SENDER_LOCK = threading.RLock()
_SEND_JOBS: dict[str, dict[str, Any]] = {}
_SEND_CANCELLATIONS: dict[str, threading.Event] = {}


def _adb_executable() -> str:
    explicit = str(os.environ.get('NOXIS_ADB_PATH') or '').strip()
    if explicit and Path(explicit).is_file():
        return explicit
    path = shutil.which('adb') or shutil.which('adb.exe')
    if path:
        return path
    candidates = [Path(__file__).resolve().parent / 'platform-tools' / 'adb.exe',
                  Path.home() / 'AppData/Local/Android/Sdk/platform-tools/adb.exe']
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise MergeError('ADB не найден. Установите Android Platform Tools и добавьте adb.exe в PATH.')


def _adb_reverse(port: int) -> str:
    adb = _adb_executable()
    devices = subprocess.run([adb, 'devices'], capture_output=True, text=True, timeout=12)
    if devices.returncode != 0:
        raise MergeError('ADB не отвечает: ' + devices.stderr[-250:])
    ready = [line.split('\t')[0] for line in devices.stdout.splitlines() if '\tdevice' in line]
    if len(ready) != 1:
        raise MergeError('Для USB требуется ровно один авторизованный Android через adb devices.')
    serial = ready[0]
    reverse = subprocess.run([adb, '-s', serial, 'reverse', f'tcp:{port}', f'tcp:{port}'], capture_output=True, text=True, timeout=12)
    if reverse.returncode:
        raise MergeError('Не удалось создать USB-туннель adb reverse: ' + reverse.stderr[-350:])
    return serial


def _wifi_ipv4() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(('192.0.2.1', 9))
            value = sock.getsockname()[0]
            if ipaddress.ip_address(value).is_private:
                return value
    except OSError:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return '127.0.0.1'


def start_receiver(root: Path, local_pin_valid: bool, mode: str, port: int = DEFAULT_PORT) -> dict[str, Any]:
    if _is_android():
        raise MergeError('Приём из ПК на Android отключён: поддерживается только Android → ПК.')
    if not local_pin_valid:
        raise MergeError('Перед приёмом введите правильный локальный пароль NOXIS на ПК.')
    if not (1024 <= int(port) <= 65535):
        raise MergeError('Недопустимый порт подключения.')
    global _RECEIVER
    with _RECEIVER_LOCK:
        if _RECEIVER and not _RECEIVER.cancelled and not _RECEIVER.ready:
            raise MergeError('Один приём уже активен. Остановите его перед новым сопряжением.')
        if _RECEIVER:
            _RECEIVER.stop()
        obj = _Receiver(root, mode, port)
        try:
            if mode == 'usb':
                obj.adb_serial = _adb_reverse(port)
        except Exception:
            obj.stop()
            raise
        _RECEIVER = obj
        info = obj.inspect(reveal_pair=True)
        info['host'] = _wifi_ipv4() if mode == 'wifi' else '127.0.0.1'
        info['hint'] = 'Разрешите входящий TCP-порт в брандмауэре' if mode == 'wifi' else 'На телефоне используйте 127.0.0.1 через USB-отладку'
        return info


def receive_status() -> dict[str, Any]:
    with _RECEIVER_LOCK:
        if not _RECEIVER:
            return {'stage': 'idle', 'files_done': 0, 'bytes_done': 0}
        return _RECEIVER.inspect()


def stop_receiver() -> dict[str, Any]:
    with _RECEIVER_LOCK:
        if _RECEIVER:
            _RECEIVER.stop()
        return receive_status()


def _api_request(host: str, port: int, peer: _EncryptedPeer, path: str, payload: bytes, *, timeout: float = 60) -> dict[str, Any]:
    wire = peer.seal(path, payload)
    url = f'http://{host}:{port}{path}'
    request = urllib.request.Request(url, wire, headers={'Content-Type': 'application/octet-stream'}, method='POST')
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(MAX_BODY)
                _nonce, plain = peer.open(path, data, response=True)
                parsed = json.loads(plain)
                if not isinstance(parsed, dict) or not parsed.get('ok'):
                    raise MergeError(str(parsed.get('error') if isinstance(parsed, dict) else 'Неверный ответ ПК.'))
                return parsed
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                raise MergeError('Неверный ключ сопряжения или соединение с чужим сервером.') from exc
            try:
                _nonce, plain = peer.open(path, exc.read(MAX_BODY), response=True)
                parsed = json.loads(plain)
                raise MergeError(str(parsed.get('error') or 'Ошибка ПК.')) from exc
            except (ValueError, KeyError) as err:
                if isinstance(err, MergeError):
                    raise
                raise MergeError('Приёмник отклонил пакет: HTTP ' + str(exc.code)) from exc
        except (OSError, TimeoutError) as exc:
            if attempt == 3:
                raise MergeError('Связь с ПК оборвалась: ' + str(exc)) from exc
            time.sleep(.4 * (attempt + 1))
    raise MergeError('Не удалось отправить пакет.')


def _private_host(host: str, mode: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise MergeError('Введите локальный IPv4-адрес ПК, а не домен или URL.') from exc
    if address.version != 4 or address.is_multicast or address.is_unspecified or not (address.is_private or address.is_loopback or address.is_link_local):
        raise MergeError('Подключение разрешено только к ПК в локальной сети или по USB.')
    if mode == 'usb' and not address.is_loopback:
        raise MergeError('Для USB укажите адрес 127.0.0.1.')
    if mode == 'wifi' and address.is_loopback:
        raise MergeError('Для Wi-Fi укажите локальный IP компьютера.')
    return str(address)


def _update_sender(job: dict[str, Any], **changes: Any) -> None:
    with _SENDER_LOCK:
        previous_bytes = int(job.get('bytes_done') or 0)
        previous_stage = str(job.get('stage') or '')
        now = time.monotonic()
        job.update(changes)
        total = max(1, int(job.get('bytes_total') or 0))
        done = int(job.get('bytes_done') or 0)
        job['percent'] = min(100, round(100 * done / total, 1))
        points = job.setdefault('_rate_samples', deque([(now, previous_bytes)], maxlen=4096))
        if done != previous_bytes:
            points.append((now, done))
            job['last_activity'] = now
        elif job.get('stage') != previous_stage:
            job['last_activity'] = now
        job['bytes_per_second'] = _rolling_bps(points, now, done)
        job['elapsed'] = round(max(0, now-job['started']), 1)


def start_sender(root: Path, *, host: str, port: int, pairing_key: str,
                 mode: str, local_confirmed: bool) -> dict[str, Any]:
    if not _is_android():
        raise MergeError('Отправка доступна только на Android. Приём на телефоне отключён.')
    if not local_confirmed:
        raise MergeError('Подтвердите передачу PIN/паролем или биометрией на телефоне.')
    if mode not in {'wifi', 'usb'}:
        raise MergeError('Недопустимый тип связи.')
    addr = _private_host(host.strip(), mode)
    if not 1024 <= int(port) <= 65535:
        raise MergeError('Недопустимый порт.')
    peer = _EncryptedPeer(pairing_key)
    with _SENDER_LOCK:
        if any(j.get('stage') not in ('done', 'error', 'cancelled') for j in _SEND_JOBS.values()):
            raise MergeError('На телефоне уже выполняется перенос.')
        job_id = secrets.token_hex(10)
        job = {'id': job_id, 'stage': 'connecting', 'started': time.monotonic(),
               'files_done': 0, 'files_total': 0, 'bytes_done': 0,
               'bytes_total': 0, 'percent': 0, 'current_file': '', 'error': '',
                'hash_done': 0, 'hash_total': 0,
               'bytes_per_second': 0, 'last_activity': time.monotonic()}
        _SEND_JOBS[job_id] = job
        event = threading.Event()
        _SEND_CANCELLATIONS[job_id] = event
        threading.Thread(target=_sender_run, args=(Path(root).resolve(), addr, int(port), peer, job, event),
                         daemon=True, name='noxis-merge-send').start()
        return {'id': job_id, 'stage': 'connecting'}


def _sender_run(root: Path, host: str, port: int, peer: _EncryptedPeer,
                job: dict[str, Any], cancel: threading.Event) -> None:
    scratch = root / 'runtime' / 'merge_snapshots' / job['id']
    try:
        if cancel.is_set():
            raise MergeError('Отменено пользователем.')
        hello = _api_request(host, port, peer, '/v1/hello', _json({}), timeout=15)
        if hello.get('protocol') != PROTOCOL:
            raise MergeError('Это не совместимый NOXIS Direct Merge.')
        _update_sender(job, stage='inventory')
        inventory, roots = _source_inventory(root, lambda data: _update_sender(job, **data))
        if not inventory:
            raise MergeError('Нет данных для переноса.')
        total_bytes = sum(i['size'] for i in inventory)
        _update_sender(job, files_total=len(inventory), bytes_total=total_bytes, stage='receiving')
        _api_request(host, port, peer, '/v1/begin', _json({'files_total': len(inventory), 'bytes_total': total_bytes, 'source_roots': roots}))
        scratch.mkdir(parents=True, exist_ok=True)
        for index, item in enumerate(inventory):
            if cancel.is_set():
                raise MergeError('Отменено пользователем.')
            path = Path(item['path'])
            source = path
            snapshot = None
            if _sqlite(path):
                snapshot = scratch / (str(index) + '.sqlite')
                _update_sender(job, stage='snapshot', current_file=item['rel'])
                _snapshot_sqlite(path, snapshot)
                source = snapshot
            try:
                size = source.stat().st_size
                if size != int(item['size']):
                    delta = size - int(item['size'])
                    _api_request(host, port, peer, '/v1/total', _json({'delta': delta}))
                    total_bytes += delta
                    _update_sender(job, bytes_total=total_bytes)
                # SHA from the Android source, not just from encrypted TCP frames.
                _update_sender(job, stage='hashing', current_file=item['rel'], hash_total=size, hash_done=0)
                digest = _sha(source, progress=lambda n: _update_sender(job, hash_done=n))
                file_id = _file_id(item['scope'], item['rel'], size, item['mtime_ns'])
                meta = {'id': file_id, 'scope': item['scope'], 'rel': item['rel'],
                        'size': size, 'mtime_ns': item['mtime_ns'], 'sha256': digest}
                _update_sender(job, stage='sending', current_file=item['rel'])
                prepared = _api_request(host, port, peer, '/v1/prepare', _json(meta))
                offset = int(prepared['offset'])
                if not (0 <= offset <= size):
                    raise MergeError('ПК вернул недопустимое смещение файла.')
                if offset:
                    _update_sender(job, bytes_done=int(job.get('bytes_done', 0)) + offset)
                if not prepared.get('skip'):
                    with source.open('rb') as fp:
                        fp.seek(offset)
                        while True:
                            if cancel.is_set():
                                raise MergeError('Отменено пользователем.')
                            chunk = fp.read(CHUNK)
                            if not chunk:
                                break
                            metadata = _json({'id': file_id, 'offset': offset})
                            payload = struct.pack('>I', len(metadata)) + metadata + chunk
                            try:
                                receipt = _api_request(host, port, peer, '/v1/chunk', payload, timeout=95)
                            except MergeError as exc:
                                # If an ACK got lost, re-prepare and continue
                                # from exactly what the receiver committed.
                                state = _api_request(host, port, peer, '/v1/prepare', _json(meta))
                                new_offset = int(state['offset'])
                                if new_offset == offset:
                                    raise exc
                                if not offset <= new_offset <= offset + len(chunk):
                                    raise MergeError('Неверная позиция возобновления после сбоя.') from exc
                                _update_sender(job, bytes_done=int(job.get('bytes_done', 0)) + (new_offset-offset))
                                offset = new_offset
                                fp.seek(offset)
                                continue
                            next_pos = int(receipt['offset'])
                            if next_pos != offset + len(chunk):
                                raise MergeError('ПК подтвердил неправильный размер фрагмента.')
                            offset = next_pos
                            _update_sender(job, bytes_done=int(job.get('bytes_done', 0)) + len(chunk))
                _api_request(host, port, peer, '/v1/file_end', _json({'id': file_id}), timeout=120)
                _update_sender(job, files_done=int(job['files_done']) + 1, stage='sending', current_file=item['rel'])
            finally:
                if snapshot is not None:
                    snapshot.unlink(missing_ok=True)
        if cancel.is_set():
            raise MergeError('Отменено пользователем.')
        _api_request(host, port, peer, '/v1/complete', _json({}), timeout=90)
        _update_sender(job, stage='done', bytes_done=total_bytes, current_file='', percent=100, hash_done=0, hash_total=0)
    except Exception as exc:
        if cancel.is_set():
            _update_sender(job, stage='cancelled', error='Операция отменена. Уже полученные файлы остаются на ПК.')
        else:
            _update_sender(job, stage='error', error=str(exc)[:800])
    finally:
        with contextlib.suppress(OSError):
            shutil.rmtree(scratch)


def sender_status(job_id: str) -> dict[str, Any]:
    with _SENDER_LOCK:
        job = _SEND_JOBS.get(str(job_id))
        if not job:
            raise MergeError('Задание не найдено (возможно, приложение перезапущено).')
        output = {k: v for k, v in job.items() if k not in ('started', 'last_activity', '_rate_samples')}
        now = time.monotonic()
        output['idle_seconds'] = round(now - job['last_activity'], 1)
        output['bytes_per_second'] = _rolling_bps(job.get('_rate_samples', deque()), now, int(job.get('bytes_done') or 0))
        output['elapsed'] = round(max(0, now-job['started']), 1)
        return output


def cancel_sender(job_id: str) -> dict[str, Any]:
    with _SENDER_LOCK:
        event = _SEND_CANCELLATIONS.get(str(job_id))
        if not event:
            raise MergeError('Задание не найдено.')
        event.set()
        return sender_status(job_id)
