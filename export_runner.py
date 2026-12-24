from __future__ import annotations

import asyncio
import builtins
import contextlib
import importlib
import importlib.util
import os
import sys
import json
import shutil
import time
import re
import html
import secrets
import string
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Callable, Dict, List, Optional, Any

try:
    import yaml
except Exception as exc:  # pragma: no cover
    raise SystemExit("PyYAML не установлен. Установите зависимость: pip install pyyaml") from exc

from project_layout import PROJECT_ROOT as DATA_ROOT, CONFIG_PATH as DATA_CONFIG_PATH, BUNDLE_ROOT
from storage_paths import export_root as resolve_storage_export_root
from tgexport_core.traffic import apply_traffic_env

LogCb = Callable[[str], None]
ProgressCb = Callable[[int, int, str], None]
PauseCb = Callable[[], bool]

__all__ = ["ExportPlan", "run_export_sync"]


@dataclass(frozen=True)
class ExportPlan:
    session_name: str
    target_mode: str = "current"  # current | manual | db
    manual_target: str = ""
    fmt: str = "2"                # 1 txt | 2 html+media | 3 html text
    time_mode: str = "0"          # 0 all | 1 from | 2 to | 3 range
    date_from: str = ""           # dd-mm-yyyy
    date_to: str = ""             # dd-mm-yyyy
    count_in_range: bool = False
    db_submode: str = "1"         # for DB mode, default = all
    db_pick: str = ""             # optional CSV indices
    auto_upload: Optional[bool] = None
    encrypt_export: Optional[bool] = None
    embed_meta: Optional[bool] = None
    meta_fields: str = ""
    security_suffix: str = ""
    auto_rename: Optional[bool] = None
    ignore_webp: Optional[bool] = True


def _safe_log(log: Optional[LogCb], message: str) -> None:
    if not log:
        return
    try:
        log(str(message))
    except Exception:
        pass


def _load_cfg(project_root: Path) -> Dict[str, object]:
    cfg_path = Path(os.environ.get('TGEXPORT_CONFIG') or DATA_CONFIG_PATH)
    if not cfg_path.exists():
        return {}
    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        raw = {}
    return raw if isinstance(raw, dict) else {}



def _candidate_backend_dirs(project_root: Path) -> List[Path]:
    raw = [
        project_root,
        BUNDLE_ROOT,
        Path(__file__).resolve().parent,
        Path(sys.argv[0]).resolve().parent if sys.argv and sys.argv[0] else project_root,
    ]
    for env_key in ('ANDROID_PRIVATE', 'ANDROID_ARGUMENT'):
        v = os.environ.get(env_key)
        if v:
            raw.extend([Path(v), Path(v) / 'app'])
    raw.extend(Path(x) for x in sys.path if x)
    out: List[Path] = []
    seen: set[str] = set()
    for base in raw:
        try:
            b = Path(base).resolve()
        except Exception:
            continue
        key = str(b)
        if key not in seen:
            seen.add(key)
            out.append(b)
    return out


def _find_backend_exporter(project_root: Path) -> Optional[Path]:
    names = ('TgExport_session_aware.py', 'tgexport_session_aware.py')
    checked: List[str] = []
    for base in _candidate_backend_dirs(project_root):
        checked.append(str(base))
        for name in names:
            cand = base / name
            if cand.exists() and cand.is_file():
                return cand
    try:
        for cand in BUNDLE_ROOT.rglob('TgExport_session_aware.py'):
            if cand.is_file():
                return cand
        for cand in BUNDLE_ROOT.rglob('tgexport_session_aware.py'):
            if cand.is_file():
                return cand
    except Exception:
        pass
    return None


def _import_backend_module(project_root: Path) -> ModuleType:
    """Load a clean backend exporter instance for every export run.

    This is important for bulk export: TgExport_session_aware.py has global
    state, monkey-patched functions and open Telethon/client state.  Reusing the
    same imported module for multiple targets can make the second/third target
    fail unpredictably.  On desktop we prefer file-based import with a unique
    module name.  On Android we keep a normal import fallback because p4a may
    package modules without ordinary source paths.
    """
    for d in _candidate_backend_dirs(project_root):
        ds = str(d)
        if ds and ds not in sys.path:
            sys.path.insert(0, ds)

    exporter = _find_backend_exporter(project_root)
    if exporter is not None:
        module_name = f"tgexport_backend_exporter_{time.time_ns()}"
        spec = importlib.util.spec_from_file_location(module_name, str(exporter))
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load exporter module from {exporter}")
        mod = importlib.util.module_from_spec(spec)
        backend_dir = str(exporter.parent)
        if backend_dir not in sys.path:
            sys.path.insert(0, backend_dir)
        spec.loader.exec_module(mod)  # type: ignore[attr-defined]
        return mod

    last_exc: Optional[BaseException] = None
    for module_name in ('TgExport_session_aware', 'tgexport_session_aware'):
        try:
            if module_name in sys.modules:
                del sys.modules[module_name]
            return importlib.import_module(module_name)
        except BaseException as exc:  # keep diagnostics for the final error
            last_exc = exc

    dirs = ', '.join(str(x) for x in _candidate_backend_dirs(project_root)[:40])
    visible: List[str] = []
    for d in _candidate_backend_dirs(project_root)[:10]:
        try:
            visible.extend(str(p) for p in d.glob('*export*.py'))
        except Exception:
            pass
    raise FileNotFoundError(
        'Не найден backend экспортёр TgExport_session_aware.py. '
        f'Проверенные папки: {dirs}. Видимые export-файлы: {visible}. '
        f'Последняя ошибка import: {last_exc!r}'
    )


def _patch_backend_paths(mod: ModuleType, project_root: Path, cfg: Dict[str, object]) -> None:
    sess_dir = DATA_ROOT / "sessions"
    sess_dir.mkdir(parents=True, exist_ok=True)
    setattr(mod, "SESS_DIR", str(sess_dir))

    # Large export artifacts follow storage_root when configured;
    # sessions/config/db remain in DATA_ROOT.
    export_root = resolve_storage_export_root(cfg, create=True)
    setattr(mod, "EXPORT_ROOT", str(export_root))
    try:
        setattr(mod, "STATE_DB_PATH", str(export_root / "_tg_upload_state.json"))
    except Exception:
        pass


def _make_input_queue(plan: ExportPlan) -> List[str]:
    q: List[str] = []
    mode = (plan.target_mode or "current").strip().lower()

    if mode in {"current", "manual"}:
        q.append("3")
        q.append((plan.manual_target or "").strip())
    elif mode == "db":
        q.append("4")
        q.append((plan.db_submode or "1").strip() or "1")
        q.append((plan.db_pick or "").strip())
    else:
        raise ValueError(f"Неизвестный режим экспорта: {plan.target_mode}")

    q.append((plan.fmt or "2").strip() or "2")
    tm = (plan.time_mode or "0").strip() or "0"
    q.append(tm)
    if tm == "1":
        q.append((plan.date_from or "").strip())
    elif tm == "2":
        q.append((plan.date_to or "").strip())
    elif tm == "3":
        q.append((plan.date_from or "").strip())
        q.append((plan.date_to or "").strip())

    if tm in {"1", "2", "3"}:
        q.append("y" if plan.count_in_range else "n")

    return q


def _bool_cfg(cfg: Dict[str, object], key: str, default: bool = False) -> bool:
    v = cfg.get(key, default)
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in {'1', 'true', 'yes', 'y', 'да', 'on'}:
        return True
    if s in {'0', 'false', 'no', 'n', 'нет', 'off'}:
        return False
    return bool(default)


def _split_meta_fields(raw: object) -> List[str]:
    if isinstance(raw, list):
        vals = [str(x).strip() for x in raw]
    else:
        vals = [x.strip() for x in str(raw or '').split(',')]
    # telegram_queued_at is kept for backward compatibility with old UI labels.
    # When the original message time is known, it stores the actual Telegram
    # message date; telegram_sent_at/photo_taken_at are clearer aliases for new builds.
    allowed = {
        'exported_at', 'exported_target', 'export_session', 'telegram_queued_at',
        'telegram_sent_at', 'photo_taken_at', 'export_key', 'artifact_name',
        'file_name', 'file_path', 'file_size', 'file_mtime'
    }
    out = [x for x in vals if x in allowed]
    return out or ['exported_at', 'exported_target', 'export_session', 'telegram_queued_at']


def _safe_suffix(raw: object) -> str:
    s = str(raw or 'Security').strip() or 'Security'
    s = ''.join(ch if (ch.isalnum() or ch in ' ._-') else '_' for ch in s).strip(' ._-')
    return s or 'Security'


def _plan_bool(plan: ExportPlan, cfg: Dict[str, object], attr: str, cfg_key: str, default: bool = False) -> bool:
    val = getattr(plan, attr, None)
    if val is None:
        return _bool_cfg(cfg, cfg_key, default)
    return bool(val)


def _plan_text(plan: ExportPlan, cfg: Dict[str, object], attr: str, cfg_key: str, default: str = '') -> str:
    val = getattr(plan, attr, '')
    if val not in (None, ''):
        return str(val)
    return str(cfg.get(cfg_key, default) or default)


def _iter_artifact_files(artifact_path: Path) -> List[Path]:
    if artifact_path.is_file():
        return [artifact_path]
    out = [p for p in artifact_path.rglob('*') if p.is_file()]
    out.sort(key=lambda p: str(p).lower())
    return out


def _export_root_snapshot(export_root: Path) -> set[str]:
    """Return top-level names that existed before a legacy export run.

    The legacy exporter always chooses a unique top-level output name. Tracking
    names rather than recursively hashing the whole export tree keeps startup
    fast even when the archive already contains many gigabytes of media.
    """
    try:
        export_root.mkdir(parents=True, exist_ok=True)
        return {child.name for child in export_root.iterdir()}
    except Exception:
        return set()


def _looks_like_export_artifact(path: Path) -> bool:
    """Reject housekeeping/empty crash remnants and accept real exports."""
    try:
        if not path.exists():
            return False
        if path.is_file():
            suffix = path.suffix.lower()
            if suffix in {'.db', '.sqlite', '.sqlite3', '.json', '.part', '.tmp', '.lock'}:
                return False
            if path.name.startswith('_'):
                return False
            return suffix in {'.txt', '.html', '.zerotrace', '.zt5'} or path.stat().st_size > 0
        if not path.is_dir():
            return False
        index = path / 'index.html'
        if index.is_file():
            return True
        for item in path.rglob('*'):
            if not item.is_file():
                continue
            if item.suffix.lower() in {'.zerotrace', '.zt5'}:
                return True
            if item.name.startswith('_') or item.suffix.lower() in {'.part', '.tmp', '.lock'}:
                continue
            if item.stat().st_size > 0:
                return True
    except Exception:
        return False
    return False


def _new_export_artifacts(export_root: Path, before_names: set[str]) -> List[Path]:
    try:
        candidates = [child.resolve() for child in export_root.iterdir() if child.name not in before_names]
    except Exception:
        return []
    out = [p for p in candidates if _looks_like_export_artifact(p)]
    out.sort(key=lambda p: (p.stat().st_mtime_ns if p.exists() else 0, str(p).lower()))
    return out


def _is_image_for_exif(path: Path) -> bool:
    return path.suffix.lower() in {'.jpg', '.jpeg', '.tif', '.tiff', '.webp', '.png'}


def _is_media_file(path: Path) -> bool:
    return path.suffix.lower() in {'.jpg', '.jpeg', '.png', '.webp', '.gif', '.bmp', '.tif', '.tiff', '.mp4', '.mov', '.mkv', '.webm', '.mp3', '.ogg', '.oga', '.m4a', '.wav', '.flac'}


def _parse_export_dt(value: str) -> Optional[datetime]:
    raw = (value or '').strip()
    if not raw:
        return None
    raw = html.unescape(raw)
    candidates = [raw]
    if raw.endswith('Z'):
        candidates.append(raw[:-1] + '+00:00')
    # Common formats from our HTML export and ISO metadata.
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S%z', '%Y-%m-%dT%H:%M:%S.%f%z'):
        for cand in candidates:
            try:
                dt = datetime.strptime(cand, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except Exception:
                pass
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _format_exif_datetime(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # EXIF DateTime fields use 'YYYY:MM:DD HH:MM:SS'. Keep UTC-stable value.
    return dt.astimezone(timezone.utc).strftime('%Y:%m:%d %H:%M:%S')


def _format_exif_offset(dt: datetime) -> str:
    if dt.tzinfo is None:
        return '+00:00'
    off = dt.astimezone(timezone.utc).utcoffset()
    if off is None:
        return '+00:00'
    seconds = int(off.total_seconds())
    sign = '+' if seconds >= 0 else '-'
    seconds = abs(seconds)
    return f'{sign}{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}'


def _guess_media_dates_from_html(artifact_path: Path) -> Dict[str, datetime]:
    """Build map of exported media file path/basename/stem -> Telegram message date.

    TgExport HTML+media writes a timestamp in each message block and media links
    such as media/123.jpg.  The exporter does not currently return a direct
    msg_id->date index, so this parser is a safe best-effort fallback.
    """
    mapping: Dict[str, datetime] = {}
    roots = [artifact_path] if artifact_path.is_dir() else [artifact_path.parent]
    html_files: List[Path] = []
    for root in roots:
        if root.exists():
            html_files.extend([p for p in root.rglob('*.html') if p.is_file()])
    for html_path in html_files:
        try:
            text = html_path.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        blocks = re.split(r"<div[^>]+class=['\"]msg[^>]*>", text)
        for block in blocks[1:]:
            m_dt = re.search(r"<div[^>]+class=['\"]ts['\"][^>]*>\s*([^<]+)", block, flags=re.I)
            if not m_dt:
                m_dt = re.search(r"(20\d{2}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", block)
            dt = _parse_export_dt(m_dt.group(1) if m_dt else '')
            if not dt:
                continue
            for m in re.finditer(r"(?:src|href)=['\"]([^'\"]+)['\"]", block, flags=re.I):
                rel = html.unescape(m.group(1)).split('#', 1)[0].split('?', 1)[0]
                if not rel:
                    continue
                p = (html_path.parent / rel).resolve()
                keys = {str(p), p.name, p.stem}
                # Telethon usually saves media as <message_id>.<ext>.
                mid = re.match(r'^(\d+)', p.stem)
                if mid:
                    keys.add(mid.group(1))
                for key in keys:
                    mapping[key] = dt
    return mapping


def _date_for_exported_file(path: Path, date_index: Dict[str, datetime]) -> Optional[datetime]:
    p = path.resolve()
    for key in (str(p), p.name, p.stem):
        if key in date_index:
            return date_index[key]
    mid = re.match(r'^(\d+)', p.stem)
    if mid and mid.group(1) in date_index:
        return date_index[mid.group(1)]
    return None


def _set_file_timestamp(path: Path, dt: Optional[datetime]) -> None:
    if not dt:
        return
    try:
        ts = dt.timestamp()
        os.utime(path, (ts, ts))
    except Exception:
        pass


def _meta_payload_for_file(file_path: Path, root_path: Path, cfg: Dict[str, object], plan: ExportPlan, export_key: str, title: str, fields: List[str], telegram_dt: Optional[datetime] = None) -> Dict[str, object]:
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    target = title.split(' - ', 1)[1] if ' - ' in title else (plan.manual_target or title)
    try:
        rel = str(file_path.relative_to(root_path)).replace('\\', '/') if root_path.is_dir() else file_path.name
    except Exception:
        rel = file_path.name
    tg_iso = telegram_dt.astimezone(timezone.utc).isoformat(timespec='seconds') if telegram_dt else now
    values = {
        'exported_at': now,
        'exported_target': target,
        'export_session': plan.session_name,
        # Backward-compatible field: now stores the real TG message date when known.
        'telegram_queued_at': tg_iso,
        'telegram_sent_at': tg_iso,
        'photo_taken_at': tg_iso,
        'export_key': export_key,
        'artifact_name': root_path.name,
        'file_name': file_path.name,
        'file_path': rel,
        'file_size': int(file_path.stat().st_size) if file_path.exists() else 0,
        'file_mtime': datetime.fromtimestamp(file_path.stat().st_mtime, timezone.utc).isoformat(timespec='seconds') if file_path.exists() else '',
    }
    payload: Dict[str, object] = {'format': 'TgExport file meta v3'}
    for f in fields:
        payload[f] = values.get(f, '')
    # These two internal values are useful for EXIF dates even if the user did not
    # select the visible fields.  They are harmless and make Analyzer output clearer.
    if telegram_dt:
        payload.setdefault('telegram_sent_at', tg_iso)
        payload.setdefault('photo_taken_at', tg_iso)
    return payload



def _xp_exif_bytes(text: str) -> bytes:
    """Encode Windows XP* EXIF string fields (UTF-16LE + terminator)."""
    return (text or '').encode('utf-16le', 'replace') + b'\x00\x00'


def _meta_human_summary(payload: Dict[str, object], encrypted: bool = False) -> str:
    """Build a readable summary for common EXIF readers."""
    if encrypted:
        return 'TgExport: зашифрованная meta. Откройте файл в анализаторе TgExport или расшифруйте через ZeroTrace.'
    labels = {
        'format': 'Формат',
        'exported_at': 'Дата экспорта',
        'exported_target': 'Кого экспортировали',
        'export_session': 'Сессия экспорта',
        'telegram_queued_at': 'Дата сообщения Telegram',
        'telegram_sent_at': 'Дата отправки в Telegram',
        'photo_taken_at': 'Дата съёмки',
        'export_key': 'Ключ экспорта',
        'artifact_name': 'Имя результата',
        'file_name': 'Имя файла',
        'file_path': 'Путь файла внутри экспорта',
        'file_size': 'Размер файла',
        'file_mtime': 'Дата изменения файла',
    }
    lines = ['TgExport meta']
    for key, value in (payload or {}).items():
        if value in (None, ''):
            continue
        lines.append(f"{labels.get(str(key), str(key))}: {value}")
    return '\n'.join(lines)


def _meta_ascii_summary(payload: Dict[str, object], encrypted: bool = False) -> str:
    """ASCII-safe summary for classic EXIF ImageDescription."""
    if encrypted:
        return 'TgExport encrypted metadata. Open with TgExport Analyzer or ZeroTrace.'
    labels = {
        'format': 'Format',
        'exported_at': 'Export date',
        'exported_target': 'Exported target',
        'export_session': 'Export session',
        'telegram_queued_at': 'Telegram message date',
        'telegram_sent_at': 'Telegram sent date',
        'photo_taken_at': 'Photo taken date',
        'export_key': 'Export key',
        'artifact_name': 'Artifact name',
        'file_name': 'File name',
        'file_path': 'File path in export',
        'file_size': 'File size',
        'file_mtime': 'File modified date',
    }
    lines = ['TgExport metadata']
    for key, value in (payload or {}).items():
        if value in (None, ''):
            continue
        sval = str(value).encode('ascii', 'backslashreplace').decode('ascii')
        lines.append(f"{labels.get(str(key), str(key))}: {sval}")
    return '\n'.join(lines)


def _write_image_exif_meta(path: Path, payload: Dict[str, object], key_hex: str = '') -> bool:
    """Write TgExport meta into common EXIF fields.

    Besides UserComment/XP* fields, we set the standard date fields:
    - 306 DateTime
    - 36867 DateTimeOriginal
    - 36868 DateTimeDigitized
    and the corresponding OffsetTime* tags where supported.  The date is the
    Telegram message date when available; otherwise we keep existing EXIF dates.
    """
    try:
        from PIL import Image  # type: ignore
        from crypto4_core import encrypt
    except Exception:
        return False
    raw_json = json.dumps(payload, ensure_ascii=True, separators=(',', ':'))
    encrypted = bool(key_hex)
    if encrypted:
        value = 'TgExportMeta:ZTENC:' + encrypt(raw_json, key_hex)
        readable = value
        subject = 'TgExport: зашифрованная meta'
    else:
        value = 'TgExportMeta:JSON:' + raw_json
        readable = _meta_human_summary(payload, encrypted=False) + '\n\n' + value
        subject = 'TgExport meta'
    taken_dt = _parse_export_dt(str(payload.get('photo_taken_at') or payload.get('telegram_sent_at') or payload.get('telegram_queued_at') or ''))
    tmp = path.parent / ('.' + path.name + f'.tgmeta_{int(time.time()*1000)}.tmp' + path.suffix)
    try:
        with Image.open(path) as img:
            exif = img.getexif()
            # Common EXIF fields many basic readers understand:
            # 270 = ImageDescription, 305 = Software, 315 = Artist,
            # 37510 = UserComment.  XP* fields are shown by Windows Explorer.
            exif[270] = (_meta_ascii_summary(payload, encrypted=encrypted) + '\n\n' + value)
            exif[305] = 'TgExport'
            exif[315] = 'TgExport'
            exif[37510] = value.encode('utf-8')
            exif[40091] = _xp_exif_bytes('TgExport')  # XPTitle
            exif[40092] = _xp_exif_bytes(readable)    # XPComment
            exif[40094] = _xp_exif_bytes('TgExport;export;metadata;Security')  # XPKeywords
            exif[40095] = _xp_exif_bytes(subject)     # XPSubject
            if taken_dt:
                exif_dt = _format_exif_datetime(taken_dt)
                exif[306] = exif_dt    # DateTime / modified date in EXIF
                exif[36867] = exif_dt  # DateTimeOriginal / date taken
                exif[36868] = exif_dt  # DateTimeDigitized
                # OffsetTime tags are EXIF 2.31+; older readers just ignore them.
                off = _format_exif_offset(taken_dt)
                exif[36880] = off
                exif[36881] = off
                exif[36882] = off
            save_kwargs = {}
            fmt = img.format
            if fmt:
                save_kwargs['format'] = fmt
            img.save(tmp, exif=exif, **save_kwargs)
        os.replace(tmp, path)
        _set_file_timestamp(path, taken_dt)
        return True
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        return False

def _embed_hidden_meta(path: Path, payload: Dict[str, object], key_hex: str, log: Optional[LogCb]) -> bool:
    try:
        from crypto4_core import clean_embedded_payloads_from_path, embed_payload_into_path

        # Catch-up can finalize the same media many times.  Replace our own
        # metadata record instead of appending another TgExportMeta block on
        # every run.  Other ZeroTrace hidden blocks/tags are left untouched.
        with contextlib.suppress(Exception):
            clean_embedded_payloads_from_path(
                str(path),
                tag='TgExportMeta',
                recursive=False,
            )

        res = embed_payload_into_path(
            str(path),
            key_hex,
            payload_mode='text',
            payload_text=json.dumps(payload, ensure_ascii=False, separators=(',', ':')),
            tag='TgExportMeta',
            recursive=False,
            log_cb=lambda m: _safe_log(log, m),
        )
        return bool(res.ok)
    except Exception as exc:
        _safe_log(log, f'meta: не удалось внедрить скрытый блок в {path.name}: {exc}')
        return False


_PLAIN_META_FOOTER_MAGIC = b'TGEXPORT_META_PLAIN_V1'
_PLAIN_META_FOOTER_VERSION = 1


def _strip_plain_meta_footer(path: Path) -> bool:
    """Remove one previous TgExport plaintext meta footer, if this file already has it.

    The footer format is deliberately simple and append-only so it works for
    JPEG/PNG/WEBP/MP4/OGG/ordinary files without ffmpeg/mutagen.  Most players
    and viewers ignore trailing bytes; TgExport can still detect the block by
    reading the footer.  It is a fallback for media where EXIF tags are not
    available and for builds without a ZeroTrace key.
    """
    try:
        path = Path(path)
        size = path.stat().st_size
        tail_len = len(_PLAIN_META_FOOTER_MAGIC) + 8
        if size < tail_len + 2:
            return False
        with path.open('r+b') as f:
            f.seek(size - tail_len)
            tail = f.read(tail_len)
            if not tail.startswith(_PLAIN_META_FOOTER_MAGIC):
                return False
            payload_len = int.from_bytes(tail[len(_PLAIN_META_FOOTER_MAGIC):], 'big', signed=False)
            start = size - tail_len - 1 - payload_len - 1
            if start < 0:
                return False
            f.seek(start)
            block = f.read(1 + payload_len + 1)
            if len(block) != 1 + payload_len + 1 or block[:1] != b'\n' or block[-1:] != b'\n':
                return False
            f.truncate(start)
            return True
    except Exception:
        return False


def _append_plain_meta_footer(path: Path, payload: Dict[str, object], log: Optional[LogCb]) -> bool:
    """Append TgExport metadata directly into the media file as a recoverable footer.

    This is not encryption.  It is used only when a valid ZeroTrace key is not
    available, or for media types where EXIF is not reliable.  The visible media
    remains playable/viewable in normal software; the metadata is still inside
    the same file, not in a sidecar.
    """
    try:
        path = Path(path)
        if not path.exists() or not path.is_file():
            return False
        wrapper = {
            'format': 'TgExport plaintext embedded meta footer',
            'version': _PLAIN_META_FOOTER_VERSION,
            'payload': payload,
        }
        raw = json.dumps(wrapper, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        # Keep accidental damage bounded.  Export metadata should be tiny.
        if len(raw) > 2 * 1024 * 1024:
            _safe_log(log, f'meta: слишком большой payload для {path.name}: {len(raw)} bytes')
            return False
        _strip_plain_meta_footer(path)
        with path.open('ab') as f:
            f.write(b'\n')
            f.write(raw)
            f.write(b'\n')
            f.write(_PLAIN_META_FOOTER_MAGIC)
            f.write(len(raw).to_bytes(8, 'big', signed=False))
        return True
    except Exception as exc:
        _safe_log(log, f'meta: не удалось записать plaintext footer в {path.name}: {exc}')
        return False


def _file_has_any_tgexport_meta(path: Path) -> bool:
    """Best-effort self-check after embedding."""
    try:
        path = Path(path)
        size = path.stat().st_size
        tail_len = len(_PLAIN_META_FOOTER_MAGIC) + 8
        if size >= tail_len:
            with path.open('rb') as f:
                f.seek(size - tail_len)
                if f.read(len(_PLAIN_META_FOOTER_MAGIC)) == _PLAIN_META_FOOTER_MAGIC:
                    return True
        if path.suffix.lower() in {'.jpg', '.jpeg', '.tif', '.tiff', '.webp', '.png'}:
            try:
                from PIL import Image  # type: ignore
                with Image.open(path) as img:
                    exif = img.getexif()
                    for tag in (270, 37510, 40092, 40095):
                        value = exif.get(tag)
                        if value and 'TgExport' in str(value):
                            return True
            except Exception:
                pass
        # Hidden ZeroTrace payload appends a recognizable footer/magic in crypto4_core,
        # but its exact format may change, so do not rely on it here.
    except Exception:
        pass
    return False


def _embed_export_meta(artifact_path: Path, cfg: Dict[str, object], plan: ExportPlan, export_key: str, title: str, encrypting: bool, key_hex: str, log: Optional[LogCb]) -> None:
    if not _plan_bool(plan, cfg, 'embed_meta', 'export_meta_enabled', False):
        return
    fields = _split_meta_fields(_plan_text(plan, cfg, 'meta_fields', 'export_meta_fields', 'exported_at,exported_target,export_session,telegram_queued_at,file_name,file_path'))
    files = _iter_artifact_files(artifact_path)
    date_index = _guess_media_dates_from_html(artifact_path) if artifact_path.is_dir() else {}

    hidden_key = ''
    if key_hex:
        try:
            from crypto4_core import validate_key
            ok, _err = validate_key(key_hex)
            hidden_key = key_hex if ok else ''
        except Exception:
            hidden_key = ''

    exif_ok = hidden_ok = plain_ok = verified_ok = timestamp_ok = skipped = failed = 0
    for fp in files:
        if not fp.exists() or not fp.is_file():
            continue

        telegram_dt = _date_for_exported_file(fp, date_index)
        if telegram_dt:
            before = fp.stat().st_mtime if fp.exists() else 0
            _set_file_timestamp(fp, telegram_dt)
            try:
                if abs((fp.stat().st_mtime if fp.exists() else before) - before) > 0.5:
                    timestamp_ok += 1
            except Exception:
                pass

        payload = _meta_payload_for_file(fp, artifact_path, cfg, plan, export_key, title, fields, telegram_dt=telegram_dt)
        is_media = _is_media_file(fp) or any(part.lower() == 'media' for part in fp.parts)

        if _is_image_for_exif(fp):
            wrote = False
            if _write_image_exif_meta(fp, payload, key_hex if encrypting and hidden_key else ''):
                exif_ok += 1
                wrote = True
            # EXIF у PNG/WEBP/мобильных файлов часто silently игнорируется разными
            # просмотрщиками. Поэтому дополнительно пишем машинно-читаемую meta внутрь
            # самого файла: encrypted ZeroTrace-блок при наличии ключа либо plaintext
            # footer без отдельного sidecar.
            if hidden_key and _embed_hidden_meta(fp, payload, hidden_key, log):
                hidden_ok += 1
                wrote = True
            elif not encrypting and _append_plain_meta_footer(fp, payload, log):
                plain_ok += 1
                wrote = True
            if wrote:
                if _file_has_any_tgexport_meta(fp):
                    verified_ok += 1
                continue
            failed += 1
            continue

        # Для видео/аудио/документов в папке media EXIF обычно недоступен. Раньше
        # без полного шифрования экспорта такие файлы просто пропускались, из-за
        # чего следующие каналы выглядели как экспорт "по умолчанию" без meta.
        # Теперь при наличии ZeroTrace-ключа meta пишется во все медиа как скрытый
        # блок; без ключа минимум сохраняется файловая дата Telegram-сообщения.
        if is_media:
            wrote = False
            if hidden_key and _embed_hidden_meta(fp, payload, hidden_key, log):
                hidden_ok += 1
                wrote = True
            elif not encrypting and _append_plain_meta_footer(fp, payload, log):
                plain_ok += 1
                wrote = True
            if wrote:
                if _file_has_any_tgexport_meta(fp):
                    verified_ok += 1
            elif telegram_dt:
                # Дата сообщения всё равно перенесена в mtime, но полноценный embed не удался.
                skipped += 1
            else:
                failed += 1
            continue

        # Для не-медиа сохраняем старое поведение: скрытая meta нужна только если
        # включено шифрование всего результата.
        # HTML/служебные файлы не трогаем в обычном режиме, чтобы не портить
        # структуру экспорта. Для полного зашифрованного экспорта оставляем старую
        # возможность скрытой meta в не-медиа файлах.
        if encrypting and hidden_key and _embed_hidden_meta(fp, payload, hidden_key, log):
            hidden_ok += 1
            if _file_has_any_tgexport_meta(fp):
                verified_ok += 1
        else:
            skipped += 1

    _safe_log(log, f'meta TgExport: EXIF={exif_ok}, скрытые ZeroTrace-блоки={hidden_ok}, plaintext footer={plain_ok}, проверено={verified_ok}, даты файлов={timestamp_ok}, пропущено={skipped}, ошибок={failed}')



def _random_made_by_kg_name(suffix: str = '') -> str:
    alphabet = string.ascii_letters + string.digits
    code = ''.join(secrets.choice(alphabet) for _ in range(10))
    return f'TgExport_{code}_MadeByKG{suffix}'


def _unique_sibling_path(parent: Path, name: str) -> Path:
    cand = parent / name
    if not cand.exists():
        return cand
    stem = cand.stem
    suffix = cand.suffix
    i = 2
    while True:
        alt = parent / f'{stem}_{i}{suffix}'
        if not alt.exists():
            return alt
        i += 1


def _maybe_auto_rename_artifact(src: Path, cfg: Dict[str, object], plan: ExportPlan, log: Optional[LogCb]) -> Path:
    if not _plan_bool(plan, cfg, 'auto_rename', 'export_auto_rename', False):
        return src
    try:
        new_name = _random_made_by_kg_name(src.suffix if src.is_file() else '')
        dst = _unique_sibling_path(src.parent, new_name)
        src.rename(dst)
        _safe_log(log, f'Автопереименование: {src.name} → {dst.name}')
        return dst
    except Exception as exc:
        _safe_log(log, f'Автопереименование не выполнено: {exc}')
        return src



def _should_auto_rename_media(cfg: Dict[str, object], plan: ExportPlan) -> bool:
    """Rename exported media together with auto-renamed export folders.

    Default behavior: if the export artifact is auto-renamed to the
    TgExport_XXXXXXXXXX_MadeByKG form, media files are renamed too.  Advanced
    configs may force this via export_auto_rename_media.
    """
    if 'export_auto_rename_media' in cfg:
        return _bool_cfg(cfg, 'export_auto_rename_media', False)
    return _plan_bool(plan, cfg, 'auto_rename', 'export_auto_rename', False)


def _is_local_html_ref(ref: str) -> bool:
    r = (ref or '').strip()
    if not r or r.startswith('#'):
        return False
    low = r.lower()
    return not (
        low.startswith('http://') or low.startswith('https://') or
        low.startswith('data:') or low.startswith('mailto:') or
        low.startswith('javascript:')
    )


def _ref_path_for_html(html_path: Path, ref: str) -> Path:
    raw = html.unescape(ref or '').split('#', 1)[0].split('?', 1)[0]
    raw = raw.replace('\\', '/')
    return (html_path.parent / raw).resolve()


def _patch_html_media_refs(html_path: Path, rename_map: Dict[Path, Path]) -> int:
    try:
        text = html_path.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        return 0
    changed = 0

    def repl(match: re.Match) -> str:
        nonlocal changed
        attr = match.group(1)
        quote = match.group(2)
        ref = match.group(3)
        if not _is_local_html_ref(ref):
            return match.group(0)
        old_path = _ref_path_for_html(html_path, ref)
        new_path = rename_map.get(old_path)
        if not new_path:
            return match.group(0)
        try:
            new_ref = str(new_path.relative_to(html_path.parent)).replace('\\', '/')
        except Exception:
            new_ref = new_path.name
        changed += 1
        return f"{attr}={quote}{html.escape(new_ref, quote=True)}{quote}"

    new_text = re.sub(r"\b(src|href)=(['\"])([^'\"]+)(\2)", lambda m: repl(m), text, flags=re.I)
    # The regex above consumes the final quote as group 4 but repl emits both quotes.
    # In case older Python regex grouping changes, keep a defensive no-op here.
    if changed:
        html_path.write_text(new_text, encoding='utf-8', errors='ignore')
    return changed


def _maybe_auto_rename_media_files(artifact_path: Path, cfg: Dict[str, object], plan: ExportPlan, log: Optional[LogCb]) -> None:
    if not _should_auto_rename_media(cfg, plan):
        return
    if not artifact_path.exists() or artifact_path.is_file():
        return

    root = artifact_path.resolve()
    html_files = [p for p in artifact_path.rglob('*.html') if p.is_file()]

    # Важно: раньше переименовывались только файлы, явно найденные по ссылкам в
    # index.html. На нескольких каналах Telethon иногда сохраняет часть медиа без
    # расширения или с нестандартным типом, а HTML может ссылаться не на все
    # служебные вложения. Поэтому считаем медиа-источником всю папку media + все
    # локальные HTML-ссылки. Так правило применяется ко всем каналам в batch-run.
    media_paths: Dict[Path, Path] = {}

    for media_dir in artifact_path.rglob('media'):
        if not media_dir.is_dir():
            continue
        for fp in media_dir.rglob('*'):
            if fp.is_file():
                try:
                    fp.resolve().relative_to(root)
                except Exception:
                    continue
                media_paths.setdefault(fp.resolve(), fp.resolve())

    for html_path in html_files:
        try:
            text = html_path.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        for m in re.finditer(r"\b(?:src|href)=['\"]([^'\"]+)['\"]", text, flags=re.I):
            ref = m.group(1)
            if not _is_local_html_ref(ref):
                continue
            fp = _ref_path_for_html(html_path, ref)
            try:
                fp.relative_to(root)
            except Exception:
                continue
            if fp.exists() and fp.is_file():
                # Если файл лежит вне media, переименовываем только известные
                # медиа-типы, чтобы не трогать index.html, json и служебные файлы.
                in_media_dir = any(part.lower() == 'media' for part in fp.parts)
                if in_media_dir or _is_media_file(fp):
                    media_paths.setdefault(fp.resolve(), fp.resolve())

    if not media_paths:
        return

    rename_map: Dict[Path, Path] = {}
    for old_path in sorted(media_paths.keys(), key=lambda p: str(p).lower()):
        try:
            if not old_path.exists() or not old_path.is_file():
                continue
            new_name = _random_made_by_kg_name(old_path.suffix)
            new_path = _unique_sibling_path(old_path.parent, new_name)
            old_path.rename(new_path)
            rename_map[old_path.resolve()] = new_path.resolve()
        except Exception as exc:
            _safe_log(log, f'Автопереименование медиа не выполнено для {old_path.name}: {exc}')

    if not rename_map:
        return

    patched_refs = 0
    for html_path in html_files:
        patched_refs += _patch_html_media_refs(html_path, rename_map)

    _safe_log(log, f'Автопереименование медиа: файлов={len(rename_map)}, ссылок в HTML={patched_refs}')

def _strip_webp_references_from_html(html_path: Path) -> None:
    try:
        text = html_path.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        return
    original = text
    # Remove direct media tags/links that point to .webp, so deleted sticker files do
    # not leave broken previews in the HTML export. Keep surrounding message text.
    text = re.sub(r"<img\b[^>]*(?:src)=['\"][^'\"]+\.webp(?:\?[^'\"]*)?['\"][^>]*>", "", text, flags=re.I)
    text = re.sub(r"<a\b[^>]*(?:href)=['\"][^'\"]+\.webp(?:\?[^'\"]*)?['\"][^>]*>.*?</a>", "", text, flags=re.I | re.S)
    text = re.sub(r"<video\b[^>]*(?:src)=['\"][^'\"]+\.webp(?:\?[^'\"]*)?['\"][^>]*>.*?</video>", "", text, flags=re.I | re.S)
    if text != original:
        with html_path.open('w', encoding='utf-8', errors='ignore') as f:
            f.write(text)


def _remove_webp_artifacts(artifact_path: Path, cfg: Dict[str, object], plan: ExportPlan, log: Optional[LogCb]) -> None:
    if not _plan_bool(plan, cfg, 'ignore_webp', 'export_ignore_webp', True):
        return
    if not artifact_path.exists() or artifact_path.is_file():
        return
    removed = 0
    for fp in list(artifact_path.rglob('*.webp')):
        try:
            if fp.is_file():
                fp.unlink()
                removed += 1
        except Exception as exc:
            _safe_log(log, f'Не удалось удалить WEBP-стикер {fp.name}: {exc}')
    for hp in artifact_path.rglob('*.html'):
        if hp.is_file():
            _strip_webp_references_from_html(hp)
    if removed:
        _safe_log(log, f'WEBP/стикеры: удалено {removed} файлов из результата экспорта.')

def _prepare_secure_artifact(artifact_path: str, cfg: Dict[str, object], plan: ExportPlan, export_key: str, title: str, log: Optional[LogCb]) -> str:
    src = Path(artifact_path).expanduser().resolve()
    src = _maybe_auto_rename_artifact(src, cfg, plan, log)
    _remove_webp_artifacts(src, cfg, plan, log)
    _maybe_auto_rename_media_files(src, cfg, plan, log)
    encrypting = _plan_bool(plan, cfg, 'encrypt_export', 'export_encrypt_enabled', False)
    key = str(cfg.get('encryption_key') or '').strip()
    if encrypting:
        from crypto4_core import encrypt_path_to_container, validate_key
        ok, err = validate_key(key)
        if not ok:
            raise RuntimeError('Автошифрование экспорта включено, но ключ ZeroTrace неверный: ' + err)
    _embed_export_meta(src, cfg, plan, export_key, title, encrypting, key, log)
    if not encrypting:
        return str(src)
    from crypto4_core import encrypt_path_to_container
    suffix = _safe_suffix(_plan_text(plan, cfg, 'security_suffix', 'export_security_suffix', 'Security'))
    out_dir = src.parent / f'{src.stem if src.is_file() else src.name} {suffix}'
    out_dir.mkdir(parents=True, exist_ok=True)
    chunk_kb = int(cfg.get('crypto_chunk_kb') or 1024)
    workers = int(cfg.get('crypto_workers') or 1)
    metadata_mode = str(cfg.get('zerotrace_metadata_mode') or cfg.get('zerotrace_metadata') or 'encrypt')
    temp_dir = str(cfg.get('zerotrace_temp_dir') or '')
    compression_mode = str(cfg.get('zerotrace_compression_mode') or cfg.get('zerotrace_compression') or 'auto')
    try:
        compression_level = int(cfg.get('zerotrace_compression_level') or 3)
    except Exception:
        compression_level = 3
    _safe_log(log, f'ZeroTrace5: шифрую экспорт → {out_dir} (compression={compression_mode}/{compression_level})')
    res = encrypt_path_to_container(
        str(src), str(out_dir), key,
        chunk_kb=chunk_kb,
        workers=workers,
        recursive=True,
        metadata_mode=metadata_mode,
        temp_dir=temp_dir,
        compression_mode=compression_mode,
        compression_level=compression_level,
        log_cb=lambda m: _safe_log(log, m),
    )
    if not res.ok:
        raise RuntimeError(res.error or 'Не удалось зашифровать экспорт.')
    _safe_log(log, f'ZeroTrace: контейнер готов → {res.output_path}')
    return str(Path(res.output_path).resolve())


class _GuiProgressBar:
    def __init__(self, total=None, progress_cb: Optional[ProgressCb] = None, label: str = 'messages', **_kwargs):
        self.total = int(total or 0) if total is not None else 0
        self.n = 0
        self.progress_cb = progress_cb
        self.label = label or 'messages'
        self._emit()
    def _emit(self) -> None:
        if not self.progress_cb:
            return
        try:
            self.progress_cb(int(self.n), int(self.total or 0), self.label)
        except Exception:
            pass
    def update(self, value=1):
        try:
            self.n += int(value or 0)
        except Exception:
            pass
        if self.total and self.n > self.total:
            self.total = self.n
        self._emit()
    def close(self):
        # Messages finished, but media/finalization can still continue.
        if self.progress_cb and str(self.label or '').lower().startswith('messages'):
            try:
                self.progress_cb(int(self.n), int(self.total or 0), 'media_finalizing')
            except Exception:
                pass
        else:
            self._emit()
    def refresh(self):
        self._emit()
    def set_description(self, *_args, **_kwargs):
        pass


def _patch_gui_progress(mod: ModuleType, progress_cb: Optional[ProgressCb] = None) -> None:
    """Disable tqdm progress bars in GUI/EXE mode.

    In frozen Kivy builds stdout/stderr may not be a real terminal.  The legacy
    exporter creates several nested tqdm bars before writing index.html; when a
    bar fails, the backend catches the exception and leaves only an empty media/
    directory.  This patch keeps progress callbacks valid but terminal-free.
    """
    try:
        setattr(mod, '_TGEXPORT_NO_TQDM', True)
        setattr(mod, '_bar', lambda total=None, desc='messages', position=0: _GuiProgressBar(total=total, progress_cb=progress_cb, label=desc or 'messages'))
    except Exception:
        pass



_NOXIS_TARGET_START = "__NOXIS_TARGET_START__ "
_NOXIS_TARGET_DONE = "__NOXIS_TARGET_DONE__ "


def _entity_task_meta(entity, output_path: str = "") -> Dict[str, object]:
    username = str(getattr(entity, "username", "") or "").strip()
    title = str(getattr(entity, "title", "") or "").strip()
    if not title:
        first = str(getattr(entity, "first_name", "") or "").strip()
        last = str(getattr(entity, "last_name", "") or "").strip()
        title = (first + " " + last).strip()
    cls = type(entity).__name__
    if cls == "User":
        kind = "user"
        ref = str(getattr(entity, "id", "") or "")
    elif cls == "Chat":
        kind = "group"
        ref = str(-abs(int(getattr(entity, "id", 0) or 0)))
    elif cls == "Channel":
        kind = "group" if bool(getattr(entity, "megagroup", False)) else "channel"
        eid = abs(int(getattr(entity, "id", 0) or 0))
        ref = f"-100{eid}" if eid else ""
    else:
        kind = "unknown"
        ref = str(getattr(entity, "id", "") or "")
    return {"ref": ref, "title": title or (("@" + username) if username else ref), "username": username, "kind": kind, "output_path": str(output_path or "")}


def _patch_target_events(mod: ModuleType, log: Optional[LogCb]) -> None:
    orig_remember = getattr(mod, "_remember_export_state_target", None)
    if callable(orig_remember):
        def patched_remember(entity, export_path: str = ""):
            try:
                _safe_log(log, _NOXIS_TARGET_START + json.dumps(_entity_task_meta(entity, export_path), ensure_ascii=False, separators=(",", ":")))
            except Exception:
                pass
            return orig_remember(entity, export_path)
        setattr(mod, "_remember_export_state_target", patched_remember)

def _patch_task_pause(mod: ModuleType, pause_cb: Optional[PauseCb] = None) -> None:
    try:
        setattr(mod, "_TGEXPORT_PAUSE_CHECK", pause_cb)
    except Exception:
        pass
    cls = getattr(mod, 'AsyncMediaDownloader', None)
    if not isinstance(cls, type):
        return
    try:
        orig_init = cls.__init__
        orig_download_one = cls._download_one

        def _persist_traffic(bytes_delta: int) -> None:
            if int(bytes_delta or 0) <= 0:
                return
            try:
                from tgexport_core.db_repository import repository
                repository().add_traffic_delta(
                    bytes_delta=int(bytes_delta),
                    source="full_export",
                    session_name=str(os.environ.get("TG_SESSION_NAME") or ""),
                    note="buffered legacy full-export media traffic",
                )
            except Exception:
                pass

        def _persist_media_success(path: str) -> None:
            try:
                fp = Path(str(path or "")).expanduser()
                size = int(fp.stat().st_size) if fp.is_file() else 0
                from tgexport_core.db_repository import repository
                repo = repository()
                repo.metric_add("telegram_files_downloaded", 1, session_name=str(os.environ.get("TG_SESSION_NAME") or ""), source="full_export")
                if size > 0:
                    repo.metric_add("telegram_bytes_downloaded", size, session_name=str(os.environ.get("TG_SESSION_NAME") or ""), source="full_export")
            except Exception:
                pass

        def _flush_traffic(self, force: bool = False) -> None:
            pending = int(getattr(self, "_noxis_traffic_pending", 0) or 0)
            if pending <= 0:
                return
            now = time.monotonic()
            last = float(getattr(self, "_noxis_traffic_last_flush", now) or now)
            if not force and pending < 8 * 1024 * 1024 and now - last < 0.75:
                return
            self._noxis_traffic_pending = 0
            self._noxis_traffic_last_flush = now
            try:
                loop = asyncio.get_running_loop()
                loop.run_in_executor(None, _persist_traffic, pending)
            except Exception:
                _persist_traffic(pending)

        def patched_init(self, client, download_dir: str, max_concurrent: int = 5):
            orig_init(self, client, download_dir, max_concurrent)
            self.fixed_bars = []
            self.per_file_bars = {}
            self._noxis_progress_seen = {}
            self._noxis_traffic_pending = 0
            self._noxis_traffic_last_flush = time.monotonic()

        cls.__init__ = patched_init

        def patched_progress_cb_factory(self, mid: int, total_hint: int = 0, position: int = 1):
            def _progress(received, total):
                try:
                    cur = max(0, int(received or 0))
                    prev = max(0, int(self._noxis_progress_seen.get(mid, 0) or 0))
                    # Telethon progress restarts from zero after a retry. Do not
                    # turn that reset into a negative delta or count old bytes twice.
                    delta = cur if cur < prev else cur - prev
                    self._noxis_progress_seen[mid] = cur
                    if delta > 0:
                        self._noxis_traffic_pending = int(getattr(self, "_noxis_traffic_pending", 0) or 0) + delta
                        _flush_traffic(self, False)
                except Exception:
                    pass
            return _progress

        cls._progress_cb_factory = patched_progress_cb_factory

        def patched_finish_media_bar(self, mid: int, status: str = 'done') -> None:
            self.per_file_bars.pop(mid, None)
            self._noxis_progress_seen.pop(mid, None)
            _flush_traffic(self, True)

        cls._finish_media_bar = patched_finish_media_bar

        async def patched_download_one(self, entity, message, skip_log):
            path = await orig_download_one(self, entity, message, skip_log)
            if path:
                try:
                    await asyncio.to_thread(_persist_media_success, str(path))
                except Exception:
                    _persist_media_success(str(path))
            return path

        cls._download_one = patched_download_one
    except Exception:
        pass


def _patch_post_export(mod: ModuleType, cfg: Dict[str, object], plan: ExportPlan, log: Optional[LogCb]) -> None:
    orig = getattr(mod, '_post_export_action_and_upload', None)
    if not callable(orig):
        return
    auto_upload = _plan_bool(plan, cfg, 'auto_upload', 'export_auto_upload', False)
    def patched(artifact_path: str, export_key: str, title: str, preselected_choice: str | None = None):
        final_path = _prepare_secure_artifact(artifact_path, cfg, plan, export_key, title, log)
        if not auto_upload:
            _safe_log(log, 'Автоотправка в DB-канал выключена: результат оставлен локально.')
            _safe_log(log, _NOXIS_TARGET_DONE + json.dumps({"title": str(title or ""), "output_path": str(final_path or artifact_path)}, ensure_ascii=False, separators=(",", ":")))
            return None
        result = orig(final_path, export_key, title, preselected_choice=preselected_choice)
        _safe_log(log, _NOXIS_TARGET_DONE + json.dumps({"title": str(title or ""), "output_path": str(final_path or artifact_path)}, ensure_ascii=False, separators=(",", ":")))
        return result
    setattr(mod, '_post_export_action_and_upload', patched)


async def _run_export_async(
    plan: ExportPlan,
    project_root: Path,
    log: Optional[LogCb] = None,
    progress: Optional[ProgressCb] = None,
    pause_callback: Optional[PauseCb] = None,
):
    cfg = _load_cfg(project_root)
    export_root = resolve_storage_export_root(cfg, create=True)
    before_names = _export_root_snapshot(export_root)
    mod = _import_backend_module(project_root)
    _patch_backend_paths(mod, project_root, cfg)
    _patch_gui_progress(mod, progress)
    _patch_task_pause(mod, pause_callback)
    _patch_target_events(mod, log)
    _patch_post_export(mod, cfg, plan, log)

    os.environ["TG_SESSION_NAME"] = (plan.session_name or "").strip()
    os.environ["TGEXPORT_NO_TQDM"] = "1"
    os.environ["TGEXPORT_STRICT_ERRORS"] = "1"
    # Legacy exporter reads these through environment variables.  Keep its
    # retry policy synchronized with the server-side downloader.
    os.environ["TG_EXPORT_MEDIA_RETRY_LIMIT"] = str(max(1, min(10, int(cfg.get("media_retry_limit") or 3))))
    os.environ["TG_EXPORT_MEDIA_RETRY_BASE_SEC"] = str(max(1, min(60, int(cfg.get("media_retry_base_sec") or 3))))
    os.environ["TG_EXPORT_NETWORK_WAIT_SEC"] = str(max(1, min(60, int(cfg.get("network_wait_interval_sec") or 5))))
    os.environ["TG_EXPORT_TURBO_ENABLED"] = "1" if str(cfg.get("turbo_download_enabled", True)).strip().lower() not in {"0", "false", "no", "off"} else "0"
    os.environ["TG_EXPORT_TURBO_THRESHOLD_MB"] = str(max(1, min(4096, int(cfg.get("turbo_media_threshold_mb") or 8))))
    os.environ["TG_EXPORT_TURBO_STREAMS"] = str(max(1, min(16, int(cfg.get("turbo_media_streams") or 6))))
    os.environ["TG_EXPORT_TURBO_BUDGET"] = str(max(1, min(64, int(cfg.get("turbo_stream_budget") or 16))))
    try:
        traffic = apply_traffic_env()
        _safe_log(log, f"Traffic profile: {traffic.profile}; export_concurrency={traffic.export_concurrency}; chunk={traffic.tg_chunk_size}")
    except Exception:
        concurrency = cfg.get("concurrency")
        try:
            if concurrency:
                os.environ["TG_CONCURRENCY"] = str(int(concurrency))
        except Exception:
            pass

    backend_errors: List[str] = []
    backend_messages: List[str] = []
    def gui_backend_log(*a, **k):
        msg = " ".join(str(x) for x in a).strip()
        if msg:
            backend_messages.append(msg)
        _safe_log(log, msg)
        if ('❌ Ошибка экспорта' in msg) or ('Ошибка экспорта HTML' in msg) or ('Ошибка экспорта TXT' in msg):
            backend_errors.append(msg)
    try:
        setattr(mod, "tqdm_write", gui_backend_log)
    except Exception:
        pass

    answers = _make_input_queue(plan)
    idx = 0
    orig_input = builtins.input

    def fake_input(prompt: str = "") -> str:
        nonlocal idx
        if prompt:
            _safe_log(log, prompt)
        if idx >= len(answers):
            raise RuntimeError(f"Экспортёр запросил больше ответов, чем подготовлено. Prompt: {prompt!r}")
        ans = answers[idx]
        idx += 1
        _safe_log(log, f"> {ans}")
        return ans

    builtins.input = fake_input
    try:
        if hasattr(mod, "main_async"):
            result = await mod.main_async()  # type: ignore[misc]
        elif hasattr(mod, "main"):
            result = mod.main()  # type: ignore[misc]
            if asyncio.iscoroutine(result):
                result = await result
        else:
            raise AttributeError("В backend экспортёре нет main_async/main")
        artifacts = _new_export_artifacts(export_root, before_names)
        if not artifacts:
            detail = backend_errors[-1] if backend_errors else (backend_messages[-1] if backend_messages else '')
            suffix = f" Последнее сообщение backend: {detail}" if detail else ''
            raise RuntimeError(
                "Экспортёр завершился без созданного результата. "
                "Проверьте авторизацию/доступ к цели и состояние Telegram-сессии." + suffix
            )
        if backend_errors:
            _safe_log(log, f"Экспорт завершён частично: {backend_errors[-1]}")
        output_paths = [str(p) for p in artifacts]
        _safe_log(log, "Созданные результаты: " + "; ".join(output_paths))
        return {
            "backend_result": result,
            "output_paths": output_paths,
            "export_root": str(export_root),
            "warnings": list(backend_errors),
        }
    finally:
        builtins.input = orig_input


def run_export_sync(
    plan: ExportPlan,
    project_root: str | Path,
    log: Optional[LogCb] = None,
    progress: Optional[ProgressCb] = None,
    pause_callback: Optional[PauseCb] = None,
):
    project_root = Path(project_root).resolve()
    try:
        return asyncio.run(_run_export_async(plan, project_root, log=log, progress=progress, pause_callback=pause_callback))
    except SystemExit as exc:
        code = getattr(exc, 'code', None)
        raise RuntimeError(f'Экспортёр завершился аварийно (SystemExit {code}).') from exc
