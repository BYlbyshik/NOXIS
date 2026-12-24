# -*- coding: utf-8 -*-
# Telegram Exporter (async) — устойчивый, 1 МБ чанки, 5 параллельных загрузок медиа, без общего бара
# Требуется: pip install -U telethon tqdm colorama

import os

# Keep third-party network libraries quiet unless explicitly overridden.
# Telethon has a TRACE/level-5 logger that can dump raw updates, user ids,
# phones and message text; WARNING keeps normal errors visible without leaking chats.
import logging
_LOG_LEVEL_NAME = (os.environ.get("TGEXPORT_LOG_LEVEL") or "WARNING").strip().upper()
_LOG_LEVEL = getattr(logging, _LOG_LEVEL_NAME, logging.WARNING)
for _logger_name in (
    "telethon",
    "telethon.client",
    "telethon.network",
    "telethon.extensions",
    "telethon.sessions",
    "asyncio",
):
    logging.getLogger(_logger_name).setLevel(_LOG_LEVEL)

import re
import sys
import json
import shutil
import sqlite3
import asyncio
import threading
from collections import deque
from datetime import timezone, datetime, timedelta
from pathlib import Path

from telethon import TelegramClient
from telethon.errors import (
    PhoneNumberInvalidError, PhoneNumberUnoccupiedError, PhoneNumberFloodError,
    PhoneCodeInvalidError, PhoneCodeExpiredError, SessionPasswordNeededError,
    ChannelPrivateError, FloodWaitError, FileReferenceExpiredError
)
from telethon.tl.functions.messages import GetHistoryRequest
from telethon.tl.types import User, Channel, Chat, MessageMediaDocument

# ---- прогресс-бар ----
try:
    from tqdm import tqdm
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
    _COLOR = True
    # Глобальная блокировка tqdm, чтобы бары не наслаивались
    from threading import RLock as _RLock
    try:
        tqdm.set_lock(_RLock())
    except Exception:
        pass
except Exception:
    _COLOR = False
    class Fore:
        LIGHTGREEN_EX = CYAN = MAGENTA = YELLOW = RED = ""
    class Style:
        RESET_ALL = ""
    class tqdm:  # fallback when tqdm is not bundled/installed
        def __init__(self, total=None, *args, **kwargs):
            self.total = total
            self.n = 0
        @staticmethod
        def write(*args, **kwargs):
            print(*args, **kwargs)
        @staticmethod
        def set_lock(*args, **kwargs):
            return None
        def update(self, n=1):
            try:
                self.n += int(n or 0)
            except Exception:
                pass
        def set_description(self, *args, **kwargs):
            return None
        def refresh(self):
            return None
        def close(self):
            return None
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc, tb):
            self.close()
            return False


# Безопасный вывод поверх tqdm-баров
from contextlib import suppress

# === Config (strict) ===
from proxy_support import build_telethon_client_kwargs
from session_guard import exclusive_session, auth_key_duplicated_text, is_auth_key_duplicated
from tgexport_config import get_api_creds, get_bot_cfg, get_local_copy_root
from tgexport_core.media_policy import media_access, purchased_media_candidates
from tgexport_core.network_resilience import call_with_network_wait, is_network_error, is_telegram_file_timeout, telegram_connection_ready, wait_for_telegram_network
from tgexport_core.transfer_pool import TransferPoolUnavailable, get_transfer_pool, close_transfer_pool

DEFAULT_CHUNK_SIZE = 1024 * 1024
DEFAULT_CONCURRENCY = 5


# ===================== TIME RANGE (dd-mm-yyyy) =====================

def _parse_ddmmyyyy(s: str) -> datetime:
    """Parse 'dd-mm-yyyy' into UTC aware datetime (00:00:00)."""
    s = (s or "").strip()
    dt = datetime.strptime(s, "%d-%m-%Y")
    return dt.replace(tzinfo=timezone.utc)


def _day_start_utc(dt: datetime) -> datetime:
    dt = dt.astimezone(timezone.utc)
    return dt.replace(hour=0, minute=0, second=0, microsecond=0)


def _day_end_utc(dt: datetime) -> datetime:
    dt = dt.astimezone(timezone.utc)
    return dt.replace(hour=23, minute=59, second=59, microsecond=999999)


def _choose_time_range() -> tuple[str, datetime | None, datetime | None]:
    """Return (range_slug, since_utc, until_utc)."""
    tqdm_write("\nДиапазон по времени:", flush=True)
    tqdm_write("[0] Весь чат", flush=True)
    tqdm_write("[1] От даты до конца чата", flush=True)
    tqdm_write("[2] От начала чата до даты", flush=True)
    tqdm_write("[3] Промежуток (от и до)", flush=True)

    while True:
        mode = input("Ваш выбор [0/1/2/3]: ").strip()
        if mode in ("0", "1", "2", "3"):
            break

    if mode == "0":
        return "all", None, None

    def _ask_date(prompt: str) -> datetime:
        while True:
            raw = input(prompt + " (dd-mm-yyyy): ").strip()
            try:
                return _parse_ddmmyyyy(raw)
            except Exception:
                tqdm_write("Неверный формат. Пример: 31-12-2025", flush=True)

    if mode == "1":
        d = _ask_date("Дата начала")
        since = _day_start_utc(d)
        return f"from_{since.date().isoformat()}", since, None

    if mode == "2":
        d = _ask_date("Дата окончания")
        until = _day_end_utc(d)
        return f"to_{until.date().isoformat()}", None, until

    d1 = _ask_date("Дата начала")
    d2 = _ask_date("Дата окончания")
    since = _day_start_utc(d1)
    until = _day_end_utc(d2)
    if until < since:
        since, until = until, since
    return f"{since.date().isoformat()}_{until.date().isoformat()}", since, until


async def _count_messages_in_range(client: TelegramClient, entity, since: datetime | None, until: datetime | None) -> int:
    """Count total messages (not only text) in the selected range."""
    n = 0
    async for msg in iter_messages_resumable(client, entity):
        try:
            dt = getattr(msg, "date", None)
            if not dt:
                continue
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)

            if since and dt < since:
                continue
            if until and dt > until:
                # идём old->new, значит дальше только больше
                break
            n += 1
        except Exception:
            continue
    return n


async def _iter_messages_filtered(client: TelegramClient, entity, since: datetime | None, until: datetime | None):
    async for msg in iter_messages_resumable(client, entity):
        dt = getattr(msg, "date", None)
        if not dt:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        if since and dt < since:
            continue
        if until and dt > until:
            break
        yield msg

_creds = get_api_creds(strict_cfg=True)
API_ID = _creds.api_id
API_HASH = _creds.api_hash

try:
    CHUNK_SIZE = int(os.environ.get("TG_CHUNK_SIZE") or DEFAULT_CHUNK_SIZE)
except Exception:
    CHUNK_SIZE = DEFAULT_CHUNK_SIZE
if CHUNK_SIZE <= 0:
    CHUNK_SIZE = DEFAULT_CHUNK_SIZE

try:
    CONC = int(os.environ.get("TG_CONCURRENCY") or DEFAULT_CONCURRENCY)
except Exception:
    CONC = DEFAULT_CONCURRENCY
if CONC <= 0:
    CONC = 1



def tqdm_write(*args, **kwargs):
    """Безопасный вывод поверх tqdm-баров"""
    try:
        tqdm.write(" ".join(str(a) for a in args))
    except Exception:
        try:
            print(*args, **kwargs)
        except Exception:
            pass


_TGEXPORT_PAUSE_CHECK = None


async def _wait_if_manually_paused(context: str = "export") -> None:
    """Cooperative pause used by the NØXIS task manager.

    Existing in-flight Telegram requests are allowed to finish safely; new
    message batches/media downloads wait here until the task is resumed.
    """
    announced = False
    while True:
        check = globals().get("_TGEXPORT_PAUSE_CHECK")
        paused = False
        if callable(check):
            try:
                paused = bool(check())
            except Exception:
                paused = False
        if not paused:
            if announced:
                tqdm_write(f"▶ {context}: продолжение после ручной паузы", flush=True)
            return
        if not announced:
            tqdm_write(f"⏸ {context}: ручная пауза; состояние сохранено, ожидаю Resume", flush=True)
            announced = True
        await asyncio.sleep(0.35)
# ====== креды приложения ======


# ====== каталоги ======
SESS_DIR = 'sessions'
EXPORT_ROOT = 'exports'
# "Копировать на диск" (в проекте это папка вида C:\storage\emulated\0\tgexport на Windows
# или /storage/emulated/0/tgexport на Android/Termux). Переопределяется через config.*
PHONE_EXPORT_ROOT = get_local_copy_root()

os.makedirs(SESS_DIR, exist_ok=True)
os.makedirs(EXPORT_ROOT, exist_ok=True)

# Global uploader state DB (keyed by export_key), stored in EXPORT_ROOT so it survives per-export folders.
STATE_DB_PATH = os.path.join(EXPORT_ROOT, "_tg_upload_state.json")
# Backward-compat: if old state exists, reuse it

# ----------------- УТИЛИТЫ -----------------
def _sanitize_name(s: str) -> str:
    s = (s or '').strip()
    if not s:
        return 'unknown'
    s = re.sub(r'[^\w\-\.\s@]+', '_', s, flags=re.UNICODE)
    s = re.sub(r'\s+', ' ', s).strip()
    return s or 'unknown'

def _session_path(base: str) -> str:
    return os.path.join(SESS_DIR, f'{base}.session')

def _list_sessions() -> list:
    items = []
    for fn in os.listdir(SESS_DIR):
        if fn.endswith('.session'):
            base = fn[:-8]
            items.append(base)
    items.sort(key=lambda b: os.path.getmtime(_session_path(b)), reverse=True)
    return items

def _rename_session_file(old_base: str, new_base: str) -> str:
    old_s = _session_path(old_base)
    new_s = _session_path(new_base)

    if os.path.abspath(old_s) == os.path.abspath(new_s):
        return new_base

    if os.path.exists(new_s):
        i = 2
        base0 = new_base
        while os.path.exists(_session_path(f'{base0}-{i}')):
            i += 1
        new_base = f'{base0}-{i}'
        new_s = _session_path(new_base)

    if os.path.exists(old_s):
        os.replace(old_s, new_s)

    old_j = old_s + '-journal'
    if os.path.exists(old_j):
        os.replace(old_j, new_s + '-journal')

    return new_base

def _display_user(u: User) -> str:
    uid = f"id{u.id}"
    uname = f"@{u.username}" if u.username else "-"
    phone = u.phone if u.phone else "-"
    name = f"{(u.first_name or '').strip()} {(u.last_name or '').strip()}".strip() or "-"
    return f"{uid} / {uname} / {phone} / {name}"

def _display_channel(ch: Channel | Chat) -> str:
    uid = f"id{ch.id}"
    uname = f"@{getattr(ch, 'username', None)}" if getattr(ch, 'username', None) else "-"
    title = getattr(ch, 'title', '') or getattr(ch, 'username', '') or f"id{ch.id}"
    title = title.strip()
    return f"{uid} / {uname} / {title}"

def _name_for_user(u: User) -> str:
    return _sanitize_name(u.username or u.phone or f'id{u.id}')

def _name_for_channel(ch: Channel | Chat) -> str:
    return _sanitize_name(getattr(ch, 'username', None) or getattr(ch, 'title', None) or f'id{ch.id}')

# ----------------- ПРОГРЕСС-БАРЫ -----------------
_tqdm_lock = threading.Lock()
_TGEXPORT_NO_TQDM = (os.environ.get('TGEXPORT_NO_TQDM') or '').strip().lower() in ('1', 'true', 'yes', 'y')

class _DummyProgressBar:
    def __init__(self, total=None, **_kwargs):
        self.total = total
        self.n = 0
    def update(self, value=1):
        try:
            self.n += int(value or 0)
        except Exception:
            pass
    def close(self):
        pass
    def refresh(self):
        pass
    def set_description(self, *_args, **_kwargs):
        pass

def _bar(total, desc="messages", position=0):
    t = None if total is None else int(total)
    if _TGEXPORT_NO_TQDM:
        return _DummyProgressBar(total=t)
    if _COLOR:
        fmt = Fore.LIGHTGREEN_EX + f"{desc}: " + "{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]" + Style.RESET_ALL
    else:
        fmt = f"{desc}: " + "{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]"
    return tqdm(total=t, unit="msg", ncols=80, bar_format=fmt, position=position, leave=True, dynamic_ncols=True, mininterval=0.1)

# ----------------- АСИНХРОННЫЕ ХЕЛПЕРЫ -----------------
async def _count_total_messages(client: TelegramClient, entity) -> int | None:
    try:
        res = await client(GetHistoryRequest(peer=entity, offset_id=0, offset_date=None,
                                             add_offset=0, limit=1, max_id=0, min_id=0, hash=0))
        return getattr(res, 'count', None)
    except ChannelPrivateError:
        return None
    except Exception:
        return None

async def iter_messages_resumable(client: TelegramClient, entity, start_min_id=0, batch_limit=200):
    """Iterate old->new without turning an Internet outage into EOF.

    Network failures pause indefinitely and resume from the last yielded ID. Other
    iterator failures get three finite retries and are then surfaced to the caller
    instead of silently truncating an export.
    """
    last_min_id = int(start_min_id or 0)
    non_network_failures = 0
    while True:
        await _wait_if_manually_paused("Экспорт сообщений")
        batch = []
        retry_after_batch = False
        try:
            async for m in client.iter_messages(entity, limit=batch_limit, reverse=True, min_id=last_min_id):
                batch.append(m)
            non_network_failures = 0
        except FloodWaitError as e:
            wait_s = min(max(1, int(getattr(e, 'seconds', 5) or 5) + 1), 24 * 60 * 60)
            tqdm_write(f"⏳ Telegram FloodWait {wait_s}s при чтении сообщений; экспорт поставлен на паузу.", flush=True)
            await asyncio.sleep(wait_s)
            retry_after_batch = True
        except Exception as e:
            if is_network_error(e):
                tqdm_write(f"🌐 Соединение потеряно при чтении сообщений: {type(e).__name__}: {str(e)[:160]}", flush=True)
                await wait_for_telegram_network(
                    client,
                    log=lambda msg: tqdm_write(msg, flush=True),
                    poll_seconds=max(1, int(os.environ.get('TG_EXPORT_NETWORK_WAIT_SEC') or '5')),
                    reason=f"{type(e).__name__}: {e}",
                )
                retry_after_batch = True
            else:
                non_network_failures += 1
                if non_network_failures >= 3:
                    raise
                delay = min(15, 2 ** non_network_failures)
                tqdm_write(
                    f"⚠️ Ошибка чтения сообщений ({non_network_failures}/3): {type(e).__name__}: {str(e)[:160]}; повтор через {delay}s",
                    flush=True,
                )
                await asyncio.sleep(delay)
                retry_after_batch = True

        if batch:
            for m in batch:
                await _wait_if_manually_paused("Экспорт сообщений")
                yield m
                if getattr(m, 'id', None) and int(m.id) > last_min_id:
                    last_min_id = int(m.id)
            if retry_after_batch:
                continue
        elif retry_after_batch:
            continue
        else:
            break

def _html_escape(s: str) -> str:
    return (s or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

def _is_image(ext: str) -> bool:
    return ext.lower() in {'.jpg', '.jpeg', '.png', '.gif', '.webp'}

def _is_video(ext: str) -> bool:
    return ext.lower() in {'.mp4', '.mov', '.mkv', '.webm'}

def _is_audio(ext: str) -> bool:
    return ext.lower() in {'.mp3', '.ogg', '.oga', '.m4a', '.wav'}

# ----------------- ЗАГРУЗЧИК МЕДИА (ASYNC) -----------------
class AsyncMediaDownloader:

    def _short_file_label(self, mid, message, seq):
        """Собирает короткую подпись: '#<seq> name.ext' с обрезкой до 28 символов."""
        name = None
        try:
            if getattr(message, "document", None):
                # попробуем достать file_name из атрибутов
                for attr in getattr(message.document, "attributes", []) or []:
                    n = getattr(attr, "file_name", None)
                    if n:
                        name = n
                        break
                if not name and getattr(message.document, "mime_type", None):
                    mt = message.document.mime_type or ""
                    ext = mt.split("/")[-1].split(";")[0].strip()
                    if ext:
                        name = f"file.{ext}"
            elif getattr(message, "photo", None):
                name = "photo.jpg"
            else:
                name = "media"
        except Exception:
            name = "media"
        # обрезаем красиво
        base = (name or "media").strip()
        if len(base) > 28:
            base = base[:25] + "..."
        return f"#{seq} {base}"
    def __init__(self, client: TelegramClient, download_dir: str, max_concurrent: int = 5):
        self.client = client
        self.download_dir = Path(download_dir)
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self.max_concurrent = int(max_concurrent) if int(max_concurrent) > 0 else 1
        self.sem = asyncio.Semaphore(self.max_concurrent)
        self.inflight: set[int] = set()
        self.inflight_lock = asyncio.Lock()
        self.per_file_bars = {}
        self.bar_positions = {}
        self.pos_pool = asyncio.Queue()
        self.seq_by_mid = {}
        self.seq_counter = 0
        self.labels = {}  # mid -> '#<n> name.ext'
        self._turbo_dynamic_cap = None
        self._turbo_success_streak = 0
        # === FIXED PROGRESS BARS (disabled in GUI/EXE mode) ===
        self.fixed_bars = []
        if _TGEXPORT_NO_TQDM:
            self.pos_assign = {}
            for i in range(1, self.max_concurrent + 1):
                self.pos_pool.put_nowait(i)
            return
        from tqdm import tqdm
        for pos in range(self.max_concurrent + 1):
            if pos == 0:
                desc = "messages"
                total = 0
                unit = "msg"
            else:
                desc = f"idle-{pos}"
                total = 1
                unit = "B"
            bar = tqdm(total=total, position=pos, ncols=100, leave=True,
                       desc=desc, unit=unit, unit_scale=(pos != 0),
                       dynamic_ncols=False, mininterval=0.1, ascii=True)
            self.fixed_bars.append(bar)
        self.pos_assign = {}  # mid -> pos

        for i in range(1, self.max_concurrent + 1):
            self.pos_pool.put_nowait(i)

    def _progress_cb_factory(self, mid: int, total_hint: int = 0, position: int = 1):
        if _TGEXPORT_NO_TQDM:
            return lambda received, total: None
        holder = {"bar": None}
        def _cb(received, total):
            t = total or total_hint or None
            with _tqdm_lock:
                bar = holder["bar"]
                if bar is None:
                    bar = tqdm(total=t, unit="B", unit_scale=True, ncols=80,
                               desc=f"file {mid}", leave=True, position=position, dynamic_ncols=True, mininterval=0.1)
                    holder["bar"] = bar
                    self.per_file_bars[mid] = bar
                if received > bar.n:
                    bar.update(received - bar.n)
                if t and bar.total != t:
                    bar.total = t
        return _cb

    def _media_retry_limit(self) -> int:
        """Media-specific errors are retried three times by default."""
        try:
            return max(1, min(10, int(os.environ.get("TG_EXPORT_MEDIA_RETRY_LIMIT") or "3")))
        except Exception:
            return 3

    def _media_retry_delay(self, attempt: int) -> float:
        try:
            base = max(0.5, float(os.environ.get("TG_EXPORT_MEDIA_RETRY_BASE_SEC") or "0.75"))
        except Exception:
            base = 0.75
        try:
            max_s = max(base, float(os.environ.get("TG_EXPORT_MEDIA_RETRY_MAX_SEC") or "8"))
        except Exception:
            max_s = 8.0
        # bounded exponential backoff; attempt is 1-based.
        return min(max_s, base * (2 ** min(max(0, attempt - 1), 6)))

    def _turbo_settings(self, total_size: int) -> tuple[bool, int]:
        try:
            enabled = str(os.environ.get("TG_EXPORT_TURBO_ENABLED") or "1").strip().lower() not in {"0", "false", "no", "off"}
            threshold = max(1, int(os.environ.get("TG_EXPORT_TURBO_THRESHOLD_MB") or "8")) * 1024 * 1024
            wanted = max(1, min(8, int(os.environ.get("TG_EXPORT_TURBO_STREAMS") or "6")))
            budget = max(1, min(8, int(os.environ.get("TG_EXPORT_TURBO_BUDGET") or "8")))
            streams = max(1, min(wanted, budget))
            if self._turbo_dynamic_cap is not None:
                streams = max(1, min(streams, int(self._turbo_dynamic_cap)))
            return bool(enabled and int(total_size or 0) >= threshold and streams > 1), streams
        except Exception:
            return False, 1

    def _turbo_timeout(self, active_streams: int) -> int:
        current = max(1, int(active_streams or 1))
        reduced = max(1, current // 2)
        if self._turbo_dynamic_cap is None:
            self._turbo_dynamic_cap = reduced
        else:
            self._turbo_dynamic_cap = max(1, min(int(self._turbo_dynamic_cap), reduced))
        self._turbo_success_streak = 0
        return int(self._turbo_dynamic_cap)

    def _turbo_success(self, requested: int) -> None:
        if self._turbo_dynamic_cap is None:
            return
        self._turbo_success_streak += 1
        if self._turbo_success_streak < 4:
            return
        self._turbo_dynamic_cap = min(max(1, int(requested or 1)), int(self._turbo_dynamic_cap) + 1)
        self._turbo_success_streak = 0
        if self._turbo_dynamic_cap >= max(1, int(requested or 1)):
            self._turbo_dynamic_cap = None

    @staticmethod
    def _turbo_path(base: str, message) -> Path:
        path = Path(base)
        if path.suffix:
            return path
        ext = ""
        try:
            from telethon.utils import get_extension
            ext = str(get_extension(getattr(message, "media", None)) or "")
        except Exception:
            ext = ""
        if not ext:
            try:
                for attr in getattr(getattr(message, "document", None), "attributes", []) or []:
                    filename = str(getattr(attr, "file_name", "") or "")
                    if filename and Path(filename).suffix:
                        ext = Path(filename).suffix
                        break
            except Exception:
                pass
        return path.with_suffix(ext) if ext else path

    async def _download_turbo(self, message, base: str, total_size: int, progress_cb, streams: int) -> str:
        output = self._turbo_path(base, message)
        part = output.with_name(output.name + ".part")
        output.parent.mkdir(parents=True, exist_ok=True)
        pool = get_transfer_pool(
            self.client,
            max_connections=max(2, min(8, int(os.environ.get("TG_EXPORT_TURBO_BUDGET") or "8"))),
            log=lambda msg: tqdm_write(msg, flush=True),
        )
        try:
            await pool.download_striped(
                message, part, file_size=int(total_size), streams=max(2, min(8, int(streams or 2))),
                progress_callback=progress_cb,
            )
        except TransferPoolUnavailable as exc:
            # Do not fall back to multi-stripe on the primary sender. That old
            # mode is the source of the long GetFile timeout collapse. Let the
            # caller use a dedicated single transfer lane instead.
            raise NotImplementedError(str(exc)) from exc
        part.replace(output)
        return str(output)

    async def _download_native(self, message, base: str, progress_cb) -> str:
        output = self._turbo_path(base, message)
        part = output.with_name(output.name + ".part")
        pool = get_transfer_pool(
            self.client,
            max_connections=max(1, min(8, int(os.environ.get("TG_EXPORT_TURBO_BUDGET") or "8"))),
            log=lambda msg: tqdm_write(msg, flush=True),
        )
        errors: list[str] = []
        try:
            saved = await pool.download_native(message, part, progress_callback=progress_cb)
            candidate = Path(str(saved or part))
            if candidate.exists() and candidate != part:
                part = candidate
            if not part.exists():
                raise RuntimeError("transfer lane did not create output file")
            part.replace(output)
            return str(output)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if is_network_error(exc) and not is_telegram_file_timeout(exc):
                raise
            errors.append(f"transfer-pool:{type(exc).__name__}:{exc}")

        # Primary Telethon path handles most message-media variants itself.
        try:
            saved = await self.client.download_media(message=message, file=base, progress_callback=progress_cb)
            if saved:
                return str(saved)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if is_network_error(exc) and not is_telegram_file_timeout(exc):
                raise
            errors.append(f"message:{type(exc).__name__}:{exc}")

        # Purchased paid media may expose the concrete media only inside
        # extended_media. Locked previews were already filtered before this call.
        candidates = purchased_media_candidates(message)
        if len(candidates) == 1:
            try:
                saved = await self.client.download_media(candidates[0], file=base, progress_callback=progress_cb)
                if saved:
                    return str(saved)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_network_error(exc) and not is_telegram_file_timeout(exc):
                    raise
                errors.append(f"paid-inner:{type(exc).__name__}:{exc}")

        document = getattr(getattr(message, "media", None), "document", None) or getattr(message, "document", None)
        if document is not None and hasattr(self.client, "download_file"):
            try:
                part.unlink(missing_ok=True)
                await self.client.download_file(document, file=str(part), progress_callback=progress_cb)
                if part.exists():
                    part.replace(output)
                    return str(output)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_network_error(exc) and not is_telegram_file_timeout(exc):
                    raise
                errors.append(f"document:{type(exc).__name__}:{exc}")

        photo = getattr(getattr(message, "media", None), "photo", None) or getattr(message, "photo", None)
        if photo is not None:
            try:
                saved = await self.client.download_media(photo, file=base, progress_callback=progress_cb)
                if saved:
                    return str(saved)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_network_error(exc) and not is_telegram_file_timeout(exc):
                    raise
                errors.append(f"photo:{type(exc).__name__}:{exc}")

        raise RuntimeError("all Telegram media fallbacks failed: " + " | ".join(errors[-5:]))

    async def _ensure_media_client_connected(self) -> None:
        try:
            connected = bool(self.client.is_connected())
        except Exception:
            connected = False
        if not connected:
            await self.client.connect()

    def _finish_media_bar(self, mid: int, status: str = "done") -> None:
        """Close/reset per-file progress UI without raising from logging code."""
        with _tqdm_lock:
            bar = self.per_file_bars.pop(mid, None)
            if bar:
                try:
                    bar.close()
                except Exception:
                    pass
            try:
                pos = self.pos_assign.get(mid)
                if (not _TGEXPORT_NO_TQDM) and pos is not None and 0 <= int(pos) < len(self.fixed_bars):
                    fb = self.fixed_bars[int(pos)]
                    label = self.labels.get(mid, f"file {mid}")
                    fb.set_description(f"{label} ({status})")
                    if getattr(fb, "total", None) and fb.n < fb.total:
                        fb.update(fb.total - fb.n)
                    fb.refresh()
            except Exception:
                pass

    def _release_media_slot(self, mid: int) -> None:
        self.seq_by_mid.pop(mid, None)
        self.labels.pop(mid, None)
        self.pos_assign.pop(mid, None)
        pos = self.bar_positions.pop(mid, None)
        if pos is not None:
            try:
                self.pos_pool.put_nowait(pos)
            except Exception:
                pass

    async def _download_one(self, entity, message, skip_log: list):
        mid = int(getattr(message, 'id', 0) or 0)
        async with self.inflight_lock:
            if mid in self.inflight:
                return None
            self.inflight.add(mid)

        base = str(self.download_dir / f"{mid}")
        total_hint = 0
        try:
            if isinstance(message.media, MessageMediaDocument) and getattr(message.document, 'size', None):
                total_hint = int(message.document.size)
        except Exception:
            pass

        access = media_access(message)
        if access.locked:
            skip_log.append({
                "message_id": mid,
                "peer_id": int(getattr(getattr(message, "peer_id", None), "channel_id", 0) or
                               getattr(getattr(message, "peer_id", None), "chat_id", 0) or
                               getattr(getattr(message, "peer_id", None), "user_id", 0) or 0),
                "type": "paid_media_locked",
                "reason": f"not purchased; {access.stars_amount} Stars",
                "attempts": 0,
                "timestamp": datetime.now().isoformat(),
            })
            tqdm_write(f"💫 Медиа #{mid}: платный контент не куплен ({access.stars_amount} Stars) — пропуск без retry", flush=True)
            async with self.inflight_lock:
                self.inflight.discard(mid)
            return None

        pos = await self.pos_pool.get()
        self.pos_assign[mid] = pos
        self.bar_positions[mid] = pos
        media_attempts = 0
        retry_limit = self._media_retry_limit()
        last_error = ""
        getfile_timeout_streak = 0

        try:
            while media_attempts < retry_limit:
                await _wait_if_manually_paused(f"Медиа #{mid}")
                progress_cb = self._progress_cb_factory(mid, total_hint, position=pos)
                try:
                    await self._ensure_media_client_connected()
                    use_turbo, turbo_streams = self._turbo_settings(total_hint)
                    if use_turbo:
                        try:
                            tqdm_write(f"⚡ TURBO медиа #{mid}: {turbo_streams} потоков, {total_hint / (1024 * 1024):.1f} MiB", flush=True)
                            path = await self._download_turbo(message, base, total_hint, progress_cb, turbo_streams)
                        except (AttributeError, TypeError, ValueError, NotImplementedError) as turbo_exc:
                            tqdm_write(f"↪ TURBO fallback #{mid}: {type(turbo_exc).__name__}: {turbo_exc}", flush=True)
                            path = await self._download_native(message, base, progress_cb)
                    else:
                        path = await self._download_native(message, base, progress_cb)
                    if not path:
                        raise RuntimeError("Telethon did not return a downloaded media path")
                    self._turbo_success(turbo_streams if use_turbo else 1)
                    getfile_timeout_streak = 0
                    self._finish_media_bar(mid, "done")
                    return path

                except FloodWaitError as e:
                    wait_s = max(1, int(getattr(e, 'seconds', 5) or 5) + 1)
                    last_error = f"FloodWait {wait_s}s"
                    self._finish_media_bar(mid, "wait")
                    tqdm_write(f"⏳ Медиа #{mid}: FloodWait {wait_s}s; счётчик попыток не расходуется", flush=True)
                    await asyncio.sleep(min(wait_s, 24 * 60 * 60))
                    continue

                except asyncio.CancelledError:
                    self._finish_media_bar(mid, "cancel")
                    raise

                except Exception as e:
                    if is_telegram_file_timeout(e):
                        probe_ok = False
                        try:
                            probe_ok = bool(await asyncio.wait_for(telegram_connection_ready(self.client), timeout=10.0))
                        except Exception:
                            probe_ok = False
                        if probe_ok:
                            getfile_timeout_streak += 1
                            old_cap = turbo_streams if use_turbo else 1
                            new_cap = self._turbo_timeout(old_cap) if old_cap > 1 else 1
                            self._finish_media_bar(mid, "getfile-wait")
                            if getfile_timeout_streak <= 4:
                                delay = min(3.0, 0.4 * (2 ** min(getfile_timeout_streak - 1, 3)))
                                tqdm_write(
                                    f"⚠️ Медиа #{mid}: GetFile timeout при живой сессии; "
                                    f"transfer lanes {old_cap}->{new_cap}, cooldown {delay:.1f}s; "
                                    "попытка файла не расходуется", flush=True,
                                )
                                await asyncio.sleep(delay)
                                continue
                            # Persistent timeout on an otherwise healthy account is
                            # allowed to enter the finite media retry policy.
                            getfile_timeout_streak = 0
                    if is_network_error(e):
                        last_error = f"{type(e).__name__}: {str(e)[:180]}"
                        self._finish_media_bar(mid, "network-wait")
                        tqdm_write(f"🌐 Медиа #{mid}: сеть потеряна; жду восстановления без расхода попытки", flush=True)
                        await wait_for_telegram_network(
                            self.client,
                            log=lambda msg: tqdm_write(msg, flush=True),
                            poll_seconds=max(1, int(os.environ.get('TG_EXPORT_NETWORK_WAIT_SEC') or '5')),
                            reason=last_error,
                        )
                        continue

                    media_attempts += 1
                    last_error = f"{type(e).__name__}: {str(e)[:180]}"
                    self._finish_media_bar(mid, "retry")
                    if isinstance(e, FileReferenceExpiredError):
                        try:
                            fresh = await self.client.get_messages(entity=entity, ids=mid)
                            if fresh is not None:
                                message = fresh
                        except Exception as refresh_exc:
                            if is_network_error(refresh_exc):
                                await wait_for_telegram_network(
                                    self.client,
                                    log=lambda msg: tqdm_write(msg, flush=True),
                                    poll_seconds=max(1, int(os.environ.get('TG_EXPORT_NETWORK_WAIT_SEC') or '5')),
                                    reason=f"refresh: {type(refresh_exc).__name__}: {refresh_exc}",
                                )
                            else:
                                last_error += f"; refresh: {type(refresh_exc).__name__}: {str(refresh_exc)[:120]}"

                    if media_attempts >= retry_limit:
                        break
                    delay = self._media_retry_delay(media_attempts)
                    tqdm_write(
                        f"⚠️ Медиа #{mid}: ошибка файла ({media_attempts}/{retry_limit}); повтор через {delay:.1f}s: {last_error}",
                        flush=True,
                    )
                    await asyncio.sleep(delay)

            skip_log.append({
                "message_id": mid,
                "peer_id": int(getattr(getattr(message, "peer_id", None), "channel_id", 0) or
                               getattr(getattr(message, "peer_id", None), "chat_id", 0) or
                               getattr(getattr(message, "peer_id", None), "user_id", 0) or 0),
                "type": "media_download",
                "reason": last_error or "media_unavailable",
                "attempts": media_attempts,
                "timestamp": datetime.now().isoformat()
            })
            tqdm_write(
                f"⚠️ Медиа #{mid}: после {media_attempts} попыток недоступно, пропускаю и продолжаю экспорт: {last_error}",
                flush=True,
            )
            self._finish_media_bar(mid, "skip")
            return None
        finally:
            self._release_media_slot(mid)
            async with self.inflight_lock:
                self.inflight.discard(mid)

    async def ensure_download_task(self, entity, message, skip_log: list, tasks_by_id: dict[int, asyncio.Task]):
        if message.media:
            mid = int(getattr(message, 'id', 0) or 0)
            if mid not in tasks_by_id:
                async def runner(msg=message):
                    async with self.sem:
                        return await self._download_one(entity, msg, skip_log)
                tasks_by_id[mid] = asyncio.create_task(runner())

# ----------------- ЭКСПОРТЫ -----------------
async def export_text_messages_resilient(
    client: TelegramClient,
    entity,
    out_path: str,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    total_override: int | None = None,
) -> int:
    total = total_override if isinstance(total_override, int) and total_override >= 0 else await _count_total_messages(client, entity)
    bar = _bar(total, desc="messages", position=0)
    written = 0
    with open(out_path, 'w', encoding='utf-8') as f:
        it = _iter_messages_filtered(client, entity, since, until) if (since or until) else iter_messages_resumable(client, entity)
        async for msg in it:
            try:
                txt = msg.text or ''
                if txt:
                    try:
                        s = msg.sender
                        sender_tag = (getattr(s, 'username', None) or
                                      f"{(getattr(s, 'first_name', '') or '').strip()} {(getattr(s, 'last_name', '') or '').strip()}".strip() or
                                      (f"id{getattr(s, 'id', '')}" if s else 'unknown'))
                    except Exception:
                        sender_tag = 'unknown'
                    dt = msg.date
                    if dt and dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    ts = (dt.astimezone().strftime('%Y-%m-%d %H:%M:%S')) if dt else ''
                    f.write(f"{ts} | {sender_tag} | {txt}\n")
                    written += 1
                _record_export_state_message(
                    entity, msg, out_path,
                    media_status=('not_requested' if getattr(msg, 'media', None) else ''),
                    saved=bool(txt),
                )
            except Exception:
                pass
            finally:
                with _tqdm_lock:
                    bar.update(1)
    return written

async def export_html_with_media_resilient(
    client: TelegramClient,
    entity,
    base_dir: str,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    total_override: int | None = None,
) -> int:
    os.makedirs(base_dir, exist_ok=True)
    media_dir = os.path.join(base_dir, "media")
    os.makedirs(media_dir, exist_ok=True)
    html_path = os.path.join(base_dir, "index.html")
    skipped_json = os.path.join(base_dir, "skipped.json")
    skip_log = []

    total = total_override if isinstance(total_override, int) and total_override >= 0 else await _count_total_messages(client, entity)
    bar = _bar(total, desc="messages", position=0)
    count = 0

    downloader = AsyncMediaDownloader(client, media_dir, max_concurrent=CONC)

    buffer: deque = deque()
    WINDOW = max(1, int(CONC))
    async def _seed_until_full(gen):
        try:
            while len(buffer) < WINDOW:
                m = await gen.__anext__()
                buffer.append(m)
        except StopAsyncIteration:
            return

    async def _gen_messages():
        src = _iter_messages_filtered(client, entity, since, until) if (since or until) else iter_messages_resumable(client, entity)
        async for m in src:
            yield m

    gen = _gen_messages()
    await _seed_until_full(gen)

    tasks_by_id: dict[int, asyncio.Task] = {}

    with open(html_path, 'w', encoding='utf-8') as out:
        out.write("<!doctype html><html><head><meta charset='utf-8'>\n")
        out.write("<title>Telegram Export</title>\n")
        out.write("<style>body{font-family:system-ui,Arial,sans-serif;background:#0b0e12;color:#e2e8f0;margin:24px}"
                  ".msg{border:1px solid #1f2937;background:#111827;border-radius:12px;padding:12px;margin:10px 0}"
                  ".ts{font-size:12px;color:#94a3b8}.sender{font-weight:600}.text{white-space:pre-wrap;margin-top:6px}"
                  "img,video,audio{max-width:100%;display:block;margin-top:8px;border-radius:10px}"
                  "a.file{display:inline-block;margin-top:8px;color:#60a5fa;text-decoration:none}"
                  "a.file:hover{text-decoration:underline}"
                  "</style></head><body>\n")
        out.write(f"<h1>Экспорт чата — с медиа</h1>\n")
        out.write(f"<div class='meta'>Сгенерировано: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>\n")

        while buffer:
            # стартуем скачивания для видимых сообщений
            for m in list(buffer):
                await downloader.ensure_download_task(entity, m, skip_log, tasks_by_id)

            msg = buffer.popleft()
            rel_path = None
            try:
                try:
                    s = msg.sender
                    sender_tag = (getattr(s, 'username', None) or
                                  f"{(getattr(s, 'first_name', '') or '').strip()} {(getattr(s, 'last_name', '') or '').strip()}".strip() or
                                  (f"id{getattr(s, 'id', '')}" if s else 'unknown'))
                except Exception:
                    sender_tag = 'unknown'
                dt = msg.date
                if dt and dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                ts = (dt.astimezone().strftime('%Y-%m-%d %H:%M:%S')) if dt else ''
                text = (msg.message or '').strip()

                if msg.media:
                    mid = int(getattr(msg, 'id', 0) or 0)
                    t = tasks_by_id.get(mid)
                    if t:
                        try:
                            path = await t
                        finally:
                            tasks_by_id.pop(mid, None)
                        if path:
                            rel_path = os.path.relpath(path, start=os.path.dirname(media_dir))

                if text or rel_path:
                    out.write("<div class='msg'>")
                    out.write(f"<div class='ts'>{_html_escape(ts)}</div>")
                    out.write(f"<div class='sender'>{_html_escape(sender_tag)}</div>")
                    if text:
                        out.write(f"<div class='text'>{_html_escape(text)}</div>")
                    if rel_path:
                        _, ext = os.path.splitext(rel_path);  ext = ext.lower()
                        if _is_image(ext):
                            out.write(f"<img src='{rel_path}' alt='image'>")
                        elif _is_video(ext):
                            out.write(f"<video src='{rel_path}' controls></video>")
                        elif _is_audio(ext):
                            out.write(f"<audio src='{rel_path}' controls></audio>")
                        else:
                            filename = os.path.basename(rel_path)
                            out.write(f"<a class='file' href='{rel_path}' download>{_html_escape(filename)}</a>")
                    out.write("</div>\n");  count += 1

                media_error = ''
                if getattr(msg, 'media', None) and not rel_path:
                    for item in reversed(skip_log):
                        if int(item.get('message_id') or 0) == int(getattr(msg, 'id', 0) or 0):
                            media_error = str(item.get('reason') or '')
                            break
                media_abs = os.path.join(base_dir, rel_path) if rel_path else ''
                _record_export_state_message(
                    entity, msg, base_dir,
                    media_path=media_abs,
                    media_status=('downloaded' if rel_path else ('skipped' if getattr(msg, 'media', None) else '')),
                    error=media_error,
                    saved=bool(text or rel_path),
                )

            finally:
                with _tqdm_lock:
                    bar.update(1)
                await _seed_until_full(gen)

        out.write("</body></html>\n")

    # дождаться хвостов задач
    if tasks_by_id:
        await asyncio.gather(*tasks_by_id.values(), return_exceptions=True)

    if skip_log:
        try:
            with open(skipped_json, "w", encoding="utf-8") as jf:
                json.dump({"skipped": skip_log}, jf, ensure_ascii=False, indent=2)
            tqdm_write(f"{Fore.YELLOW}Сохранён лог пропусков: {skipped_json}{Style.RESET_ALL}")
        except Exception as e:
            tqdm_write(f"{Fore.YELLOW}Не удалось записать skipped.json: {str(e)[:180]}{Style.RESET_ALL}")

    return count

# ----------------- ПАМЯТЬ ТЕЛЕФОНА -----------------
def _ensure_phone_export_root() -> bool:
    try:
        os.makedirs(PHONE_EXPORT_ROOT, exist_ok=True)
        test_path = os.path.join(PHONE_EXPORT_ROOT, '.write_test')
        with open(test_path, 'w') as f:
            f.write('ok')
        os.remove(test_path)
        return True
    except Exception:
        tqdm_write(f"{Fore.YELLOW}⚠️ Нет доступа к {PHONE_EXPORT_ROOT}. Запусти: termux-setup-storage{Style.RESET_ALL}", flush=True)
        return False

def _unique_dest_path(dest_dir: str, name: str) -> str:
    """Вернуть путь назначения без перезаписи: name, name (2), name (3)..."""
    base = os.path.join(dest_dir, name)
    if not os.path.exists(base):
        return base
    i = 2
    while True:
        cand = os.path.join(dest_dir, f"{name} ({i})")
        if not os.path.exists(cand):
            return cand
        i += 1


def _move_export_to_phone_storage(path: str) -> str | None:
    """Move/copy export to PHONE_EXPORT_ROOT without overwriting (защитная схема)."""
    if not _ensure_phone_export_root():
        return None
    import shutil

    name = os.path.basename(path.rstrip(os.sep))
    dest = _unique_dest_path(PHONE_EXPORT_ROOT, name)
    try:
        shutil.move(path, dest)
        return dest
    except Exception:
        # cross-device / permissions – try copy then remove
        try:
            if os.path.isdir(path):
                shutil.copytree(path, dest, dirs_exist_ok=False)
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copy2(path, dest)
                os.remove(path)
            return dest
        except Exception as e2:
            tqdm_write(f"{Fore.YELLOW}Ошибка переноса в память телефона: {e2}{Style.RESET_ALL}", flush=True)
            return None


# ----------------- TG UPLOAD UPLOAD (ZIP parts) -----------------
def _export_key_for_entity(ent, owner_label: str, range_slug: str = "all") -> str:
    """Stable TG key, but protected by 'кто копирует' (owner)."""
    eid = getattr(ent, "id", "unknown")
    owner = _sanitize_name(owner_label or "owner")
    return f"{owner}__chat_{eid}__{range_slug}"


def _collect_files_for_zip(artifact_path: str, upload_dir: str) -> list[tuple[str, str]]:
    """Return list of (abs_path, arcname). Excludes upload_dir itself."""
    ap = Path(artifact_path)
    files: list[tuple[str, str]] = []
    if ap.is_file():
        files.append((str(ap), ap.name))
        return files

    up = Path(upload_dir).resolve()
    root = ap.resolve()
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        try:
            # exclude upload folder + tg state
            if up in p.resolve().parents or p.resolve() == up:
                continue
        except Exception:
            pass
        if p.name in (".tg_state.json",):
            continue
        rel = str(p.relative_to(root)).replace("\\", "/")
        files.append((str(p), rel))
    files.sort(key=lambda t: t[1])
    return files


def _sha256_file(path: str, chunk: int = 1024 * 1024) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _safe_filename(name: str) -> str:
    name = (name or "").strip()
    if not name:
        return "export"
    name = re.sub(r'[<>:"/\\|?*]', "_", name)
    name = name.replace("..", ".")
    name = name.strip(" .")
    return name[:180] or "export"


def _prepare_zip_parts(artifact_path: str, base_name: str) -> tuple[str, list[str], int]:
    """Create multipart zips in <artifact>/_upload (or sibling for files).

    Uploads ONLY the archives (no manifests / no pins / no captions).
    Returns (upload_dir, part_filenames, total_bytes).
    """
    bot = get_bot_cfg()
    part_limit = int(bot.part_size_mb) * 1024 * 1024
    part_limit = max(50 * 1024 * 1024, part_limit - (25 * 1024 * 1024))

    ap = Path(artifact_path)
    if ap.is_dir():
        upload_dir = ap / "_upload"
    else:
        upload_dir = ap.parent / f"{ap.stem}__upload"

    try:
        import shutil
        if upload_dir.exists():
            shutil.rmtree(upload_dir, ignore_errors=True)
    except Exception:
        pass
    upload_dir.mkdir(parents=True, exist_ok=True)

    files = _collect_files_for_zip(artifact_path, str(upload_dir))
    if not files:
        raise RuntimeError("Нет файлов для упаковки")

    import zipfile

    base = _safe_filename(base_name)
    parts: list[str] = []
    skipped: list[dict] = []

    part_no = 1
    cur_size = 0
    zf = None

    def _part_name(n: int) -> str:
        return f"{base}.part_{n:04d}.zip"

    def _open_new_part() -> zipfile.ZipFile:
        nonlocal cur_size
        cur_size = 0
        name = _part_name(part_no)
        parts.append(name)
        return zipfile.ZipFile(upload_dir / name, "w", compression=zipfile.ZIP_STORED, allowZip64=True)

    zf = _open_new_part()

    for abs_path, arc in files:
        try:
            sz = os.path.getsize(abs_path)
        except Exception:
            sz = 0

        if sz > part_limit:
            skipped.append({"path": arc, "reason": f"file too large ({sz} bytes)"})
            continue

        if cur_size > 0 and (cur_size + sz) > part_limit:
            zf.close()
            part_no += 1
            zf = _open_new_part()

        zf.write(abs_path, arcname=arc)
        cur_size += sz

    if zf:
        zf.close()

    if len(parts) == 1:
        src = upload_dir / parts[0]
        dst_name = f"{base}.zip"
        dst = upload_dir / dst_name
        try:
            if src.exists():
                src.rename(dst)
                parts[0] = dst_name
        except Exception:
            pass

    total_bytes = 0
    for name in parts:
        p = upload_dir / name
        if p.exists():
            total_bytes += int(p.stat().st_size)

    return str(upload_dir), parts, total_bytes


def _spawn_uploader_detached(job_path: str, log_path: str) -> None:
    """Start uploader process without window and return immediately.

    На Windows частая проблема: процесс запускается "в фоне", но stdout/stderr не попадает в лог,
    из‑за чего кажется, что отправка не идёт. Здесь мы:
      - гарантируем создание лога и пишем туда строку запуска,
      - запускаем процесс в detached/no-window режиме,
      - передаём stdout/stderr в лог,
      - НЕ используем close_fds=True на Windows (иначе можно потерять наследование хэндлов).
    """
    import subprocess
    from datetime import datetime

    tool_dir = os.path.dirname(__file__)
    tool_path = os.path.join(tool_dir, "tool_uploader.py")

    if getattr(sys, "frozen", False):
        # In a PyInstaller build sys.executable is TgExportGUI.exe, not python.exe.
        # Starting it with --uploader lets start.py dispatch into tool_uploader.main().
        cmd = [sys.executable, "--uploader", "--job", job_path]
    else:
        cmd = [sys.executable, tool_path, "--job", job_path]

    # Ensure log exists and record spawn info
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(log_path, "a", encoding="utf-8", buffering=1) as lf:
            lf.write(f"[{datetime.now().isoformat(timespec='seconds')}] spawn: {' '.join(cmd)}\n")
    except Exception:
        pass

    # Open again for child redirection (line-buffered)
    log_f = open(log_path, "a", encoding="utf-8", buffering=1)

    kwargs = {
        "stdout": log_f,
        "stderr": log_f,
        "stdin": subprocess.DEVNULL,
        "cwd": tool_dir,
        "env": {**os.environ, "PYTHONIOENCODING": "utf-8"},
    }

    try:
        if os.name == "nt":
            CREATE_NO_WINDOW = 0x08000000
            DETACHED_PROCESS = 0x00000008
            kwargs["creationflags"] = CREATE_NO_WINDOW | DETACHED_PROCESS
            # IMPORTANT: keep close_fds=False so file handles are inherited correctly.
            kwargs["close_fds"] = False
        else:
            kwargs["start_new_session"] = True

        subprocess.Popen(cmd, **kwargs)
    except Exception as e:
        try:
            log_f.write(f"[{datetime.now().isoformat(timespec='seconds')}] ERROR: failed to start uploader: {e}\n")
            log_f.flush()
        except Exception:
            pass
        raise
    finally:
        # Parent can close its handle; child keeps its own duplicate.
        try:
            log_f.close()
        except Exception:
            pass


def _create_upload_job(artifact_path: str, export_key: str, title: str, gdrive: bool, cleanup: str):
    bot = get_bot_cfg()

    base_name = Path(artifact_path).name if Path(artifact_path).is_dir() else Path(artifact_path).stem
    upload_dir, parts, total_bytes = _prepare_zip_parts(artifact_path, base_name)

    log_path = str(Path(upload_dir) / "uploader.log")

    ap = Path(artifact_path)
    if ap.is_dir():
        state_path = str(ap / ".tg_state.json")
    else:
        state_path = str(ap.parent / f"{ap.stem}.tg_state.json")

    version_id = datetime.now().strftime("%Y%m%d%H%M%S")

    job = {
        "version_id": version_id,
        "export_key": export_key,
        "title": title,
        "base_name": base_name,
        "artifact_path": artifact_path,
        "upload_dir": upload_dir,
        "parts": parts,
        "parts_total_bytes": int(total_bytes),
        "state_path": state_path,
        "bot_token": bot.token,
        "channel": bot.channel,
        "bot_api_base_url": bot.api_base_url,
        "state_db_path": STATE_DB_PATH,
        "log_path": log_path,
        "gdrive_upload": bool(gdrive),
        "gdrive_folder": "TELEGRAM",
        "cleanup": cleanup,
    }

    job_path = Path(upload_dir) / "job.json"
    with open(job_path, "w", encoding="utf-8") as f:
        json.dump(job, f, ensure_ascii=False, indent=2)
    return str(job_path), log_path


def _choose_destination_mode() -> str:
    """Ask once where to store results. Returns '1'/'2'/'3'."""
    tqdm_write("\nДействие с результатом экспорта:", flush=True)
    tqdm_write("[1] Оставить локально (папка exports)", flush=True)
    tqdm_write(f"[2] Копировать на диск ({PHONE_EXPORT_ROOT})", flush=True)
    tqdm_write("[3] Google Drive (после выгрузки в TG и Drive удалить локально)", flush=True)
    while True:
        choice = input("Ваш выбор [1/2/3]: ").strip()
        if choice in ("1", "2", "3"):
            return choice


def _post_export_action_and_upload(
    artifact_path: str,
    export_key: str,
    title: str,
    preselected_choice: str | None = None,
):
    """Perform destination action and ALWAYS enqueue upload in background.

    Если preselected_choice задан, меню НЕ показывается (удобно при пакетном копировании нескольких чатов).
    """
    # Режим упрощён: всегда оставляем локально (exports), без копирования на диск/Drive.
    final_path = artifact_path
    gdrive = False
    cleanup = "keep_export"

    # Always create job + upload in background
    try:
        job_path, log_path = _create_upload_job(final_path, export_key, title, gdrive=gdrive, cleanup=cleanup)
        _spawn_uploader_detached(job_path, log_path)
        tqdm_write(
            f"{Fore.LIGHTGREEN_EX}✅ Архив(ы) созданы и поставлены на отправку (Uploader в фоне).{Style.RESET_ALL}\n"
            f"Лог отправки: {log_path}",
            flush=True,
        )
    except Exception as e:
        tqdm_write(f"{Fore.RED}❌ Не удалось подготовить отправку: {e}{Style.RESET_ALL}", flush=True)


def _state_path_for_artifact(artifact_path: str, is_dir: bool) -> str:
    ap = Path(artifact_path)
    if is_dir:
        return str(ap / ".tg_state.json")
    return str(ap.parent / f"{ap.stem}.tg_state.json")


def _read_state_for_artifact(artifact_path: str, is_dir: bool) -> dict | None:
    sp = Path(_state_path_for_artifact(artifact_path, is_dir=is_dir))
    if not sp.exists():
        return None
    try:
        with sp.open("r", encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _write_state_for_artifact(artifact_path: str, is_dir: bool, state: dict) -> None:
    if not state or not isinstance(state, dict):
        return
    sp = Path(_state_path_for_artifact(artifact_path, is_dir=is_dir))
    try:
        sp.parent.mkdir(parents=True, exist_ok=True)
        with sp.open("w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

# ----------------- ЛОГИН / МЕНЮ (ASYNC) -----------------
# ----------------- ЛОГИН / МЕНЮ (ASYNC) -----------------
async def _login_new_account() -> str:
    while True:
        phone = input("Введите номер телефона в формате +7XXXXXXXXXX: ").strip()
        if not phone:
            continue
        if not phone.startswith('+'):
            phone = '+' + phone
        if phone[1:].isdigit():
            break
        tqdm_write("Номер должен содержать только цифры после '+'.", flush=True)

    temp_base = '_temp_login'
    for suf in ('', '-journal'):
        p = _session_path(temp_base) + suf
        if os.path.exists(p):
            try: os.remove(p)
            except Exception: pass

    client = TelegramClient(_session_path(temp_base), API_ID, API_HASH, **build_telethon_client_kwargs())
    await client.connect()

    try:
        if not await client.is_user_authorized():
            await client.send_code_request(phone)
            code = input("Введите код из Telegram: ").strip()
            try:
                await client.sign_in(phone=phone, code=code)
            except SessionPasswordNeededError:
                pwd = input("2FA включена. Введите пароль: ").strip()
                await client.sign_in(password=pwd)
        me = await client.get_me()
        acct = _sanitize_name(me.username or (me.first_name or '') or f'id{me.id}')
    except PhoneNumberInvalidError:
        tqdm_write("Неверный номер телефона.", flush=True);  await client.disconnect(); _cleanup_temp(temp_base);  return ''
    except PhoneNumberUnoccupiedError:
        tqdm_write("Номер не зарегистрирован в Telegram.", flush=True);  await client.disconnect(); _cleanup_temp(temp_base);  return ''
    except PhoneNumberFloodError:
        tqdm_write("Слишком много попыток входа. Попробуйте позже.", flush=True);  await client.disconnect();  return ''
    except PhoneCodeInvalidError:
        tqdm_write("Неверный код. Запустите снова.", flush=True);  await client.disconnect(); _cleanup_temp(temp_base);  return ''
    except PhoneCodeExpiredError:
        tqdm_write("Код устарел. Запустите снова.", flush=True);  await client.disconnect(); _cleanup_temp(temp_base);  return ''
    except sqlite3.OperationalError as e:
        tqdm_write(f"SQLite ошибка при логине: {e}", flush=True);  await client.disconnect();  return ''
    except Exception as e:
        tqdm_write(f"Ошибка логина: {e}", flush=True);  await client.disconnect();  return ''

    await client.disconnect()
    final = _rename_session_file(temp_base, acct or phone.lstrip('+'))
    tqdm_write(f"{Fore.LIGHTGREEN_EX}Сессия сохранена как: {final}{Style.RESET_ALL}", flush=True)
    return final

def _cleanup_temp(temp_base):
    for suf in ('', '-journal'):
        p = _session_path(temp_base) + suf
        if os.path.exists(p):
            try: os.remove(p)
            except Exception: pass

def _pick_mode_interactive() -> str:
    tqdm_write("\n=== Что экспортируем? ===", flush=True)
    tqdm_write("[1] Личные чаты", flush=True)
    tqdm_write("[2] Каналы / группы", flush=True)
    tqdm_write("[3] Ввести @username / t.me / ID вручную", flush=True)
    tqdm_write("[4] Использовать БД (scanner/ручные цели)", flush=True)
    while True:
        m = input("Ваш выбор [1/2/3]: ").strip()
        if m in ('1', '2', '3'):
            return m

def _parse_csv_indices(s: str, max_n: int) -> list[int]:
    out = []
    for part in s.split(','):
        part = part.strip()
        if not part:
            continue
        if part.isdigit():
            i = int(part)
            if 1 <= i <= max_n:
                out.append(i)
    # уникальные, в порядке ввода
    seen = set(); uniq = []
    for i in out:
        if i not in seen:
            uniq.append(i); seen.add(i)
    return uniq

async def _choose_format() -> str:
    tqdm_write("\nРежим экспорта:", flush=True)
    tqdm_write("[1] Только текст (TXT)", flush=True)
    tqdm_write("[2] Текст + медиа (HTML + файлы)", flush=True)
    tqdm_write("[3] Красивый HTML только текст", flush=True)
    while True:
        mode = input("Ваш выбор [1/2/3]: ").strip()
        if mode in ('1', '2', '3'):
            return mode

# ----------------- ОСНОВНОЙ ПОТОК -----------------
# ----------------- GOOGLE DRIVE UPLOAD -----------------
def _try_upload_to_gdrive(local_path: str, folder_name: str = "TELEGRAM") -> bool:
    """Отправляем файл/каталог на Google Drive в папку folder_name. Без ZIP. Сохраняем структуру подпапок."""
    try:
        from googleapiclient.discovery import build
        from googleapiclient.http import MediaFileUpload
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
        from google.auth.transport.requests import Request
    except Exception:
        tqdm_write(f"{Fore.YELLOW}❗ Не установлены Google-библиотеки.{Style.RESET_ALL}", flush=True)
        tqdm_write("Установи зависимости:", flush=True)
        tqdm_write("  pip install --upgrade google-api-python-client google-auth-httplib2 google-auth-oauthlib", flush=True)
        return False

    import os

    SCOPES = ['https://www.googleapis.com/auth/drive.file']
    creds = None
    token_file = 'token.json'
    cred_file = 'credentials.json'  # OAuth client ID JSON из Google Cloud Console

    try:
        if os.path.exists(token_file):
            creds = Credentials.from_authorized_user_file(token_file, SCOPES)
        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
            else:
                if not os.path.exists(cred_file):
                    tqdm_write(f"{Fore.YELLOW}❗ Не найден {cred_file}.{Style.RESET_ALL}", flush=True)
                    tqdm_write("Как подготовить авторизацию:", flush=True)
                    tqdm_write("  1) https://console.cloud.google.com/apis/credentials", flush=True)
                    tqdm_write("  2) Создай OAuth Client ID (Desktop app) и сохрани JSON рядом как credentials.json", flush=True)
                    tqdm_write("  3) Перезапусти скрипт — откроется браузер для выдачи доступа", flush=True)
                    return False
                flow = InstalledAppFlow.from_client_secrets_file(cred_file, SCOPES)
                creds = flow.run_local_server(port=0)
            with open(token_file, 'w', encoding='utf-8') as tf:
                tf.write(creds.to_json())

        service = build('drive', 'v3', credentials=creds)

        # Найти/создать корневую папку на диске
        q = f"name = '{folder_name}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        resp = service.files().list(q=q, spaces='drive', fields="files(id, name)", pageSize=10).execute()
        files = resp.get('files', [])
        if files:
            folder_id = files[0]['id']
        else:
            meta = {'name': folder_name, 'mimeType': 'application/vnd.google-apps.folder'}
            folder = service.files().create(body=meta, fields='id').execute()
            folder_id = folder['id']

        def _ensure_child_folder(service, parent_id: str, name: str) -> str:
            q = f"name = '{name}' and mimeType = 'application/vnd.google-apps.folder' and '{parent_id}' in parents and trashed = false"
            resp = service.files().list(q=q, spaces='drive', fields="files(id, name)", pageSize=10).execute()
            items = resp.get('files', [])
            if items:
                return items[0]['id']
            meta = {'name': name, 'mimeType': 'application/vnd.google-apps.folder', 'parents': [parent_id]}
            created = service.files().create(body=meta, fields='id').execute()
            return created['id']

        def _ensure_chain(service, root_parent: str, rel_dir: str) -> str:
            # rel_dir: ".", "sub", "sub/dir"
            if not rel_dir or rel_dir == '.' or rel_dir.strip() == '':
                return root_parent
            cur = root_parent
            parts = [p for p in rel_dir.replace('\\', '/').split('/') if p]
            for name in parts:
                cur = _ensure_child_folder(service, cur, name)
            return cur

        # Загрузка: файл или рекурсивно все файлы каталога
        

        # === Upload into TELEGRAM/<base_name>/..., preserve folder structure ===
        base_name = os.path.basename(local_path.rstrip(os.sep))
        target_root = _ensure_child_folder(service, folder_id, base_name)
        
        def _ensure_chain(service, root_parent: str, rel_dir: str) -> str:
            # rel_dir like ".", "sub", "sub/dir"
            if not rel_dir or rel_dir == '.' or rel_dir.strip() == '':
                return root_parent
            cur = root_parent
            parts = [p for p in rel_dir.replace('\\', '/').split('/') if p]
            for name in parts:
                cur = _ensure_child_folder(service, cur, name)
            return cur
        
        if os.path.isdir(local_path):
            for root, _, files in os.walk(local_path):
                rel_dir = os.path.relpath(root, start=local_path)
                parent_for_files = _ensure_chain(service, target_root, rel_dir)
                for fn in files:
                    full = os.path.join(root, fn)
                    file_meta = {'name': fn, 'parents': [parent_for_files]}
                    media = MediaFileUpload(full, resumable=True)
                    service.files().create(body=file_meta, media_body=media, fields='id').execute()
        else:
            file_meta = {'name': os.path.basename(local_path), 'parents': [target_root]}
            media = MediaFileUpload(local_path, resumable=True)
            service.files().create(body=file_meta, media_body=media, fields='id').execute()
        tqdm_write(f"{Fore.LIGHTGREEN_EX}Отправлено на Google Drive → папка {folder_name}.{Style.RESET_ALL}", flush=True)
        return True
    except Exception as e:
        tqdm_write(f"{Fore.YELLOW}Не удалось отправить на Google Drive: {str(e)[:180]}{Style.RESET_ALL}", flush=True)
        return False


def _post_export_action(artifact_path: str):
    """После экспорта спрашиваем: оставить локально или отправить на Google Drive."""
    tqdm_write("\nДействие с результатом экспорта:", flush=True)
    tqdm_write("[1] Оставить локально", flush=True)
    tqdm_write("[2] Отправить на Google Диск (папка TELEGRAM)", flush=True)
    choice = input("Ваш выбор [1/2]: ").strip()
    if choice == '2':
        ok = _try_upload_to_gdrive(artifact_path, folder_name="TELEGRAM")
        if ok:
            import os, shutil
            try:
                if os.path.isdir(artifact_path):
                    shutil.rmtree(artifact_path, ignore_errors=True)
                else:
                    os.remove(artifact_path)
                tqdm_write(f"{Fore.CYAN}Локальная копия удалена после загрузки на Google Диск.{Style.RESET_ALL}", flush=True)
            except Exception as e:
                tqdm_write(f"{Fore.YELLOW}Не удалось удалить локальную копию: {e}{Style.RESET_ALL}", flush=True)
        else:
            tqdm_write(f"{Fore.YELLOW}Экспорт оставлен локально. Инструкции по настройке выше.{Style.RESET_ALL}", flush=True)
    else:
        tqdm_write("Оставляем результат локально.", flush=True)

def _strict_export_errors() -> bool:
    return (os.environ.get('TGEXPORT_STRICT_ERRORS') or '').strip().lower() in ('1', 'true', 'yes', 'y')


_EXPORT_STATE_REPO = None


def _export_state_repo():
    """Return the shared SQLite export-state repository, or None on old bundles.

    Full export must never fail merely because the auxiliary history database is
    unavailable, so all callers treat this repository as best-effort metadata.
    """
    global _EXPORT_STATE_REPO
    if _EXPORT_STATE_REPO is not None:
        return _EXPORT_STATE_REPO
    try:
        from tgexport_core.db_repository import repository
        _EXPORT_STATE_REPO = repository()
    except Exception:
        _EXPORT_STATE_REPO = False
    return _EXPORT_STATE_REPO if _EXPORT_STATE_REPO is not False else None


def _entity_export_state(entity) -> tuple[str, int, str, str, str]:
    """Return target_ref, raw chat id, title, username and normalized kind."""
    try:
        from tgexport_core.entity_resolver import marked_peer_id
        target_ref = str(marked_peer_id(entity) or getattr(entity, 'id', '') or '')
    except Exception:
        target_ref = str(getattr(entity, 'id', '') or '')
    try:
        chat_id = int(getattr(entity, 'id', 0) or 0)
    except Exception:
        chat_id = 0
    cls = type(entity).__name__
    if cls == 'User':
        kind = 'user'
        title = (f"{getattr(entity, 'first_name', '') or ''} {getattr(entity, 'last_name', '') or ''}").strip()
    elif cls == 'Chat':
        kind = 'group'
        title = str(getattr(entity, 'title', '') or '')
    elif cls == 'Channel':
        kind = 'group' if bool(getattr(entity, 'megagroup', False)) else 'channel'
        title = str(getattr(entity, 'title', '') or '')
    else:
        kind = 'unknown'
        title = str(getattr(entity, 'title', '') or '')
    username = str(getattr(entity, 'username', '') or '')
    if not title:
        title = ('@' + username) if username else (target_ref or f'id{chat_id}')
    return target_ref, chat_id, title, username, kind


def _remember_export_state_target(entity, export_path: str = '') -> str:
    repo = _export_state_repo()
    session_name = (os.environ.get('TG_SESSION_NAME') or '').strip()
    if repo is None or not session_name:
        return ''
    try:
        target_ref, chat_id, title, username, kind = _entity_export_state(entity)
        if not target_ref:
            return ''
        repo.remember_export_target(
            session_name=session_name,
            target_ref=target_ref,
            chat_id=chat_id or None,
            chat_title=title,
            username=username,
            kind=kind,
            export_path=str(export_path or ''),
        )
        # Any target that actually reaches a full export becomes eligible for
        # server-side catch-up. Manual multi-export may replace the exact set
        # before start; DB/CLI exports add their resolved targets here.
        try:
            with repo.connect() as con:
                con.execute(
                    "UPDATE tg_targets SET incremental_enabled=1, updated_at=datetime('now') WHERE session_name=? AND target_ref=?",
                    (session_name, target_ref),
                )
        except Exception:
            pass
        return target_ref
    except Exception:
        return ''


def _message_sender_state(message) -> tuple[int | None, str]:
    sender = getattr(message, 'sender', None)
    sender_id = getattr(sender, 'id', None)
    try:
        sender_id = int(sender_id) if sender_id is not None else None
    except Exception:
        sender_id = None
    username = str(getattr(sender, 'username', '') or '') if sender is not None else ''
    name = ''
    if sender is not None:
        name = (f"{getattr(sender, 'first_name', '') or ''} {getattr(sender, 'last_name', '') or ''}").strip()
    return sender_id, (('@' + username) if username else name or ('id' + str(sender_id) if sender_id else 'unknown'))


def _record_export_state_message(
    entity,
    message,
    export_path: str,
    *,
    media_path: str = '',
    media_status: str = '',
    error: str = '',
    saved: bool = True,
) -> None:
    """Persist every inspected full-export message so catch-up has an exact cursor."""
    repo = _export_state_repo()
    session_name = (os.environ.get('TG_SESSION_NAME') or '').strip()
    if repo is None or not session_name:
        return
    try:
        target_ref, chat_id, _title, _username, _kind = _entity_export_state(entity)
        mid = int(getattr(message, 'id', 0) or 0)
        if not target_ref or not chat_id or not mid:
            return
        sender_id, sender_name = _message_sender_state(message)
        dt = getattr(message, 'date', None)
        date_text = dt.isoformat() if dt is not None else ''
        text = str(getattr(message, 'message', None) or getattr(message, 'text', None) or '')
        repo.record_export_message(
            session_name=session_name,
            chat_id=chat_id,
            message_id=mid,
            target_ref=target_ref,
            sender_id=sender_id,
            sender_name=sender_name,
            message_date=date_text,
            text=text,
            raw_json='',
            has_media=bool(getattr(message, 'media', None)),
            export_path=str(export_path or ''),
            media_path=str(media_path or ''),
            media_status=str(media_status or ''),
            export_error=str(error or ''),
            export_mode='full',
            saved=bool(saved),
        )
    except Exception:
        # Export-state persistence must never break the primary export.
        return

async def main_async():
    tqdm_write(f"{Fore.CYAN}=== Telegram Exporter (async) — 1MB chunks, 5 параллельных, без общего бара ==={Style.RESET_ALL}", flush=True)
    # выбор/создание сессии (перенесено в лаунчер при наличии TG_SESSION_NAME)
    sessions = _list_sessions()
    override = os.environ.get("TG_SESSION_NAME", "").strip()
    if override:
        sel = override
        tqdm_write(f"Используем сессию из лаунчера: {sel}", flush=True)
    else:
        if sessions:
            tqdm_write("[1] Использовать последнюю сохранённую:", sessions[0], flush=True)
            tqdm_write("[2] Выбрать из списка", flush=True)
            tqdm_write("[3] Создать новую (войти)", flush=True)
            ch = input("Ваш выбор [1/2/3]: ").strip()
            if ch == '1':
                sel = sessions[0]
            elif ch == '2':
                tqdm_write("\\nСохранённые сессии:", flush=True)
                for i, name in enumerate(sessions, 1):
                    tqdm_write(f"  [{i}] {name}", flush=True)
                while True:
                    sel_num = input(f"Выберите номер [1..{len(sessions)}]: ").strip()
                    if sel_num.isdigit() and 1 <= int(sel_num) <= len(sessions):
                        sel = sessions[int(sel_num) - 1]; break
            else:
                sel = await _login_new_account()
                if not sel:
                    tqdm_write("Вход не выполнен. Завершение.", flush=True)
                    return
        else:
            tqdm_write("Сохранённых сессий нет — создаём новую.", flush=True)
            sel = await _login_new_account()
            if not sel:
                tqdm_write("Вход не выполнен. Завершение.", flush=True)
                return

    session_file = _session_path(sel)
    session_lock = exclusive_session(session_file, 'exporter', wait=True, timeout=30.0)
    session_lock_released = False

    def _release_session_lock() -> None:
        nonlocal session_lock_released
        if not session_lock_released:
            session_lock.__exit__(None, None, None)
            session_lock_released = True

    try:
        session_lock.__enter__()
    except RuntimeError as e:
        tqdm_write(f"{Fore.YELLOW}{e}{Style.RESET_ALL}")
        return
    _export_client_kwargs = build_telethon_client_kwargs()
    _export_client_kwargs.setdefault("receive_updates", False)
    _export_client_kwargs.setdefault("catch_up", False)
    _export_client_kwargs.setdefault("entity_cache_limit", 20000)
    try:
        from telethon import connection as _tg_connection
        _export_client_kwargs.setdefault("connection", _tg_connection.ConnectionTcpAbridged)
    except Exception:
        pass
    client = TelegramClient(session_file, API_ID, API_HASH, **_export_client_kwargs)
    network_poll = max(1, int(os.environ.get('TG_EXPORT_NETWORK_WAIT_SEC') or '5'))
    try:
        # A lost Internet connection is a pause, not a failed export. At this
        # early stage we cannot use get_me() as the readiness probe yet because
        # an actually unauthorized session must still be able to return False.
        while True:
            try:
                await client.connect()
                authorized = await client.is_user_authorized()
                break
            except BaseException as e:
                if is_auth_key_duplicated(e):
                    raise
                if not is_network_error(e):
                    raise
                tqdm_write(
                    f"🌐 Telegram недоступен при подключении: {type(e).__name__}: {str(e)[:160]}; "
                    f"жду сеть и повторяю через {network_poll}s",
                    flush=True,
                )
                with suppress(Exception):
                    await client.disconnect()
                await asyncio.sleep(network_poll)
        if not authorized:
            tqdm_write(f"{Fore.YELLOW}Сессия '{sel}' не авторизована.{Style.RESET_ALL}")
            await client.disconnect()
            _release_session_lock()
            return
    except BaseException as e:
        await client.disconnect()
        _release_session_lock()
        if is_auth_key_duplicated(e):
            tqdm_write(f"{Fore.RED}{auth_key_duplicated_text(sel)}{Style.RESET_ALL}")
            return
        raise
    # выбор целей
    tqdm_write("\n=== Что экспортируем? ===", flush=True)
    tqdm_write("[1] Личные чаты", flush=True)
    tqdm_write("[2] Каналы / группы", flush=True)
    tqdm_write("[3] Ввести @username / t.me / ID вручную", flush=True)
    tqdm_write("[4] Использовать БД (scanner/ручные цели)", flush=True)
    while True:
        mode = input("Ваш выбор [1/2/3/4]: ").strip()
        if mode in ('1', '2', '3', '4'):
            break

    targets = []
    if mode == '1':
        dialogs = []
        tqdm_write("Сканирую личные чаты...", flush=True)
        while True:
            try:
                dialogs = [d async for d in client.iter_dialogs() if isinstance(d.entity, User)]
                break
            except Exception as e:
                if not is_network_error(e):
                    raise
                tqdm_write(f"🌐 Сеть потеряна при чтении списка личных чатов: {type(e).__name__}: {str(e)[:160]}", flush=True)
                await wait_for_telegram_network(
                    client, log=lambda msg: tqdm_write(msg, flush=True),
                    poll_seconds=network_poll, reason=f"{type(e).__name__}: {e}",
                )
        if not dialogs:
            tqdm_write("Личных чатов не найдено.", flush=True); await client.disconnect(); _release_session_lock(); return

        def _sort_key(d):
            e: User = d.entity
            return (e.username or (e.first_name or '') or (e.phone or '') or str(e.id)).lower()
        dialogs.sort(key=_sort_key)

        tqdm_write("\nЛичные чаты / контакты:", flush=True)
        for i, d in enumerate(dialogs, 1):
            ent: User = d.entity
            tqdm_write(f"[{i}] {_display_user(ent)}", flush=True)
        pick = input(f"\nВыберите номера через запятую [1..{len(dialogs)}]: ").strip()
        idx = _parse_csv_indices(pick, len(dialogs))
        if not idx:
            tqdm_write("Ничего не выбрано. Выход.", flush=True);  await client.disconnect(); _release_session_lock(); return
        for i in idx:
            ent: User = dialogs[i-1].entity
            targets.append((ent, _name_for_user(ent), None))

    elif mode == '2':
        dialogs = []
        tqdm_write("Сканирую каналы/группы...", flush=True)
        while True:
            try:
                dialogs = [d async for d in client.iter_dialogs() if isinstance(d.entity, (Channel, Chat))]
                break
            except Exception as e:
                if not is_network_error(e):
                    raise
                tqdm_write(f"🌐 Сеть потеряна при чтении списка каналов/групп: {type(e).__name__}: {str(e)[:160]}", flush=True)
                await wait_for_telegram_network(
                    client, log=lambda msg: tqdm_write(msg, flush=True),
                    poll_seconds=network_poll, reason=f"{type(e).__name__}: {e}",
                )
        if not dialogs:
            tqdm_write("Каналов/групп не найдено.", flush=True); await client.disconnect(); _release_session_lock(); return

        def _sort_key(d):
            e = d.entity
            return (getattr(e, 'username', None) or getattr(e, 'title', '') or str(e.id)).lower()
        dialogs.sort(key=_sort_key)

        tqdm_write("\nКаналы / группы:", flush=True)
        for i, d in enumerate(dialogs, 1):
            ent = d.entity
            tqdm_write(f"[{i}] {_display_channel(ent)}", flush=True)
        pick = input(f"\nВыберите номера через запятую [1..{len(dialogs)}]: ").strip()
        idx = _parse_csv_indices(pick, len(dialogs))
        if not idx:
            tqdm_write("Ничего не выбрано. Выход.", flush=True);  await client.disconnect(); _release_session_lock(); return
        for i in idx:
            ent = dialogs[i-1].entity
            targets.append((ent, _name_for_channel(ent), None))

    elif mode == '3':
        raw = input("Введите @username, t.me/ссылку или ID (можно несколько через запятую): ").strip()
        items = [x.strip() for x in raw.split(',') if x.strip()]
        if not items:
            tqdm_write("Пустой ввод. Выход.", flush=True);  await client.disconnect(); _release_session_lock(); return
        for it in items:
            key = it
            if key.startswith('https://t.me/') or key.startswith('http://t.me/') or key.startswith('t.me/'):
                key = key.split('/', 1)[1]
            try:
                from tgexport_core.entity_resolver import resolve_entity
                target_value = key if (key.startswith('@') or not key.lstrip('-').isdigit()) else int(key)
                ent = await call_with_network_wait(
                    client,
                    lambda tv=target_value: resolve_entity(client, tv),
                    log=lambda msg: tqdm_write(msg, flush=True),
                    poll_seconds=network_poll,
                )
                if isinstance(ent, User):
                    targets.append((ent, _name_for_user(ent), None))
                elif isinstance(ent, (Channel, Chat)):
                    targets.append((ent, _name_for_channel(ent), None))
                else:
                    tqdm_write(f"{Fore.YELLOW}Пропущено (неподдерживаемый тип): {it}{Style.RESET_ALL}")
            except ChannelPrivateError:
                tqdm_write(f"{Fore.RED}Нет доступа (приватный, вы не состоите): {it}{Style.RESET_ALL}")
            except Exception as e:
                tqdm_write(f"{Fore.RED}Не удалось получить цель {it}: {str(e)[:180]}{Style.RESET_ALL}")

    elif mode == '4':
        # === цели из SQLite-БД ===
        try:
            from pathlib import Path
            from db_store import DbStore
        except Exception as e:
            tqdm_write(f"{Fore.RED}❌ db_store.py не найден/не импортируется: {e}{Style.RESET_ALL}")
            await client.disconnect()
            _release_session_lock()
            return

        # db_path из config.yaml (одна конфа на всё)
        cfg_path = Path(os.path.dirname(__file__)) / "config.yaml"
        db_path = os.path.join(EXPORT_ROOT, "tg_manager.db")
        if cfg_path.exists():
            try:
                for line in cfg_path.read_text(encoding="utf-8").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or ":" not in s:
                        continue
                    k, v = s.split(":", 1)
                    if k.strip() == "db_path":
                        db_path = v.strip().strip('"').strip("'")
                        break
            except Exception:
                pass

        db = DbStore(db_path)

        tqdm_write("\n=== БД: что экспортировать? ===", flush=True)
        tqdm_write("[1] Все цели из БД", flush=True)
        tqdm_write("[2] Только те, кого НИ РАЗУ не копировал", flush=True)
        tqdm_write("[3] Только те, кого НЕТ в TG-базе", flush=True)
        tqdm_write("[4] Только те, кого НЕТ локально", flush=True)
        tqdm_write("[5] Показать ВСЮ БД и выбрать номера", flush=True)
        while True:
            sub = input("Ваш выбор [1/2/3/4/5]: ").strip()
            if sub in ("1", "2", "3", "4", "5"):
                break

        where = ""
        if sub == "2":
            where = "e.last_export_at IS NULL"
        elif sub == "3":
            where = "COALESCE(e.tg_status,'unknown') != 'present'"
        elif sub == "4":
            where = "COALESCE(e.local_status,'unknown') != 'present'"

        rows = db.list_targets_brief(where_sql=where)
        if not rows:
            tqdm_write(f"{Fore.YELLOW}В БД нет подходящих целей.{Style.RESET_ALL}", flush=True)
            await client.disconnect()
            _release_session_lock()
            return

        tqdm_write("\nЦели из БД:", flush=True)
        for i, r in enumerate(rows, 1):
            uname = (r["username"] or "").strip()
            title = (r["title"] or "").strip()
            kind = r["kind"]
            tg_id = r["tg_id"]
            show = title or (f"@{uname}" if uname else f"id{tg_id}")
            tqdm_write(f"[{i}] [{kind}] {show} (id={tg_id})", flush=True)

        pick = input(f"\nВыберите номера через запятую [1..{len(rows)}] (или Enter = все): ").strip()
        if pick:
            idx = _parse_csv_indices(pick, len(rows))
        else:
            idx = list(range(1, len(rows) + 1))

        if not idx:
            tqdm_write("Ничего не выбрано. Выход.", flush=True)
            await client.disconnect()
            _release_session_lock()
            return

        for i in idx:
            r = rows[i - 1]
            tg_id = int(r["tg_id"])
            target_key = str(r["target_key"])
            try:
                from tgexport_core.entity_resolver import resolve_entity
                ent = await call_with_network_wait(
                    client,
                    lambda tid=tg_id, rk=str(r["kind"] or ""), ru=str(r["username"] or ""): resolve_entity(
                        client, tid, kind=rk, username=ru
                    ),
                    log=lambda msg: tqdm_write(msg, flush=True),
                    poll_seconds=network_poll,
                )
            except Exception as e:
                tqdm_write(f"{Fore.RED}Не удалось получить id{tg_id}: {str(e)[:180]}{Style.RESET_ALL}")
                continue

            # label берём максимально “человеческий”
            if isinstance(ent, User):
                label = _name_for_user(ent)
            elif isinstance(ent, (Channel, Chat)):
                label = _name_for_channel(ent)
            else:
                label = _sanitize_name((r["title"] or r["username"] or f"id{tg_id}"))

            targets.append((ent, label, target_key))


    if not targets:
        tqdm_write("Нет целей для экспорта. Завершение.", flush=True);  await client.disconnect(); _release_session_lock(); return

    fmt = await _choose_format()

    # === time range (dd-mm-yyyy) ===
    range_slug, since_utc, until_utc = _choose_time_range()

    # Подсчёт сообщений для точного total может быть очень долгим на больших чатах.
    do_count_range = False
    if since_utc or until_utc:
        tqdm_write("\nПодсчитать количество сообщений в выбранном диапазоне?", flush=True)
        tqdm_write("  [y] Да (может занять неоправданно много времени)", flush=True)
        tqdm_write("  [n] Нет (рекомендуется; количество будет неизвестно)", flush=True)
        ans = (input("Ваш выбор [n]: ") or "n").strip().lower()
        if ans in ("y", "yes", "д", "да"):
            do_count_range = True
            tqdm_write("⚠️ Подсчёт может занять неоправданно много времени.", flush=True)
        else:
            do_count_range = False
            tqdm_write("⚠️ Подсчёт пропущен. Количество сообщений неизвестно; прогресс будет без процентов.", flush=True)


    me = await call_with_network_wait(
        client,
        lambda: client.get_me(),
        log=lambda msg: tqdm_write(msg, flush=True),
        poll_seconds=network_poll,
    )
    if me is None:
        raise RuntimeError("Telegram-сессия перестала быть авторизована во время экспорта")
    my_label = _sanitize_name(me.username or (me.first_name or '') or f'id{me.id}')

    # === DB init (опционально) ===
    db = None
    try:
        from pathlib import Path
        from db_store import DbStore
        cfg_path = Path(os.path.dirname(__file__)) / "config.yaml"
        db_path = os.path.join(EXPORT_ROOT, "tg_manager.db")
        if cfg_path.exists():
            try:
                for line in cfg_path.read_text(encoding="utf-8").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or ":" not in s:
                        continue
                    k, v = s.split(":", 1)
                    if k.strip() == "db_path":
                        db_path = v.strip().strip('"').strip("'")
                        break
            except Exception:
                pass
        db = DbStore(db_path)
    except Exception:
        db = None


    # Назначение фиксировано: только локально (exports)
    dest_choice = '1'

    # Экспорт по целям (схема именования "кто копирует - кого копирует" + защита от перезаписи)
    for ent, target_label, target_key in targets:
        chat_dir_name = f"{my_label} - {target_label}"
        export_key = _export_key_for_entity(ent, owner_label=my_label, range_slug=range_slug)
        title = chat_dir_name

        # total для прогресс-бара
        # По умолчанию подсчёт пропускается (ускоряет старт).
        total_in_range = None
        if (since_utc or until_utc) and do_count_range:
            try:
                tqdm_write("Считаю сообщения в диапазоне… (это может занять неоправданно много времени)", flush=True)
                total_in_range = await _count_messages_in_range(client, ent, since_utc, until_utc)
            except Exception:
                total_in_range = None

        run_id = None
        if db and target_key:
            try:
                run_id = db.start_run(str(target_key))
            except Exception:
                run_id = None

        if fmt == '1':
            out_file = os.path.join(EXPORT_ROOT, f"{chat_dir_name}.txt")
            base = out_file
            k = 2
            while os.path.exists(out_file):
                out_file = f"{os.path.splitext(base)[0]} ({k}).txt"
                k += 1
            try:
                tqdm_write(f"\nЭкспорт TXT → {out_file}", flush=True)
                _remember_export_state_target(ent, out_file)
                count = await export_text_messages_resilient(
                    client, ent, out_file,
                    since=since_utc, until=until_utc,
                    total_override=total_in_range,
                )
                tqdm_write(f"{Fore.LIGHTGREEN_EX}Готово. Сообщений: {count}.{Style.RESET_ALL}", flush=True)

                if db and target_key:
                    try:
                        db.mark_local_export(str(target_key), out_file, export_key)
                    except Exception:
                        pass
                    if run_id:
                        try:
                            db.finish_run_ok(run_id)
                        except Exception:
                            pass

                _post_export_action_and_upload(out_file, export_key, title, preselected_choice=dest_choice)
            except Exception as e:
                tqdm_write(f"{Fore.RED}❌ Ошибка экспорта TXT: {str(e)[:200]}{Style.RESET_ALL}", flush=True)
                if _strict_export_errors():
                    raise
                if db and run_id:
                    try:
                        db.finish_run_fail(run_id, str(e))
                    except Exception:
                        pass
                continue

        elif fmt == '2':
            export_dir = os.path.join(EXPORT_ROOT, chat_dir_name)
            base_dir = export_dir
            k = 2
            while os.path.exists(export_dir):
                export_dir = f"{base_dir} ({k})"
                k += 1
            try:
                tqdm_write(f"\nЭкспорт HTML+media → {export_dir}", flush=True)
                _remember_export_state_target(ent, export_dir)
                count = await export_html_with_media_resilient(
                    client, ent, export_dir,
                    since=since_utc, until=until_utc,
                    total_override=total_in_range,
                )
                index_path = os.path.join(export_dir, "index.html")
                tqdm_write(
                    f"{Fore.LIGHTGREEN_EX}Готово. Сообщений (текст/медиа): {count}. Открой: {index_path}{Style.RESET_ALL}",
                    flush=True,
                )

                if db and target_key:
                    try:
                        db.mark_local_export(str(target_key), export_dir, export_key)
                    except Exception:
                        pass
                    if run_id:
                        try:
                            db.finish_run_ok(run_id)
                        except Exception:
                            pass

                _post_export_action_and_upload(export_dir, export_key, title, preselected_choice=dest_choice)
            except Exception as e:
                tqdm_write(f"{Fore.RED}❌ Ошибка экспорта HTML+media: {str(e)[:200]}{Style.RESET_ALL}", flush=True)
                if _strict_export_errors():
                    raise
                if db and run_id:
                    try:
                        db.finish_run_fail(run_id, str(e))
                    except Exception:
                        pass
                continue

        elif fmt == '3':
            export_dir = os.path.join(EXPORT_ROOT, f"{chat_dir_name} (html)")
            base_dir = export_dir
            k = 2
            while os.path.exists(export_dir):
                export_dir = f"{base_dir} ({k})"
                k += 1
            try:
                tqdm_write(f"\nЭкспорт HTML (только текст) → {export_dir}", flush=True)
                _remember_export_state_target(ent, export_dir)
                count = await export_html_text_only_resilient(
                    client, ent, export_dir,
                    since=since_utc, until=until_utc,
                    total_override=total_in_range,
                )
                index_path = os.path.join(export_dir, "index.html")
                tqdm_write(
                    f"{Fore.LIGHTGREEN_EX}Готово. Сообщений (текст): {count}. Открой: {index_path}{Style.RESET_ALL}",
                    flush=True,
                )

                if db and target_key:
                    try:
                        db.mark_local_export(str(target_key), export_dir, export_key)
                    except Exception:
                        pass
                    if run_id:
                        try:
                            db.finish_run_ok(run_id)
                        except Exception:
                            pass

                _post_export_action_and_upload(export_dir, export_key, title, preselected_choice=dest_choice)
            except Exception as e:
                tqdm_write(f"{Fore.RED}❌ Ошибка экспорта HTML (только текст): {str(e)[:200]}{Style.RESET_ALL}", flush=True)
                if _strict_export_errors():
                    raise
                if db and run_id:
                    try:
                        db.finish_run_fail(run_id, str(e))
                    except Exception:
                        pass
                continue
    tqdm_write(f"\n{Fore.LIGHTGREEN_EX}Экспорт завершён для всех выбранных целей.{Style.RESET_ALL}", flush=True)
    try:
        await close_transfer_pool(client)
    except Exception:
        pass
    await client.disconnect()
    _release_session_lock()



async def export_html_text_only_resilient(
    client: TelegramClient,
    entity,
    export_dir: str,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    total_override: int | None = None,
) -> int:
    """Красивый HTML только текст (без медиа) с точным прогрессом.

    Важно: пишем потоково в хронологическом порядке (old->new),
    поэтому не собираем все id сообщений в память.
    """
    import html as _html

    os.makedirs(export_dir, exist_ok=True)
    index_path = os.path.join(export_dir, "index.html")

    head = """<!doctype html>
<html lang=\"ru\">
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<title>Export</title>
<style>
  :root { --bg:#0f0f10; --paper:#16181a; --text:#e6e7e9; --sub:#a4a6aa;
          --in:#22262a; --out:#2b5278; --out-text:#eaf4ff; --date:#2b2e33; }
  body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial;}
  .wrap{max-width:900px;margin:0 auto;padding:24px;}
  .day{position:sticky;top:0;z-index:1;display:inline-block;margin:18px auto 10px;
       background:var(--date);color:var(--sub);padding:4px 10px;border-radius:999px;font-size:12px;}
  .msg{display:flex;margin:8px 0;}
  .bubble{max-width:70%;padding:8px 12px;border-radius:16px;box-shadow:0 1px 0 rgba(0,0,0,.25);}
  .in .bubble{background:var(--in);}
  .out{justify-content:flex-end;}
  .out .bubble{background:var(--out);color:var(--out-text);}
  .meta{display:flex;gap:8px;align-items:center;margin:0 0 4px 2px;color:var(--sub);font-size:12px;}
  .name{font-weight:600}
  .time{opacity:.85}
  .text{white-space:pre-wrap;word-break:break-word;}
</style>
<body><div class=\"wrap\">
"""
    tail = "</div></body></html>"

    total = total_override if isinstance(total_override, int) and total_override >= 0 else await _count_total_messages(client, entity)
    bar = _bar(total, desc="messages", position=0)

    count_written = 0
    current_day: str | None = None

    it = _iter_messages_filtered(client, entity, since, until) if (since or until) else iter_messages_resumable(client, entity)
    with open(index_path, "w", encoding="utf-8") as f:
        f.write(head)

        async for m in it:
            try:
                dt = getattr(m, "date", None)
                if dt and dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                dt = (dt.astimezone() if dt else datetime.now().astimezone())

                # header day
                day_s = dt.strftime("%d %B %Y")
                if current_day != day_s:
                    current_day = day_s
                    f.write(f'<div class="day">{_html.escape(day_s)}</div>')

                text = getattr(m, "message", None) or ""
                if not text:
                    _record_export_state_message(
                        entity, m, export_dir,
                        media_status=('not_requested' if getattr(m, 'media', None) else ''),
                        saved=False,
                    )
                    continue

                who = "Вы" if getattr(m, "out", False) else (
                    getattr(getattr(m, "sender", None), "first_name", "") or "Собеседник"
                )
                name_html = _html.escape(str(who))
                time_html = _html.escape(dt.strftime("%H:%M"))
                text_html = _html.escape(text)
                side = "out" if getattr(m, "out", False) else "in"

                f.write(
                    f'<div class="msg {side}">'
                    f'  <div class="bubble">'
                    f'    <div class="meta"><span class="name">{name_html}</span><span class="time">{time_html}</span></div>'
                    f'    <div class="text">{text_html}</div>'
                    f'  </div>'
                    f'</div>'
                )
                count_written += 1
                _record_export_state_message(
                    entity, m, export_dir,
                    media_status=('not_requested' if getattr(m, 'media', None) else ''),
                    saved=True,
                )
            finally:
                with _tqdm_lock:
                    bar.update(1)

        f.write(tail)

    return count_written

    # --- 1. считаем общее количество ---
    total_msgs = 0
    async for m in client.iter_messages(entity):
        if getattr(m, "message", None):
            total_msgs += 1

    # --- 2. выгрузка по возрастанию id ---
    ids = []
    async for m in client.iter_messages(entity, reverse=False):
        if getattr(m, "message", None):
            ids.append(m.id)
    ids.sort()

    count = 0
    current_day = None
    bar = tqdm(total=total_msgs, unit="msg", desc="HTML text")

    with open(index_path, "w", encoding="utf-8") as f:
        f.write(head)
        for mid in ids:
            m = await client.get_messages(entity, ids=mid)
            if not getattr(m, "message", None):
                continue

            dt = m.date.astimezone()
            dkey = day_key(dt)
            if current_day != dkey:
                current_day = dkey
                f.write(f'<div class="day">{current_day.strftime("%d %B %Y")}</div>')

            who = "Вы" if getattr(m, "out", False) else (getattr(getattr(m, "sender", None), "first_name", "") or "Собеседник")
            name_html = html.escape(str(who))
            time_html = html.escape(dt.strftime("%H:%M"))
            text_html = html.escape(m.message)
            side = "out" if getattr(m, "out", False) else "in"

            f.write(
                f'<div class="msg {side}">'
                f'  <div class="bubble">'
                f'    <div class="meta"><span class="name">{name_html}</span><span class="time">{time_html}</span></div>'
                f'    <div class="text">{text_html}</div>'
                f'  </div>'
                f'</div>'
            )

            count += 1
            bar.update(1)
            if count % 200 == 0:
                try:
                    tqdm_write = globals().get("tqdm_write", None)
                    if callable(tqdm_write):
                        tqdm_write(f"…{count} сообщений")
                except Exception:
                    pass

        f.write(tail)

    bar.close()
    try:
        tqdm_write = globals().get("tqdm_write", None)
        if callable(tqdm_write):
            tqdm_write(f"Готово: {count} сообщений. Файл создан.")
    except Exception:
        pass

    return count

    count = 0
    current_day = None

    # tqdm: indeterminate total (мы не знаем общего количества наперёд)
    show_console_bar = sys.stderr.isatty() or sys.stdout.isatty()
    bar = tqdm(total=None, unit="msg", desc="HTML text", disable=not show_console_bar)

    # потоковая запись, без накопления всех сообщений в памяти
    with open(index_path, "w", encoding="utf-8") as f:
        f.write(head)

        # iter_messages по умолчанию идёт от новых к старым — нам нужен хронологический порядок.
        # Обратим порядок, пройдя дважды: сначала соберём id, потом пройдём их по возрастанию.
        ids = []
        async for m in client.iter_messages(entity, reverse=False):  # new -> old
            if getattr(m, "message", None):
                ids.append(m.id)
        ids.sort()  # old -> new

        tick = 0
        for mid in ids:
            m = await client.get_messages(entity, ids=mid)
            if not getattr(m, "message", None):
                continue

            dt = m.date.astimezone()
            dkey = day_key(dt)
            if current_day != dkey:
                current_day = dkey
                f.write(f'<div class="day">{current_day.strftime("%d %B %Y")}</div>')

            who = "Вы" if getattr(m, "out", False) else (getattr(getattr(m, "sender", None), "first_name", "") or "Собеседник")
            name_html = html.escape(str(who))
            time_html = html.escape(dt.strftime("%H:%M"))
            text_html = html.escape(m.message)
            side = "out" if getattr(m, "out", False) else "in"

            f.write(
                f'<div class="msg {side}">'
                f'  <div class="bubble">'
                f'    <div class="meta"><span class="name">{name_html}</span><span class="time">{time_html}</span></div>'
                f'    <div class="text">{text_html}</div>'
                f'  </div>'
                f'</div>'
            )

            count += 1
            bar.update(1)
            tick += 1
            if tick % 200 == 0:
                try:
                    tqdm_write = globals().get("tqdm_write", None)
                    if callable(tqdm_write):
                        tqdm_write(f"…{count} сообщений")
                except Exception:
                    pass

        f.write(tail)

    bar.close()
    # Финальный лог в GUI
    try:
        tqdm_write = globals().get("tqdm_write", None)
        if callable(tqdm_write):
            tqdm_write(f"Готово: {count} сообщений. Файл создан.")
    except Exception:
        pass

    return count

    html_parts = [head]
    current_day = None
    count = 0
    for m in msgs:
        dt = m.date  # aware datetime (UTC). Для нас только yyyy-mm-dd и hh:mm
        dkey = day_key(dt.astimezone())
        if current_day != dkey:
            current_day = dkey
            html_parts.append(f'<div class="day">{current_day.strftime("%d %B %Y")}</div>')

        who = "Вы" if getattr(m, "out", False) else (getattr(getattr(m, "sender", None), "first_name", "") or "Собеседник")
        name_html = html.escape(str(who))
        time_html = html.escape(dt.astimezone().strftime("%H:%M"))
        text_html = html.escape(m.message)

        side = "out" if getattr(m, "out", False) else "in"
        html_parts.append(
            f'<div class="msg {side}">'
            f'  <div class="bubble">'
            f'    <div class="meta"><span class="name">{name_html}</span><span class="time">{time_html}</span></div>'
            f'    <div class="text">{text_html}</div>'
            f'  </div>'
            f'</div>'
        )
        count += 1

    html_parts.append(tail)
    with open(index_path, "w", encoding="utf-8") as f:
        f.write("".join(html_parts))
    return count

def main():
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        tqdm_write("\nПрервано пользователем.", flush=True)

if __name__ == '__main__':
    main()


# === New: pretty HTML text-only export (no media), styled like Telegram =======================

# === Improved: pretty HTML text-only export with progress bar ================================

# === Improved: pretty HTML text-only export with accurate tqdm progress ======================

# === Revised: pretty HTML text-only export with *counted* progress ===========================