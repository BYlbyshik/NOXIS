# -*- coding: utf-8 -*-
"""TgExport background uploader (no window).

Design goals for this project:
  - Runs as a detached process and continues when the main program is closed.
  - No external deps like `requests` (uses Telethon which is already required by exporter).
  - Supports multi-part ZIP uploads (parts <= ~2GB each).
  - Keeps a GLOBAL state DB keyed by export_key to support "update" without relying on
    local folder names (because local naming uses "кто копирует - кого копирует" + (2)/(3)).

Inputs: job.json created by exporter in <artifact>/_upload/job.json
Outputs:
  - Per-job progress: <artifact>/_upload/state.json
  - Global mapping: <EXPORT_ROOT>/_tg_upload_state.json (path provided in job.json)
  - Log: uploader writes to stdout/stderr (exporter redirects into <upload_dir>/uploader.log)
"""

from __future__ import annotations

import argparse
import json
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

import sys
import time
import asyncio
from pathlib import Path
from typing import Any, Dict, List, Optional

from telethon import TelegramClient
import re
_BOT_TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]{20,}$")
from telethon.errors import FloodWaitError

from proxy_support import build_telethon_client_kwargs
from tgexport_config import get_api_creds


def _configure_stdio() -> None:
    """Prevent UnicodeEncodeError on Windows consoles (e.g., cp1251).

    If stdout/stderr use a legacy encoding, printing emojis/unicode may crash.
    We keep the current encoding but set errors='replace' so unsupported
    characters are substituted instead of raising.
    """

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            # Not all streams support reconfigure (e.g., when redirected)
            pass


# Fallback file logger: even if parent process forgot to redirect stdout/stderr,
# uploader will still append logs into <upload_dir>/uploader.log (or job['log_path']).
_LOG_FP = None  # type: ignore[var-annotated]


def _init_job_logger(job: dict, upload_dir: Path) -> None:
    global _LOG_FP
    if _LOG_FP is not None:
        return
    lp = str(job.get("log_path") or "").strip()
    if not lp:
        lp = str(upload_dir / "uploader.log")
    try:
        Path(lp).parent.mkdir(parents=True, exist_ok=True)
        _LOG_FP = open(lp, "a", encoding="utf-8", buffering=1)
    except Exception:
        _LOG_FP = None


def _log(msg: str) -> None:
    # Always try stdout, but never crash on encoding issues (handled by _configure_stdio()).
    try:
        print(msg, flush=True)
    except Exception:
        pass
    try:
        if _LOG_FP is not None:
            _LOG_FP.write(str(msg) + "\n")
            _LOG_FP.flush()
    except Exception:
        pass



def _load_json(path: Path, default: Any) -> Any:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_json_atomic(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    tmp.replace(path)


async def _safe_delete_messages(client: TelegramClient, chat, message_ids: List[int]) -> None:
    for mid in message_ids:
        try:
            await client.delete_messages(chat, mid)
        except FloodWaitError as e:
            # Telegram asks to wait; obey to avoid bans.
            wait_s = int(getattr(e, "seconds", 1) or 1)
            _log(f"⏳ FloodWait {wait_s}s при удалении, жду…")
            await asyncio.sleep(wait_s)
        except Exception:
            pass


def _retry_limit() -> int:
    """0 means retry forever; positive value limits attempts per operation."""
    try:
        return max(0, int(os.environ.get("TG_UPLOAD_RETRY_LIMIT") or "0"))
    except Exception:
        return 0


def _retry_delay(attempt: int) -> int:
    try:
        base = max(1, int(os.environ.get("TG_UPLOAD_RETRY_BASE_SEC") or "5"))
    except Exception:
        base = 5
    try:
        cap = max(base, int(os.environ.get("TG_UPLOAD_RETRY_MAX_SEC") or "120"))
    except Exception:
        cap = 120
    return min(cap, base * max(1, min(attempt, 12)))


async def _ensure_client_ready(client: TelegramClient, bot_token: str) -> None:
    try:
        if not client.is_connected():
            await client.connect()
    except Exception:
        await client.connect()
    if bot_token and not await client.is_user_authorized():
        await client.sign_in(bot_token=bot_token)


async def _retryable_disconnect(client: TelegramClient) -> None:
    try:
        await client.disconnect()
    except Exception:
        pass


async def _send_file(client: TelegramClient, chat, file_path: Path, caption: Optional[str] = None, bot_token: str = "") -> int:
    attempt = 0
    limit = _retry_limit()
    while True:
        try:
            await _ensure_client_ready(client, bot_token)
            # 512 KiB is Telethon's maximum documented upload part size. Use
            # the largest part to minimize per-part RPC/Python overhead.
            msg = await client.send_file(
                chat, str(file_path), caption=caption, force_document=True, part_size_kb=512
            )
            return int(msg.id)
        except FloodWaitError as e:
            wait_s = int(getattr(e, "seconds", 1) or 1)
            _log(f"⏳ FloodWait {wait_s}s при отправке, жду…")
            await asyncio.sleep(wait_s)
        except Exception as e:
            attempt += 1
            if limit and attempt >= limit:
                raise
            wait_s = _retry_delay(attempt)
            _log(f"⚠️ Сбой отправки {file_path.name}: {type(e).__name__}: {e}. Повтор через {wait_s}s (попытка {attempt}).")
            await _retryable_disconnect(client)
            await asyncio.sleep(wait_s)


async def _send_text(client: TelegramClient, chat, text: str, bot_token: str = "") -> int:
    attempt = 0
    limit = _retry_limit()
    while True:
        try:
            await _ensure_client_ready(client, bot_token)
            msg = await client.send_message(chat, text, link_preview=False)
            return int(msg.id)
        except FloodWaitError as e:
            wait_s = int(getattr(e, "seconds", 1) or 1)
            _log(f"⏳ FloodWait {wait_s}s при отправке текста, жду…")
            await asyncio.sleep(wait_s)
        except Exception as e:
            attempt += 1
            if limit and attempt >= limit:
                raise
            wait_s = _retry_delay(attempt)
            _log(f"⚠️ Сбой отправки итогового сообщения: {type(e).__name__}: {e}. Повтор через {wait_s}s (попытка {attempt}).")
            await _retryable_disconnect(client)
            await asyncio.sleep(wait_s)


_FATAL_AUTH_ERRORS = {
    "AccessTokenInvalidError",
    "ApiIdInvalidError",
    "PhoneNumberInvalidError",
}


async def _auth_bot_retrying(client: TelegramClient, bot_token: str, state_path: Path, state: Dict[str, Any]) -> bool:
    attempt = 0
    limit = _retry_limit()
    while True:
        try:
            await _ensure_client_ready(client, bot_token)
            return True
        except Exception as e:
            attempt += 1
            name = type(e).__name__
            if name in _FATAL_AUTH_ERRORS:
                _log(f"❌ Не удалось авторизоваться как бот: {name}: {e}")
                state["status"] = "failed"
                state["last_error"] = f"bot auth failed: {name}: {e}"
                _save_json_atomic(state_path, state)
                return False
            if limit and attempt >= limit:
                _log(f"❌ Не удалось авторизоваться как бот после {attempt} попыток: {name}: {e}")
                state["status"] = "failed"
                state["last_error"] = f"bot auth failed: {name}: {e}"
                _save_json_atomic(state_path, state)
                return False
            wait_s = _retry_delay(attempt)
            state["status"] = "auth_retrying"
            state["last_error"] = f"bot auth retry: {name}: {e}"
            _save_json_atomic(state_path, state)
            _log(f"⚠️ Сбой авторизации/сети перед загрузкой: {name}: {e}. Повтор через {wait_s}s (попытка {attempt}).")
            await _retryable_disconnect(client)
            await asyncio.sleep(wait_s)


async def _get_entity_retrying(client: TelegramClient, raw_chat_id: str, bot_token: str):
    attempt = 0
    limit = _retry_limit()
    while True:
        try:
            await _ensure_client_ready(client, bot_token)
            from tgexport_core.entity_resolver import resolve_entity
            return await resolve_entity(client, raw_chat_id if (raw_chat_id.startswith("@") or not raw_chat_id.lstrip("-").isdigit()) else int(raw_chat_id))
        except Exception as e:
            attempt += 1
            if limit and attempt >= limit:
                raise
            wait_s = _retry_delay(attempt)
            _log(f"⚠️ Не удалось открыть канал/чат {raw_chat_id}: {type(e).__name__}: {e}. Повтор через {wait_s}s (попытка {attempt}).")
            await _retryable_disconnect(client)
            await asyncio.sleep(wait_s)


async def process_job(job_path: Path) -> int:
    job = _load_json(job_path, {})
    if not isinstance(job, dict) or not job:
        _log(f"❌ job.json пуст/невалиден: {job_path}")
        return 2

    export_key = str(job.get("export_key") or "").strip() or "export"
    token = str(job.get("bot_token") or "").strip()
    chat_id = str(job.get("channel") or job.get("channel_id") or job.get("channel") or job.get("channel_id") or "").strip()
    if not token or not chat_id:
        _log("❌ В job.json нет bot_token/channel_id")
        return 2

    if not _BOT_TOKEN_RE.fullmatch(token):
        _log("❌ bot_token выглядит неверно. Должно быть как 123456789:AA... (BotFather). Проверь config.*")
        return 2

    upload_dir = Path(job.get("upload_dir") or job_path.parent)
    _init_job_logger(job, upload_dir)
    state_path = Path(job.get("state_path") or (upload_dir / "state.json"))
    parts = job.get("parts") or [p.name for p in sorted(upload_dir.glob("*.part_*.zip"))]
    state_db_raw = str(job.get("state_db_path") or "").strip()
    if state_db_raw:
        state_db_path = Path(state_db_raw).expanduser()
        if not state_db_path.is_absolute():
            # относительный путь считаем от export root (папка, где лежит exports/<artifact>/...)
            try:
                export_root = job_path.parent.parent.parent
            except Exception:
                export_root = job_path.parent
            state_db_path = (export_root / state_db_path).resolve()
    else:
        # По умолчанию: <exports_root>/_tg_upload_state.json (устойчиво к cwd фонового процесса)
        try:
            exports_root = job_path.parent.parent.parent
        except Exception:
            exports_root = job_path.parent
        state_db_path = (exports_root / "_tg_upload_state.json").resolve()

    # Per-job state (resume)
    state = _load_json(state_path, {})
    if not isinstance(state, dict):
        state = {}

    sent = set(state.get("sent_parts") or [])
    tg_ids: Dict[str, int] = state.get("tg_message_ids") or {}
    state["status"] = state.get("status") or "pending"
    state["started_at"] = state.get("started_at") or int(time.time())
    _save_json_atomic(state_path, state)

    # Global DB: export_key -> previous message ids etc.
    db = _load_json(state_db_path, {})
    if not isinstance(db, dict):
        db = {}

    prev = db.get(export_key) if isinstance(db.get(export_key), dict) else {}
    prev_msg_ids = prev.get("message_ids") or []
    if not isinstance(prev_msg_ids, list):
        prev_msg_ids = []

    # Connect bot via MTProto (Telethon)
    creds = get_api_creds(strict_cfg=True)
    session_root = state_db_path.parent
    session_root.mkdir(parents=True, exist_ok=True)
    session_path = str(session_root / ".tgexport_uploader_bot")

    _log(f"🚀 Uploader job: {export_key}")
    _log(f"📁 upload_dir: {upload_dir}")
    _log(f"🗄️ state_db: {state_db_path}")

    # Connect bot via MTProto (Telethon) WITHOUT any interactive prompts.
    # Telethon's client.start() can prompt for phone/token if something is wrong; that's fatal for a background process.
    # We therefore do explicit connect + sign_in(bot_token=...) and fail fast on errors.
    _uploader_kwargs = build_telethon_client_kwargs()
    _uploader_kwargs.setdefault("receive_updates", False)
    _uploader_kwargs.setdefault("catch_up", False)
    _uploader_kwargs.setdefault("entity_cache_limit", 20000)
    try:
        from telethon import connection as _tg_connection
        _uploader_kwargs.setdefault("connection", _tg_connection.ConnectionTcpAbridged)
    except Exception:
        pass
    client = TelegramClient(session_path, creds.api_id, creds.api_hash, **_uploader_kwargs)
    if not await _auth_bot_retrying(client, token, state_path, state):
        await client.disconnect()
        return 1

    try:

        # Resolve destination
        try:
            dest = await _get_entity_retrying(client, chat_id, token)
        except Exception as e:
            _log(f"❌ Не удалось открыть канал/чат {chat_id}: {e}")
            state["status"] = "failed"
            state["last_error"] = f"get_entity failed: {e}"
            _save_json_atomic(state_path, state)
            return 1

        # Best-effort delete previous version in channel
        if prev_msg_ids and not state.get("tried_delete_previous"):
            _log(f"🧹 Пытаюсь удалить старые сообщения ({len(prev_msg_ids)}) для {export_key}…")
            await _safe_delete_messages(client, dest, [int(x) for x in prev_msg_ids if str(x).isdigit()])
            state["tried_delete_previous"] = True
            _save_json_atomic(state_path, state)

        state["status"] = "sending"
        _save_json_atomic(state_path, state)

        new_message_ids: List[int] = []

        # Send parts
        for idx, part_name in enumerate(parts, start=1):
            part_file = upload_dir / str(part_name)
            if not part_file.exists():
                _log(f"⚠️ part не найден, пропускаю: {part_file}")
                continue

            part_key = part_file.name
            if part_key in sent:
                if part_key in tg_ids:
                    new_message_ids.append(int(tg_ids[part_key]))
                continue

            sz = int(part_file.stat().st_size)
            state.setdefault("part_sizes", {})[part_file.name] = sz
            _save_json_atomic(state_path, state)
            _log(f"⬆️  Отправка {idx}/{len(parts)}: {part_file.name} ({sz} bytes)")
            mid = await _send_file(client, dest, part_file, caption=None, bot_token=token)

            sent.add(part_key)
            tg_ids[part_key] = int(mid)
            new_message_ids.append(int(mid))
            state["sent_parts"] = sorted(sent)
            state["tg_message_ids"] = tg_ids
            _save_json_atomic(state_path, state)

            # remove part after successful upload
            try:
                part_file.unlink(missing_ok=True)
            except Exception:
                pass
        # Summary message (after archives)
        base_name = str(job.get("base_name") or job.get("title") or export_key).strip() or export_key
        # compute totals from state (sizes collected during sending)
        part_names = [str(p) for p in parts]
        total_bytes = int(job.get("parts_total_bytes") or 0)
        if not total_bytes:
            try:
                total_bytes = sum(int(state.get("part_sizes", {}).get(str(n), 0)) for n in part_names)
            except Exception:
                total_bytes = 0

        def _human(n: int) -> str:
            units = ["B", "KB", "MB", "GB", "TB"]
            x = float(max(0, n))
            i = 0
            while x >= 1024 and i < len(units) - 1:
                x /= 1024.0
                i += 1
            if i == 0:
                return f"{int(x)} {units[i]}"
            return f"{x:.2f} {units[i]}"

        lines = [base_name]
        lines.extend(part_names)
        lines.append(f"Количество: {len(part_names)}")
        if total_bytes:
            lines.append(f"Размер: {_human(total_bytes)}")
        else:
            lines.append("Размер: ?")
        summary_text = "\n".join(lines)

        _log("🧾 Итоговое сообщение")
        summary_mid = await _send_text(client, dest, summary_text, bot_token=token)
        tg_ids["summary"] = int(summary_mid)
        new_message_ids.append(int(summary_mid))
        state["tg_message_ids"] = tg_ids
        _save_json_atomic(state_path, state)

    finally:
        await client.disconnect()

    # Update global DB (outside client context is fine)
    db[export_key] = {
        "message_ids": new_message_ids,
        "summary_message_id": tg_ids.get("summary"),
        "updated_at": int(time.time()),
        "version_id": str(job.get("version_id") or ""),
        "artifact_path": str(job.get("artifact_path") or ""),
    }
    _save_json_atomic(state_db_path, db)

    # === отметить в SQLite-БД, что выгружено в TG-базу ===
    try:
        from db_store import DbStore

        try:
            from tgexport_config import load_cfg
            cfg, _cfg_path = load_cfg()
        except Exception:
            cfg = {}
        try:
            from project_layout import DB_PATH as DEFAULT_DB_PATH, PROJECT_ROOT
            default_db_path = str(DEFAULT_DB_PATH)
            project_root = Path(PROJECT_ROOT)
        except Exception:
            project_root = Path.cwd()
            default_db_path = str(project_root / "tg_manager.db")
        raw_db = str((cfg or {}).get("db_path") or default_db_path).strip() or default_db_path
        db_path_obj = Path(raw_db).expanduser()
        if not db_path_obj.is_absolute():
            db_path_obj = (project_root / db_path_obj).resolve()
        db_path = str(db_path_obj)

        db = DbStore(db_path)
        db.mark_tg_uploaded(
            export_key=export_key,
            tg_chat_id=int(chat_id),
            message_ids=new_message_ids,
        )
        try:
            db.mark_cloud_status(
                export_key=export_key,
                status="present",
                tg_chat_id=int(chat_id),
                message_ids=new_message_ids,
                error_text=""
            )
        except Exception:
            pass


    except Exception as e:
        _log(f"⚠️ DB: не смог отметить tg upload: {e}")


    # Cleanup policy
    cleanup = str(job.get("cleanup") or "keep_export").strip()
    artifact_path = str(job.get("artifact_path") or "").strip()
    gdrive = bool(job.get("gdrive_upload"))

    if gdrive and artifact_path:
        _log("☁️  Google Drive режим: загружаю экспорт в Drive…")
        ok = False
        try:
            from gdrive_uploader import try_upload_to_gdrive

            ok = try_upload_to_gdrive(artifact_path, folder_name=str(job.get("gdrive_folder") or "TELEGRAM"))
        except Exception as e:
            _log(f"❌ Ошибка Google Drive: {e}")
            ok = False

        if ok:
            cleanup = "delete_export"
        else:
            _log("⚠️ Google Drive не удался — локальный экспорт НЕ удаляю.")

    if cleanup == "delete_export" and artifact_path:
        ap = Path(artifact_path)
        try:
            if ap.is_dir():
                import shutil

                shutil.rmtree(ap, ignore_errors=True)
            elif ap.exists():
                ap.unlink(missing_ok=True)
            _log("🧹 Локальная копия удалена (cleanup=delete_export)")
        except Exception as e:
            _log(f"⚠️ Не удалось удалить локальный экспорт: {e}")

    # Mark job done + remove job.json to avoid reprocessing
    state["status"] = "done"
    state["finished_at"] = int(time.time())
    _save_json_atomic(state_path, state)

    try:
        job_path.unlink(missing_ok=True)
    except Exception:
        pass

    _log("✅ Upload job complete")
    return 0


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser()
    parser.add_argument("--job", required=True, help="Path to job.json")
    args = parser.parse_args()

    job_path = Path(args.job).expanduser().resolve()
    if not job_path.exists():
        _log(f"❌ job.json не найден: {job_path}")
        return 2

    import asyncio

    rc = asyncio.run(process_job(job_path))
    try:
        global _LOG_FP
        if _LOG_FP is not None:
            _LOG_FP.close()
    except Exception:
        pass
    return rc


if __name__ == "__main__":
    raise SystemExit(main())