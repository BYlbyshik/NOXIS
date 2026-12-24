from __future__ import annotations

import contextlib
import importlib.util
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .rate_governor import governor_snapshot
from .sessions import normalize_session_name, session_path
from .traffic import audit_traffic_settings, load_traffic_settings

LogFn = Callable[[str], None] | None


def _log(log: LogFn, message: str) -> None:
    if log:
        try:
            log(str(message))
        except Exception:
            pass


def _table_columns(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
    except sqlite3.Error:
        return set()


def _safe_scalar(row: sqlite3.Row | None, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except Exception:
        return default


def _kind(entity: Any) -> str:
    name = type(entity).__name__.lower()
    if name == "user":
        return "user"
    if name == "chat":
        return "group"
    if name == "channel":
        return "group" if bool(getattr(entity, "megagroup", False)) else "channel"
    return "unknown"


def _title(entity: Any) -> str:
    title = str(getattr(entity, "title", "") or "").strip()
    if title:
        return title
    first = str(getattr(entity, "first_name", "") or "").strip()
    last = str(getattr(entity, "last_name", "") or "").strip()
    return " ".join(x for x in (first, last) if x).strip()


def _peer_ref(entity: Any) -> str:
    try:
        from telethon.utils import get_peer_id  # type: ignore
        return str(int(get_peer_id(entity)))
    except Exception:
        try:
            return str(int(getattr(entity, "id", 0) or 0))
        except Exception:
            return ""


def local_session_intelligence(name: str, *, entity_limit: int = 1000) -> dict[str, Any]:
    clean = normalize_session_name(name)
    if not clean:
        raise ValueError("Не указано имя Telegram-сессии")
    path = session_path(clean).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Сессия не найдена: {clean}")
    st = path.stat()
    result: dict[str, Any] = {
        "ok": True,
        "session": clean,
        "path": str(path),
        "size": int(st.st_size),
        "modified_at": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
        "cryptg_available": importlib.util.find_spec("cryptg") is not None,
        "telethon": {"available": False, "version": ""},
        "local": {},
        "entities": [],
        "entity_stats": {},
        "live": None,
    }
    try:
        import telethon  # type: ignore
        result["telethon"] = {"available": True, "version": str(getattr(telethon, "__version__", "unknown"))}
    except Exception:
        pass

    uri = f"file:{path.as_posix()}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=2)
    except sqlite3.Error:
        con = sqlite3.connect(str(path), timeout=2)
    con.row_factory = sqlite3.Row
    try:
        tables = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        result["local"]["tables"] = sorted(tables)
        if "sessions" in tables:
            row = con.execute("SELECT * FROM sessions LIMIT 1").fetchone()
            cols = _table_columns(con, "sessions")
            # IMPORTANT: auth_key bytes are never returned. Only presence/absence.
            result["local"]["dc"] = {
                "dc_id": int(_safe_scalar(row, "dc_id", 0) or 0) if "dc_id" in cols else 0,
                "server_address": str(_safe_scalar(row, "server_address", "") or "") if "server_address" in cols else "",
                "port": int(_safe_scalar(row, "port", 0) or 0) if "port" in cols else 0,
                "takeout_id": _safe_scalar(row, "takeout_id") if "takeout_id" in cols else None,
                "auth_key_present": bool(_safe_scalar(row, "auth_key")) if "auth_key" in cols else False,
            }
        if "entities" in tables:
            cols = _table_columns(con, "entities")
            allowed = [c for c in ("id", "username", "phone", "name", "date") if c in cols]
            if allowed:
                order = "date DESC" if "date" in cols else "id DESC"
                rows = con.execute(
                    f"SELECT {','.join(allowed)} FROM entities ORDER BY {order} LIMIT ?",
                    (max(1, min(5000, int(entity_limit or 1000))),),
                ).fetchall()
                items: list[dict[str, Any]] = []
                for row in rows:
                    item = {key: row[key] for key in allowed}
                    # Access hashes are intentionally excluded from SELECT.
                    item["username"] = str(item.get("username") or "")
                    item["phone"] = str(item.get("phone") or "")
                    item["name"] = str(item.get("name") or "")
                    items.append(item)
                result["entities"] = items
                count = int(con.execute("SELECT COUNT(*) FROM entities").fetchone()[0])
                username_count = int(con.execute("SELECT COUNT(*) FROM entities WHERE COALESCE(username,'')!=''").fetchone()[0]) if "username" in cols else 0
                phone_count = int(con.execute("SELECT COUNT(*) FROM entities WHERE COALESCE(phone,'')!=''").fetchone()[0]) if "phone" in cols else 0
                name_count = int(con.execute("SELECT COUNT(*) FROM entities WHERE COALESCE(name,'')!=''").fetchone()[0]) if "name" in cols else 0
                result["entity_stats"] = {
                    "total": count,
                    "with_username": username_count,
                    "with_phone": phone_count,
                    "with_name": name_count,
                    "shown": len(items),
                }
        for table in ("sent_files", "update_state"):
            if table in tables:
                with contextlib.suppress(sqlite3.Error):
                    result["local"][f"{table}_rows"] = int(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    finally:
        con.close()

    result["governor"] = governor_snapshot()
    result["traffic"] = load_traffic_settings().to_dict()
    result["traffic_audit"] = audit_traffic_settings()
    return result


async def live_session_intelligence(
    name: str,
    *,
    dialog_limit: int = 1000,
    entity_limit: int = 1000,
    log: LogFn = None,
) -> dict[str, Any]:
    result = local_session_intelligence(name, entity_limit=entity_limit)
    clean = str(result["session"])
    cfg = load_config()
    validate_telegram_credentials(cfg)
    from session_guard import exclusive_session
    from .telegram_client import connect_telegram_client

    path = session_path(clean).expanduser().resolve()
    traffic = load_traffic_settings()
    kwargs = {
        "request_retries": traffic.request_retries,
        "connection_retries": traffic.connection_retries,
        "flood_sleep_threshold": traffic.flood_sleep_threshold,
        "receive_updates": False,
        "catch_up": False,
        "entity_cache_limit": 20000,
    }
    live: dict[str, Any] = {
        "authorized": False, "account": {}, "contacts": [], "dialogs": [],
        "dialog_stats": {}, "authorizations": [],
    }
    with exclusive_session(path, owner="session-intelligence", wait=True, timeout=20.0):
        client = await connect_telegram_client(
            str(path.with_suffix("")), cfg.api_id, cfg.api_hash,
            base_kwargs=kwargs, proxy_settings=dict(cfg.raw or {}), log=log,
        )
        try:
            live["authorized"] = bool(await client.is_user_authorized())
            if not live["authorized"]:
                result["live"] = live
                return result
            me = await client.get_me()
            live["account"] = {
                "id": int(getattr(me, "id", 0) or 0),
                "username": str(getattr(me, "username", "") or ""),
                "phone": str(getattr(me, "phone", "") or ""),
                "first_name": str(getattr(me, "first_name", "") or ""),
                "last_name": str(getattr(me, "last_name", "") or ""),
                "premium": bool(getattr(me, "premium", False)),
                "bot": bool(getattr(me, "bot", False)),
                "verified": bool(getattr(me, "verified", False)),
                "scam": bool(getattr(me, "scam", False)),
                "fake": bool(getattr(me, "fake", False)),
                "restricted": bool(getattr(me, "restricted", False)),
            }
            session = getattr(client, "session", None)
            live["dc"] = {
                "dc_id": int(getattr(session, "dc_id", 0) or 0),
                "server_address": str(getattr(session, "server_address", "") or ""),
                "port": int(getattr(session, "port", 0) or 0),
                "transport": str(getattr(client, "_tgexport_proxy_label", "") or "direct/default"),
            }

            try:
                from telethon import functions  # type: ignore
                contacts_result = await client(functions.contacts.GetContactsRequest(hash=0))
                contacts = []
                for user in list(getattr(contacts_result, "users", []) or []):
                    contacts.append({
                        "id": int(getattr(user, "id", 0) or 0),
                        "username": str(getattr(user, "username", "") or ""),
                        "phone": str(getattr(user, "phone", "") or ""),
                        "name": _title(user),
                        "premium": bool(getattr(user, "premium", False)),
                        "bot": bool(getattr(user, "bot", False)),
                    })
                live["contacts"] = contacts
            except Exception as exc:
                live["contacts_error"] = f"{type(exc).__name__}: {exc}"
                _log(log, f"Session intelligence contacts: {live['contacts_error']}")

            # Active Telegram authorizations are useful when auditing what this
            # account/session is connected from. Never expose the authorization
            # hash: it can be used by account.ResetAuthorizationRequest.
            try:
                from telethon import functions  # type: ignore
                auth_result = await client(functions.account.GetAuthorizationsRequest())
                authorizations = []
                for auth in list(getattr(auth_result, "authorizations", []) or []):
                    def _dt(name: str) -> str:
                        value = getattr(auth, name, None)
                        try:
                            return value.isoformat() if value is not None else ""
                        except Exception:
                            return str(value or "")
                    authorizations.append({
                        "current": bool(getattr(auth, "current", False)),
                        "official_app": bool(getattr(auth, "official_app", False)),
                        "password_pending": bool(getattr(auth, "password_pending", False)),
                        "api_id": int(getattr(auth, "api_id", 0) or 0),
                        "app_name": str(getattr(auth, "app_name", "") or ""),
                        "app_version": str(getattr(auth, "app_version", "") or ""),
                        "device_model": str(getattr(auth, "device_model", "") or ""),
                        "platform": str(getattr(auth, "platform", "") or ""),
                        "system_version": str(getattr(auth, "system_version", "") or ""),
                        "date_created": _dt("date_created"),
                        "date_active": _dt("date_active"),
                        "ip": str(getattr(auth, "ip", "") or ""),
                        "country": str(getattr(auth, "country", "") or ""),
                        "region": str(getattr(auth, "region", "") or ""),
                    })
                live["authorizations"] = authorizations
            except Exception as exc:
                live["authorizations_error"] = f"{type(exc).__name__}: {exc}"
                _log(log, f"Session intelligence authorizations: {live['authorizations_error']}")

            dialogs = []
            stats = {"total": 0, "users": 0, "groups": 0, "channels": 0, "archived": 0}
            try:
                async for dialog in client.iter_dialogs(limit=max(1, min(5000, int(dialog_limit or 1000)))):
                    entity = getattr(dialog, "entity", None)
                    if entity is None:
                        continue
                    kind = _kind(entity)
                    item = {
                        "ref": _peer_ref(entity),
                        "id": int(getattr(entity, "id", 0) or 0),
                        "title": str(getattr(dialog, "name", "") or _title(entity)),
                        "username": str(getattr(entity, "username", "") or ""),
                        "kind": kind,
                        "member_count": getattr(entity, "participants_count", None),
                        "unread_count": int(getattr(dialog, "unread_count", 0) or 0),
                        "folder_id": getattr(dialog, "folder_id", None),
                        "pinned": bool(getattr(dialog, "pinned", False)),
                    }
                    dialogs.append(item)
                    stats["total"] += 1
                    if item["folder_id"] == 1:
                        stats["archived"] += 1
                    if kind == "user":
                        stats["users"] += 1
                    elif kind == "channel":
                        stats["channels"] += 1
                    elif kind == "group":
                        stats["groups"] += 1
            except Exception as exc:
                live["dialogs_error"] = f"{type(exc).__name__}: {exc}"
                _log(log, f"Session intelligence dialogs: {live['dialogs_error']}")
            live["dialogs"] = dialogs
            live["dialog_stats"] = stats
            live["governor"] = governor_snapshot(client)
            result["live"] = live
            return result
        finally:
            try:
                await client.disconnect()
            except Exception:
                pass
