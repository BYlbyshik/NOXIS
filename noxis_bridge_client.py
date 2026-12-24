from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import io
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional

from noxis_bridge_crypto import (
    BridgeIdentity,
    activate_identity_profile,
    activate_noxis_login_profile,
    activate_noxis_user_profile,
    b64_content_key,
    decrypt_attachment_payload,
    decrypt_text_payload,
    encrypt_attachment_payload,
    encrypt_text_payload,
    ensure_identity,
    identity_path,
    identity_profile_path,
    noxis_identity_profile_path,
    stash_noxis_identity_profile,
    load_identity,
    new_content_key,
    open_json_with_private_key,
    rotate_identity,
    save_identity,
    save_device_session,
    select_noxis_user_identity,
    seal_json_for_public_key,
    unb64_content_key,
    update_registered_identity,
)
from noxis_auth_crypto import open_session_for_identity, seal_credentials
from noxis_transport_types import TransportHealth, TransportStatus
from noxis_bridge_protocol import (
    FILE_CAPTION,
    PacketReassembler,
    decode_file_packet,
    encode_file_packet,
    encode_packet_messages,
    request_id,
)

try:
    from tgexport_core.config import load_config, write_config_values  # type: ignore
    from tgexport_core.paths import get_paths  # type: ignore
    from tgexport_core.sessions import list_sessions as core_list_sessions  # type: ignore
    from tgexport_core import server_dashboard as legacy  # type: ignore
except Exception:  # pragma: no cover - available in the real NØXIS source tree
    load_config = None  # type: ignore
    write_config_values = None  # type: ignore
    get_paths = None  # type: ignore
    core_list_sessions = None  # type: ignore
    legacy = None  # type: ignore

BRIDGE_VERSION = "2.0.0"
BRIDGE_PROTOCOL = "NXMB1"
DEFAULT_BOT_USERNAME = ""
DEFAULT_POLL_LIMIT = 160
CHAT_SYNC_LIMIT = 120
GLOBAL_SYNC_LIMIT = 180
FULL_SYNC_LIMIT = 180
MAX_MESSAGE_ATTACHMENTS = 4
_DEVICE_SESSION_LOCK = threading.RLock()
_DEVICE_SESSION_EPOCH = 0
MAX_ATTACHMENT_TOTAL_BYTES = 8 * 1024 * 1024
SELF_KEY_CACHE_SEC = 30
FAST_RESPONSE_POLL_SEC = 0.45
NORMAL_RESPONSE_POLL_SEC = 1.10
_CLIENT_GATE = threading.RLock()


def _root() -> Path:
    if get_paths is not None:
        root = Path(get_paths().data_root) / "noxis_messenger"
    else:
        root = Path(os.environ.get("NOXIS_DATA_ROOT") or (Path.home() / ".noxis")) / "noxis_messenger"
    root = root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _downloads_root() -> Path:
    if get_paths is not None:
        paths = get_paths()
        candidate = getattr(paths, "downloads_dir", None)
        if candidate:
            root = Path(candidate)
        else:
            root = Path(paths.data_root) / "downloads"
    else:
        root = _root() / "downloads"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _account_db_key() -> str:
    identity = load_identity()
    if identity is None:
        return ""
    # v0.8 identity belongs to NØXIS. Telegram is only a legacy fallback key so
    # existing v0.7.x databases can be migrated without mixing accounts.
    account = str(identity.server_user_id or identity.account_login or identity.telegram_account_id or "").strip()
    if not account:
        return ""
    return hashlib.sha256(("noxis:" + account.casefold()).encode("utf-8")).hexdigest()[:24]


def _legacy_transport_db_path(identity: Optional[BridgeIdentity]) -> Optional[Path]:
    if identity is None or not str(identity.telegram_account_id or "").strip():
        return None
    old_key = hashlib.sha256(str(identity.telegram_account_id).encode("utf-8")).hexdigest()[:24]
    return _root() / f"client-{old_key}.db"


def _migrate_legacy_db(target: Path) -> None:
    legacy_path = _root() / "client.db"
    marker = _root() / ".legacy-client-db-migrated"
    if marker.exists() or not legacy_path.exists() or target == legacy_path:
        return
    if target.exists():
        try:
            marker.write_text(target.name, encoding="utf-8")
        except Exception:
            pass
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    migrated = False
    try:
        src = sqlite3.connect(str(legacy_path), timeout=15)
        dst = sqlite3.connect(str(target), timeout=15)
        try:
            src.backup(dst)
            migrated = True
        finally:
            dst.close(); src.close()
    except Exception:
        try:
            shutil.copy2(legacy_path, target)
            migrated = True
        except Exception:
            pass
    if migrated:
        try:
            marker.write_text(target.name, encoding="utf-8")
        except Exception:
            pass


def _db_path() -> Path:
    key = _account_db_key()
    if not key:
        return _root() / "client.db"
    target = _root() / f"client-{key}.db"
    if not target.exists():
        legacy_transport = _legacy_transport_db_path(load_identity())
        if legacy_transport is not None and legacy_transport.is_file() and legacy_transport != target:
            try:
                src = sqlite3.connect(str(legacy_transport), timeout=15)
                dst = sqlite3.connect(str(target), timeout=15)
                try: src.backup(dst)
                finally: dst.close(); src.close()
            except Exception:
                try: shutil.copy2(legacy_transport, target)
                except Exception: pass
    _migrate_legacy_db(target)
    return target


def _connect() -> sqlite3.Connection:
    con = sqlite3.connect(str(_db_path()), timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def _init_db() -> None:
    with _connect() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS contacts (
                user_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                invite_code TEXT,
                public_key_b64 TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                object_id TEXT UNIQUE NOT NULL,
                peer_uid TEXT NOT NULL,
                sender_uid TEXT NOT NULL,
                direction TEXT NOT NULL,
                text TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                server_cursor INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_uid, created_at, id);
            CREATE TABLE IF NOT EXISTS message_attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                object_id TEXT NOT NULL,
                attachment_index INTEGER NOT NULL,
                name TEXT NOT NULL,
                mime TEXT NOT NULL DEFAULT 'application/octet-stream',
                size INTEGER NOT NULL DEFAULT 0,
                sha256 TEXT NOT NULL DEFAULT '',
                local_path TEXT NOT NULL DEFAULT '',
                UNIQUE(object_id, attachment_index)
            );
            CREATE INDEX IF NOT EXISTS idx_message_attachments_object ON message_attachments(object_id, attachment_index);
            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        try:
            con.execute("ALTER TABLE contacts ADD COLUMN public_keys_json TEXT NOT NULL DEFAULT '[]'")
        except sqlite3.OperationalError:
            pass
        try:
            con.execute("ALTER TABLE messages ADD COLUMN server_cursor INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        con.execute("CREATE INDEX IF NOT EXISTS idx_messages_peer_cursor ON messages(peer_uid, server_cursor, id)")


def _state_get(key: str, default: Any = None) -> Any:
    _init_db()
    with _connect() as con:
        row = con.execute("SELECT value FROM state WHERE key=?", (str(key),)).fetchone()
    if not row:
        return default
    try:
        return json.loads(str(row[0]))
    except Exception:
        return default


def _state_set(key: str, value: Any) -> None:
    _init_db()
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    with _connect() as con:
        con.execute(
            "INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(key), encoded),
        )


def _chat_cursor_key(peer_uid: str) -> str:
    return "chat_cursor:" + str(peer_uid or "").strip()


def _chat_cursor(peer_uid: str) -> int:
    return max(0, int(_state_get(_chat_cursor_key(peer_uid), 0) or 0))


def _set_chat_cursor(peer_uid: str, cursor: int) -> None:
    uid = str(peer_uid or "").strip()
    value = max(0, int(cursor or 0))
    if not uid or value <= 0:
        return
    current = _chat_cursor(uid)
    if value > current:
        _state_set(_chat_cursor_key(uid), value)


def _clear_local_messenger_account() -> None:
    # Keep global NØXIS Telegram configuration intact. Only the currently
    # selected Messenger account/profile is removed; other local Messenger
    # account profiles remain available for switching.
    identity = load_identity()
    paths = [identity_path(), _db_path(), Path(str(_db_path()) + "-wal"), Path(str(_db_path()) + "-shm")]
    if identity is not None and str(identity.telegram_account_id or "").strip():
        try:
            paths.append(identity_profile_path(identity.telegram_account_id))
        except Exception:
            pass
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except Exception:
            pass
    try:
        shutil.rmtree(identity_path().parent / "identity_archive", ignore_errors=True)
    except Exception:
        pass
    _init_db()


def _normalize_public_keys(contact: Dict[str, Any]) -> list[dict[str, str]]:
    raw = contact.get("public_keys") if isinstance(contact.get("public_keys"), list) else []
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        device_id = str(item.get("device_id") or "").strip()
        public_key = str(item.get("public_key_b64") or "").strip()
        if not public_key or public_key in seen:
            continue
        seen.add(public_key)
        out.append({"device_id": device_id, "public_key_b64": public_key})
    legacy_key = str(contact.get("public_key_b64") or "").strip()
    if legacy_key and legacy_key not in seen:
        out.append({"device_id": "", "public_key_b64": legacy_key})
    return out


def _decode_contact_row(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    try:
        keys = json.loads(str(item.pop("public_keys_json", "[]") or "[]"))
    except Exception:
        keys = []
    item["public_keys"] = keys if isinstance(keys, list) else []
    return item


def _upsert_contact(contact: Dict[str, Any]) -> None:
    uid = str(contact.get("user_id") or "").strip()
    public_keys = _normalize_public_keys(contact)
    public_key = str(contact.get("public_key_b64") or (public_keys[0]["public_key_b64"] if public_keys else "")).strip()
    if not uid or not public_key:
        return
    with _connect() as con:
        con.execute(
            """
            INSERT INTO contacts(user_id,display_name,invite_code,public_key_b64,public_keys_json,updated_at)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET
                display_name=excluded.display_name,
                invite_code=excluded.invite_code,
                public_key_b64=excluded.public_key_b64,
                public_keys_json=excluded.public_keys_json,
                updated_at=excluded.updated_at
            """,
            (
                uid,
                str(contact.get("display_name") or uid)[:120],
                str(contact.get("invite_code") or "")[:80],
                public_key,
                json.dumps(public_keys, ensure_ascii=False, separators=(",", ":")),
                int(time.time()),
            ),
        )


def list_contacts_local() -> list[dict[str, Any]]:
    _init_db()
    with _connect() as con:
        rows = con.execute(
            "SELECT user_id,display_name,invite_code,public_key_b64,public_keys_json,updated_at FROM contacts ORDER BY lower(display_name), user_id"
        ).fetchall()
    return [_decode_contact_row(row) for row in rows]


def _contact(uid: str) -> Optional[dict[str, Any]]:
    _init_db()
    with _connect() as con:
        row = con.execute(
            "SELECT user_id,display_name,invite_code,public_key_b64,public_keys_json,updated_at FROM contacts WHERE user_id=?",
            (str(uid),),
        ).fetchone()
    return _decode_contact_row(row) if row else None


def _save_message(
    *,
    object_id: str,
    peer_uid: str,
    sender_uid: str,
    direction: str,
    text: str,
    status: str,
    created_at: int,
    server_cursor: int = 0,
) -> None:
    now = int(time.time())
    cursor = max(0, int(server_cursor or 0))
    with _connect() as con:
        con.execute(
            """
            INSERT INTO messages(object_id,peer_uid,sender_uid,direction,text,status,created_at,updated_at,server_cursor)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(object_id) DO UPDATE SET
                text=CASE WHEN excluded.text!='' THEN excluded.text ELSE messages.text END,
                status=excluded.status,
                server_cursor=CASE WHEN excluded.server_cursor>messages.server_cursor THEN excluded.server_cursor ELSE messages.server_cursor END,
                updated_at=excluded.updated_at
            """,
            (
                str(object_id), str(peer_uid), str(sender_uid), str(direction), str(text),
                str(status), int(created_at or now), now, cursor,
            ),
        )


def _update_message_status(object_id: str, status: str) -> None:
    with _connect() as con:
        con.execute(
            "UPDATE messages SET status=?,updated_at=? WHERE object_id=?",
            (str(status), int(time.time()), str(object_id)),
        )


def _update_message_server_cursor(object_id: str, cursor: int) -> None:
    value = max(0, int(cursor or 0))
    if not object_id or value <= 0:
        return
    with _connect() as con:
        con.execute(
            "UPDATE messages SET server_cursor=CASE WHEN server_cursor<? THEN ? ELSE server_cursor END,updated_at=? WHERE object_id=?",
            (value, value, int(time.time()), str(object_id)),
        )


def _chat_order_ready_key(peer_uid: str) -> str:
    return "chat_order_ready:" + str(peer_uid or "").strip()


def _chat_order_ready(peer_uid: str) -> bool:
    return bool(_state_get(_chat_order_ready_key(peer_uid), False))


def _set_chat_order_ready(peer_uid: str, ready: bool = True) -> None:
    uid = str(peer_uid or "").strip()
    if uid:
        _state_set(_chat_order_ready_key(uid), bool(ready))


def _zt_message_key(extra: str = "") -> str:
    cfg = _cfg_raw()
    for value in (extra, cfg.get("zerotrace_message_key"), cfg.get("encryption_key")):
        candidate = str(value or "").strip()
        if candidate:
            return candidate
    return ""


def _zt_auto_decrypt_enabled() -> bool:
    value = _cfg_raw().get("ztmsg_auto_decrypt", True)
    return value if isinstance(value, bool) else str(value).strip().lower() in {"1", "true", "yes", "on", "да"}


def _safe_attachment_name(name: str) -> str:
    raw = Path(str(name or "attachment.bin")).name
    cleaned = re.sub(r"[\\/:*?\"<>|\r\n]+", "_", raw).strip(" .")
    return cleaned[:180] or "attachment.bin"


def _attachment_dir(object_id: str) -> Path:
    safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", str(object_id or "message"))[:96] or "message"
    root = _downloads_root() / "noxis_messenger" / safe
    root.mkdir(parents=True, exist_ok=True)
    return root


def _save_attachment_record(object_id: str, index: int, *, name: str, mime: str, size: int, sha256: str, local_path: str) -> None:
    _init_db()
    with _connect() as con:
        con.execute(
            """INSERT INTO message_attachments(object_id,attachment_index,name,mime,size,sha256,local_path)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(object_id,attachment_index) DO UPDATE SET
                 name=excluded.name,mime=excluded.mime,size=excluded.size,sha256=excluded.sha256,
                 local_path=CASE WHEN excluded.local_path<>'' THEN excluded.local_path ELSE message_attachments.local_path END""",
            (str(object_id), int(index), _safe_attachment_name(name), str(mime or "application/octet-stream")[:160], max(0,int(size or 0)), str(sha256 or "")[:128], str(local_path or "")),
        )


def _attachment_models(object_id: str) -> list[dict[str, Any]]:
    _init_db()
    with _connect() as con:
        rows = con.execute(
            "SELECT attachment_index,name,mime,size,sha256,local_path FROM message_attachments WHERE object_id=? ORDER BY attachment_index",
            (str(object_id or ""),),
        ).fetchall()
    out=[]
    for row in rows:
        path=Path(str(row["local_path"] or "")) if str(row["local_path"] or "") else None
        out.append({
            "index": int(row["attachment_index"]), "name": str(row["name"]), "mime": str(row["mime"]),
            "size": int(row["size"] or 0), "sha256": str(row["sha256"] or ""),
            "available": bool(path and path.is_file()),
        })
    return out


def attachment_file(object_id: str, index: int) -> tuple[Path, dict[str, Any]]:
    _init_db()
    with _connect() as con:
        row = con.execute(
            "SELECT attachment_index,name,mime,size,sha256,local_path FROM message_attachments WHERE object_id=? AND attachment_index=? LIMIT 1",
            (str(object_id or ""), int(index)),
        ).fetchone()
    if row is None:
        raise FileNotFoundError("attachment not found")
    path=Path(str(row["local_path"] or "")).expanduser().resolve()
    allowed=(_downloads_root()/"noxis_messenger").resolve()
    if allowed != path and allowed not in path.parents:
        raise PermissionError("attachment path escaped messenger storage")
    if not path.is_file():
        raise FileNotFoundError("attachment is not available locally")
    return path, {"index":int(row["attachment_index"]),"name":str(row["name"]),"mime":str(row["mime"]),"size":int(row["size"] or 0),"sha256":str(row["sha256"] or "")}


def _persist_plain_attachments(object_id: str, attachments: list[dict[str, Any]]) -> None:
    for index,item in enumerate(attachments[:MAX_MESSAGE_ATTACHMENTS]):
        src=Path(str(item.get("path") or ""))
        if not src.is_file():
            continue
        name=_safe_attachment_name(str(item.get("name") or src.name))
        target=_attachment_dir(object_id)/f"{index:02d}_{name}"
        if src.resolve()!=target.resolve():
            shutil.copy2(src,target)
        digest=hashlib.sha256(target.read_bytes()).hexdigest()
        _save_attachment_record(object_id,index,name=name,mime=str(item.get("mime") or "application/octet-stream"),size=target.stat().st_size,sha256=digest,local_path=str(target))


def _remember_self_public_keys(raw: Any) -> list[dict[str,str]]:
    items=[]; seen=set()
    for item in raw if isinstance(raw,list) else []:
        if not isinstance(item,dict): continue
        did=str(item.get("device_id") or "").strip(); key=str(item.get("public_key_b64") or "").strip()
        if not key or key in seen: continue
        seen.add(key); items.append({"device_id":did,"public_key_b64":key})
    if items:
        _state_set("self_public_keys",items); _state_set("self_public_keys_ts",int(time.time()))
    return items


def _cached_self_public_keys(identity: BridgeIdentity) -> list[dict[str,str]]:
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    raw = _state_get("self_public_keys", [])
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        did = str(item.get("device_id") or "").strip()
        public_key = str(item.get("public_key_b64") or "").strip()
        if not public_key or public_key in seen:
            continue
        seen.add(public_key)
        items.append({"device_id": did, "public_key_b64": public_key})
    if identity.public_key_b64 and identity.public_key_b64 not in seen:
        items.append({"device_id": identity.device_id, "public_key_b64": identity.public_key_b64})
    return items


async def _self_public_keys(client: Any, bot: Any, identity: BridgeIdentity, *, force: bool=False) -> list[dict[str,str]]:
    cached=_cached_self_public_keys(identity); ts=int(_state_get("self_public_keys_ts",0) or 0)
    if cached and not force and int(time.time())-ts <= SELF_KEY_CACHE_SEC:
        return cached
    rid=request_id("keys")
    sent_id=await _send_packet(client,bot,{"type":"device_keys_request","request_id":rid,"auth":identity.auth_packet()})
    reply=await _wait_for(client,bot,lambda packet: packet.get("request_id")==rid and packet.get("type") in {"device_keys","error"},min_id=sent_id,timeout=60,identity=identity)
    if reply.get("type")=="error":
        return cached
    return _remember_self_public_keys(reply.get("public_keys")) or cached


def _decorate_message(item: dict[str, Any], key: str = "") -> dict[str, Any]:
    from ztmsg import process_ztmsg_text

    raw_text = str(item.get("text") or "")
    use_key = _zt_message_key(key) if _zt_auto_decrypt_enabled() else ""
    model = process_ztmsg_text(raw_text, use_key).to_dict()
    if model.get("is_encrypted"):
        try:
            from ztmsg import audit_ztmsg
            audit_ztmsg("noxis_messenger", item.get("peer_uid", ""), item.get("object_id", ""), model)
        except Exception:
            pass
    out = dict(item)
    out["raw_text"] = raw_text
    out["display_text"] = str(model.get("display_text") or "")
    out["text"] = out["display_text"]
    out["is_encrypted"] = bool(model.get("is_encrypted"))
    out["encrypted"] = bool(model.get("is_encrypted"))
    out["encryption_format"] = str(model.get("encryption_format") or "")
    out["decrypted"] = bool(model.get("decrypted"))
    out["needs_key"] = bool(model.get("needs_key"))
    out["ztmsg_error"] = str(model.get("error") or "")
    out["attachments"] = _attachment_models(str(item.get("object_id") or ""))
    return out


def history(peer_uid: str, limit: int = 250, key: str = "") -> list[dict[str, Any]]:
    """Return one chronological stream while preserving raw encrypted text."""
    _init_db()
    lim = max(1, min(int(limit or 250), 2000))
    with _connect() as con:
        rows = con.execute(
            """
            SELECT id,object_id,peer_uid,sender_uid,direction,text,status,created_at,updated_at,server_cursor
            FROM messages WHERE peer_uid=?
            """,
            (str(peer_uid),),
        ).fetchall()
    items = [dict(row) for row in rows]
    confirmed = [item for item in items if int(item.get("server_cursor") or 0) > 0]
    legacy = [item for item in items if int(item.get("server_cursor") or 0) <= 0 and str(item.get("status") or "") not in {"sending", "failed"}]
    pending = [item for item in items if int(item.get("server_cursor") or 0) <= 0 and str(item.get("status") or "") in {"sending", "failed"}]
    confirmed.sort(key=lambda item: (int(item.get("server_cursor") or 0), int(item.get("id") or 0)))
    legacy.sort(key=lambda item: int(item.get("id") or 0))
    pending.sort(key=lambda item: int(item.get("id") or 0))
    ordered = confirmed + legacy + pending if confirmed else legacy + pending
    return [_decorate_message({key_name: value for key_name, value in item.items() if key_name != "id"}, key) for item in ordered[-lim:]]


def message_by_object_id(object_id: str, key: str = "") -> dict[str, Any] | None:
    _init_db()
    with _connect() as con:
        row = con.execute(
            "SELECT id,object_id,peer_uid,sender_uid,direction,text,status,created_at,updated_at,server_cursor FROM messages WHERE object_id=? LIMIT 1",
            (str(object_id or ""),),
        ).fetchone()
    return _decorate_message(dict(row), key) if row else None


def local_message_watermark() -> int:
    _init_db()
    with _connect() as con:
        row = con.execute("SELECT COALESCE(MAX(id),0) FROM messages").fetchone()
    return int(row[0] or 0) if row else 0


def incoming_messages_after(local_id: int, key: str = "") -> list[dict[str, Any]]:
    _init_db()
    with _connect() as con:
        rows = con.execute(
            "SELECT id,object_id,peer_uid,sender_uid,direction,text,status,created_at,updated_at,server_cursor FROM messages WHERE id>? AND direction='in' ORDER BY id",
            (max(0, int(local_id or 0)),),
        ).fetchall()
    return [_decorate_message(dict(row), key) for row in rows]


def _cfg_raw() -> dict[str, Any]:
    if load_config is None:
        return {}
    try:
        return dict(load_config().raw or {})
    except Exception:
        return {}


def settings() -> dict[str, Any]:
    cfg = _cfg_raw()
    remembered = _clean_session_name(str(_state_get("working_telegram_session", "") or ""))
    # active_session is the global source of truth.  Older builds stored a
    # separate Messenger session; keep it only as a fallback so a stale value
    # can no longer override a Telegram session that is visibly working in the
    # rest of NØXIS.
    sessions = available_sessions()
    inventory = set(sessions)
    active = _clean_session_name(str(cfg.get("active_session") or ""))
    selected = active if active and active in inventory else ""
    if not selected:
        explicit = _clean_session_name(str(cfg.get("noxis_messenger_session") or ""))
        selected = explicit if explicit and explicit in inventory else ""
    if not selected and remembered in inventory:
        selected = remembered
    if not selected:
        selected = sessions[0] if sessions else ""
    primary = "telegram"
    return {
        "bot_username": str(
            cfg.get("noxis_bridge_bot_username")
            or cfg.get("noxis_messenger_bot_username")
            or DEFAULT_BOT_USERNAME
        ),
        "display_name": str(cfg.get("noxis_messenger_display_name") or "NØXIS User"),
        "session": selected,
        "enabled": bool(cfg.get("noxis_messenger_enabled", True)),
        "transport_primary": primary,
    }


def save_settings(values: Dict[str, Any]) -> dict[str, Any]:
    if write_config_values is None:
        raise RuntimeError("NØXIS config backend is unavailable")
    updates: dict[str, Any] = {}
    if "bot_username" in values:
        bot = str(values.get("bot_username") or "").strip()
        if bot and not bot.startswith("@"):
            bot = "@" + bot
        updates["noxis_bridge_bot_username"] = bot
        # Keep the old key synchronized for compatibility with v0.5.2 overlays.
        updates["noxis_messenger_bot_username"] = bot
    if "display_name" in values:
        updates["noxis_messenger_display_name"] = str(values.get("display_name") or "NØXIS User").strip()[:120] or "NØXIS User"
    if "session" in values:
        clean_session = _clean_session_name(str(values.get("session") or ""))
        # v0.6.5 has one authoritative Telegram account for both Telegram Chat
        # and the bot-backed internal Messenger. Keeping two selected-session
        # keys caused UI/live races after account switches.
        updates["noxis_messenger_session"] = clean_session
        updates["active_session"] = clean_session
    if "enabled" in values:
        updates["noxis_messenger_enabled"] = bool(values.get("enabled"))
    if "transport_primary" in values:
        primary = str(values.get("transport_primary") or "telegram").strip().lower()
        if primary not in {"telegram"}:
            raise ValueError("transport_primary must be telegram")
        updates["noxis_transport_primary"] = primary
    write_config_values(updates)
    return settings()


_MESSENGER_PASSWORD_STATE_KEY = "messenger_password_hash"
_MESSENGER_PASSWORD_ROUNDS = 260_000


def _messenger_auth_path() -> Path:
    return _root() / "messenger_auth.json"


def _read_messenger_password_hash() -> str:
    path = _messenger_auth_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        value = str(raw.get("password_hash") or "") if isinstance(raw, dict) else ""
        if value:
            return value
    except Exception:
        pass
    # One-time migration from v0.5.x where the password lived in client.db.
    candidates = [_root() / "client.db", *sorted(_root().glob("client-*.db"))]
    for db_path in candidates:
        if not db_path.is_file():
            continue
        try:
            with sqlite3.connect(str(db_path), timeout=5) as con:
                row = con.execute("SELECT value FROM state WHERE key=?", (_MESSENGER_PASSWORD_STATE_KEY,)).fetchone()
            if not row:
                continue
            value = json.loads(str(row[0]))
            value = str(value or "")
            if value:
                _write_messenger_password_hash(value)
                return value
        except Exception:
            continue
    return ""


def _write_messenger_password_hash(value: str) -> None:
    path = _messenger_auth_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{secrets.token_hex(4)}.tmp")
    try:
        tmp.write_text(json.dumps({"password_hash": str(value or "")}, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass


def messenger_password_configured() -> bool:
    return bool(_read_messenger_password_hash().strip())


def _messenger_password_hash(password: str, salt: bytes | None = None) -> str:
    raw = str(password or "")
    if len(raw) < 4:
        raise ValueError("Пароль Messenger должен содержать минимум 4 символа.")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt, _MESSENGER_PASSWORD_ROUNDS, dklen=32)
    return f"pbkdf2_sha256${_MESSENGER_PASSWORD_ROUNDS}${salt.hex()}${digest.hex()}"


def set_messenger_password(password: str) -> None:
    _write_messenger_password_hash(_messenger_password_hash(password))


def verify_messenger_password(password: str) -> bool:
    encoded = _read_messenger_password_hash()
    if not encoded:
        return False
    try:
        scheme, rounds_text, salt_hex, expected_hex = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        rounds = int(rounds_text)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
        actual = hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"), salt, rounds, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def _sessions_root() -> Path:
    if get_paths is not None:
        paths = get_paths()
        candidate = getattr(paths, "sessions_dir", None)
        if candidate:
            return Path(candidate)
        return Path(paths.data_root) / "sessions"
    return _root() / "sessions"


def _clean_session_name(value: str) -> str:
    raw = str(value or "").strip().replace("\\", "/")
    raw = raw.rsplit("/", 1)[-1]
    if raw.endswith(".session"):
        raw = raw[:-8]
    raw = re.sub(r"[^0-9A-Za-z_.-]+", "_", raw).strip("._")
    return raw[:120]


def available_sessions() -> list[str]:
    if core_list_sessions is not None:
        try:
            return [
                _clean_session_name(str(item.name or ""))
                for item in core_list_sessions()
                if _clean_session_name(str(item.name or ""))
            ]
        except Exception:
            pass
    root = _sessions_root()
    root.mkdir(parents=True, exist_ok=True)
    out: list[tuple[float, str]] = []
    for path in root.glob("*.session"):
        if not path.is_file():
            continue
        try:
            out.append((path.stat().st_mtime, path.stem))
        except Exception:
            out.append((0.0, path.stem))
    out.sort(key=lambda item: (-item[0], item[1].lower()))
    return [name for _mtime, name in out]


def _session_candidates(preferred: str = "") -> list[str]:
    cfg = _cfg_raw()
    remembered = str(_state_get("working_telegram_session", "") or "")
    candidates: list[str] = []
    # The globally active Telegram session wins.  preferred is kept first only
    # when a caller explicitly asks for a particular session, but every failed
    # candidate falls through to the working/global/session inventory.
    for raw in (preferred, str(cfg.get("active_session") or ""), remembered, str(cfg.get("noxis_messenger_session") or "")):
        clean = _clean_session_name(raw)
        if clean and clean not in candidates:
            candidates.append(clean)
    for raw in available_sessions():
        clean = _clean_session_name(raw)
        if clean and clean not in candidates:
            candidates.append(clean)
    return candidates


def _remember_working_session(clean: str) -> None:
    clean = _clean_session_name(clean)
    if not clean:
        return
    _state_set("working_telegram_session", clean)
    if write_config_values is None:
        return
    cfg = _cfg_raw()
    updates: dict[str, Any] = {}
    if _clean_session_name(str(cfg.get("active_session") or "")) != clean:
        updates["active_session"] = clean
    if _clean_session_name(str(cfg.get("noxis_messenger_session") or "")) != clean:
        updates["noxis_messenger_session"] = clean
    if updates:
        try:
            write_config_values(updates)
        except Exception:
            pass


def _require_legacy() -> Any:
    if legacy is None:
        raise RuntimeError("NØXIS Telegram backend is unavailable")
    return legacy


async def _telegram_client(session_name: str):
    helper = _require_legacy()
    candidates = _session_candidates(session_name)
    if not candidates:
        raise ValueError("Не найдено ни одной Telegram-сессии. Выполните вход в Telegram.")
    errors: list[str] = []
    for clean in candidates:
        client = None
        try:
            client = await helper._telegram_client(clean)
            if not await client.is_user_authorized():
                raise RuntimeError("сессия не авторизована")
            _remember_working_session(clean)
            return client, clean
        except Exception as exc:
            errors.append(f"{clean}: {type(exc).__name__}")
            if client is not None:
                try:
                    await client.disconnect()
                except Exception:
                    pass
    detail = ", ".join(errors[-5:])
    raise RuntimeError("Не найдена рабочая Telegram-сессия." + (f" Проверены: {detail}" if detail else ""))


async def _telegram_client_exact(session_name: str):
    helper = _require_legacy()
    clean = _clean_session_name(session_name)
    if not clean:
        raise ValueError("Выберите Telegram-сессию.")
    if clean not in set(available_sessions()):
        raise ValueError("Выбранная Telegram-сессия не найдена.")
    client = None
    try:
        client = await helper._telegram_client(clean)
        if not await client.is_user_authorized():
            raise RuntimeError("Сессия Telegram не авторизована.")
        return client, clean
    except Exception:
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass
        raise


async def _run_on_unified_live(session_name: str, callback: Any, *, timeout: float = 120.0) -> tuple[bool, Any, str]:
    """Fallback is allowed only before the callback takes ownership of a request."""
    clean = _clean_session_name(session_name) or _clean_session_name(str(settings().get("session") or ""))
    if not clean:return False,None,""
    try:
        from tgexport_core.telegram_live import LiveUnavailableError, manager as _live_manager
    except ImportError:
        return False,None,clean
    live=_live_manager()
    desired=live.desired_session()
    if desired and desired!=clean:return False,None,clean
    live.ensure_session(clean)
    ready=await asyncio.to_thread(live.wait_until_ready,clean,min(4.0,max(.5,float(timeout))))
    if not ready:return False,None,clean
    started=threading.Event()
    async def invoke(client,session):
        started.set()
        return await callback(client,session)
    try:
        if hasattr(live,'submit_with_client'):
            future=live.submit_with_client(invoke,session_name=clean)
            value=await asyncio.wait_for(asyncio.wrap_future(future),max(.01,float(timeout)))
        else:
            value=await asyncio.to_thread(live.run_with_client,invoke,timeout=timeout,session_name=clean)
        return True,value,clean
    except LiveUnavailableError:
        if started.is_set():raise
        return False,None,clean


async def resolve_session_account(session_name: str, bot_username: str = "") -> dict[str, Any]:
    """Inspect a Telegram session and resolve its transport-bound NØXIS account."""
    async def inspect(client,clean):
        me=await client.get_me()
        tg_id=str(getattr(me,'id','') or '')
        username=str(getattr(me,'username','') or '').strip()
        full_name=' '.join(str(getattr(me,key,'') or '').strip() for key in ('first_name','last_name')).strip()
        return tg_id,username,full_name
    used,details,clean=await _run_on_unified_live(session_name,inspect,timeout=30)
    if not used:
        client,clean=await _telegram_client_exact(session_name)
        try:details=await inspect(client,clean)
        finally:
            with contextlib.suppress(Exception):await client.disconnect()
    tg_id,username,full_name=details
    route = await noxis_route_account_info(transport="telegram", session_name=clean)
    account = route.get("account") if isinstance(route.get("account"), dict) else {}
    return {
        "ok": True,
        "session": clean,
        "telegram": {"id": tg_id, "username": username, "display_name": full_name or (("@" + username) if username else clean)},
        "linked": bool(route.get("linked")),
        "account": account,
        "transport": "telegram",
    }


async def _bind_current_transport_with_password(
    identity: BridgeIdentity,
    *,
    transport: str,
    session_name: str,
    password: str,
) -> dict[str, Any]:
    """Re-issue stale device credentials while binding the selected route."""
    secret = str(password or "")
    if not secret:
        raise ValueError("Введите пароль NØXIS для переподтверждения устройства.")
    route = _selected_transport(transport)

    # Backward-compatible repair first: if this NØXIS account is already bound
    # to an authorized Telegram session, use the existing route-login RPC to
    # rotate the device token, then retry the ordinary VK bind. This works even
    # against a server that predates ``transport.bind.password``.

    bootstrap_id = request_id("bindbootstrap")
    bootstrap = await _rpc_exchange(
        {"type": "auth.bootstrap", "request_id": bootstrap_id},
        {"auth.bootstrap", "error"},
        session_name=session_name,
        transport=route,
        timeout=60,
        identity=identity,
    )
    if bootstrap.get("type") == "error":
        raise RuntimeError(str(bootstrap.get("message") or bootstrap.get("code") or "auth bootstrap failed"))
    key = bootstrap.get("key") if isinstance(bootstrap.get("key"), dict) else {}
    server_public = str(key.get("public_key_b64") or "").strip()
    if not server_public:
        raise RuntimeError("NØXIS Server did not provide an authentication key.")
    sealed = seal_credentials(
        server_public,
        login="",
        password=secret,
        extra={"user_id": str(identity.server_user_id or "")},
    )
    secret = ""
    rid = request_id("bindrepair")
    reply = await _rpc_exchange(
        {
            "type": "transport.bind.password",
            "request_id": rid,
            "sealed": sealed,
            "user_id": str(identity.server_user_id or ""),
            "device_id": identity.device_id,
            "public_key_b64": identity.public_key_b64,
            "device_label": platform.node()[:120],
            "platform": platform_key(),
            "client_version": BRIDGE_VERSION,
            "session_id": "nxs_" + uuid.uuid4().hex,
        },
        {"account.session", "error"},
        session_name=session_name,
        transport=route,
        timeout=120,
        identity=identity,
    )
    if reply.get("type") == "error":
        raise RuntimeError(str(reply.get("message") or reply.get("code") or "Не удалось переподтвердить устройство."))
    box = reply.get("session_box") if isinstance(reply.get("session_box"), dict) else None
    if box is None:
        raise RuntimeError("NØXIS Server returned no sealed device session.")
    session = open_session_for_identity(identity, box)
    account = dict(reply.get("account") or {}) if isinstance(reply.get("account"), dict) else {}
    account.update({
        "user_id": str(session.get("user_id") or account.get("user_id") or identity.server_user_id),
        "device_id": str(session.get("device_id") or identity.device_id),
        "device_token": str(session.get("device_token") or ""),
        "invite_code": str(session.get("invite_code") or account.get("invite_code") or identity.invite_code),
        "login": "",
        "display_name": str(session.get("display_name") or account.get("display_name") or identity.display_name),
    })
    if not account["user_id"] or not account["device_token"]:
        raise RuntimeError("NØXIS device session is incomplete after credential repair.")
    repaired = update_registered_identity(identity, account)
    payload = repaired.to_dict(); payload.pop("format", None); payload["account_login"] = ""
    repaired = BridgeIdentity(**payload)
    save_identity(repaired)
    stash_noxis_identity_profile(repaired)
    with contextlib.suppress(Exception):
        await presence_heartbeat(online=True, transport=route, session_name=session_name)
    return {
        "ok": True,
        "linked": True,
        "transport": route,
        "credentials_repaired": True,
        "status": public_status(identity=repaired, session=session_name),
    }


async def bind_current_transport(*, transport: str = "", session_name: str = "", password: str = "") -> dict[str, Any]:
    identity = load_identity()
    if identity is None or not identity.server_user_id:
        raise RuntimeError("Сначала войдите в NØXIS через уже привязанную Telegram-сессию.")
    route = _selected_transport(transport)
    if not identity.device_token:
        if str(password or ""):
            return await _bind_current_transport_with_password(
                identity,
                transport=route,
                session_name=session_name,
                password=str(password or ""),
            )
        raise RuntimeError(
            "NØXIS device session устарела. Для безопасной перепривязки введите пароль NØXIS; "
            "после этого device credentials будут обновлены автоматически."
        )
    rid = request_id("bindroute")
    reply = await _rpc_exchange(
        {"type": "transport.bind", "request_id": rid, "auth": identity.auth_packet()},
        {"transport.bound", "error"}, session_name=session_name, transport=route, identity=identity, timeout=90,
    )
    if reply.get("type") == "error":
        message = str(reply.get("message") or reply.get("code") or "Не удалось привязать transport session.")
        if "invalid device credentials" in message.lower():
            if str(password or ""):
                return await _bind_current_transport_with_password(
                    identity,
                    transport=route,
                    session_name=session_name,
                    password=str(password or ""),
                )
            raise RuntimeError(
                "NØXIS device session устарела. Для безопасной перепривязки введите пароль NØXIS; "
                "после этого device credentials будут обновлены автоматически."
            )
        raise RuntimeError(message)
    with contextlib.suppress(Exception):
        await presence_heartbeat(online=True, transport=route, session_name=session_name)
    return {"ok": True, "linked": True, "transport": route, "status": public_status(identity=identity, session=session_name)}


async def select_messenger_session(session_name: str) -> dict[str, Any]:
    """Select a Telegram transport session without silently binding it.

    Transport-session selection and NØXIS-account binding are intentionally
    separate operations.  A user may keep dozens of Telegram identities on
    one device; linking a new identity to the active NØXIS account is explicit
    from "Сессии и вход" via :func:`bind_current_transport`.
    """
    _init_db()
    clean = _clean_session_name(session_name)
    if not clean:
        raise ValueError("Telegram session is required")
    save_settings({"session": clean})
    info = await resolve_session_account(clean)
    current = load_identity()
    return {
        "ok": True,
        "linked": bool(info.get("linked")),
        "session_info": info,
        "status": public_status(identity=current, session=clean),
        "contacts": list_contacts_local() if (current and current.device_token) else [],
    }


def _update_session_candidates(preferred: str = "") -> list[str]:
    """Return saved sessions in update-check priority order without changing app state."""
    return _session_candidates(preferred)




def _selected_transport(explicit: str = "") -> str:
    if explicit and explicit != "telegram":
        raise ValueError("Only Telegram is supported")
    return "telegram"



def require_telegram_auxiliary_channel() -> None:
    return None













async def transport_status() -> dict[str, Any]:
    cfg = settings()
    result: dict[str, Any] = {"primary": _selected_transport(), "telegram": {}}
    started = time.monotonic()
    selected_session = _clean_session_name(str(cfg.get("session") or ""))
    # Prefer the already-running unified Telethon watcher. Opening a second
    # Telegram client merely to paint a status badge caused avoidable RPC/load
    # and session-lock churn every time Messenger/Settings refreshed.
    try:
        from tgexport_core.telegram_live import manager as telegram_live_manager
        live = telegram_live_manager().status()
    except Exception:
        live = {}
    live_session = _clean_session_name(str(live.get("connected_session") or "")) if isinstance(live, dict) else ""
    if selected_session and live_session == selected_session and bool(live.get("connected")):
        result["telegram"] = TransportStatus(
            "telegram", TransportHealth.CONNECTED, rtt_ms=0,
            last_success_at=int(time.time()), detail=selected_session,
        ).to_dict()
        result["telegram"]["shared_live"] = True
    else:
        try:
            if selected_session:
                client, clean = await _telegram_client_exact(selected_session)
            else:
                client, clean = await _telegram_client("")
            try:
                await client.get_me()
                result["telegram"] = TransportStatus("telegram", TransportHealth.CONNECTED, rtt_ms=int((time.monotonic()-started)*1000), last_success_at=int(time.time()), detail=clean).to_dict()
            finally:
                try: await client.disconnect()
                except Exception: pass
        except Exception as exc:
            result["telegram"] = TransportStatus("telegram", TransportHealth.AUTH_REQUIRED if not available_sessions() else TransportHealth.OFFLINE, detail=type(exc).__name__).to_dict()
    return result





async def transport_tick(session_name: str = "") -> dict[str, Any]:
    return {"ok": True, "transport": "telegram", "skipped": True, "changed": False, "packets": 0}











async def _rpc_exchange(
    packet: Dict[str, Any],
    expected_types: Iterable[str],
    *,
    session_name: str = "",
    transport: str = "",
    timeout: float = 90.0,
    identity: Optional[BridgeIdentity] = None,
    prefer_file_packet: bool = False,
) -> Dict[str, Any]:
    """Send one application RPC via the explicitly selected transport.

    There is deliberately no automatic failover. A caller/UI must change
    ``transport_primary`` first, matching the v0.8 product requirement.
    """
    route = _selected_transport(transport)
    expected = {str(x) for x in expected_types}
    if route == "telegram":
        async def on_live(client,clean):
            bot=await _bot_entity(client)
            if packet.get('request_id') and callable(getattr(client,'add_event_handler',None)):
                from noxis_telegram_rpc import broker
                sender=_send_file_packet if prefer_file_packet else _send_packet
                receiver=broker(client,bot)
                reply,cleanup=await receiver.exchange(packet,expected,sender,_collect_packets,timeout)
                _process_packet(reply,identity)
                receiver.queue_cleanup(_delete_messages,cleanup)
                return reply
            sent_id=await (_send_file_packet(client,bot,packet) if prefer_file_packet else _send_packet(client,bot,packet))
            return await _wait_for(client,bot,lambda item:str(item.get('type') or '') in expected and
                (not packet.get('request_id') or item.get('request_id')==packet.get('request_id')),
                min_id=sent_id,timeout=timeout,identity=identity)
        used,result,clean=await _run_on_unified_live(session_name,on_live,timeout=timeout)
        if used:return result
        from noxis_telegram_transport import TelegramTransport
        tg=TelegramTransport(session_name=clean or session_name,identity=identity)
        try:
            await tg.start()
            sent_id=await tg.send(packet,prefer_file_packet=prefer_file_packet)
            return await tg.wait_for(lambda item:str(item.get('type') or '') in expected and
                (not packet.get('request_id') or item.get('request_id')==packet.get('request_id')),
                min_id=sent_id,timeout=timeout)
        finally:
            await tg.stop()




async def noxis_route_account_info(*, transport: str = "", session_name: str = "") -> dict[str, Any]:
    """Resolve a NØXIS account from the authenticated Telegram route.

    No NØXIS login is transmitted. The transport identity is only a locator; the
    server-owned NX user id remains the real Messenger identity.
    """
    identity = ensure_identity(settings().get("display_name") or "NØXIS User")
    rid = request_id("routeinfo")
    reply = await _rpc_exchange(
        {"type": "account.route.lookup", "request_id": rid},
        {"account.route.info", "error"},
        session_name=session_name, transport=transport, identity=identity, timeout=90,
    )
    if reply.get("type") == "error":
        raise RuntimeError(str(reply.get("message") or reply.get("code") or "route account lookup failed"))
    account = reply.get("account") if isinstance(reply.get("account"), dict) else {}
    return {
        "ok": True,
        "linked": bool(reply.get("linked")),
        "transport": str(reply.get("transport") or _selected_transport(transport)),
        "account": account,
    }


async def noxis_route_account_auth(
    password: str,
    *,
    register_new: bool = False,
    setup_legacy: bool = False,
    display_name: str = "",
    transport: str = "",
    session_name: str = "",
    post_auth: bool = True,
    force_reauth: bool = False,
) -> dict[str, Any]:
    secret = str(password or "")
    if not secret:
        raise ValueError("Введите пароль NØXIS.")
    if force_reauth:
        session_name = _clean_session_name(session_name)
        if not session_name:
            raise ValueError("Выберите Telegram-сессию для повторной проверки.")
    global _DEVICE_SESSION_EPOCH
    with _DEVICE_SESSION_LOCK:
        _DEVICE_SESSION_EPOCH += 1
        session_epoch = _DEVICE_SESSION_EPOCH

    info = await noxis_route_account_info(transport=transport, session_name=session_name)
    linked = bool(info.get("linked"))
    account_info = info.get("account") if isinstance(info.get("account"), dict) else {}
    if register_new and linked:
        raise ValueError("Эта Telegram-сессия уже привязана к NØXIS. Используйте вход по паролю.")
    if not register_new and not linked:
        raise ValueError("Эта Telegram-сессия ещё не привязана к NØXIS. Создайте аккаунт или привяжите сессию из активного NØXIS-профиля.")
    if setup_legacy and not linked:
        raise ValueError("Legacy NØXIS account для этой transport-сессии не найден.")

    if linked:
        uid = str(account_info.get("user_id") or "").strip()
        if not uid:
            raise RuntimeError("NØXIS Server did not return the linked user id.")
        identity = select_noxis_user_identity(uid, str(account_info.get("display_name") or display_name or ""))
    else:
        # Registration of a genuinely new account must not reuse E2EE keys from
        # another logged-out NØXIS profile on this device.
        identity = rotate_identity(str(display_name or settings().get("display_name") or "NØXIS User"), reason="noxis-route-register")

    previous_identity = identity
    if force_reauth:
        payload = identity.to_dict(); payload.pop("format", None)
        payload.update(device_id="nxdev_" + uuid.uuid4().hex, device_token="")
        identity = BridgeIdentity(**payload)

    bootstrap_id = request_id("bootstrap")
    bootstrap = await _rpc_exchange(
        {"type": "auth.bootstrap", "request_id": bootstrap_id},
        {"auth.bootstrap", "error"},
        session_name=session_name, transport=transport, timeout=60, identity=identity,
    )
    if bootstrap.get("type") == "error":
        raise RuntimeError(str(bootstrap.get("message") or bootstrap.get("code") or "auth bootstrap failed"))
    key = bootstrap.get("key") if isinstance(bootstrap.get("key"), dict) else {}
    server_public = str(key.get("public_key_b64") or "")
    if not server_public:
        raise RuntimeError("NØXIS Server did not provide an authentication key.")

    sealed = seal_credentials(
        server_public, login="", password=secret,
        extra={"display_name": str(display_name or account_info.get("display_name") or identity.display_name)},
    )
    secret = ""
    if setup_legacy:
        packet_type = "account.route.setup_password"
    else:
        packet_type = "account.route.register" if register_new else "account.route.login"
    rid = request_id("routeauth")
    reply = await _rpc_exchange({
        "type": packet_type, "request_id": rid, "sealed": sealed,
        "display_name": str(display_name or account_info.get("display_name") or identity.display_name),
        "device_id": identity.device_id, "public_key_b64": identity.public_key_b64,
        "device_label": platform.node()[:120], "platform": platform_key(), "client_version": BRIDGE_VERSION,
        "session_id": "nxs_" + uuid.uuid4().hex,
    }, {"account.session", "error"}, session_name=session_name, transport=transport, timeout=120, identity=identity)
    if reply.get("type") == "error":
        raise RuntimeError(str(reply.get("message") or reply.get("code") or "NØXIS transport authentication failed"))
    box = reply.get("session_box") if isinstance(reply.get("session_box"), dict) else None
    if box is None:
        raise RuntimeError("NØXIS Server returned no sealed device session.")
    session = open_session_for_identity(identity, box)
    account = dict(reply.get("account") or {}) if isinstance(reply.get("account"), dict) else {}
    account.update({
        "user_id": str(session.get("user_id") or account.get("user_id") or ""),
        "device_id": str(session.get("device_id") or identity.device_id),
        "device_token": str(session.get("device_token") or ""),
        "invite_code": str(session.get("invite_code") or account.get("invite_code") or ""),
        "login": "",
        "display_name": str(session.get("display_name") or account.get("display_name") or identity.display_name),
    })
    if not account["user_id"] or not account["device_token"]:
        raise RuntimeError("NØXIS device session is incomplete.")
    if linked and account["user_id"] != str(account_info.get("user_id") or ""):
        raise RuntimeError("Сервер вернул другой аккаунт. Повторите проверку Telegram-сессии.")
    if str(session.get("device_id") or "") != identity.device_id:
        raise RuntimeError("Сервер вернул сессию другого устройства.")
    with _DEVICE_SESSION_LOCK:
        if session_epoch != _DEVICE_SESSION_EPOCH:
            raise RuntimeError("Вход отменён: состояние сессии изменилось. Повторите вход при необходимости.")
        active = load_identity()
        if active and active.server_user_id and active.server_user_id != account["user_id"]:
            stash_noxis_identity_profile(active)
        identity = update_registered_identity(identity, account)
        payload = identity.to_dict(); payload.pop("format", None); payload["account_login"] = ""
        identity = BridgeIdentity(**payload); save_identity(identity); stash_noxis_identity_profile(identity)
        if force_reauth:
            save_device_session(previous_identity, identity)
        save_settings({"display_name": identity.display_name, **({"session":session_name} if force_reauth else {})})
    _init_db()
    if post_auth:
        try:
            await noxis_device_resume(transport=transport, session_name=session_name)
        except Exception:
            pass
        try:
            await sync_pending_messages(session_name, transport=transport)
        except Exception:
            pass
    return {"ok": True, "status": public_status(identity=identity), "account": account, "route": info}


async def noxis_route_account_register(password: str, display_name: str = "", *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    return await noxis_route_account_auth(password, register_new=True, display_name=display_name, transport=transport, session_name=session_name)


async def noxis_route_account_login(password: str, *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    return await noxis_route_account_auth(password, register_new=False, transport=transport, session_name=session_name)


async def noxis_route_account_reauthorize(password: str, *, session_name: str) -> dict[str, Any]:
    return await noxis_route_account_auth(password, transport="telegram", session_name=session_name,
                                          force_reauth=True, post_auth=False)


async def noxis_route_account_setup_legacy(password: str, display_name: str = "", *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    return await noxis_route_account_auth(password, setup_legacy=True, display_name=display_name, transport=transport, session_name=session_name)


async def noxis_account_auth(login: str, password: str, *, register_new: bool = False, display_name: str = "", transport: str = "", session_name: str = "", operation: str = "") -> dict[str, Any]:
    account_login = str(login or "").strip()
    if not account_login or not str(password or ""):
        raise ValueError("Введите NØXIS login и password.")
    identity = activate_noxis_login_profile(account_login, display_name or settings().get("display_name") or "NØXIS User")
    bootstrap_id = request_id("bootstrap")
    bootstrap = await _rpc_exchange({"type":"auth.bootstrap","request_id":bootstrap_id}, {"auth.bootstrap","error"}, session_name=session_name, transport=transport, timeout=60, identity=identity)
    if bootstrap.get("type") == "error":
        raise RuntimeError(str(bootstrap.get("message") or bootstrap.get("code") or "auth bootstrap failed"))
    key = bootstrap.get("key") if isinstance(bootstrap.get("key"), dict) else {}
    server_public = str(key.get("public_key_b64") or "")
    if not server_public:
        raise RuntimeError("NØXIS Server did not provide an authentication key.")
    sealed = seal_credentials(server_public, login=account_login, password=str(password or ""), extra={"display_name": str(display_name or identity.display_name)})
    password = ""
    rid = request_id("account")
    packet_type = str(operation or ("account.register" if register_new else "account.login")).strip()
    if packet_type not in {"account.register", "account.login", "device.register"}:
        raise ValueError("Unsupported NØXIS account authentication operation")
    packet = {
        "type": packet_type,
        "request_id": rid, "sealed": sealed,
        "display_name": str(display_name or identity.display_name),
        "device_id": identity.device_id, "public_key_b64": identity.public_key_b64,
        "device_label": platform.node()[:120], "platform": platform_key(), "client_version": BRIDGE_VERSION,
        "session_id": "nxs_" + uuid.uuid4().hex,
    }
    reply = await _rpc_exchange(packet, {"account.session","error"}, session_name=session_name, transport=transport, timeout=120, identity=identity)
    if reply.get("type") == "error":
        raise RuntimeError(str(reply.get("message") or reply.get("code") or "NØXIS account authentication failed"))
    box = reply.get("session_box") if isinstance(reply.get("session_box"), dict) else None
    if box is None:
        raise RuntimeError("NØXIS Server returned no sealed device session.")
    session = open_session_for_identity(identity, box)
    account = dict(reply.get("account") or {}) if isinstance(reply.get("account"), dict) else {}
    account.update({
        "user_id": str(session.get("user_id") or account.get("user_id") or ""),
        "device_id": str(session.get("device_id") or identity.device_id),
        "device_token": str(session.get("device_token") or ""),
        "invite_code": str(session.get("invite_code") or account.get("invite_code") or ""),
        "login": str(session.get("login") or account.get("login") or account_login),
        "display_name": str(session.get("display_name") or account.get("display_name") or identity.display_name),
    })
    if not account["user_id"] or not account["device_token"]:
        raise RuntimeError("NØXIS device session is incomplete.")
    identity = update_registered_identity(identity, account)
    save_settings({"display_name": identity.display_name, "transport_primary": _selected_transport(transport)})
    _init_db()
    resume_info: dict[str, Any] = {}
    sync_info: dict[str, Any] = {}
    try:
        resume_info = await noxis_device_resume(transport=transport, session_name=session_name)
    except Exception:
        resume_info = {"ok": False}
    try:
        sync_info = await sync_pending_messages(session_name, transport=transport)
    except Exception:
        sync_info = {"ok": False}
    return {"ok": True, "status": public_status(identity=identity), "account": account, "resume": resume_info, "sync": sync_info}


async def noxis_account_register(login: str, password: str, display_name: str = "", *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    return await noxis_account_auth(login, password, register_new=True, display_name=display_name, transport=transport, session_name=session_name)


async def noxis_account_login(login: str, password: str, *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    return await noxis_account_auth(login, password, register_new=False, transport=transport, session_name=session_name)


async def noxis_device_register(login: str, password: str, *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    return await noxis_account_auth(
        login, password, register_new=False, transport=transport, session_name=session_name, operation="device.register"
    )


async def noxis_claim_legacy(login: str, password: str, display_name: str = "", *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала активируйте legacy NØXIS Messenger через Telegram.")
    bootstrap_id=request_id("bootstrap")
    bootstrap=await _rpc_exchange({"type":"auth.bootstrap","request_id":bootstrap_id},{"auth.bootstrap","error"},session_name=session_name,transport=transport,identity=identity,timeout=60)
    if bootstrap.get("type")=="error": raise RuntimeError(str(bootstrap.get("message") or bootstrap.get("code") or "bootstrap error"))
    key=bootstrap.get("key") if isinstance(bootstrap.get("key"),dict) else {}
    sealed=seal_credentials(str(key.get("public_key_b64") or ""),login=str(login or ""),password=str(password or ""),extra={"display_name":str(display_name or identity.display_name)})
    password=""
    rid=request_id("claim")
    reply=await _rpc_exchange({"type":"account.claim_legacy","request_id":rid,"auth":identity.auth_packet(),"sealed":sealed},{"account.claimed","error"},session_name=session_name,transport=transport,identity=identity,timeout=120)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "claim error"))
    account=reply.get("account") if isinstance(reply.get("account"),dict) else {}
    payload=identity.to_dict(); payload.pop("format",None); payload["account_login"]=str(account.get("login") or login or ""); payload["display_name"]=str(account.get("display_name") or identity.display_name)
    updated=BridgeIdentity(**payload); save_identity(updated); stash_noxis_identity_profile(updated)
    return {"ok":True,"account":account,"status":public_status(identity=updated)}


async def noxis_account_me(*, transport: str = "", session_name: str = "") -> dict[str, Any]:
    identity = load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        return {"ok": True, "registered": False, "status": public_status(identity=identity)}
    rid=request_id("me")
    reply=await _rpc_exchange({"type":"account.me","request_id":rid,"auth":identity.auth_packet()}, {"account.me","error"}, session_name=session_name, transport=transport, identity=identity)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "account error"))
    return {"ok":True,"registered":True,"account":reply.get("account") or {},"devices":reply.get("devices") or [],"status":public_status(identity=identity)}


async def noxis_device_resume(*, transport: str = "", session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("NØXIS account is not authenticated.")
    rid=request_id("resume")
    reply=await _rpc_exchange({"type":"device.resume","request_id":rid,"auth":identity.auth_packet(),"session_id":"nxs_"+uuid.uuid4().hex}, {"device.resumed","error"}, session_name=session_name, transport=transport, identity=identity)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "resume error"))
    return {"ok":True,**reply}


async def noxis_device_list(*, transport: str = "", session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        return {"ok":True,"devices":[]}
    rid=request_id("devices")
    reply=await _rpc_exchange({"type":"device.list","request_id":rid,"auth":identity.auth_packet()}, {"device.list","error"}, session_name=session_name, transport=transport, identity=identity)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "device list error"))
    return {"ok":True,"devices":reply.get("devices") or []}


async def noxis_device_revoke(device_id: str, *, transport: str = "", session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("NØXIS account is not authenticated.")
    rid=request_id("revoke")
    reply=await _rpc_exchange({"type":"device.revoke","request_id":rid,"auth":identity.auth_packet(),"device_id":str(device_id or "")}, {"device.revoked","error"}, session_name=session_name, transport=transport, identity=identity)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "revoke error"))
    return {"ok":True,**reply}


async def presence_heartbeat(*, online: bool = True, transport: str = "", session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        return {"ok":False,"skipped":True}
    rid=request_id("presence")
    reply=await _rpc_exchange({"type":"presence.heartbeat","request_id":rid,"auth":identity.auth_packet(),"online":bool(online)}, {"presence.ok","error"}, session_name=session_name, transport=transport, identity=identity, timeout=45)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "presence error"))
    return {"ok":True,**reply}


async def _bot_entity(client: Any, bot_username: str = "") -> Any:
    bot=str(bot_username or settings().get('bot_username') or '').strip()
    if not bot:raise ValueError('Бот NOXIS не указан. Заполните его в настройках подключения.')
    bot='@'+bot.lstrip('@')
    key=bot.casefold();cache=getattr(client,'_noxis_bridge_bot_cache',None)
    if not isinstance(cache,dict):cache={};setattr(client,'_noxis_bridge_bot_cache',cache)
    if key in cache:return cache[key]
    entity=await client.get_entity(bot)
    if getattr(entity,'bot',True) is False:raise ValueError('Указанный Telegram-аккаунт не является ботом NOXIS Server.')
    if len(cache)>=16:cache.clear()
    cache[key]=entity
    return entity


async def _delete_messages(client: Any, bot: Any, message_ids: Iterable[int]) -> None:
    ids = sorted({int(value or 0) for value in message_ids if int(value or 0) > 0})
    if not ids:
        return
    try:
        try:
            await client.delete_messages(bot, ids, revoke=True)
        except TypeError:
            await client.delete_messages(bot, ids)
    except Exception:
        for message_id in ids:
            try:
                await client.delete_messages(bot, [message_id])
            except Exception:
                pass


async def _send_packet(client: Any, bot: Any, packet: Dict[str, Any]) -> int:
    last_id = 0
    packet_type = str(packet.get("type") or "")
    # register_device rotates the device token on every accepted request, so it
    # must never be blindly replayed after an ambiguous transport failure. The
    # other request types below are idempotent by request/object semantics.
    retryable = packet_type in {"account_lookup", "add_contact", "sync_request", "chat_sync_request", "send_file", "delete_account"}
    attempts = 3 if retryable else 1
    for text in encode_packet_messages(packet):
        last_exc: Optional[BaseException] = None
        for attempt in range(1, attempts + 1):
            try:
                message = await client.send_message(bot, text, link_preview=False, parse_mode=None)
                last_id = int(getattr(message, "id", 0) or 0)
                last_exc = None
                break
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_exc = exc
                from tgexport_core.network_resilience import telegram_retry_delay
                delay = telegram_retry_delay(exc, attempt)
                if attempt >= attempts or delay is None:
                    break
                try:
                    connected = client.is_connected() if hasattr(client, "is_connected") else True
                    if not connected and hasattr(client, "connect"):
                        await client.connect()
                except Exception:
                    pass
                await asyncio.sleep(delay)
        if last_exc is not None:
            raise last_exc
    return last_id


async def _send_file_packet(client: Any, bot: Any, packet: Dict[str, Any], *, suffix: str = ".nxm") -> int:
    data = encode_file_packet(packet)
    object_id = str(packet.get("object_id") or packet.get("request_id") or request_id("file"))
    safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", object_id)[:100] or "noxis"
    filename = safe + suffix
    last_exc: Optional[BaseException] = None
    for attempt in range(1, 4):
        try:
            stream = io.BytesIO(data)
            stream.name = filename  # Telethon uses this name for the document.
            message = await client.send_file(
                bot,
                stream,
                caption=FILE_CAPTION,
                force_document=True,
                parse_mode=None,
            )
            return int(getattr(message, "id", 0) or 0)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            last_exc = exc
            from tgexport_core.network_resilience import telegram_retry_delay
            delay = telegram_retry_delay(exc, attempt)
            if attempt >= 3 or delay is None:
                break
            try:
                if hasattr(client, "is_connected") and not client.is_connected():
                    await client.connect()
            except Exception:
                pass
            await asyncio.sleep(min(4.0, 0.7 * (2 ** (attempt - 1))))
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Не удалось отправить данные Messenger.")


def _decrypt_object(obj: Dict[str, Any], identity: BridgeIdentity) -> tuple[str, str, bytes]:
    object_id = str(obj.get("object_id") or "")
    if not object_id:
        raise ValueError("message object has no object_id")
    key_packet = obj.get("key_packet") if isinstance(obj.get("key_packet"), dict) else None
    if key_packet is None:
        packets = obj.get("key_packets") if isinstance(obj.get("key_packets"), dict) else {}
        candidate = packets.get(f"{identity.server_user_id}:{identity.device_id}") or packets.get(identity.server_user_id)
        key_packet = candidate if isinstance(candidate, dict) else None
    if key_packet is None:
        raise ValueError("message has no key packet for this device")
    opened = open_json_with_private_key(identity, {str(k): str(v) for k, v in key_packet.items()})
    content_key = unb64_content_key(str(opened.get("content_key_b64") or ""))
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
    text = decrypt_text_payload({str(k): str(v) for k, v in payload.items() if isinstance(v,str)}, content_key, object_id)
    sender_uid = str(obj.get("sender_uid") or "")
    peer_uid = sender_uid if sender_uid != identity.server_user_id else str(obj.get("target_uid") or "")
    return text, peer_uid, content_key


def _process_packet(packet: Dict[str, Any], identity: Optional[BridgeIdentity]) -> None:
    ptype = str(packet.get("type") or "")
    if ptype in {"contact_added", "contacts"}:
        if ptype == "contact_added" and isinstance(packet.get("contact"), dict):
            _upsert_contact(packet["contact"])
        for contact in packet.get("contacts", []) if isinstance(packet.get("contacts"), list) else []:
            if isinstance(contact, dict): _upsert_contact(contact)
        return
    if ptype in {"sync_result", "chat_sync_result", "messenger.sync.result", "device_keys"}:
        _remember_self_public_keys(packet.get("self_public_keys") or packet.get("public_keys"))
        if ptype == "device_keys": return
        for contact in packet.get("contacts", []) if isinstance(packet.get("contacts"), list) else []:
            if isinstance(contact, dict): _upsert_contact(contact)
        if ptype == "messenger.sync.result":
            objects = packet.get("messages") if isinstance(packet.get("messages"), list) else []
        else:
            objects = packet.get("objects") if isinstance(packet.get("objects"), list) else []
        failed=[]
        for obj in objects:
            if isinstance(obj, dict) and identity is not None and not _process_object(obj, identity):
                cur=int(obj.get("cursor") or 0)
                if cur>0: failed.append(cur)
        cursor = int(packet.get("cursor") or 0)
        if ptype in {"sync_result", "messenger.sync.result"}:
            cursor = int(packet.get("next_sequence") or packet.get("cursor") or 0)
            if cursor:
                safe_cursor = min(failed)-1 if failed else cursor
                _state_set("server_cursor", max(0,safe_cursor))
                _state_set("sync_gap_cursor", min(failed) if failed else 0)
            if ptype == "sync_result":
                revision = str(packet.get("contacts_revision") or "").strip()
                if revision: _state_set("contacts_revision", revision)
        elif ptype == "chat_sync_result" and cursor:
            peer=str(packet.get("peer_uid") or "")
            _set_chat_cursor(peer, min(failed)-1 if failed else cursor)
        return
    if ptype == "object" and isinstance(packet.get("object"), dict) and identity is not None:
        _process_object(packet["object"], identity); return
    if ptype == "ack":
        object_id = str(packet.get("object_id") or "")
        if object_id:
            _update_message_status(object_id, "delivered" if packet.get("delivered") else "accepted")
            _update_message_server_cursor(object_id, int(packet.get("cursor") or 0))


def _process_object(obj: Dict[str, Any], identity: BridgeIdentity) -> bool:
    object_id = str(obj.get("object_id") or "")
    if not object_id: return False
    try:
        text, peer_uid, content_key = _decrypt_object(obj, identity)
    except Exception:
        return False
    sender_uid = str(obj.get("sender_uid") or "")
    direction = "out" if sender_uid == identity.server_user_id else "in"
    if not peer_uid: peer_uid = sender_uid
    _save_message(object_id=object_id,peer_uid=peer_uid,sender_uid=sender_uid,direction=direction,text=text,status="sent" if direction == "out" else "received",created_at=int(obj.get("created_at") or time.time()),server_cursor=int(obj.get("cursor") or 0))
    payload=obj.get("payload") if isinstance(obj.get("payload"),dict) else {}
    raw_attachments=payload.get("attachments") if isinstance(payload.get("attachments"),list) else []
    for index,item in enumerate(raw_attachments[:MAX_MESSAGE_ATTACHMENTS]):
        if not isinstance(item,dict): continue
        name=_safe_attachment_name(str(item.get("name") or f"attachment-{index}.bin")); mime=str(item.get("mime") or "application/octet-stream")[:160]
        try:
            plain=decrypt_attachment_payload({str(k):str(v) for k,v in item.items() if isinstance(v,(str,int))},content_key,object_id,index,name)
            expected_size=max(0,int(item.get("size") or 0))
            if expected_size and len(plain)!=expected_size: raise ValueError("attachment size mismatch")
            target=_attachment_dir(object_id)/f"{index:02d}_{name}"
            target.write_bytes(plain)
            digest=hashlib.sha256(plain).hexdigest()
            _save_attachment_record(object_id,index,name=name,mime=mime,size=len(plain),sha256=digest,local_path=str(target))
        except Exception:
            _save_attachment_record(object_id,index,name=name,mime=mime,size=max(0,int(item.get("size") or 0)),sha256=str(item.get("sha256") or ""),local_path="")
    _set_chat_cursor(peer_uid, int(obj.get("cursor") or 0))
    return True


async def _repair_own_key_packets(client: Any, bot: Any, identity: BridgeIdentity, objects: list[dict[str,Any]]) -> int:
    self_keys=await _self_public_keys(client,bot,identity,force=False)
    if len(self_keys)<=1: return 0
    repaired=0
    for obj in objects:
        if not isinstance(obj,dict) or str(obj.get("sender_uid") or "")!=identity.server_user_id: continue
        packets=obj.get("key_packets") if isinstance(obj.get("key_packets"),dict) else {}
        missing=[x for x in self_keys if f"{identity.server_user_id}:{str(x.get('device_id') or '')}" not in packets]
        if not missing: continue
        try:
            _text,_peer,content_key=_decrypt_object(obj,identity)
        except Exception:
            continue
        key_payload={"content_key_b64":b64_content_key(content_key),"sender_uid":identity.server_user_id,"object_id":str(obj.get("object_id") or ""),"created_at":int(obj.get("created_at") or time.time())}
        new_packets={}
        for item in missing:
            did=str(item.get("device_id") or "").strip(); pub=str(item.get("public_key_b64") or "").strip()
            if did and pub: new_packets[f"{identity.server_user_id}:{did}"]=seal_json_for_public_key(pub,key_payload)
        if not new_packets: continue
        rid=request_id("rekey")
        sent=await _send_packet(client,bot,{"type":"rekey_message","request_id":rid,"auth":identity.auth_packet(),"object_id":str(obj.get("object_id") or ""),"key_packets":new_packets})
        reply=await _wait_for(client,bot,lambda packet: packet.get("request_id")==rid and packet.get("type") in {"rekey_ack","error"},min_id=sent,timeout=60,identity=identity)
        if reply.get("type")=="rekey_ack": repaired+=int(reply.get("added") or 0)
    return repaired


def _self_key_fingerprint(items: Any) -> tuple[tuple[str, str], ...]:
    rows=[]
    for item in items if isinstance(items,list) else []:
        if not isinstance(item,dict): continue
        did=str(item.get("device_id") or "").strip(); key=str(item.get("public_key_b64") or "").strip()
        if key: rows.append((did,key))
    return tuple(sorted(set(rows)))


async def backfill_own_key_packets_on_client(client: Any, *, max_pages: int = 500) -> dict[str, int]:
    """Re-seal historical own-message content keys for newly added devices.

    Only a device that can already decrypt an old outgoing object can repair it.
    This is intentionally sender-side E2EE; the server never receives plaintext
    or the content key.
    """
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        return {"scanned":0,"repaired":0,"pages":0}
    bot=await _bot_entity(client)
    cursor=0; scanned=0; repaired=0; pages=0
    limit=max(1,min(FULL_SYNC_LIMIT,300))
    while pages < max(1,int(max_pages or 1)):
        reply=await _sync_request(client,bot,identity,cursor=cursor,limit=limit,full=(pages==0))
        objects=[x for x in (reply.get("objects") if isinstance(reply.get("objects"),list) else []) if isinstance(x,dict)]
        _remember_self_public_keys(reply.get("self_public_keys"))
        own=[x for x in objects if str(x.get("sender_uid") or "")==identity.server_user_id]
        scanned+=len(own)
        repaired+=await _repair_own_key_packets(client,bot,identity,own)
        next_cursor=int(reply.get("cursor") or cursor); pages+=1
        if next_cursor<=cursor or len(objects)<limit:
            cursor=max(cursor,next_cursor); break
        cursor=next_cursor
    return {"scanned":scanned,"repaired":repaired,"pages":pages}


async def _collect_packets(
    client: Any,
    bot: Any,
    *,
    min_id: int = 0,
    limit: int = DEFAULT_POLL_LIMIT,
    include_cloud: bool = False,
) -> tuple[list[tuple[int, Dict[str, Any], Any]], int, list[int]]:
    reassembler = PacketReassembler()
    messages: list[Any] = []
    iterator = client.iter_messages(
        bot,
        limit=max(20, min(int(limit or DEFAULT_POLL_LIMIT), 500)),
        min_id=max(0, int(min_id or 0)),
        reverse=True,
    )
    async for message in iterator:
        if int(getattr(message, "id", 0) or 0) > int(min_id or 0):
            messages.append(message)
    messages.sort(key=lambda item: int(getattr(item, "id", 0) or 0))
    packets: list[tuple[int, Dict[str, Any], Any]] = []
    max_id = int(min_id or 0)
    cleanup: list[int] = []
    for message in messages:
        mid = int(getattr(message, "id", 0) or 0)
        max_id = max(max_id, mid)
        raw = str(getattr(message, "message", "") or "").strip()
        packet: Optional[Dict[str, Any]] = None
        if getattr(message, "media", None) is not None and raw == FILE_CAPTION:
            try:
                buffer = io.BytesIO()
                await client.download_media(message, file=buffer)
                packet = decode_file_packet(buffer.getvalue())
            except Exception:
                packet = None
            if packet is not None:
                cleanup.append(mid)
        else:
            packet = reassembler.feed(raw)
            if getattr(message, "media", None) is None:
                cleanup.append(mid)
        if packet is not None and not include_cloud and (str(packet.get("type") or "").startswith("cloud.") or str(packet.get("request_id") or "").startswith(("cloud_","cloudpart_"))):
            if mid in cleanup:cleanup.remove(mid)
            continue
        if packet is not None:
            packets.append((mid, packet, message))
    if reassembler.has_pending:
        # Do not advance past an incomplete text packet. Binary packets are
        # always atomic Telegram documents and never need fragment recovery.
        max_id = int(min_id or 0)
        cleanup = [mid for mid in cleanup if any(item_mid == mid and getattr(msg, "media", None) is not None for item_mid, _pkt, msg in packets)]
    return packets, max_id, cleanup


async def _wait_for(
    client: Any,
    bot: Any,
    predicate: Callable[[Dict[str, Any]], bool],
    *,
    min_id: int,
    timeout: float = 90.0,
    identity: Optional[BridgeIdentity] = None,
) -> Dict[str, Any]:
    start = time.monotonic()
    floor = int(min_id or 0)
    processed: set[int] = set()
    cleanup: set[int] = {floor} if floor > 0 else set()
    while time.monotonic() - start < timeout:
        packets, _max_id, text_ids = await _collect_packets(client, bot, min_id=floor, limit=260)
        for mid, packet, _message in packets:
            if mid in processed:
                continue
            # Only delete control messages that are at or before the packet we
            # actually process. A later messenger_changed hint may belong to
            # another NØXIS device on this same Telegram account.
            cleanup.update(cid for cid in text_ids if int(cid) <= int(mid))
            processed.add(mid)
            _process_packet(packet, identity)
            if predicate(packet):
                await _delete_messages(client, bot, cleanup)
                return packet
        elapsed = time.monotonic() - start
        await asyncio.sleep(FAST_RESPONSE_POLL_SEC if elapsed < 2.0 else NORMAL_RESPONSE_POLL_SEC)
    raise TimeoutError("Сервер NØXIS не ответил. Повторите попытку позже.")


async def register(session_name: str = "", bot_username: str = "", display_name: str = "", strict_session: bool = False) -> dict[str, Any]:
    with _CLIENT_GATE:
        client, clean_session = await (_telegram_client_exact(session_name) if strict_session else _telegram_client(session_name))
        try:
            bot = await _bot_entity(client, bot_username)
            me = await client.get_me()
            telegram_account_id = str(getattr(me, "id", "") or "")
            profile_name = " ".join(
                part for part in (
                    str(getattr(me, "first_name", "") or "").strip(),
                    str(getattr(me, "last_name", "") or "").strip(),
                ) if part
            ).strip()
            if not profile_name:
                username = str(getattr(me, "username", "") or "").strip()
                profile_name = ("@" + username) if username else "NØXIS User"
            desired_name = str(display_name or settings().get("display_name") or profile_name).strip() or profile_name
            if desired_name == "NØXIS User" and profile_name != "NØXIS User":
                desired_name = profile_name
            identity = activate_identity_profile(telegram_account_id, desired_name)
            if not identity.telegram_account_id:
                identity = ensure_identity(desired_name)
            rid = request_id("reg")
            sent_id = await _send_packet(client, bot, {
                "type": "register_device",
                "request_id": rid,
                "protocol": BRIDGE_PROTOCOL,
                "display_name": identity.display_name,
                "device_id": identity.device_id,
                "public_key_b64": identity.public_key_b64,
                "client_version": BRIDGE_VERSION,
                "platform": platform_key(),
            })
            reply = await _wait_for(
                client,
                bot,
                lambda packet: packet.get("request_id") == rid and packet.get("type") in {"registered", "error"},
                min_id=sent_id,
                timeout=120,
                identity=identity,
            )
            if reply.get("type") == "error":
                raise RuntimeError(str(reply.get("message") or reply.get("code") or "registration failed"))
            user = reply.get("user") if isinstance(reply.get("user"), dict) else {}
            _remember_self_public_keys(user.get("public_keys") if isinstance(user,dict) else [])
            identity = update_registered_identity(identity, user, telegram_account_id)
            save_settings({"session": clean_session, "bot_username": bot_username or settings().get("bot_username"), "display_name": desired_name})
            _state_set("telegram_cursor", max(int(_state_get("telegram_cursor", 0) or 0), int(reply.get("telegram_message_id") or 0)))
            return public_status(identity=identity, session=clean_session)
        finally:
            try:
                await client.disconnect()
            except Exception:
                pass


def public_status(*, identity: Optional[BridgeIdentity] = None, session: str = "") -> dict[str, Any]:
    identity = identity or load_identity()
    cfg = settings()
    return {
        "ok": True,
        "registered": bool(identity and identity.server_user_id and identity.device_token),
        "user_id": str(identity.server_user_id if identity else ""),
        "invite_code": str(identity.invite_code if identity else ""),
        "display_name": str(identity.display_name if identity else cfg.get("display_name") or ""),
        "login": "",
        "auth_model": "transport_password",
        "telegram_account_id": str(identity.telegram_account_id if identity else ""),
        "session": str(session or cfg.get("session") or ""),
        "transport_primary": str(cfg.get("transport_primary") or "telegram"),
        "bot_username": str(cfg.get("bot_username") or ""),
        "protocol": BRIDGE_PROTOCOL,
        "version": BRIDGE_VERSION,
        "contacts": len(list_contacts_local()),
        "server_cursor": int(_state_get("server_cursor", 0) or 0),
        "platform": platform_key(),
    }


async def add_contact(invite_code: str, session_name: str = "") -> dict[str, Any]:
    identity = load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала войдите в NØXIS account.")
    code = re.sub(r"[^0-9A-Za-z]+", "", str(invite_code or "").upper())
    if not code:
        raise ValueError("Введите код контакта.")
    rid = request_id("contact")
    reply = await _rpc_exchange({
        "type":"add_contact", "request_id":rid, "auth":identity.auth_packet(), "invite_code":code,
    }, {"contact_added","error"}, session_name=session_name, identity=identity, timeout=90)
    if reply.get("type") == "error":
        raise RuntimeError(str(reply.get("message") or reply.get("code") or "contact error"))
    contact = reply.get("contact") if isinstance(reply.get("contact"), dict) else {}
    _upsert_contact(contact)
    return {"ok":True,"contact":contact,"contacts":list_contacts_local(),"transport":_selected_transport()}


async def _sync_request(
    client: Any,
    bot: Any,
    identity: BridgeIdentity,
    *,
    cursor: int,
    limit: int,
    full: bool = False,
) -> Dict[str, Any]:
    rid = request_id("sync")
    sent_id = await _send_packet(client, bot, {
        "type": "sync_request",
        "request_id": rid,
        "auth": identity.auth_packet(),
        "cursor": max(0, int(cursor or 0)),
        "limit": max(1, int(limit or GLOBAL_SYNC_LIMIT)),
        "full": bool(full),
        "contacts_revision": "" if full else str(_state_get("contacts_revision", "") or ""),
    })
    reply = await _wait_for(
        client, bot,
        lambda packet: packet.get("request_id") == rid and packet.get("type") in {"sync_result", "error"},
        min_id=sent_id, timeout=120, identity=identity,
    )
    if reply.get("type") == "error":
        raise RuntimeError(str(reply.get("message") or reply.get("code") or "sync error"))
    return reply


async def refresh_on_client(client: Any) -> dict[str, Any]:
    """Incremental Messenger fallback sync over the existing live client."""
    identity = load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала активируйте NØXIS Messenger.")
    bot = await _bot_entity(client)
    before_self_keys=_self_key_fingerprint(_cached_self_public_keys(identity))
    discovered_self_keys=before_self_keys
    cursor = int(_state_get("server_cursor", 0) or 0)
    received = 0
    pages = 0
    while pages < 8:
        reply = await _sync_request(client, bot, identity, cursor=cursor, limit=GLOBAL_SYNC_LIMIT, full=False)
        objects = reply.get("objects") if isinstance(reply.get("objects"), list) else []
        remembered_keys=_remember_self_public_keys(reply.get("self_public_keys"))
        if remembered_keys: discovered_self_keys=_self_key_fingerprint(remembered_keys)
        await _repair_own_key_packets(client, bot, identity, [x for x in objects if isinstance(x,dict)])
        received += len(objects)
        next_cursor = int(reply.get("cursor") or cursor)
        gap = max(0, int(_state_get("sync_gap_cursor", 0) or 0))
        if gap > 0:
            # A message was visible to the account but could not be decrypted on
            # this device yet (normally an older own message created before the
            # device was registered). Keep the authoritative cursor before the
            # gap so a later sender-side re-key can make it recoverable.
            cursor = min(next_cursor, gap - 1)
            break
        if next_cursor <= cursor or len(objects) < GLOBAL_SYNC_LIMIT:
            cursor = max(cursor, next_cursor)
            break
        cursor = next_cursor
        pages += 1
    _state_set("server_cursor", max(0, cursor))
    backfill={"scanned":0,"repaired":0,"pages":0}
    if discovered_self_keys != before_self_keys and len(discovered_self_keys) > 1:
        backfill=await backfill_own_key_packets_on_client(client)
    return {"ok": True, "received": received, "cursor": max(0, cursor), "contacts": list_contacts_local(), "key_backfill": backfill}


async def refresh_chat_on_client(peer_uid: str, client: Any) -> dict[str, Any]:
    """Authoritative one-chat cursor sync over the existing live client."""
    identity = load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала активируйте NØXIS Messenger.")
    peer = str(peer_uid or "").strip()
    if not peer or _contact(peer) is None:
        raise ValueError("Контакт не найден.")
    repair_order = not _chat_order_ready(peer)
    bot = await _bot_entity(client)
    cursor = 0 if repair_order else _chat_cursor(peer)
    received_total = 0
    while True:
        rid = request_id("chat")
        page_limit = 300 if repair_order else CHAT_SYNC_LIMIT
        sent_id = await _send_packet(client, bot, {
            "type": "chat_sync_request",
            "request_id": rid,
            "auth": identity.auth_packet(),
            "peer_uid": peer,
            "cursor": cursor,
            "limit": page_limit,
        })
        reply = await _wait_for(
            client, bot,
            lambda packet: packet.get("request_id") == rid and packet.get("type") in {"chat_sync_result", "error"},
            min_id=sent_id, timeout=90, identity=identity,
        )
        if reply.get("type") == "error":
            raise RuntimeError(str(reply.get("message") or reply.get("code") or "chat sync error"))
        objects = reply.get("objects") if isinstance(reply.get("objects"), list) else []
        _remember_self_public_keys(reply.get("self_public_keys"))
        await _repair_own_key_packets(client, bot, identity, [x for x in objects if isinstance(x,dict)])
        received_total += len(objects)
        next_cursor = int(reply.get("cursor") or cursor)
        safe_chat_cursor = _chat_cursor(peer)
        if objects and safe_chat_cursor < next_cursor:
            # _process_packet deliberately left this chat before an undecryptable
            # object. Do not overwrite that safe cursor with the server page end.
            cursor = max(0, safe_chat_cursor)
            break
        if not repair_order or len(objects) < page_limit or next_cursor <= cursor:
            cursor = max(cursor, next_cursor)
            break
        cursor = next_cursor
    _set_chat_cursor(peer, cursor)
    if repair_order:
        _set_chat_order_ready(peer, True)
    return {"ok": True, "peer": peer, "received": received_total, "cursor": _chat_cursor(peer), "order_repaired": repair_order}


async def _ack_delivered_objects(objects: list[dict[str, Any]], identity: BridgeIdentity, *, session_name: str = "") -> int:
    ids=[]
    for obj in objects:
        if not isinstance(obj,dict): continue
        oid=str(obj.get("object_id") or "").strip()
        sender=str(obj.get("sender_uid") or "")
        if oid and sender and sender != identity.server_user_id:
            # _process_packet ran before the RPC matcher. Only ACK objects that
            # are actually present in the local deduplicated history.
            with _connect() as con:
                row=con.execute("SELECT 1 FROM messages WHERE object_id=? LIMIT 1",(oid,)).fetchone()
            if row: ids.append(oid)
    ids=list(dict.fromkeys(ids))[:500]
    if not ids: return 0
    rid=request_id("ackbatch")
    reply=await _rpc_exchange({"type":"messenger.ack.batch","request_id":rid,"auth":identity.auth_packet(),"message_ids":ids,"state":"delivered"},{"messenger.receipt.batch","error"},session_name=session_name,identity=identity,timeout=90)
    if reply.get("type")=="error": return 0
    return int(reply.get("count") or 0)


async def sync_pending_messages(session_name: str = "", *, transport: str = "", limit: int = 100) -> dict[str, Any]:
    """Resume the persistent Messenger queue from the last safe server sequence."""
    identity = load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала войдите в NØXIS account.")
    cursor = max(0, int(_state_get("server_cursor", 0) or 0))
    page_limit = max(1, min(int(limit or 100), 500))
    received = 0
    acked = 0
    pages = 0
    while pages < 500:
        rid = request_id("msync")
        reply = await _rpc_exchange(
            {
                "type": "messenger.sync",
                "request_id": rid,
                "auth": identity.auth_packet(),
                "after_sequence": cursor,
                "limit": page_limit,
            },
            {"messenger.sync.result", "error"},
            session_name=session_name, transport=transport, identity=identity, timeout=150,
        )
        if reply.get("type") == "error":
            raise RuntimeError(str(reply.get("message") or reply.get("code") or "messenger sync error"))
        objects = [x for x in (reply.get("messages") if isinstance(reply.get("messages"), list) else []) if isinstance(x, dict)]
        received += len(objects)
        try:
            acked += await _ack_delivered_objects(objects, identity, session_name=session_name)
        except Exception:
            pass
        next_cursor = max(cursor, int(reply.get("next_sequence") or cursor))
        pages += 1
        cursor = next_cursor
        if not bool(reply.get("has_more")) or not objects:
            break
    if pages >= 500 and bool(reply.get("has_more")):
        raise RuntimeError("Очередь Messenger слишком велика для одного запуска синхронизации.")
    gap = max(0, int(_state_get("sync_gap_cursor", 0) or 0))
    _state_set("server_cursor", min(cursor, gap - 1) if gap > 0 else cursor)
    return {"ok": True, "received": received, "acked": acked, "cursor": int(_state_get("server_cursor", 0) or 0), "transport": _selected_transport(transport)}


async def refresh(session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала войдите в NØXIS account.")
    cursor=max(0,int(_state_get("server_cursor",0) or 0)); received=0; pages=0; acked=0
    while pages < 500:
        rid=request_id("sync")
        reply=await _rpc_exchange({
            "type":"sync_request","request_id":rid,"auth":identity.auth_packet(),
            "cursor":cursor,"limit":FULL_SYNC_LIMIT,"full":bool(pages==0),
            "contacts_revision":"" if pages==0 else str(_state_get("contacts_revision","") or ""),
        },{"sync_result","error"},session_name=session_name,identity=identity,timeout=150,prefer_file_packet=False)
        if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "sync error"))
        objects=[x for x in (reply.get("objects") if isinstance(reply.get("objects"),list) else []) if isinstance(x,dict)]
        received+=len(objects)
        try: acked+=await _ack_delivered_objects(objects,identity,session_name=session_name)
        except Exception: pass
        next_cursor=int(reply.get("cursor") or cursor); pages+=1
        if next_cursor<=cursor or len(objects)<FULL_SYNC_LIMIT:
            cursor=max(cursor,next_cursor); break
        cursor=next_cursor
    else:
        raise RuntimeError("Синхронизация слишком велика для одного запуска.")
    gap=max(0,int(_state_get("sync_gap_cursor",0) or 0)); _state_set("server_cursor",min(cursor,gap-1) if gap>0 else cursor)
    return {"ok":True,"status":public_status(identity=identity),"contacts":list_contacts_local(),"received":received,"acked":acked,"cursor":cursor,"transport":_selected_transport()}


async def refresh_chat(peer_uid: str, session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала войдите в NØXIS account.")
    peer=str(peer_uid or "").strip()
    if not peer: raise ValueError("Не указан контакт.")
    cursor=_chat_cursor(peer); received=0; acked=0
    for _page in range(120):
        rid=request_id("chatsync")
        reply=await _rpc_exchange({"type":"chat_sync_request","request_id":rid,"auth":identity.auth_packet(),"peer_uid":peer,"cursor":cursor,"limit":CHAT_SYNC_LIMIT},{"chat_sync_result","error"},session_name=session_name,identity=identity,timeout=120)
        if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "chat sync error"))
        objects=[x for x in (reply.get("objects") if isinstance(reply.get("objects"),list) else []) if isinstance(x,dict)]
        received+=len(objects)
        try: acked+=await _ack_delivered_objects(objects,identity,session_name=session_name)
        except Exception: pass
        next_cursor=int(reply.get("cursor") or cursor)
        if next_cursor<=cursor or len(objects)<CHAT_SYNC_LIMIT:
            cursor=max(cursor,next_cursor); break
        cursor=next_cursor
    _set_chat_cursor(peer,cursor)
    return {"ok":True,"peer_uid":peer,"received":received,"acked":acked,"cursor":cursor,"history":history(peer),"transport":_selected_transport()}


async def full_sync(session_name: str = "") -> dict[str, Any]:
    """Explicit full account synchronization over the selected NØXIS transport."""
    _state_set("sync_gap_cursor",0)
    _state_set("server_cursor",0)
    return await refresh(session_name)


_LOGOUT_JOBS: dict[str, dict[str, Any]] = {}
_LOGOUT_LOCK = threading.Lock()


def logout_job_status(job_id: str) -> dict[str, Any]:
    with _LOGOUT_LOCK:
        result = _LOGOUT_JOBS.get(str(job_id))
        if result is None:
            raise ValueError("Проверка выхода не найдена.")
        return dict(result)


async def noxis_account_logout(session_name: str = "", *, transport: str = "") -> dict[str, Any]:
    global _DEVICE_SESSION_EPOCH
    with _DEVICE_SESSION_LOCK:
        _DEVICE_SESSION_EPOCH += 1
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        return {"ok":True,"logged_out":True}
    # Keep the local E2EE identity/profile and history. Only the server bearer
    # session is cleared; Telegram logins are independent and remain intact.
    payload=identity.to_dict(); payload.pop("format",None)
    payload.update(device_token="", device_id="nxdev_" + uuid.uuid4().hex)
    updated=BridgeIdentity(**payload); save_device_session(identity, updated)
    job_id=secrets.token_hex(16)
    with _LOGOUT_LOCK:
        for key in list(_LOGOUT_JOBS):
            if len(_LOGOUT_JOBS)<32:break
            if _LOGOUT_JOBS[key]["state"]!="pending":_LOGOUT_JOBS.pop(key)
        _LOGOUT_JOBS[job_id]={"state":"pending", "server_revoked":False}
    def revoke() -> None:
        async def exchange() -> dict[str, Any]:
            return await asyncio.wait_for(_rpc_exchange(
                {"type":"account.logout","request_id":request_id("logout"),"auth":identity.auth_packet()},
                {"account.logged_out","error"},session_name=session_name,transport=transport,
                identity=identity,timeout=12),timeout=15)
        try:
            reply=asyncio.run(exchange())
            confirmed=reply.get("type")=="account.logged_out"
            message=str(reply.get("message") or "").lower()
            state="revoked" if confirmed else "inactive" if "invalid device credentials" in message else "unconfirmed"
        except Exception:
            confirmed=False;state="unconfirmed"
        with _LOGOUT_LOCK:
            _LOGOUT_JOBS[job_id]={"state":state,"server_revoked":confirmed}
    threading.Thread(target=revoke,name="noxis-device-logout",daemon=True).start()
    return {"ok":True,"logged_out":True,"server_revoked":False,"revocation_job":job_id,
            "status":{"registered":False}}


async def delete_account(session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        _clear_local_messenger_account(); return {"ok":True,"deleted":True}
    rid=request_id("delete")
    reply=await _rpc_exchange({"type":"delete_account","request_id":rid,"auth":identity.auth_packet()},{"account_deleted","error"},session_name=session_name,identity=identity,timeout=120)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "delete error"))
    _clear_local_messenger_account()
    return {"ok":True,"deleted":True}


async def mark_chat_read(peer_uid: str, session_name: str = "") -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        return {"ok":False,"count":0}
    peer=str(peer_uid or "").strip()
    if not peer: return {"ok":True,"count":0}
    with _connect() as con:
        rows=con.execute("SELECT object_id FROM messages WHERE peer_uid=? AND direction='in' ORDER BY id DESC LIMIT 500",(peer,)).fetchall()
    ids=[str(row[0]) for row in rows if str(row[0] or "").strip()]
    if not ids: return {"ok":True,"count":0}
    rid=request_id("read")
    reply=await _rpc_exchange({"type":"messenger.ack.batch","request_id":rid,"auth":identity.auth_packet(),"message_ids":ids,"state":"read"},{"messenger.receipt.batch","error"},session_name=session_name,identity=identity,timeout=90)
    if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "read receipt error"))
    return {"ok":True,"count":int(reply.get("count") or 0)}


async def send_message(peer_uid: str, text: str = "", session_name: str = "", encrypt_ztmsg_message: bool = False, key: str = "", attachments: Optional[list[dict[str,Any]]] = None) -> dict[str, Any]:
    identity=load_identity()
    if identity is None or not identity.server_user_id or not identity.device_token:
        raise RuntimeError("Сначала войдите в NØXIS account.")
    message_text=str(text or "").strip(); items=[dict(x) for x in (attachments or [])[:MAX_MESSAGE_ATTACHMENTS] if isinstance(x,dict)]
    if not message_text and not items: raise ValueError("Сообщение пустое.")
    if len(message_text)>24_000: raise ValueError("Одно сообщение не должно превышать 24 000 символов.")
    total=0; normalized=[]
    for item in items:
        source=Path(str(item.get("path") or ""))
        if not source.is_file(): raise FileNotFoundError(f"Вложение не найдено: {source.name}")
        size=int(source.stat().st_size); total+=size
        if total>MAX_ATTACHMENT_TOTAL_BYTES: raise ValueError("Вложения NØXIS Messenger ограничены 8 MiB на одно сообщение.")
        normalized.append({"path":str(source),"name":_safe_attachment_name(str(item.get("name") or source.name)),"mime":str(item.get("mime") or "application/octet-stream")[:160],"size":size})
    if encrypt_ztmsg_message and message_text:
        use_key=_zt_message_key(key)
        if not use_key: raise ValueError("Для ZTMSG5 нужен ZeroTrace ключ в настройках.")
        from ztmsg import encrypt_ztmsg
        message_text=encrypt_ztmsg(message_text,use_key)
    contact=_contact(peer_uid)
    if contact is None: raise ValueError("Контакт не найден. Обновите список контактов.")
    object_id="nxmsg_"+uuid.uuid4().hex; content_key=new_content_key(); created_at=int(time.time())
    payload: dict[str,Any]=encrypt_text_payload(message_text,content_key,object_id)
    encrypted_attachments=[]
    for index,item in enumerate(normalized):
        raw=Path(item["path"]).read_bytes(); enc=encrypt_attachment_payload(raw,content_key,object_id,index,item["name"])
        encrypted_attachments.append({**enc,"name":item["name"],"mime":item["mime"],"size":len(raw)})
    if encrypted_attachments: payload["attachments"]=encrypted_attachments
    key_payload={"content_key_b64":b64_content_key(content_key),"sender_uid":identity.server_user_id,"object_id":object_id,"created_at":created_at}
    key_packets: dict[str,dict[str,str]]={}
    recipient_keys=contact.get("public_keys") if isinstance(contact.get("public_keys"),list) else []
    if not recipient_keys: recipient_keys=[{"device_id":"","public_key_b64":str(contact.get("public_key_b64") or "")}]
    for item in recipient_keys:
        if not isinstance(item,dict): continue
        pub=str(item.get("public_key_b64") or "").strip(); did=str(item.get("device_id") or "").strip()
        if pub: key_packets[f"{contact['user_id']}:{did}" if did else str(contact["user_id"])]=seal_json_for_public_key(pub,key_payload)
    # Resolve all of our active device keys through the same selected transport.
    rid_keys=request_id("keys")
    keys_reply=await _rpc_exchange({"type":"device_keys_request","request_id":rid_keys,"auth":identity.auth_packet()},{"device_keys","error"},session_name=session_name,identity=identity,timeout=90)
    own_keys=keys_reply.get("public_keys") if isinstance(keys_reply.get("public_keys"),list) else []
    _remember_self_public_keys(own_keys)
    for item in own_keys:
        if not isinstance(item,dict): continue
        pub=str(item.get("public_key_b64") or "").strip(); did=str(item.get("device_id") or "").strip()
        if pub: key_packets[f"{identity.server_user_id}:{did}" if did else identity.server_user_id]=seal_json_for_public_key(pub,key_payload)
    key_packets[f"{identity.server_user_id}:{identity.device_id}"]=seal_json_for_public_key(identity.public_key_b64,key_payload)
    if not any(k==str(contact["user_id"]) or k.startswith(str(contact["user_id"])+":") for k in key_packets):
        raise RuntimeError("У контакта нет активного ключа устройства.")
    _save_message(object_id=object_id,peer_uid=str(contact["user_id"]),sender_uid=identity.server_user_id,direction="out",text=message_text,status="sending",created_at=created_at)
    _persist_plain_attachments(object_id,normalized)
    rid=request_id("send")
    packet={"type":"send_file","request_id":rid,"auth":identity.auth_packet(),"object_id":object_id,"target_uid":str(contact["user_id"]),"payload":payload,"key_packets":key_packets,"created_at":created_at}
    try:
        reply=await _rpc_exchange(packet,{"ack","error"},session_name=session_name,identity=identity,timeout=210,prefer_file_packet=True)
        if reply.get("type")=="error": raise RuntimeError(str(reply.get("message") or reply.get("code") or "send error"))
        _update_message_status(object_id,"sent"); _update_message_server_cursor(object_id,int(reply.get("cursor") or 0))
        return {"ok":True,"object_id":object_id,"history":history(str(contact["user_id"])),"transport":_selected_transport()}
    except Exception:
        _update_message_status(object_id,"failed"); raise


async def send_text(peer_uid: str, text: str, session_name: str = "", encrypt_ztmsg_message: bool = False, key: str = "") -> dict[str, Any]:
    return await send_message(peer_uid,text,session_name,encrypt_ztmsg_message,key,attachments=[])


def platform_key() -> str:
    if bool(os.environ.get("ANDROID_ARGUMENT") or os.environ.get("ANDROID_PRIVATE")) or sys.platform == "android":
        return "android"
    if os.name == "nt" or platform.system().lower() == "windows":
        return "windows"
    return "desktop"













_init_db()
