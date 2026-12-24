from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import signal
import sqlite3
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, Optional

import requests

from noxis_bridge_protocol import (
    FILE_CAPTION,
    FILE_MAGIC,
    MAX_FILE_PACKET_BYTES,
    PacketReassembler,
    decode_file_packet,
    encode_file_packet,
    encode_packet_messages,
)
from noxis_auth_crypto import load_or_create_server_key, open_credentials, seal_session_for_device
from noxis_identity_v2 import AccountManager
from noxis_transport_types import RouteContext
try:
    from noxis_cloud_server import CloudStore
except ImportError:
    from server_linux.noxis_cloud_server import CloudStore
SERVER_VERSION = "2.1.0"
DEFAULT_CONFIG = "server_config.json"


def _json_load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _safe_filename(name: str, fallback: str = "artifact.bin") -> str:
    raw = Path(str(name or "")).name
    raw = re.sub(r"[^0-9A-Za-zА-Яа-яЁё_.()+ -]+", "_", raw).strip(" .")
    return raw[:180] or fallback


def _now() -> int:
    return int(time.time())


@dataclass
class Config:
    path: Path
    bot_token: str
    data_dir: Path
    telegram_api_base: str = "https://api.telegram.org"
    cloud_storage_chat_id: int | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "noxis_bridge.db"


def load_config(path: Path) -> Config:
    raw = _json_load(path, None)
    if not isinstance(raw, dict):
        raise RuntimeError(f"Invalid config: {path}")
    token = str(raw.get("bot_token") or "").strip()
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", token):
        raise RuntimeError("server_config.json: bot_token is missing or invalid")
    data_dir = Path(str(raw.get("data_dir") or "./data")).expanduser()
    if not data_dir.is_absolute():
        data_dir = (path.parent / data_dir).resolve()
    cloud_channel = raw.get("cloud_storage_chat_id")
    return Config(
        path=path.resolve(),
        bot_token=token,
        data_dir=data_dir,
        telegram_api_base=str(raw.get("telegram_api_base") or "https://api.telegram.org").rstrip("/"),
        cloud_storage_chat_id=int(cloud_channel) if cloud_channel else None,
    )


def init_config(path: Path) -> None:
    token = getpass.getpass("Токен Telegram-бота от BotFather: ").strip()
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", token):
        raise ValueError("Неверный формат токена Telegram-бота.")
    data_dir = input("Каталог данных [./data]: ").strip() or "./data"
    cloud_channel = input("ID приватного канала Cloud [Enter, если Cloud не нужен]: ").strip()
    payload = {"bot_token": token, "data_dir": data_dir}
    if cloud_channel:
        if not re.fullmatch(r"-100[0-9]+", cloud_channel):
            raise ValueError("ID приватного канала должен начинаться с -100.")
        payload["cloud_storage_chat_id"] = int(cloud_channel)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)
            file.write("\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.path), timeout=30)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA foreign_keys=ON")
        return con

    def _init(self) -> None:
        with self.connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    tg_user_id INTEGER UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    invite_code TEXT UNIQUE NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    device_token TEXT NOT NULL,
                    platform TEXT,
                    client_version TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS contacts (
                    user_id TEXT NOT NULL,
                    contact_uid TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(user_id, contact_uid),
                    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE,
                    FOREIGN KEY(contact_uid) REFERENCES users(user_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS messages (
                    cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                    object_id TEXT UNIQUE NOT NULL,
                    sender_uid TEXT NOT NULL,
                    target_uid TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    key_packets_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_target_cursor ON messages(target_uid, cursor);
                CREATE INDEX IF NOT EXISTS idx_messages_sender_cursor ON messages(sender_uid, cursor);
                CREATE TABLE IF NOT EXISTS server_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _new_user_id() -> str:
        return "NXU" + secrets.token_hex(8).upper()

    def _new_invite(self, con: sqlite3.Connection) -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        for _ in range(100):
            code = "".join(secrets.choice(alphabet) for _ in range(10))
            if con.execute("SELECT 1 FROM users WHERE invite_code=?", (code,)).fetchone() is None:
                return code
        raise RuntimeError("failed to allocate invite code")

    def register_device(self, tg_user_id: int, packet: Dict[str, Any]) -> Dict[str, Any]:
        device_id = str(packet.get("device_id") or "").strip()
        public_key = str(packet.get("public_key_b64") or "").strip()
        display_name = str(packet.get("display_name") or "NØXIS User").strip()[:120] or "NØXIS User"
        if not re.fullmatch(r"[0-9A-Za-z_.-]{8,160}", device_id):
            raise ValueError("invalid device_id")
        if len(public_key) < 32 or len(public_key) > 128:
            raise ValueError("invalid public key")
        now = _now()
        with self.connect() as con:
            row = con.execute("SELECT * FROM users WHERE tg_user_id=?", (int(tg_user_id),)).fetchone()
            if row is None:
                user_id = self._new_user_id()
                invite = self._new_invite(con)
                con.execute(
                    "INSERT INTO users(user_id,tg_user_id,display_name,invite_code,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                    (user_id, int(tg_user_id), display_name, invite, now, now),
                )
            else:
                user_id = str(row["user_id"])
                invite = str(row["invite_code"])
                con.execute("UPDATE users SET display_name=?,updated_at=? WHERE user_id=?", (display_name, now, user_id))
            token = secrets.token_urlsafe(32)
            token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            con.execute(
                """
                INSERT INTO devices(device_id,user_id,public_key_b64,device_token,platform,client_version,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(device_id) DO UPDATE SET
                    user_id=excluded.user_id,
                    public_key_b64=excluded.public_key_b64,
                    device_token=excluded.device_token,
                    platform=excluded.platform,
                    client_version=excluded.client_version,
                    updated_at=excluded.updated_at
                """,
                (
                    device_id, user_id, public_key, "sha256:" + token_digest,
                    str(packet.get("platform") or "")[:32],
                    str(packet.get("client_version") or "")[:64],
                    now, now,
                ),
            )
            try:
                con.execute("UPDATE devices SET device_token_hash=?,revoked_at=0,last_seen=? WHERE device_id=?", (token_digest, now, device_id))
            except sqlite3.OperationalError:
                pass
        # Read the authoritative device list only after the registration
        # transaction is committed. A second SQLite connection opened from
        # inside the transaction may not see the just-added device yet.
        public = self.user_public(user_id) or {}
        return {
            "user_id": user_id, "display_name": display_name, "invite_code": invite,
            "device_id": device_id, "device_token": token, "public_key_b64": public_key,
            "public_keys": public.get("public_keys") if isinstance(public.get("public_keys"), list) else [{"device_id": device_id, "public_key_b64": public_key}],
        }

    def account_for_telegram(self, tg_user_id: int) -> Optional[Dict[str, Any]]:
        with self.connect() as con:
            row = con.execute(
                "SELECT user_id,display_name,invite_code,created_at,updated_at FROM users WHERE tg_user_id=? LIMIT 1",
                (int(tg_user_id),),
            ).fetchone()
        if row is None:
            return None
        return {
            "user_id": str(row["user_id"]),
            "display_name": str(row["display_name"]),
            "invite_code": str(row["invite_code"]),
            "created_at": int(row["created_at"] or 0),
            "updated_at": int(row["updated_at"] or 0),
        }

    def telegram_id_for_user(self, uid: str) -> int:
        """Return the Telegram private-chat id bound to a NØXIS user.

        Bot private chat ids are the Telegram user ids for users that have
        already started/interacted with the bridge bot (which Messenger
        registration requires).  Returning 0 keeps live hints best-effort;
        cursor-based synchronization remains authoritative.
        """
        with self.connect() as con:
            row = con.execute("SELECT tg_user_id FROM users WHERE user_id=? LIMIT 1", (str(uid),)).fetchone()
        return int(row[0] or 0) if row is not None else 0

    def auth(self, tg_user_id: int, auth: Any) -> Dict[str, Any]:
        if not isinstance(auth, dict):
            raise PermissionError("missing auth")
        uid = str(auth.get("user_id") or "").strip()
        device_id = str(auth.get("device_id") or "").strip()
        token = str(auth.get("device_token") or "").strip()
        if not uid or not device_id or not token:
            raise PermissionError("missing auth")
        with self.connect() as con:
            columns = {str(row[1]) for row in con.execute("PRAGMA table_info(devices)").fetchall()}
            has_hash = "device_token_hash" in columns
            has_revoked = "revoked_at" in columns
            select_extra = ",d.device_token_hash" if has_hash else ",'' AS device_token_hash"
            select_extra += ",d.revoked_at" if has_revoked else ",0 AS revoked_at"
            row = con.execute(
                f"""
                SELECT u.user_id,u.tg_user_id,u.display_name,u.invite_code,d.device_id,d.device_token,d.public_key_b64{select_extra}
                FROM users u JOIN devices d ON d.user_id=u.user_id
                WHERE u.user_id=? AND d.device_id=? LIMIT 1
                """,
                (uid, device_id),
            ).fetchone()
            if row is None or int(row["revoked_at"] or 0) > 0:
                raise PermissionError("invalid device credentials")
            stored_hash = str(row["device_token_hash"] or "")
            stored = str(row["device_token"] or "")
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            valid = bool(stored_hash and hmac.compare_digest(stored_hash, digest))
            if not valid and stored.startswith("sha256:"):
                valid = hmac.compare_digest(stored.split(":", 1)[1], digest)
            if not valid and stored and not stored.startswith("sha256:"):
                valid = hmac.compare_digest(stored, token)
            if not valid:
                raise PermissionError("invalid device credentials")
            if has_hash:
                con.execute("UPDATE devices SET device_token_hash=?,device_token=?,last_seen=?,updated_at=? WHERE device_id=?", (digest, "sha256:" + digest, _now(), _now(), device_id))
        return dict(row)

    def primary_public_key(self, uid: str) -> str:
        with self.connect() as con:
            row = con.execute("SELECT public_key_b64 FROM devices WHERE user_id=? ORDER BY updated_at DESC LIMIT 1", (uid,)).fetchone()
        return str(row[0]) if row else ""

    def user_public(self, uid: str) -> Optional[Dict[str, Any]]:
        with self.connect() as con:
            row = con.execute("SELECT user_id,display_name,invite_code FROM users WHERE user_id=?", (uid,)).fetchone()
            devices = con.execute("SELECT device_id,public_key_b64 FROM devices WHERE user_id=? ORDER BY updated_at DESC", (uid,)).fetchall()
        if row is None or not devices:
            return None
        public_keys = [{"device_id": str(item["device_id"]), "public_key_b64": str(item["public_key_b64"])} for item in devices if item["public_key_b64"]]
        if not public_keys:
            return None
        return {
            "user_id": str(row["user_id"]),
            "display_name": str(row["display_name"]),
            "invite_code": str(row["invite_code"]),
            "public_key_b64": public_keys[0]["public_key_b64"],
            "public_keys": public_keys,
        }

    def add_contact(self, uid: str, invite_code: str) -> Dict[str, Any]:
        code = re.sub(r"[^0-9A-Za-z]+", "", invite_code.upper())
        with self.connect() as con:
            target = con.execute("SELECT user_id FROM users WHERE invite_code=?", (code,)).fetchone()
            if target is None:
                raise ValueError("invite code not found")
            target_uid = str(target["user_id"])
            if target_uid == uid:
                raise ValueError("cannot add yourself")
            now = _now()
            con.execute("INSERT OR IGNORE INTO contacts(user_id,contact_uid,created_at) VALUES(?,?,?)", (uid, target_uid, now))
            con.execute("INSERT OR IGNORE INTO contacts(user_id,contact_uid,created_at) VALUES(?,?,?)", (target_uid, uid, now))
        contact = self.user_public(target_uid)
        if contact is None:
            raise RuntimeError("contact has no active device")
        return contact

    def list_contacts(self, uid: str) -> list[Dict[str, Any]]:
        with self.connect() as con:
            rows = con.execute(
                """
                SELECT u.user_id,u.display_name,u.invite_code
                FROM contacts c JOIN users u ON u.user_id=c.contact_uid
                WHERE c.user_id=? ORDER BY lower(u.display_name),u.user_id
                """,
                (uid,),
            ).fetchall()
        out: list[Dict[str, Any]] = []
        for row in rows:
            item = self.user_public(str(row["user_id"]))
            if item is not None:
                out.append(item)
        return out

    def are_contacts(self, uid: str, target_uid: str) -> bool:
        with self.connect() as con:
            return con.execute("SELECT 1 FROM contacts WHERE user_id=? AND contact_uid=?", (uid, target_uid)).fetchone() is not None

    def store_message(self, sender_uid: str, target_uid: str, packet: Dict[str, Any]) -> int:
        object_id = str(packet.get("object_id") or "").strip()
        payload = packet.get("payload") if isinstance(packet.get("payload"), dict) else None
        key_packets = packet.get("key_packets") if isinstance(packet.get("key_packets"), dict) else None
        if not re.fullmatch(r"nxmsg_[0-9a-f]{32}", object_id):
            raise ValueError("invalid object_id")
        if payload is None or key_packets is None:
            raise ValueError("encrypted payload/key_packets are required")
        has_sender = any(str(key) == sender_uid or str(key).startswith(sender_uid + ":") for key in key_packets)
        has_target = any(str(key) == target_uid or str(key).startswith(target_uid + ":") for key in key_packets)
        if not has_sender or not has_target:
            raise ValueError("message lacks sender/recipient key packet")
        created = int(packet.get("created_at") or _now())
        with self.connect() as con:
            existing = con.execute("SELECT cursor FROM messages WHERE object_id=?", (object_id,)).fetchone()
            if existing is not None:
                return int(existing["cursor"])
            cur = con.execute(
                "INSERT INTO messages(object_id,sender_uid,target_uid,payload_json,key_packets_json,created_at) VALUES(?,?,?,?,?,?)",
                (object_id, sender_uid, target_uid, json.dumps(payload, separators=(",", ":")), json.dumps(key_packets, separators=(",", ":")), created),
            )
            return int(cur.lastrowid)

    def message_public(self, cursor: int, for_uid: str) -> Optional[Dict[str, Any]]:
        with self.connect() as con:
            row = con.execute("SELECT * FROM messages WHERE cursor=?", (int(cursor),)).fetchone()
        if row is None or for_uid not in {str(row["sender_uid"]), str(row["target_uid"])}:
            return None
        key_packets = json.loads(str(row["key_packets_json"]))
        if not isinstance(key_packets, dict):
            return None
        filtered = {str(key): value for key, value in key_packets.items() if (str(key) == for_uid or str(key).startswith(for_uid + ":")) and isinstance(value, dict)}
        if not filtered:
            return None
        direct = filtered.get(for_uid)
        result = {
            "cursor": int(row["cursor"]),
            "object_id": str(row["object_id"]),
            "sender_uid": str(row["sender_uid"]),
            "target_uid": str(row["target_uid"]),
            "payload": json.loads(str(row["payload_json"])),
            "key_packets": filtered,
            "created_at": int(row["created_at"]),
        }
        if isinstance(direct, dict):
            result["key_packet"] = direct
        return result

    def sync_objects(self, uid: str, cursor: int, limit: int) -> tuple[list[Dict[str, Any]], int]:
        lim = max(1, min(int(limit or 200), 500))
        with self.connect() as con:
            rows = con.execute(
                """
                SELECT cursor FROM messages
                WHERE cursor>? AND (sender_uid=? OR target_uid=?)
                ORDER BY cursor ASC LIMIT ?
                """,
                (max(0, int(cursor or 0)), uid, uid, lim),
            ).fetchall()
        objects: list[Dict[str, Any]] = []
        last = int(cursor or 0)
        for row in rows:
            last = max(last, int(row["cursor"]))
            obj = self.message_public(int(row["cursor"]), uid)
            if obj is not None:
                objects.append(obj)
        return objects, last

    def contacts_revision(self, uid: str) -> str:
        with self.connect() as con:
            row = con.execute(
                """
                SELECT COUNT(*) AS c,
                       COALESCE(MAX(c.created_at),0) AS contact_ts,
                       COALESCE(MAX(d.updated_at),0) AS device_ts
                FROM contacts c
                LEFT JOIN devices d ON d.user_id=c.contact_uid
                WHERE c.user_id=?
                """,
                (uid,),
            ).fetchone()
        raw = f"{int(row['c'] or 0)}:{int(row['contact_ts'] or 0)}:{int(row['device_ts'] or 0)}" if row else "0:0:0"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def sync_chat(self, uid: str, peer_uid: str, cursor: int, limit: int) -> tuple[list[Dict[str, Any]], int]:
        lim = max(1, min(int(limit or 120), 300))
        if not self.are_contacts(uid, peer_uid):
            raise PermissionError("recipient is not in your contacts")
        with self.connect() as con:
            rows = con.execute(
                """
                SELECT cursor FROM messages
                WHERE cursor>? AND (
                    (sender_uid=? AND target_uid=?) OR
                    (sender_uid=? AND target_uid=?)
                )
                ORDER BY cursor ASC LIMIT ?
                """,
                (max(0, int(cursor or 0)), uid, peer_uid, peer_uid, uid, lim),
            ).fetchall()
        objects: list[Dict[str, Any]] = []
        last = int(cursor or 0)
        for row in rows:
            last = max(last, int(row["cursor"]))
            obj = self.message_public(int(row["cursor"]), uid)
            if obj is not None:
                objects.append(obj)
        return objects, last

    def merge_message_key_packets(self, uid: str, object_id: str, additions: Dict[str, Any]) -> int:
        if not isinstance(additions, dict) or not additions:
            return 0
        with self.connect() as con:
            row=con.execute("SELECT sender_uid,key_packets_json FROM messages WHERE object_id=? LIMIT 1",(str(object_id),)).fetchone()
            if row is None or str(row["sender_uid"])!=str(uid):
                raise PermissionError("only the sender may re-key a message")
            valid_devices={str(x[0]) for x in con.execute("SELECT device_id FROM devices WHERE user_id=?",(str(uid),)).fetchall()}
            current=json.loads(str(row["key_packets_json"]))
            if not isinstance(current,dict): current={}
            added=0
            for key,value in additions.items():
                k=str(key); prefix=str(uid)+":"
                if not k.startswith(prefix) or k[len(prefix):] not in valid_devices or not isinstance(value,dict): continue
                if k not in current:
                    current[k]=value; added+=1
            if added:
                con.execute("UPDATE messages SET key_packets_json=? WHERE object_id=?",(json.dumps(current,separators=(",",":")),str(object_id)))
            return added

    def delete_account(self, uid: str) -> Dict[str, int]:
        with self.connect() as con:
            message_count = int(con.execute(
                "SELECT COUNT(*) FROM messages WHERE sender_uid=? OR target_uid=?",
                (uid, uid),
            ).fetchone()[0])
            con.execute("DELETE FROM messages WHERE sender_uid=? OR target_uid=?", (uid, uid))
            # contacts/devices are removed by their ON DELETE CASCADE relations.
            user_deleted = con.execute("DELETE FROM users WHERE user_id=?", (uid,)).rowcount
        return {"users": int(user_deleted or 0), "messages": message_count}


    def setting_get(self, key: str, default: str = "") -> str:
        with self.connect() as con:
            row = con.execute("SELECT value FROM server_settings WHERE key=?", (str(key),)).fetchone()
        return str(row[0]) if row else str(default)

    def setting_set(self, key: str, value: Any) -> None:
        with self.connect() as con:
            con.execute(
                "INSERT INTO server_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(key), str(value)),
            )


class TelegramApiError(RuntimeError):
    def __init__(self,code,method):
        self.code=int(code);super().__init__(f"Telegram {method}: HTTP {self.code}")

class BotApi:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base = f"{cfg.telegram_api_base}/bot{cfg.bot_token}"
        self.file_base = f"{cfg.telegram_api_base}/file/bot{cfg.bot_token}"
        self.session = requests.Session()

    @staticmethod
    def _retry_wait(attempt: int, payload: Optional[Dict[str, Any]] = None) -> float:
        if isinstance(payload, dict):
            parameters = payload.get("parameters") if isinstance(payload.get("parameters"), dict) else {}
            try:
                retry_after = float(parameters.get("retry_after") or 0)
            except Exception:
                retry_after = 0.0
            if retry_after > 0:
                return max(0.5, min(retry_after, 120.0))
        return min(12.0, 0.8 * (2 ** max(0, int(attempt) - 1)))

    def call(self, method: str, data: Optional[Dict[str, Any]] = None, timeout: int = 90) -> Any:
        last_error: Optional[BaseException] = None
        for attempt in range(1, 6):
            payload: Optional[Dict[str, Any]] = None
            try:
                response = self.session.post(f"{self.base}/{method}", data=data or {}, timeout=timeout)
                try:
                    parsed = response.json()
                    payload = parsed if isinstance(parsed, dict) else None
                except Exception:
                    payload = None
                retryable_http = response.status_code == 429 or response.status_code >= 500
                retryable_api = bool(payload and not payload.get("ok") and int(payload.get("error_code") or 0) in {429, 500, 502, 503, 504})
                if retryable_http or retryable_api:
                    if attempt >= 5:
                        response.raise_for_status()
                        raise RuntimeError(f"Telegram {method}: {payload or response.text[:500]}")
                    time.sleep(self._retry_wait(attempt, payload))
                    continue
                response.raise_for_status()
                if not payload or not payload.get("ok"):
                    raise RuntimeError(f"Telegram {method}: {payload or response.text[:500]}")
                return payload.get("result")
            except requests.HTTPError:
                raise TelegramApiError(response.status_code,method) from None
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                if attempt >= 5:
                    break
                time.sleep(self._retry_wait(attempt, payload))
        if last_error is not None:
            raise RuntimeError("Telegram network unavailable: "+type(last_error).__name__) from None
        raise RuntimeError(f"Telegram {method}: request failed after retries")

    def get_me(self) -> Dict[str, Any]:
        return dict(self.call("getMe") or {})

    def get_updates(self, offset: int, timeout: int = 35) -> list[Dict[str, Any]]:
        result = self.call("getUpdates", {"offset": int(offset), "timeout": int(timeout), "allowed_updates": json.dumps(["message", "channel_post"])}, timeout=timeout + 15)
        return list(result or [])

    def send_packet(self, chat_id: int, packet: Dict[str, Any]) -> list[int]:
        ids: list[int] = []
        for text in encode_packet_messages(packet):
            result = self.call("sendMessage", {"chat_id": int(chat_id), "text": text, "disable_web_page_preview": "true"})
            ids.append(int((result or {}).get("message_id") or 0))
        return ids

    def send_document_record(self, chat_id: int, path: Path, caption: str) -> Dict[str, Any]:
        # Reopen the stream on every attempt so a transient network failure cannot
        # resume from a half-consumed file object. 
        # created on the NØXIS server; callers may delete their staging file as
        # soon as Telegram returns the document file_id.
        last_error: Optional[BaseException] = None
        for attempt in range(1, 6):
            payload: Optional[Dict[str, Any]] = None
            try:
                with path.open("rb") as stream:
                    response = self.session.post(
                        f"{self.base}/sendDocument",
                        data={"chat_id": str(int(chat_id)), "caption": str(caption or "")[:1000]},
                        files={"document": (path.name, stream, "application/octet-stream")},
                        timeout=(30, 1800),
                    )
                try:
                    parsed = response.json()
                    payload = parsed if isinstance(parsed, dict) else None
                except Exception:
                    payload = None
                retryable_http = response.status_code == 429 or response.status_code >= 500
                retryable_api = bool(payload and not payload.get("ok") and int(payload.get("error_code") or 0) in {429, 500, 502, 503, 504})
                if retryable_http or retryable_api:
                    if attempt >= 5:
                        response.raise_for_status()
                        raise RuntimeError(f"Telegram sendDocument: {payload or response.text[:500]}")
                    time.sleep(self._retry_wait(attempt, payload))
                    continue
                response.raise_for_status()
                if not payload or not payload.get("ok"):
                    raise RuntimeError(f"Telegram sendDocument: {payload or response.text[:500]}")
                result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
                return dict(result)
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                if attempt >= 5:
                    break
                time.sleep(self._retry_wait(attempt, payload))
        if last_error is not None:
            raise last_error
        raise RuntimeError("Telegram sendDocument: request failed after retries")

    def send_document(self, chat_id: int, path: Path, caption: str) -> int:
        result = self.send_document_record(chat_id, path, caption)
        return int(result.get("message_id") or 0)

    def send_file_id_document(self, chat_id: int, file_id: str, caption: str) -> Dict[str, Any]:
        fid = str(file_id or "").strip()
        if not fid:
            raise ValueError("Telegram file_id is missing")
        text = str(caption or "")
        if len(text) > 1000:
            raise ValueError("Telegram document caption is too long")
        last_error: Optional[BaseException] = None
        for attempt in range(1, 6):
            payload: Optional[Dict[str, Any]] = None
            try:
                response = self.session.post(
                    f"{self.base}/sendDocument",
                    data={"chat_id": str(int(chat_id)), "document": fid, "caption": text},
                    timeout=(30, 300),
                )
                try:
                    parsed = response.json()
                    payload = parsed if isinstance(parsed, dict) else None
                except Exception:
                    payload = None
                retryable_http = response.status_code == 429 or response.status_code >= 500
                retryable_api = bool(payload and not payload.get("ok") and int(payload.get("error_code") or 0) in {429, 500, 502, 503, 504})
                if retryable_http or retryable_api:
                    if attempt >= 5:
                        response.raise_for_status()
                        raise RuntimeError(f"Telegram sendDocument(file_id): {payload or response.text[:500]}")
                    time.sleep(self._retry_wait(attempt, payload))
                    continue
                response.raise_for_status()
                if not payload or not payload.get("ok"):
                    raise RuntimeError(f"Telegram sendDocument(file_id): {payload or response.text[:500]}")
                result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
                return dict(result)
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                if attempt >= 5:
                    break
                time.sleep(self._retry_wait(attempt, payload))
        if last_error is not None:
            raise last_error
        raise RuntimeError("Telegram sendDocument(file_id): request failed after retries")

    def send_bytes_document(self, chat_id: int, data: bytes, filename: str, caption: str = FILE_CAPTION) -> int:
        if len(data) > 19 * 1024 * 1024:
            raise ValueError("Messenger response is too large for one Telegram document")
        last_error: Optional[BaseException] = None
        for attempt in range(1, 6):
            payload: Optional[Dict[str, Any]] = None
            try:
                stream = io.BytesIO(bytes(data))
                response = self.session.post(
                    f"{self.base}/sendDocument",
                    data={"chat_id": str(int(chat_id)), "caption": str(caption or "")},
                    files={"document": (str(filename or "noxis.bin"), stream, "application/octet-stream")},
                    timeout=(30, 240),
                )
                try:
                    parsed = response.json()
                    payload = parsed if isinstance(parsed, dict) else None
                except Exception:
                    payload = None
                retryable_http = response.status_code == 429 or response.status_code >= 500
                retryable_api = bool(payload and not payload.get("ok") and int(payload.get("error_code") or 0) in {429,500,502,503,504})
                if retryable_http or retryable_api:
                    if attempt >= 5:
                        response.raise_for_status()
                        raise RuntimeError(f"Telegram sendDocument: {payload or response.text[:500]}")
                    time.sleep(self._retry_wait(attempt, payload))
                    continue
                response.raise_for_status()
                if not payload or not payload.get("ok"):
                    raise RuntimeError(f"Telegram sendDocument: {payload or response.text[:500]}")
                return int((payload.get("result") or {}).get("message_id") or 0)
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                if attempt >= 5:
                    break
                time.sleep(self._retry_wait(attempt, payload))
        if last_error is not None:
            raise last_error
        raise RuntimeError("Telegram sendDocument: request failed after retries")

    def send_file_packet(self, chat_id: int, packet: Dict[str, Any], filename: str = "noxis-sync.nxs") -> int:
        return self.send_bytes_document(chat_id, encode_file_packet(packet), filename, FILE_CAPTION)

    def download_file_id_to_path(self, file_id: str, target: Path) -> Path:
        fid = str(file_id or "").strip()
        if not fid:
            raise ValueError("Telegram file_id is missing")
        info = self.call("getFile", {"file_id": fid}, timeout=45)
        remote_path = str((info or {}).get("file_path") or "")
        if not remote_path:
            raise RuntimeError("Telegram did not return a file path")
        response = self.session.get(f"{self.file_base}/{remote_path}", stream=True, timeout=(30, 900))
        response.raise_for_status()
        target = Path(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_suffix(target.suffix + ".part")
        with part.open("wb") as out:
            for chunk in response.iter_content(1024 * 1024):
                if chunk:
                    out.write(chunk)
        os.replace(part, target)
        return target

    def download_document_packet(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        document = message.get("document") if isinstance(message.get("document"), dict) else None
        if document is None:
            return None
        size = int(document.get("file_size") or 0)
        max_size = MAX_FILE_PACKET_BYTES + len(FILE_MAGIC) + 1
        if size <= 0 or size > max_size:
            raise ValueError("Messenger document is too large")
        file_id = str(document.get("file_id") or "")
        if not file_id:
            raise ValueError("Messenger document has no file id")
        info = self.call("getFile", {"file_id": file_id}, timeout=45)
        file_path = str((info or {}).get("file_path") or "")
        if not file_path:
            raise RuntimeError("Telegram did not return a file path")
        response = self.session.get(f"{self.file_base}/{file_path}", timeout=(30,120))
        response.raise_for_status()
        if len(response.content) > max_size:
            raise ValueError("Messenger document is too large")
        packet = decode_file_packet(response.content)
        if packet is None:
            raise ValueError("Invalid NØXIS Messenger document")
        return packet


class BridgeService:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.store = Store(cfg.db_path)
        if cfg.cloud_storage_chat_id is not None:
            self.store.setting_set("cloud_storage_chat_id", cfg.cloud_storage_chat_id)
        self.accounts = AccountManager(cfg.db_path)
        self.cloud = CloudStore(cfg.db_path)
        self.auth_keypair = load_or_create_server_key(cfg.data_dir / "auth_x25519.json")
        self.bot = BotApi(cfg)
        self.stop_event = threading.Event()
        self.bot_thread: Optional[threading.Thread] = None
        self.offset = int(self.store.setting_get("telegram_update_offset","0") or 0)
        self.bot_state="starting"
        self.bot_error=""
        self.reassemblers: dict[int, PacketReassembler] = {}
        self.bot_info: Dict[str, Any] = {}
        self.started_at = time.time()

    def start_bot(self) -> None:
        if self.bot_thread is not None and self.bot_thread.is_alive():return
        self.bot_thread=threading.Thread(target=self._bot_loop,name="noxis-telegram-bridge",daemon=True)
        self.bot_thread.start()

    def stop(self) -> None:
        self.stop_event.set()


    def _bot_loop(self) -> None:
        backoff=1.0
        while not self.stop_event.is_set():
            try:
                if not self.bot_info:self.bot_info=self.bot.get_me()
                updates=self.bot.get_updates(self.offset,timeout=30)
                self.bot_state="connected";self.bot_error="";backoff=1.0
                for update in updates:
                    message=update.get("message") if isinstance(update.get("message"),dict) else update.get("channel_post")
                    if isinstance(message,dict):self._handle_message(message)
                    self.offset=max(self.offset,int(update.get("update_id") or 0)+1)
                    self.store.setting_set("telegram_update_offset",self.offset)
            except Exception as exc:
                self.bot_state="offline"
                if isinstance(exc,TelegramApiError) and exc.code==409:
                    self.bot_state="conflict";self.bot_error="Этот бот уже используется другим сервером. Остановите второй экземпляр и перезапустите тестовый сервер."
                    print("[BOT] Telegram 409: another polling server is active",file=sys.stderr,flush=True)
                    return
                self.bot_error=type(exc).__name__
                print("[BOT] "+type(exc).__name__,file=sys.stderr,flush=True)
                self.stop_event.wait(backoff);backoff=min(30.0,backoff*1.7)


    @staticmethod
    def _route_key(route: RouteContext) -> str:
        return f"{route.normalized_transport()}:{route.peer_id}"


    def _send_route(self, route: RouteContext, packet: Dict[str, Any]) -> list[int]:
        transport = route.normalized_transport()
        if str(packet.get('type') or '').startswith('cloud.') and len(json.dumps(packet,ensure_ascii=False))>2400:
            return [self.bot.send_file_packet(int(route.peer_id),packet,'noxis-cloud.nxm')]
        return self.bot.send_packet(int(route.peer_id), packet)


    def _send_route_file(self, route: RouteContext, packet: Dict[str, Any], filename: str) -> int:
        transport = route.normalized_transport()
        return self.bot.send_file_packet(int(route.peer_id), packet, filename)


    def _send_route_document(self, route: RouteContext, path: Path, caption: str) -> int:
        transport = route.normalized_transport()
        return self.bot.send_document(int(route.peer_id), Path(path), caption)


    def _send_route_telegram_file_id(self, route: RouteContext, file_id: str, caption: str, *, fallback_name: str = "noxis.bin") -> int:
        result = self.bot.send_file_id_document(int(route.peer_id), str(file_id), caption)
        return int(result.get("message_id") or 0)


    def _error_route(self, route: RouteContext, request_id: str, code: str, message: str) -> None:
        with contextlib.suppress(Exception):
            self._send_route(route, {"type": "error", "request_id": request_id, "code": code, "message": str(message)[:800]})

    def _error(self, chat_id: int, request_id: str, code: str, message: str) -> None:
        self._error_route(RouteContext("telegram", str(int(chat_id))), request_id, code, message)


    def _wake_user(self, user_id: str, *, peer_uid: str, cursor: int, object_id: str, own_outgoing: bool = False) -> None:
        seen: set[tuple[str, str]] = set()
        for item in self.accounts.active_routes(user_id):
            transport = str(item.get("transport") or "")
            peer = str(item.get("peer_id") or "")
            key = (transport, peer)
            if not peer or key in seen:
                continue
            seen.add(key)
            route = RouteContext(transport, peer, device_id=str(item.get("device_id") or ""), session_id=str(item.get("session_id") or ""))
            try:
                self._send_route(route, {
                    "type": "messenger_changed",
                    "peer_uid": peer_uid,
                    "cursor": int(cursor),
                    "object_id": str(object_id),
                    "own_outgoing": bool(own_outgoing),
                    "created_at": _now(),
                    "server_version": SERVER_VERSION,
                })
                self.accounts.mark_delivery_attempt(object_id, transport)
            except Exception as exc:
                print(f"[LIVE HINT] {user_id}/{transport}: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)

    def _delivery_retry_worker(self, user_id: str, peer_uid: str, cursor: int, object_id: str) -> None:
        # Realtime delivery is a wake+sync protocol. A transport send is never
        # considered delivery; only a client receipt stops retries.
        for delay in (1.5, 3.0, 6.0, 12.0):
            if self.stop_event.wait(delay):
                return
            try:
                pending = self.accounts.pending_active_delivery_devices(user_id, object_id)
            except Exception:
                return
            if not pending:
                return
            self._wake_user(user_id, peer_uid=peer_uid, cursor=cursor, object_id=object_id, own_outgoing=False)

    def _schedule_delivery_retry(self, user_id: str, peer_uid: str, cursor: int, object_id: str) -> None:
        if not object_id:
            return
        threading.Thread(
            target=self._delivery_retry_worker,
            args=(str(user_id), str(peer_uid), int(cursor), str(object_id)),
            name=f"noxis-delivery-{str(object_id)[:12]}", daemon=True,
        ).start()

    def _handle_message(self, message: Dict[str, Any]) -> None:
        chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
        sender = message.get("from") if isinstance(message.get("from"), dict) else {}
        chat_id = int(chat.get("id") or 0)
        tg_user_id = int(sender.get("id") or 0)
        text = str(message.get("text") or message.get("caption") or "")
        if isinstance(message.get("document"),dict):
            incoming = PacketReassembler().feed(text)
            if incoming and incoming.get("type")=="cloud.chunk":
                self.cloud.ingest(self,RouteContext("telegram",str(chat_id),external_user_id=str(tg_user_id)),message,incoming)
                return
        if (isinstance(message.get("document"),dict)
            and str(chat_id)==self.store.setting_get("cloud_storage_chat_id","")
            and re.fullmatch(r"NOXIS Cloud · [a-f0-9]{32} · \d+/\d+",text)):
            return
        if not chat_id or not tg_user_id:
            return
        route = RouteContext("telegram", str(chat_id), external_user_id=str(tg_user_id))
        if text.startswith("/start"):
            self._send_route(route, {
                "type": "hello", "protocol": "NXMB1", "server_version": SERVER_VERSION,
                "message": "Open NØXIS → Messenger and sign in to your NØXIS account.",
                "transports": {"telegram": True},
            })
            return
        packet: Optional[Dict[str, Any]] = None
        if isinstance(message.get("document"), dict) and text.strip() == FILE_CAPTION:
            try:
                packet = self.bot.download_document_packet(message)
            except Exception as exc:
                print(f"[MESSENGER FILE] {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                return
        else:
            packet = self.reassemblers.setdefault(tg_user_id, PacketReassembler()).feed(text)
        if packet is None:
            return
        self._handle_transport_packet(route, packet, legacy_tg_user_id=tg_user_id)

    def _route_document_caption(self, route: RouteContext, packet: Dict[str, Any]) -> str:
        captions = encode_packet_messages(packet, fragment_payload=620)
        if len(captions) != 1 or len(captions[0]) > 1000:
            raise RuntimeError("Telegram document metadata is too large")
        return captions[0]


    def _account_session_reply(self, route: RouteContext, request_id: str, account_result: Dict[str, Any], device_public_key: str) -> None:
        token = str(account_result.get("device_token") or "")
        if not token:
            raise RuntimeError("server did not issue a device token")
        account = {key: value for key, value in account_result.items() if key not in {"device_token"}}
        uid = str(account.get("user_id") or "")
        public = self.store.user_public(uid) or {}
        account["public_keys"] = public.get("public_keys", [])
        session_box = seal_session_for_device(device_public_key, {
            "user_id": uid,
            "device_id": str(account_result.get("device_id") or ""),
            "device_token": token,
            "invite_code": str(account.get("invite_code") or ""),
            "login": str(account.get("login") or ""),
            "display_name": str(account.get("display_name") or "NØXIS User"),
        })
        self._send_route(route, {
            "type": "account.session",
            "request_id": request_id,
            "account": account,
            "session_box": session_box,
            "server_version": SERVER_VERSION,
        })

    def _handle_transport_packet(self, route: RouteContext, packet: Dict[str, Any], *, legacy_tg_user_id: int = 0) -> None:
        request_id = str(packet.get("request_id") or "")
        ptype = str(packet.get("type") or "")
        try:
            if ptype == "auth.bootstrap":
                self._send_route(route, {
                    "type": "auth.bootstrap",
                    "request_id": request_id,
                    "key": self.auth_keypair.public_payload(),
                    "server_version": SERVER_VERSION,
                    "transports": {"telegram": True},
                })
                return

            if ptype in {"cloud.resolve","cloud.part"} and packet.get("share"):
                result=self.cloud.dispatch(self,route,"",packet)
                self._send_route(route,{**result,"type":"cloud.result","request_id":request_id})
                return

            if ptype == "account.route.lookup":
                account = self.accounts.route_account(route.normalized_transport(), str(route.peer_id))
                self._send_route(route, {
                    "type": "account.route.info",
                    "request_id": request_id,
                    "linked": bool(account),
                    "account": account or {},
                    "transport": route.normalized_transport(),
                    "server_version": SERVER_VERSION,
                })
                return

            if ptype in {"account.route.register", "account.route.login", "account.route.setup_password"}:
                sealed = packet.get("sealed") if isinstance(packet.get("sealed"), dict) else None
                if sealed is None:
                    raise ValueError("sealed credentials are required")
                credentials = open_credentials(self.auth_keypair, sealed)
                password = str(credentials.get("password") or "")
                device_id = str(packet.get("device_id") or "")
                public_key = str(packet.get("public_key_b64") or "")
                common = dict(
                    password=password,
                    device_id=device_id,
                    public_key_b64=public_key,
                    platform=str(packet.get("platform") or ""),
                    client_version=str(packet.get("client_version") or ""),
                    route_transport=route.normalized_transport(),
                    route_peer_id=str(route.peer_id),
                    label=str(packet.get("device_label") or ""),
                )
                if ptype == "account.route.register":
                    result = self.accounts.create_route_account(
                        display_name=str(packet.get("display_name") or credentials.get("display_name") or "NØXIS User"),
                        **common,
                    )
                elif ptype == "account.route.setup_password":
                    result = self.accounts.setup_route_password(
                        display_name=str(packet.get("display_name") or credentials.get("display_name") or ""),
                        **common,
                    )
                else:
                    result = self.accounts.login_route_account(**common)
                self.accounts.presence(
                    user_id=str(result["user_id"]), device_id=device_id,
                    transport=route.normalized_transport(), peer_id=str(route.peer_id),
                    session_id=str(packet.get("session_id") or ""), online=True,
                )
                self._account_session_reply(route, request_id, result, public_key)
                credentials.clear()
                password = ""
                return

            if ptype == "transport.bind.password":
                # Recovery path for an already known NØXIS account whose local
                # device token became stale.  The new TG/VK route itself is not
                # trusted yet, therefore the account password is opened from the
                # server-sealed payload and used to rotate the device token and
                # bind this exact transport peer in one transaction.
                sealed = packet.get("sealed") if isinstance(packet.get("sealed"), dict) else None
                if sealed is None:
                    raise ValueError("sealed credentials are required")
                credentials = open_credentials(self.auth_keypair, sealed)
                password = str(credentials.get("password") or "")
                user_id = str(credentials.get("user_id") or packet.get("user_id") or "").strip()
                device_id = str(packet.get("device_id") or "")
                public_key = str(packet.get("public_key_b64") or "")
                result = self.accounts.bind_transport_with_password(
                    user_id=user_id,
                    password=password,
                    device_id=device_id,
                    public_key_b64=public_key,
                    platform=str(packet.get("platform") or ""),
                    client_version=str(packet.get("client_version") or ""),
                    transport=route.normalized_transport(),
                    external_peer_id=str(route.peer_id),
                    label=str(packet.get("device_label") or ""),
                )
                self.accounts.presence(
                    user_id=str(result["user_id"]), device_id=device_id,
                    transport=route.normalized_transport(), peer_id=str(route.peer_id),
                    session_id=str(packet.get("session_id") or ""), online=True,
                )
                self._account_session_reply(route, request_id, result, public_key)
                credentials.clear()
                password = ""
                return

            if ptype in {"account.register", "account.login", "device.register"}:
                sealed = packet.get("sealed") if isinstance(packet.get("sealed"), dict) else None
                if sealed is None:
                    raise ValueError("sealed credentials are required")
                credentials = open_credentials(self.auth_keypair, sealed)
                login = str(credentials.get("login") or "")
                password = str(credentials.get("password") or "")
                device_id = str(packet.get("device_id") or "")
                public_key = str(packet.get("public_key_b64") or "")
                common = dict(
                    login=login,
                    password=password,
                    device_id=device_id,
                    public_key_b64=public_key,
                    platform=str(packet.get("platform") or ""),
                    client_version=str(packet.get("client_version") or ""),
                    route_transport=route.normalized_transport(),
                    route_peer_id=str(route.peer_id),
                    label=str(packet.get("device_label") or ""),
                )
                if ptype == "account.register":
                    result = self.accounts.create_account(display_name=str(packet.get("display_name") or credentials.get("display_name") or "NØXIS User"), **common)
                else:
                    # account.login and explicit device.register both authenticate
                    # the account and create/rotate this device's hashed token.
                    result = self.accounts.login_account(**common)
                self.accounts.presence(
                    user_id=str(result["user_id"]), device_id=device_id,
                    transport=route.normalized_transport(), peer_id=str(route.peer_id),
                    session_id=str(packet.get("session_id") or ""), online=True,
                )
                self._account_session_reply(route, request_id, result, public_key)
                credentials.clear()
                password = ""
                return

            if ptype == "account_lookup":
                if route.normalized_transport() != "telegram" or not legacy_tg_user_id:
                    self._send_route(route, {"type": "account_info", "request_id": request_id, "linked": False, "account": {}, "server_version": SERVER_VERSION, "protocol": "NXMB1"})
                    return
                account = self.store.account_for_telegram(legacy_tg_user_id)
                if account:
                    try:
                        account["noxis_account"] = self.accounts.account_public(str(account.get("user_id") or ""))
                    except Exception:
                        pass
                self._send_route(route, {"type": "account_info", "request_id": request_id, "linked": bool(account), "account": account or {}, "server_version": SERVER_VERSION, "protocol": "NXMB1"})
                return

            if ptype == "register_device":
                if route.normalized_transport() != "telegram" or not legacy_tg_user_id:
                    raise PermissionError("legacy device registration is available only through Telegram")
                user = self.store.register_device(legacy_tg_user_id, packet)
                self.accounts.migrate_legacy()
                try:
                    self.accounts.bind_transport(str(user["user_id"]), str(user["device_id"]), "telegram", str(route.peer_id))
                    self.accounts.presence(user_id=str(user["user_id"]), device_id=str(user["device_id"]), transport="telegram", peer_id=str(route.peer_id), online=True)
                except Exception:
                    pass
                self._send_route(route, {"type": "registered", "request_id": request_id, "user": user})
                public_keys = user.get("public_keys") if isinstance(user.get("public_keys"), list) else []
                if len(public_keys) > 1:
                    with contextlib.suppress(Exception):
                        self._send_route(route, {"type": "device_keys_changed", "device_id": str(user.get("device_id") or ""), "device_count": len(public_keys), "server_version": SERVER_VERSION})
                return

            # A valid device token authenticates the NØXIS device, but it must
            # never silently attach whatever Telegram account happens to be
            # carrying this RPC. New external identities are linked only by the
            # explicit transport.bind operation (or by route login/register).
            auth = self.accounts.authenticate(
                packet.get("auth"),
                route_transport=route.normalized_transport(),
                route_peer_id=str(route.peer_id),
                bind_route=False,
            )
            uid = str(auth["user_id"])
            device_id = str(auth["device_id"])

            if ptype != "transport.bind":
                route_account = self.accounts.route_account(route.normalized_transport(), str(route.peer_id))
                if not route_account or str(route_account.get("user_id") or "") != uid:
                    raise PermissionError("this Telegram session is not linked to the active NØXIS account")

            if ptype.startswith("cloud."):
                result=self.cloud.dispatch(self,route,uid,packet)
                self._send_route(route,{**result,"type":"cloud.result","request_id":request_id})
                return

            cached = self.accounts.load_dedupe(uid, request_id)
            if cached is not None and ptype not in {"sync_request", "chat_sync_request", "messenger.sync", "presence.heartbeat"}:
                self._send_route(route, cached)
                return

            if ptype == "account.claim_legacy":
                sealed = packet.get("sealed") if isinstance(packet.get("sealed"), dict) else None
                if sealed is None:
                    raise ValueError("sealed credentials are required")
                credentials = open_credentials(self.auth_keypair, sealed)
                result = self.accounts.claim_legacy(
                    user_id=uid,
                    login=str(credentials.get("login") or ""),
                    password=str(credentials.get("password") or ""),
                    display_name=str(credentials.get("display_name") or ""),
                )
                response = {"type": "account.claimed", "request_id": request_id, "account": result}
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                credentials.clear()
                return

            if ptype == "account.me":
                self._send_route(route, {
                    "type": "account.me",
                    "request_id": request_id,
                    "account": self.accounts.account_public(uid),
                    "devices": self.accounts.list_devices(uid),
                    "transport_bindings": self.accounts.bound_routes(uid),
                })
                return

            if ptype == "device.resume":
                self.accounts.presence(user_id=uid, device_id=device_id, transport=route.normalized_transport(), peer_id=str(route.peer_id), session_id=str(packet.get("session_id") or ""), online=True)
                self._send_route(route, {"type": "device.resumed", "request_id": request_id, "account": self.accounts.account_public(uid), "devices": self.accounts.list_devices(uid)})
                return

            if ptype == "device.list":
                self._send_route(route, {"type": "device.list", "request_id": request_id, "devices": self.accounts.list_devices(uid)})
                return

            if ptype == "device.revoke":
                target = str(packet.get("device_id") or "").strip()
                if not target:
                    raise ValueError("device_id is required")
                revoked = self.accounts.revoke_device(uid, target)
                response = {"type": "device.revoked", "request_id": request_id, "device_id": target, "revoked": revoked}
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                return

            if ptype in {"account.logout", "device.logout"}:
                self.accounts.revoke_device(uid, device_id)
                self._send_route(route, {"type": "account.logged_out", "request_id": request_id, "device_id": device_id})
                return

            if ptype == "transport.bind":
                self.accounts.bind_transport(uid, device_id, route.normalized_transport(), str(route.peer_id))
                self._send_route(route, {
                    "type": "transport.bound",
                    "request_id": request_id,
                    "transport": route.normalized_transport(),
                    "transport_bindings": self.accounts.bound_routes(uid),
                })
                return

            if ptype == "presence.heartbeat":
                online = bool(packet.get("online", True))
                self.accounts.presence(
                    user_id=uid, device_id=device_id, transport=route.normalized_transport(), peer_id=str(route.peer_id),
                    session_id=str(packet.get("session_id") or ""), online=online, priority=int(packet.get("priority") or 100),
                )
                self._send_route(route, {"type": "presence.ok", "request_id": request_id, "online": online, "server_time": _now()})
                return

            if ptype in {"messenger.ack", "messenger.read"}:
                state = "read" if ptype == "messenger.read" else str(packet.get("state") or "delivered")
                receipt = self.accounts.ack_message(user_id=uid, device_id=device_id, object_id=str(packet.get("message_id") or packet.get("object_id") or ""), state=state)
                response = {"type": "messenger.receipt", "request_id": request_id, **receipt}
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                return

            if ptype == "messenger.ack.batch":
                ids = packet.get("message_ids") if isinstance(packet.get("message_ids"), list) else []
                state = str(packet.get("state") or "delivered")
                receipts = []
                for object_id in ids[:500]:
                    oid = str(object_id or "").strip()
                    if not oid:
                        continue
                    receipts.append(self.accounts.ack_message(user_id=uid, device_id=device_id, object_id=oid, state=state))
                response = {"type":"messenger.receipt.batch","request_id":request_id,"state":state,"count":len(receipts),"receipts":receipts}
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                return

            if ptype == "messenger.sync":
                cursor = max(0, int(packet.get("after_sequence") or packet.get("cursor") or 0))
                limit = max(1, min(int(packet.get("limit") or 100), 500))
                objects, new_cursor = self.store.sync_objects(uid, cursor, limit)
                result = {
                    "type": "messenger.sync.result", "request_id": request_id,
                    "messages": objects, "next_sequence": new_cursor,
                    "has_more": len(objects) >= limit,
                    "self_public_keys": (self.store.user_public(uid) or {}).get("public_keys", []),
                }
                if objects:
                    self._send_route_file(route, result, f"sync-{request_id[:24]}.nxs")
                else:
                    self._send_route(route, result)
                return

            if ptype == "add_contact":
                contact = self.store.add_contact(uid, str(packet.get("invite_code") or ""))
                response = {"type": "contact_added", "request_id": request_id, "contact": contact}
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                return

            if ptype == "sync_request":
                cursor = max(0, int(packet.get("cursor") or 0))
                limit = int(packet.get("limit") or 180)
                objects, new_cursor = self.store.sync_objects(uid, cursor, limit)
                revision = self.store.contacts_revision(uid)
                requested_revision = str(packet.get("contacts_revision") or "")
                include_contacts = bool(packet.get("full")) or requested_revision != revision
                result = {
                    "type": "sync_result", "request_id": request_id,
                    "contacts": self.store.list_contacts(uid) if include_contacts else [],
                    "contacts_revision": revision, "objects": objects, "cursor": new_cursor,
                    "self_public_keys": (self.store.user_public(uid) or {}).get("public_keys", []),
                }
                if objects or include_contacts:
                    self._send_route_file(route, result, f"sync-{request_id[:24]}.nxs")
                else:
                    self._send_route(route, result)
                return

            if ptype == "chat_sync_request":
                peer_uid = str(packet.get("peer_uid") or "").strip()
                cursor = max(0, int(packet.get("cursor") or 0))
                objects, new_cursor = self.store.sync_chat(uid, peer_uid, cursor, int(packet.get("limit") or 120))
                result = {
                    "type": "chat_sync_result", "request_id": request_id, "peer_uid": peer_uid,
                    "objects": objects, "cursor": new_cursor,
                    "self_public_keys": (self.store.user_public(uid) or {}).get("public_keys", []),
                }
                if objects:
                    self._send_route_file(route, result, f"chat-{request_id[:24]}.nxs")
                else:
                    self._send_route(route, result)
                return

            if ptype == "device_keys_request":
                public = self.store.user_public(uid) or {}
                self._send_route(route, {"type": "device_keys", "request_id": request_id, "public_keys": public.get("public_keys", [])})
                return

            if ptype == "rekey_message":
                added = self.store.merge_message_key_packets(uid, str(packet.get("object_id") or ""), packet.get("key_packets") if isinstance(packet.get("key_packets"), dict) else {})
                response = {"type": "rekey_ack", "request_id": request_id, "object_id": str(packet.get("object_id") or ""), "added": added}
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                return

            if ptype in {"send_file", "send_text"}:
                target_uid = str(packet.get("target_uid") or "")
                if not self.store.are_contacts(uid, target_uid):
                    raise PermissionError("recipient is not in your contacts")
                cursor = self.store.store_message(uid, target_uid, packet)
                response = {
                    "type": "ack", "request_id": request_id,
                    "object_id": str(packet.get("object_id") or ""), "stored": True, "cursor": cursor,
                }
                self.accounts.save_dedupe(uid, request_id, response)
                self._send_route(route, response)
                object_id = str(packet.get("object_id") or "")
                self._wake_user(target_uid, peer_uid=uid, cursor=cursor, object_id=object_id, own_outgoing=False)
                # Compatibility contract for older live watchers: sender fan-out carries "own_outgoing": True.
                self._wake_user(uid, peer_uid=target_uid, cursor=cursor, object_id=object_id, own_outgoing=True)
                self._schedule_delivery_retry(target_uid, uid, cursor, object_id)
                return

            if ptype == "delete_account":
                deleted = self.store.delete_account(uid)
                self.accounts.delete_account(uid)
                self._send_route(route, {"type": "account_deleted", "request_id": request_id, "deleted": deleted})
                return

            self._error_route(route, request_id, "unsupported", f"Unsupported packet type: {ptype}")
        except PermissionError as exc:
            self._error_route(route, request_id, "auth", str(exc))
        except ValueError as exc:
            self._error_route(route, request_id, "bad_request", str(exc))
        except Exception as exc:
            print(f"[REQUEST/{route.transport}] {ptype}: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            self._error_route(route, request_id, "server", f"{type(exc).__name__}: {exc}")


def serve(cfg: Config) -> int:
    service = BridgeService(cfg)
    stop_signal = threading.Event()
    previous_handler = signal.signal(signal.SIGTERM, lambda *_: stop_signal.set())
    print(f"NØXIS Server {SERVER_VERSION}", flush=True)
    try:
        service.start_bot()
        while service.bot_thread.is_alive() and not stop_signal.wait(0.5):
            pass
        return int(service.bot_state == "conflict")
    except KeyboardInterrupt:
        return 0
    finally:
        service.stop()
        signal.signal(signal.SIGTERM, previous_handler)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(description="NOXIS Messenger and Cloud Server")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    path = Path(args.config).expanduser().resolve()
    try:
        if not path.exists():
            if not sys.stdin.isatty():
                raise RuntimeError("Первоначальную настройку нужно запустить в интерактивной консоли.")
            init_config(path)
        return serve(load_config(path))
    except (RuntimeError, ValueError, OSError, EOFError) as error:
        print(f"NØXIS: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
