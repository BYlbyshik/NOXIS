from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Optional

PBKDF2_ROUNDS = 310_000
PRESENCE_TIMEOUT_SEC = 360
_LOGIN_RE = re.compile(r"[A-Za-z0-9_.@+\-]{3,64}")
_DEVICE_RE = re.compile(r"[0-9A-Za-z_.\-]{8,160}")


def now() -> int:
    return int(time.time())


def normalize_login(value: str) -> str:
    login = str(value or "").strip()
    if not _LOGIN_RE.fullmatch(login):
        raise ValueError("login must contain 3-64 characters: letters, digits, . _ @ + -")
    return login


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    value = str(password or "")
    if len(value) < 8:
        raise ValueError("password must contain at least 8 characters")
    if len(value) > 1024:
        raise ValueError("password is too long")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt, PBKDF2_ROUNDS, 32)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, rounds_s, salt_hex, digest_hex = str(encoded).split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        rounds = int(rounds_s)
        if rounds < 100_000 or rounds > 5_000_000:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, rounds, len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def token_hash(token: str) -> str:
    raw = str(token or "").encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AccountManager:
    """NØXIS v0.8 account/session layer over the existing bridge SQLite file.

    The legacy ``users`` and ``devices`` tables remain in place so v0.7.x
    clients keep working.  In v0.8 transport-bound auth, a verified Telegram
    session is the account locator; the NØXIS password is the second factor.
    Telegram ids live only in ``transport_bindings`` and are never the
    internal ``user_id``. Legacy login columns are retained for DB compatibility.
    """

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.init_schema()
        self.migrate_legacy()

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=30)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA foreign_keys=ON")
        return con

    @staticmethod
    def _column_names(con: sqlite3.Connection, table: str) -> set[str]:
        return {str(row[1]) for row in con.execute(f"PRAGMA table_info({table})").fetchall()}

    def init_schema(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts_v2 (
                    user_id TEXT PRIMARY KEY,
                    login TEXT UNIQUE,
                    login_norm TEXT UNIQUE,
                    password_hash TEXT NOT NULL DEFAULT '',
                    display_name TEXT NOT NULL DEFAULT 'NØXIS User',
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS transport_bindings (
                    binding_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    transport_type TEXT NOT NULL CHECK(transport_type IN ('telegram','vk')),
                    external_peer_id TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    verified_at INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    UNIQUE(user_id,device_id,transport_type,external_peer_id)
                );
                CREATE INDEX IF NOT EXISTS idx_transport_bindings_user ON transport_bindings(user_id,enabled,transport_type);
                CREATE INDEX IF NOT EXISTS idx_transport_bindings_external ON transport_bindings(transport_type,external_peer_id,enabled);
                CREATE TABLE IF NOT EXISTS presence_v2 (
                    user_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    transport TEXT NOT NULL CHECK(transport IN ('telegram','vk')),
                    peer_id TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '',
                    online INTEGER NOT NULL DEFAULT 1,
                    last_seen INTEGER NOT NULL,
                    last_activity INTEGER NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 100,
                    PRIMARY KEY(user_id,device_id,transport,peer_id)
                );
                CREATE INDEX IF NOT EXISTS idx_presence_user ON presence_v2(user_id,online,last_seen);
                CREATE TABLE IF NOT EXISTS message_receipts_v2 (
                    object_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('queued','delivered','read')),
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY(object_id,user_id,device_id)
                );
                CREATE INDEX IF NOT EXISTS idx_receipts_object ON message_receipts_v2(object_id,state,updated_at);
                CREATE TABLE IF NOT EXISTS request_dedupe_v2 (
                    user_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(user_id,request_id)
                );
                CREATE INDEX IF NOT EXISTS idx_request_dedupe_created ON request_dedupe_v2(created_at);
                """
            )
            device_cols = self._column_names(con, "devices")
            for name, ddl in (
                ("device_token_hash", "TEXT NOT NULL DEFAULT ''"),
                ("revoked_at", "INTEGER NOT NULL DEFAULT 0"),
                ("last_seen", "INTEGER NOT NULL DEFAULT 0"),
                ("label", "TEXT NOT NULL DEFAULT ''"),
            ):
                if name not in device_cols:
                    con.execute(f"ALTER TABLE devices ADD COLUMN {name} {ddl}")
            message_cols = self._column_names(con, "messages")
            for name, ddl in (
                ("status", "TEXT NOT NULL DEFAULT 'queued'"),
                ("delivered_at", "INTEGER NOT NULL DEFAULT 0"),
                ("read_at", "INTEGER NOT NULL DEFAULT 0"),
                ("delivery_attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("last_delivery_transport", "TEXT NOT NULL DEFAULT ''"),
            ):
                if name not in message_cols:
                    con.execute(f"ALTER TABLE messages ADD COLUMN {name} {ddl}")

    def migrate_legacy(self) -> None:
        with self.connect() as con:
            con.execute("UPDATE transport_bindings SET enabled=0 WHERE transport_type!='telegram'")
            con.execute("UPDATE presence_v2 SET online=0 WHERE transport!='telegram'")
        ts = now()
        with self.connect() as con:
            users = con.execute("SELECT user_id,tg_user_id,display_name,created_at,updated_at FROM users").fetchall()
            for user in users:
                uid = str(user["user_id"])
                con.execute(
                    """
                    INSERT OR IGNORE INTO accounts_v2(user_id,login,login_norm,password_hash,display_name,status,created_at,updated_at)
                    VALUES(?,NULL,NULL,'',?,'legacy',?,?)
                    """,
                    (uid, str(user["display_name"] or "NØXIS User"), int(user["created_at"] or ts), int(user["updated_at"] or ts)),
                )
                tg_id = int(user["tg_user_id"] or 0)
                devices = con.execute("SELECT device_id,device_token,device_token_hash FROM devices WHERE user_id=?", (uid,)).fetchall()
                for dev in devices:
                    did = str(dev["device_id"])
                    stored = str(dev["device_token_hash"] or "")
                    legacy_token = str(dev["device_token"] or "")
                    if not stored and legacy_token and not legacy_token.startswith("sha256:"):
                        stored = token_hash(legacy_token)
                        # v0.8 never leaves a resumable device bearer token in plaintext
                        # after migration.  Legacy clients still authenticate by sending
                        # the original token; auth() compares its hash transparently.
                        con.execute(
                            "UPDATE devices SET device_token_hash=?,device_token=?,last_seen=CASE WHEN last_seen=0 THEN updated_at ELSE last_seen END WHERE device_id=?",
                            (stored, "sha256:" + stored, did),
                        )
                    elif legacy_token.startswith("sha256:"):
                        legacy_hash = legacy_token.split(":", 1)[1]
                        if not stored:
                            stored = legacy_hash
                        con.execute(
                            "UPDATE devices SET device_token_hash=?,device_token=? WHERE device_id=?",
                            (stored, "sha256:" + stored, did),
                        )
                    if tg_id > 0:
                        self._bind_in_con(con, uid, did, "telegram", str(tg_id), verified_at=int(user["updated_at"] or ts))

    @staticmethod
    def _new_user_id() -> str:
        return "NX-" + secrets.token_hex(12).upper()

    @staticmethod
    def _new_invite(con: sqlite3.Connection) -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        for _ in range(200):
            code = "".join(secrets.choice(alphabet) for _ in range(10))
            if con.execute("SELECT 1 FROM users WHERE invite_code=?", (code,)).fetchone() is None:
                return code
        raise RuntimeError("failed to allocate invite code")

    @staticmethod
    def _legacy_slot(con: sqlite3.Connection) -> int:
        for _ in range(200):
            value = -int(800_000_000_000_000_000 + secrets.randbelow(99_000_000_000_000_000))
            if con.execute("SELECT 1 FROM users WHERE tg_user_id=?", (value,)).fetchone() is None:
                return value
        raise RuntimeError("failed to allocate legacy compatibility slot")

    @staticmethod
    def _validate_device(device_id: str, public_key_b64: str) -> tuple[str, str]:
        did = str(device_id or "").strip()
        pub = str(public_key_b64 or "").strip()
        if not _DEVICE_RE.fullmatch(did):
            raise ValueError("invalid device_id")
        if len(pub) < 32 or len(pub) > 128:
            raise ValueError("invalid device public key")
        return did, pub

    def _upsert_device_in_con(
        self,
        con: sqlite3.Connection,
        *,
        user_id: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        label: str = "",
        issue_token: bool = True,
    ) -> str:
        did, pub = self._validate_device(device_id, public_key_b64)
        ts = now()
        raw_token = secrets.token_urlsafe(32) if issue_token else ""
        digest = token_hash(raw_token) if raw_token else ""
        existing = con.execute("SELECT device_token_hash,device_token FROM devices WHERE device_id=? AND user_id=?", (did, user_id)).fetchone()
        if not issue_token and existing is not None:
            digest = str(existing["device_token_hash"] or "")
            if not digest:
                legacy_token = str(existing["device_token"] or "")
                digest = token_hash(legacy_token) if legacy_token and not legacy_token.startswith("sha256:") else legacy_token.removeprefix("sha256:")
        con.execute(
            """
            INSERT INTO devices(device_id,user_id,public_key_b64,device_token,platform,client_version,created_at,updated_at,device_token_hash,revoked_at,last_seen,label)
            VALUES(?,?,?,?,?,?,?,?,?,0,?,?)
            ON CONFLICT(device_id) DO UPDATE SET
                user_id=excluded.user_id,
                public_key_b64=excluded.public_key_b64,
                device_token=CASE WHEN excluded.device_token_hash!='' THEN excluded.device_token ELSE devices.device_token END,
                platform=excluded.platform,
                client_version=excluded.client_version,
                updated_at=excluded.updated_at,
                device_token_hash=CASE WHEN excluded.device_token_hash!='' THEN excluded.device_token_hash ELSE devices.device_token_hash END,
                revoked_at=0,
                last_seen=excluded.last_seen,
                label=CASE WHEN excluded.label!='' THEN excluded.label ELSE devices.label END
            """,
            (
                did, user_id, pub, ("sha256:" + digest) if digest else "",
                str(platform or "")[:32], str(client_version or "")[:64], ts, ts,
                digest, ts, str(label or "")[:120],
            ),
        )
        return raw_token

    @staticmethod
    def _route_user_in_con(con: sqlite3.Connection, transport: str, external_peer_id: str) -> str:
        transport = str(transport or "").lower().strip()
        peer = str(external_peer_id or "").strip()
        if transport not in {"telegram"} or not peer:
            return ""
        rows = con.execute(
            "SELECT DISTINCT user_id FROM transport_bindings WHERE transport_type=? AND external_peer_id=? AND enabled=1 ORDER BY last_seen DESC",
            (transport, peer),
        ).fetchall()
        users = [str(row["user_id"] or "") for row in rows if str(row["user_id"] or "")]
        if len(set(users)) > 1:
            raise RuntimeError("transport identity is linked to more than one NØXIS account")
        return users[0] if users else ""

    def _bind_in_con(self, con: sqlite3.Connection, user_id: str, device_id: str, transport: str, external_peer_id: str, *, verified_at: Optional[int] = None) -> None:
        transport = str(transport or "").lower().strip()
        if transport not in {"telegram"}:
            raise ValueError("unsupported transport")
        peer = str(external_peer_id or "").strip()
        if not peer:
            raise ValueError("external transport peer is missing")
        linked_uid = self._route_user_in_con(con, transport, peer)
        if linked_uid and linked_uid != str(user_id):
            raise PermissionError("this transport session is already linked to another NØXIS account")
        ts = now()
        con.execute(
            """
            INSERT INTO transport_bindings(binding_id,user_id,device_id,transport_type,external_peer_id,enabled,verified_at,last_seen)
            VALUES(?,?,?,?,?,1,?,?)
            ON CONFLICT(user_id,device_id,transport_type,external_peer_id) DO UPDATE SET
                enabled=1,verified_at=MAX(transport_bindings.verified_at,excluded.verified_at),last_seen=excluded.last_seen
            """,
            ("nxb_" + secrets.token_hex(12), user_id, device_id, transport, peer, int(verified_at or ts), ts),
        )

    def bind_transport(self, user_id: str, device_id: str, transport: str, external_peer_id: str) -> None:
        with self.connect() as con:
            self._bind_in_con(con, user_id, device_id, transport, external_peer_id)

    def bind_transport_with_password(
        self,
        *,
        user_id: str,
        password: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        transport: str,
        external_peer_id: str,
        label: str = "",
    ) -> Dict[str, Any]:
        """Repair a stale device session and explicitly bind a new transport.

        ``transport.bind`` normally authenticates with the current device token.
        A token can legitimately become stale after a device session was rotated
        or revoked while the local identity file still exists.  Requiring the
        user to delete the whole NØXIS profile is unnecessary: the account
        password is enough to re-issue this device token and prove consent to
        attach the currently authenticated Telegram route.

        The password is verified only on the server and is never persisted.
        """
        uid = str(user_id or "").strip()
        secret = str(password or "")
        if not uid or not secret:
            raise PermissionError("missing NØXIS account credentials")
        with self.connect() as con:
            row = con.execute(
                "SELECT status,password_hash FROM accounts_v2 WHERE user_id=? LIMIT 1",
                (uid,),
            ).fetchone()
            if row is None or str(row["status"] or "") not in {"active", "legacy"}:
                raise PermissionError("NØXIS account is unavailable")
            encoded = str(row["password_hash"] or "")
            if not encoded:
                raise PermissionError("NØXIS password setup is required for this legacy account")
            if not verify_password(secret, encoded):
                raise PermissionError("invalid NØXIS password")
            token = self._upsert_device_in_con(
                con,
                user_id=uid,
                device_id=device_id,
                public_key_b64=public_key_b64,
                platform=platform,
                client_version=client_version,
                label=label,
                issue_token=True,
            )
            self._bind_in_con(con, uid, device_id, transport, external_peer_id)
            con.execute("UPDATE accounts_v2 SET status='active',updated_at=? WHERE user_id=?", (now(), uid))
        return {**self.account_public(uid), "device_id": str(device_id), "device_token": token}

    def route_account(self, transport: str, external_peer_id: str) -> Optional[Dict[str, Any]]:
        transport = str(transport or "").lower().strip()
        peer = str(external_peer_id or "").strip()
        if transport not in {"telegram"} or not peer:
            return None
        with self.connect() as con:
            uid = self._route_user_in_con(con, transport, peer)
            if not uid:
                return None
            row = con.execute("SELECT password_hash,status FROM accounts_v2 WHERE user_id=? LIMIT 1", (uid,)).fetchone()
        if row is None:
            return None
        account = self.account_public(uid)
        account["password_configured"] = bool(str(row["password_hash"] or ""))
        account["legacy"] = str(row["status"] or "") == "legacy" or not account["password_configured"]
        return account

    def create_route_account(
        self,
        *,
        password: str,
        display_name: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        route_transport: str,
        route_peer_id: str,
        label: str = "",
    ) -> Dict[str, Any]:
        password_encoded = hash_password(password)
        display = str(display_name or "NØXIS User").strip()[:120] or "NØXIS User"
        ts = now()
        with self.connect() as con:
            existing_uid = self._route_user_in_con(con, route_transport, route_peer_id)
            if existing_uid:
                raise ValueError("this transport session is already linked to a NØXIS account")
            uid = self._new_user_id()
            invite = self._new_invite(con)
            slot = self._legacy_slot(con)
            con.execute(
                "INSERT INTO users(user_id,tg_user_id,display_name,invite_code,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                (uid, slot, display, invite, ts, ts),
            )
            con.execute(
                "INSERT INTO accounts_v2(user_id,login,login_norm,password_hash,display_name,status,created_at,updated_at) VALUES(?,NULL,NULL,?,?,'active',?,?)",
                (uid, password_encoded, display, ts, ts),
            )
            token = self._upsert_device_in_con(
                con, user_id=uid, device_id=device_id, public_key_b64=public_key_b64,
                platform=platform, client_version=client_version, label=label, issue_token=True,
            )
            self._bind_in_con(con, uid, device_id, route_transport, route_peer_id)
        return {**self.account_public(uid), "device_id": device_id, "device_token": token}

    def login_route_account(
        self,
        *,
        password: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        route_transport: str,
        route_peer_id: str,
        label: str = "",
    ) -> Dict[str, Any]:
        with self.connect() as con:
            uid = self._route_user_in_con(con, route_transport, route_peer_id)
            if not uid:
                raise PermissionError("transport session is not linked to a NØXIS account")
            row = con.execute("SELECT status,password_hash FROM accounts_v2 WHERE user_id=? LIMIT 1", (uid,)).fetchone()
            if row is None or str(row["status"] or "") not in {"active", "legacy"}:
                raise PermissionError("NØXIS account is unavailable")
            encoded = str(row["password_hash"] or "")
            if not encoded:
                raise PermissionError("NØXIS password setup is required for this legacy account")
            if not verify_password(password, encoded):
                raise PermissionError("invalid NØXIS password")
            token = self._upsert_device_in_con(
                con, user_id=uid, device_id=device_id, public_key_b64=public_key_b64,
                platform=platform, client_version=client_version, label=label, issue_token=True,
            )
            self._bind_in_con(con, uid, device_id, route_transport, route_peer_id)
            con.execute("UPDATE accounts_v2 SET status='active',updated_at=? WHERE user_id=?", (now(), uid))
        return {**self.account_public(uid), "device_id": device_id, "device_token": token}

    def setup_route_password(
        self,
        *,
        password: str,
        display_name: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        route_transport: str,
        route_peer_id: str,
        label: str = "",
    ) -> Dict[str, Any]:
        encoded = hash_password(password)
        display = str(display_name or "").strip()[:120]
        with self.connect() as con:
            uid = self._route_user_in_con(con, route_transport, route_peer_id)
            if not uid:
                raise PermissionError("legacy transport session is not linked to a NØXIS account")
            row = con.execute("SELECT password_hash,status FROM accounts_v2 WHERE user_id=? LIMIT 1", (uid,)).fetchone()
            if row is None:
                raise ValueError("account not found")
            if str(row["password_hash"] or ""):
                raise ValueError("NØXIS password is already configured")
            if display:
                con.execute("UPDATE users SET display_name=?,updated_at=? WHERE user_id=?", (display, now(), uid))
            con.execute(
                "UPDATE accounts_v2 SET password_hash=?,display_name=CASE WHEN ?!='' THEN ? ELSE display_name END,status='active',updated_at=? WHERE user_id=?",
                (encoded, display, display, now(), uid),
            )
            token = self._upsert_device_in_con(
                con, user_id=uid, device_id=device_id, public_key_b64=public_key_b64,
                platform=platform, client_version=client_version, label=label, issue_token=True,
            )
            self._bind_in_con(con, uid, device_id, route_transport, route_peer_id)
        return {**self.account_public(uid), "device_id": device_id, "device_token": token}

    def create_account(
        self,
        *,
        login: str,
        password: str,
        display_name: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        route_transport: str,
        route_peer_id: str,
        label: str = "",
    ) -> Dict[str, Any]:
        login = normalize_login(login)
        login_norm = login.casefold()
        password_encoded = hash_password(password)
        display = str(display_name or "NØXIS User").strip()[:120] or "NØXIS User"
        ts = now()
        with self.connect() as con:
            if con.execute("SELECT 1 FROM accounts_v2 WHERE login_norm=?", (login_norm,)).fetchone() is not None:
                raise ValueError("login is already registered")
            uid = self._new_user_id()
            invite = self._new_invite(con)
            slot = self._legacy_slot(con)
            con.execute(
                "INSERT INTO users(user_id,tg_user_id,display_name,invite_code,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                (uid, slot, display, invite, ts, ts),
            )
            con.execute(
                "INSERT INTO accounts_v2(user_id,login,login_norm,password_hash,display_name,status,created_at,updated_at) VALUES(?,?,?,?,?,'active',?,?)",
                (uid, login, login_norm, password_encoded, display, ts, ts),
            )
            token = self._upsert_device_in_con(
                con, user_id=uid, device_id=device_id, public_key_b64=public_key_b64,
                platform=platform, client_version=client_version, label=label, issue_token=True,
            )
            self._bind_in_con(con, uid, device_id, route_transport, route_peer_id)
        return {**self.account_public(uid), "device_id": device_id, "device_token": token}

    def login_account(
        self,
        *,
        login: str,
        password: str,
        device_id: str,
        public_key_b64: str,
        platform: str,
        client_version: str,
        route_transport: str,
        route_peer_id: str,
        label: str = "",
    ) -> Dict[str, Any]:
        login = normalize_login(login)
        with self.connect() as con:
            row = con.execute("SELECT * FROM accounts_v2 WHERE login_norm=? LIMIT 1", (login.casefold(),)).fetchone()
            if row is None or str(row["status"]) not in {"active", "legacy"} or not verify_password(password, str(row["password_hash"] or "")):
                raise PermissionError("invalid login or password")
            uid = str(row["user_id"])
            token = self._upsert_device_in_con(
                con, user_id=uid, device_id=device_id, public_key_b64=public_key_b64,
                platform=platform, client_version=client_version, label=label, issue_token=True,
            )
            self._bind_in_con(con, uid, device_id, route_transport, route_peer_id)
            con.execute("UPDATE accounts_v2 SET status='active',updated_at=? WHERE user_id=?", (now(), uid))
        return {**self.account_public(uid), "device_id": device_id, "device_token": token}

    def claim_legacy(self, *, user_id: str, login: str, password: str, display_name: str = "") -> Dict[str, Any]:
        login = normalize_login(login)
        login_norm = login.casefold()
        encoded = hash_password(password)
        with self.connect() as con:
            row = con.execute("SELECT status FROM accounts_v2 WHERE user_id=?", (user_id,)).fetchone()
            if row is None:
                raise ValueError("account not found")
            existing = con.execute("SELECT user_id FROM accounts_v2 WHERE login_norm=?", (login_norm,)).fetchone()
            if existing is not None and str(existing["user_id"]) != user_id:
                raise ValueError("login is already registered")
            display = str(display_name or "").strip()[:120]
            if display:
                con.execute("UPDATE users SET display_name=?,updated_at=? WHERE user_id=?", (display, now(), user_id))
            con.execute(
                "UPDATE accounts_v2 SET login=?,login_norm=?,password_hash=?,display_name=CASE WHEN ?!='' THEN ? ELSE display_name END,status='active',updated_at=? WHERE user_id=?",
                (login, login_norm, encoded, display, display, now(), user_id),
            )
        return self.account_public(user_id)

    def account_public(self, user_id: str) -> Dict[str, Any]:
        with self.connect() as con:
            row = con.execute(
                """
                SELECT a.user_id,a.login,a.display_name,a.status,a.created_at,a.updated_at,u.invite_code
                FROM accounts_v2 a JOIN users u ON u.user_id=a.user_id WHERE a.user_id=?
                """,
                (str(user_id),),
            ).fetchone()
        if row is None:
            raise ValueError("account not found")
        return {
            "user_id": str(row["user_id"]),
            # Retained for backwards compatibility only. Transport-bound v0.8
            # clients do not use a textual login.
            "login": str(row["login"] or ""),
            "display_name": str(row["display_name"] or "NØXIS User"),
            "invite_code": str(row["invite_code"] or ""),
            "status": str(row["status"] or "active"),
            "created_at": int(row["created_at"] or 0),
            "updated_at": int(row["updated_at"] or 0),
        }

    def authenticate(self, auth: Any, *, route_transport: str = "", route_peer_id: str = "", bind_route: bool = False) -> Dict[str, Any]:
        if not isinstance(auth, dict):
            raise PermissionError("missing auth")
        uid = str(auth.get("user_id") or "").strip()
        did = str(auth.get("device_id") or "").strip()
        token = str(auth.get("device_token") or "").strip()
        if not uid or not did or not token:
            raise PermissionError("missing auth")
        digest = token_hash(token)
        ts = now()
        with self.connect() as con:
            row = con.execute(
                """
                SELECT a.status,d.device_id,d.device_token,d.device_token_hash,d.revoked_at,d.public_key_b64
                FROM accounts_v2 a JOIN devices d ON d.user_id=a.user_id
                WHERE a.user_id=? AND d.device_id=? LIMIT 1
                """,
                (uid, did),
            ).fetchone()
            if row is None or str(row["status"] or "") not in {"active", "legacy"} or int(row["revoked_at"] or 0) > 0:
                raise PermissionError("invalid device credentials")
            stored_hash = str(row["device_token_hash"] or "")
            legacy_token = str(row["device_token"] or "")
            ok = bool(stored_hash and hmac.compare_digest(stored_hash, digest))
            if not ok and legacy_token and not legacy_token.startswith("sha256:"):
                ok = hmac.compare_digest(legacy_token, token)
                if ok:
                    con.execute("UPDATE devices SET device_token_hash=?,device_token=? WHERE device_id=?", (digest, "sha256:" + digest, did))
            if not ok:
                raise PermissionError("invalid device credentials")
            con.execute("UPDATE devices SET last_seen=?,updated_at=? WHERE device_id=?", (ts, ts, did))
            if bind_route and route_transport and route_peer_id:
                self._bind_in_con(con, uid, did, route_transport, route_peer_id)
        return {**self.account_public(uid), "device_id": did, "public_key_b64": str(row["public_key_b64"])}

    def list_devices(self, user_id: str) -> list[Dict[str, Any]]:
        with self.connect() as con:
            rows = con.execute(
                "SELECT device_id,platform,client_version,created_at,updated_at,last_seen,revoked_at,label FROM devices WHERE user_id=? ORDER BY revoked_at ASC,last_seen DESC,updated_at DESC",
                (str(user_id),),
            ).fetchall()
        return [
            {
                "device_id": str(row["device_id"]),
                "platform": str(row["platform"] or ""),
                "client_version": str(row["client_version"] or ""),
                "label": str(row["label"] or ""),
                "created_at": int(row["created_at"] or 0),
                "last_seen": int(row["last_seen"] or row["updated_at"] or 0),
                "revoked": bool(int(row["revoked_at"] or 0)),
            }
            for row in rows
        ]

    def revoke_device(self, user_id: str, device_id: str) -> bool:
        ts = now()
        with self.connect() as con:
            changed = con.execute("UPDATE devices SET revoked_at=?,updated_at=? WHERE user_id=? AND device_id=? AND revoked_at=0", (ts, ts, str(user_id), str(device_id))).rowcount
            # A transport binding identifies the NØXIS account, not the bearer
            # session of one device. Revoking/logout must therefore invalidate
            # only the device token/presence and keep Telegram -> NØXIS lookup.
            con.execute("UPDATE transport_bindings SET last_seen=? WHERE user_id=? AND device_id=?", (ts, str(user_id), str(device_id)))
            con.execute("UPDATE presence_v2 SET online=0,last_seen=? WHERE user_id=? AND device_id=?", (ts, str(user_id), str(device_id)))
        return bool(changed)

    def presence(self, *, user_id: str, device_id: str, transport: str, peer_id: str, session_id: str = "", online: bool = True, priority: int = 100) -> None:
        ts = now()
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO presence_v2(user_id,device_id,transport,peer_id,session_id,online,last_seen,last_activity,priority)
                VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(user_id,device_id,transport,peer_id) DO UPDATE SET
                    session_id=excluded.session_id,online=excluded.online,last_seen=excluded.last_seen,last_activity=excluded.last_activity,priority=excluded.priority
                """,
                (str(user_id), str(device_id), str(transport), str(peer_id), str(session_id or ""), 1 if online else 0, ts, ts, max(0, min(int(priority), 1000))),
            )
            con.execute("UPDATE transport_bindings SET last_seen=? WHERE user_id=? AND device_id=? AND transport_type=? AND external_peer_id=?", (ts, str(user_id), str(device_id), str(transport), str(peer_id)))

    def active_routes(self, user_id: str) -> list[Dict[str, Any]]:
        cutoff = now() - PRESENCE_TIMEOUT_SEC
        with self.connect() as con:
            con.execute("UPDATE presence_v2 SET online=0 WHERE online=1 AND last_seen<?", (cutoff,))
            rows = con.execute(
                """
                SELECT user_id,device_id,transport,peer_id,session_id,last_seen,last_activity,priority
                FROM presence_v2 WHERE transport='telegram' AND user_id=? AND online=1 AND last_seen>=?
                ORDER BY priority DESC,last_activity DESC,last_seen DESC
                """,
                (str(user_id), cutoff),
            ).fetchall()
        return [dict(row) for row in rows]

    def bound_routes(self, user_id: str) -> list[Dict[str, Any]]:
        with self.connect() as con:
            rows = con.execute(
                "SELECT user_id,device_id,transport_type AS transport,external_peer_id AS peer_id,last_seen FROM transport_bindings WHERE transport_type='telegram' AND user_id=? AND enabled=1 ORDER BY last_seen DESC",
                (str(user_id),),
            ).fetchall()
        return [dict(row) for row in rows]


    def pending_active_delivery_devices(self, user_id: str, object_id: str) -> list[str]:
        """Return online recipient devices that have not ACKed this logical message."""
        cutoff = now() - PRESENCE_TIMEOUT_SEC
        with self.connect() as con:
            con.execute("UPDATE presence_v2 SET online=0 WHERE online=1 AND last_seen<?", (cutoff,))
            rows = con.execute(
                """
                SELECT DISTINCT p.device_id
                FROM presence_v2 p
                LEFT JOIN message_receipts_v2 r
                  ON r.object_id=? AND r.user_id=p.user_id AND r.device_id=p.device_id
                WHERE p.user_id=? AND p.online=1 AND p.last_seen>=?
                  AND COALESCE(r.state,'queued') NOT IN ('delivered','read')
                """,
                (str(object_id), str(user_id), cutoff),
            ).fetchall()
        return [str(row["device_id"]) for row in rows]

    def mark_delivery_attempt(self, object_id: str, transport: str) -> None:
        with self.connect() as con:
            con.execute(
                "UPDATE messages SET delivery_attempts=delivery_attempts+1,last_delivery_transport=? WHERE object_id=?",
                (str(transport or "")[:16], str(object_id)),
            )

    def ack_message(self, *, user_id: str, device_id: str, object_id: str, state: str) -> Dict[str, Any]:
        state = str(state or "").strip().lower()
        if state not in {"delivered", "read"}:
            raise ValueError("invalid receipt state")
        ts = now()
        with self.connect() as con:
            row = con.execute("SELECT target_uid,status FROM messages WHERE object_id=?", (str(object_id),)).fetchone()
            if row is None:
                raise ValueError("message not found")
            if str(row["target_uid"]) != str(user_id):
                raise PermissionError("receipt may only be sent by the recipient")
            current = con.execute("SELECT state FROM message_receipts_v2 WHERE object_id=? AND user_id=? AND device_id=?", (str(object_id), str(user_id), str(device_id))).fetchone()
            next_state = state
            if current is not None and str(current["state"]) == "read":
                next_state = "read"
            con.execute(
                """
                INSERT INTO message_receipts_v2(object_id,user_id,device_id,state,updated_at) VALUES(?,?,?,?,?)
                ON CONFLICT(object_id,user_id,device_id) DO UPDATE SET state=excluded.state,updated_at=excluded.updated_at
                """,
                (str(object_id), str(user_id), str(device_id), next_state, ts),
            )
            if next_state == "read":
                con.execute("UPDATE messages SET status='read',read_at=CASE WHEN read_at=0 THEN ? ELSE read_at END,delivered_at=CASE WHEN delivered_at=0 THEN ? ELSE delivered_at END WHERE object_id=?", (ts, ts, str(object_id)))
            else:
                con.execute("UPDATE messages SET status=CASE WHEN status='read' THEN status ELSE 'delivered' END,delivered_at=CASE WHEN delivered_at=0 THEN ? ELSE delivered_at END WHERE object_id=?", (ts, str(object_id)))
            msg = con.execute("SELECT status,delivered_at,read_at FROM messages WHERE object_id=?", (str(object_id),)).fetchone()
        return {"object_id": str(object_id), "state": str(msg["status"]), "delivered_at": int(msg["delivered_at"] or 0), "read_at": int(msg["read_at"] or 0)}

    def delete_account(self, user_id: str) -> None:
        uid = str(user_id or "").strip()
        if not uid:
            return
        with self.connect() as con:
            con.execute("DELETE FROM request_dedupe_v2 WHERE user_id=?", (uid,))
            con.execute("DELETE FROM message_receipts_v2 WHERE user_id=?", (uid,))
            con.execute("DELETE FROM presence_v2 WHERE user_id=?", (uid,))
            con.execute("DELETE FROM transport_bindings WHERE user_id=?", (uid,))
            con.execute("DELETE FROM accounts_v2 WHERE user_id=?", (uid,))

    def save_dedupe(self, user_id: str, request_id: str, response: Dict[str, Any]) -> None:
        if not request_id:
            return
        payload = json.dumps(response, ensure_ascii=False, separators=(",", ":"))
        ts = now()
        with self.connect() as con:
            con.execute("INSERT OR REPLACE INTO request_dedupe_v2(user_id,request_id,response_json,created_at) VALUES(?,?,?,?)", (str(user_id), str(request_id), payload, ts))
            con.execute("DELETE FROM request_dedupe_v2 WHERE created_at<?", (ts - 7 * 86400,))

    def load_dedupe(self, user_id: str, request_id: str) -> Optional[Dict[str, Any]]:
        if not request_id:
            return None
        with self.connect() as con:
            row = con.execute("SELECT response_json FROM request_dedupe_v2 WHERE user_id=? AND request_id=?", (str(user_id), str(request_id))).fetchone()
        if row is None:
            return None
        try:
            value = json.loads(str(row["response_json"]))
            return value if isinstance(value, dict) else None
        except Exception:
            return None
