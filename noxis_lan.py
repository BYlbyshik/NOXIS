from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import sqlite3
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from noxis_bridge_crypto import public_from_private, x25519
from noxis_crypto_aead import ChaCha20Poly1305

LAN_PROTOCOL = "NXL1"
DISCOVERY_MAGIC = "NOXIS-LAN-DISCOVERY-1"
DEFAULT_TCP_PORT = 38271
DEFAULT_DISCOVERY_PORT = 38272
DISCOVERY_TTL_SEC = 35
DISCOVERY_INTERVAL_SEC = 8
DEFAULT_MESSAGE_POLICY = "contacts"
MESSAGE_POLICIES = {"everyone", "contacts", "nobody"}
MAX_JSON_LINE = 512 * 1024
FILE_CHUNK = 512 * 1024
MAX_FILE_SIZE = 16 * 1024 * 1024 * 1024


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    raw = str(text or "").strip()
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return base64.urlsafe_b64decode(raw.encode("ascii"))


def _hkdf_sha256(ikm: bytes, *, info: bytes, salt: bytes = b"", length: int = 32) -> bytes:
    actual_salt = salt or (b"\x00" * hashlib.sha256().digest_size)
    prk = hmac.new(actual_salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    previous = b""
    counter = 1
    while len(out) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(previous)
        counter += 1
    return bytes(out[:length])


def _lan_id(public_key: bytes) -> str:
    digest = base64.b32encode(hashlib.sha256(public_key).digest()[:10]).decode("ascii").rstrip("=")
    return "NX-" + "-".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def _safe_name(value: str, fallback: str = "NØXIS Device") -> str:
    cleaned = " ".join(str(value or "").strip().split())[:80]
    return cleaned or fallback


def _safe_filename(value: str) -> str:
    name = Path(str(value or "file.bin")).name.strip().replace("\x00", "")
    if not name:
        return "file.bin"
    out = "".join(ch if (ch.isalnum() or ch in " ._()-[]@+") else "_" for ch in name).strip(" .")
    return (out or "file.bin")[:180]


def _now() -> int:
    return int(time.time())


@dataclass(frozen=True)
class LanIdentity:
    lan_id: str
    display_name: str
    private_key_b64: str
    public_key_b64: str
    created_at: int

    @property
    def private_key(self) -> bytes:
        return _unb64(self.private_key_b64)

    @property
    def public_key(self) -> bytes:
        return _unb64(self.public_key_b64)

    def public_dict(self, port: int = 0) -> dict[str, Any]:
        return {
            "protocol": LAN_PROTOCOL,
            "lan_id": self.lan_id,
            "display_name": self.display_name,
            "public_key": self.public_key_b64,
            "port": int(port or 0),
        }


class LanService:
    def __init__(
        self,
        root: Path,
        *,
        tcp_port: int = DEFAULT_TCP_PORT,
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
        display_name: str = "",
        enable_discovery: bool = True,
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.files_dir = self.root / "files"
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.identity_path = self.root / "identity.json"
        self.db_path = self.root / "lan.db"
        self.tcp_port = int(tcp_port or DEFAULT_TCP_PORT)
        self.discovery_port = int(discovery_port or DEFAULT_DISCOVERY_PORT)
        self.enable_discovery = bool(enable_discovery)
        self.identity = self._load_or_create_identity(display_name)
        self._stop = threading.Event()
        self._started = False
        self._start_lock = threading.Lock()
        self._tcp_sock: socket.socket | None = None
        self._udp_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._discovered: dict[str, dict[str, Any]] = {}
        self._discovery_lock = threading.RLock()
        self._request_sync_lock = threading.Lock()
        self._request_sync_running = False
        self._last_request_sync = 0.0
        self._init_db()

    # ---------- identity / database ----------

    def _load_or_create_identity(self, display_name: str = "") -> LanIdentity:
        if self.identity_path.exists():
            try:
                raw = json.loads(self.identity_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    private = _unb64(str(raw.get("private_key") or ""))
                    public = _unb64(str(raw.get("public_key") or ""))
                    if len(private) == 32 and len(public) == 32 and hmac.compare_digest(public_from_private(private), public):
                        expected = _lan_id(public)
                        if str(raw.get("lan_id") or "") == expected:
                            name = _safe_name(display_name or str(raw.get("display_name") or ""))
                            identity = LanIdentity(expected, name, _b64(private), _b64(public), int(raw.get("created_at") or _now()))
                            if name != str(raw.get("display_name") or ""):
                                self._save_identity(identity)
                            return identity
            except Exception:
                pass
        private = os.urandom(32)
        public = public_from_private(private)
        identity = LanIdentity(
            _lan_id(public),
            _safe_name(display_name, "NØXIS Device"),
            _b64(private),
            _b64(public),
            _now(),
        )
        self._save_identity(identity)
        return identity

    def _save_identity(self, identity: LanIdentity) -> None:
        payload = {
            "format": "noxis-lan-identity-v1",
            "lan_id": identity.lan_id,
            "display_name": identity.display_name,
            "private_key": identity.private_key_b64,
            "public_key": identity.public_key_b64,
            "created_at": identity.created_at,
        }
        tmp = self.identity_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.identity_path)
        try:
            os.chmod(self.identity_path, 0o600)
        except OSError:
            pass

    def set_display_name(self, display_name: str) -> LanIdentity:
        name = _safe_name(display_name)
        self.identity = LanIdentity(
            self.identity.lan_id,
            name,
            self.identity.private_key_b64,
            self.identity.public_key_b64,
            self.identity.created_at,
        )
        self._save_identity(self.identity)
        self.announce(probe=False)
        return self.identity

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=30)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS contacts(
                    lan_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    host TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 0,
                    added_at INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL DEFAULT 0,
                    is_contact INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS requests(
                    request_id TEXT PRIMARY KEY,
                    direction TEXT NOT NULL,
                    lan_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(direction,status,updated_at DESC);
                CREATE TABLE IF NOT EXISTS messages(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id TEXT UNIQUE NOT NULL,
                    peer_id TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    text TEXT NOT NULL DEFAULT '',
                    file_name TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL DEFAULT '',
                    file_size INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'sent',
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_peer_seq ON messages(peer_id,seq);
                CREATE TABLE IF NOT EXISTS blocks(
                    lan_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL DEFAULT '',
                    public_key TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 0,
                    blocked_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings(
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            columns = {str(row[1]) for row in con.execute("PRAGMA table_info(contacts)").fetchall()}
            if "is_contact" not in columns:
                con.execute("ALTER TABLE contacts ADD COLUMN is_contact INTEGER NOT NULL DEFAULT 1")

    # ---------- crypto ----------

    def _validate_peer_identity(self, lan_id: str, public_key_b64: str) -> bytes:
        public = _unb64(public_key_b64)
        if len(public) != 32 or _lan_id(public) != str(lan_id or ""):
            raise ValueError("Неверный NØXIS LAN ID или ключ устройства.")
        return public

    def _shared_key(self, peer_id: str, peer_public_b64: str) -> bytes:
        peer_public = self._validate_peer_identity(peer_id, peer_public_b64)
        shared = x25519(self.identity.private_key, peer_public)
        ids = sorted([self.identity.lan_id, peer_id])
        salt = hashlib.sha256((ids[0] + "|" + ids[1]).encode("utf-8")).digest()
        return _hkdf_sha256(shared, info=b"noxis-lan-e2ee-v1", salt=salt, length=32)

    def _seal(self, peer_id: str, peer_public_b64: str, payload: dict[str, Any], *, aad: bytes) -> dict[str, str]:
        key = self._shared_key(peer_id, peer_public_b64)
        nonce = os.urandom(12)
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ct = ChaCha20Poly1305(key).encrypt(nonce, body, aad)
        return {"nonce": _b64(nonce), "ct": _b64(ct)}

    def _open(self, peer_id: str, peer_public_b64: str, envelope: dict[str, Any], *, aad: bytes) -> dict[str, Any]:
        key = self._shared_key(peer_id, peer_public_b64)
        raw = ChaCha20Poly1305(key).decrypt(_unb64(str(envelope.get("nonce") or "")), _unb64(str(envelope.get("ct") or "")), aad)
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Повреждённый LAN-пакет.")
        return value

    # ---------- database helpers ----------

    def _peer(self, lan_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute("SELECT * FROM contacts WHERE lan_id=?", (str(lan_id),)).fetchone()
        return dict(row) if row else None

    def _contact(self, lan_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute("SELECT * FROM contacts WHERE lan_id=? AND is_contact=1", (str(lan_id),)).fetchone()
        return dict(row) if row else None

    def _upsert_peer(
        self,
        lan_id: str,
        display_name: str,
        public_key: str,
        host: str,
        port: int,
        *,
        trusted: bool = False,
    ) -> None:
        self._validate_peer_identity(lan_id, public_key)
        now = _now()
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO contacts(lan_id,display_name,public_key,host,port,added_at,last_seen,is_contact)
                VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(lan_id) DO UPDATE SET
                    display_name=excluded.display_name,
                    public_key=excluded.public_key,
                    host=CASE WHEN excluded.host!='' THEN excluded.host ELSE contacts.host END,
                    port=CASE WHEN excluded.port>0 THEN excluded.port ELSE contacts.port END,
                    last_seen=excluded.last_seen,
                    is_contact=CASE WHEN excluded.is_contact=1 THEN 1 ELSE contacts.is_contact END
                """,
                (lan_id, _safe_name(display_name), public_key, host, int(port or 0), now, now, 1 if trusted else 0),
            )

    def _upsert_contact(self, lan_id: str, display_name: str, public_key: str, host: str, port: int) -> None:
        self._upsert_peer(lan_id, display_name, public_key, host, port, trusted=True)

    def _setting(self, key: str, default: str) -> str:
        with self._connect() as con:
            row = con.execute("SELECT value FROM settings WHERE key=?", (str(key),)).fetchone()
        return str(row[0]) if row else str(default)

    def _set_setting(self, key: str, value: str) -> None:
        with self._connect() as con:
            con.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(key), str(value)),
            )

    def privacy(self) -> dict[str, Any]:
        policy = self._setting("message_policy", DEFAULT_MESSAGE_POLICY).strip().lower()
        if policy not in MESSAGE_POLICIES:
            policy = DEFAULT_MESSAGE_POLICY
        allow_requests = self._setting("allow_contact_requests", "1").strip().lower() not in {"0", "false", "no", "off"}
        return {"message_policy": policy, "allow_contact_requests": allow_requests}

    def set_privacy(self, *, message_policy: str | None = None, allow_contact_requests: Any = None) -> dict[str, Any]:
        if message_policy is not None:
            policy = str(message_policy or "").strip().lower()
            if policy not in MESSAGE_POLICIES:
                raise ValueError("Неизвестный режим входящих сообщений.")
            self._set_setting("message_policy", policy)
        if allow_contact_requests is not None:
            if isinstance(allow_contact_requests, str):
                enabled = allow_contact_requests.strip().lower() in {"1", "true", "yes", "on", "да"}
            else:
                enabled = bool(allow_contact_requests)
            self._set_setting("allow_contact_requests", "1" if enabled else "0")
        return {"ok": True, "privacy": self.privacy()}

    def _is_blocked(self, lan_id: str) -> bool:
        with self._connect() as con:
            row = con.execute("SELECT 1 FROM blocks WHERE lan_id=?", (str(lan_id),)).fetchone()
        return bool(row)

    def blocked(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute("SELECT lan_id,display_name,blocked_at FROM blocks ORDER BY blocked_at DESC").fetchall()
        return [dict(row) for row in rows]

    def block_peer(self, lan_id: str) -> dict[str, Any]:
        lan_id = str(lan_id or "").strip()
        if not lan_id or lan_id == self.identity.lan_id:
            raise ValueError("Нельзя заблокировать это устройство.")
        peer = self._peer(lan_id)
        with self._discovery_lock:
            discovered = dict(self._discovered.get(lan_id) or {})
        source = peer or discovered or {}
        display_name = _safe_name(str(source.get("display_name") or lan_id), lan_id)
        public_key = str(source.get("public_key") or "")
        host = str(source.get("host") or "")
        port = int(source.get("port") or 0)
        if public_key:
            self._validate_peer_identity(lan_id, public_key)
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO blocks(lan_id,display_name,public_key,host,port,blocked_at) VALUES(?,?,?,?,?,?)
                ON CONFLICT(lan_id) DO UPDATE SET display_name=excluded.display_name,public_key=excluded.public_key,host=excluded.host,port=excluded.port,blocked_at=excluded.blocked_at
                """,
                (lan_id, display_name, public_key, host, port, _now()),
            )
            con.execute("UPDATE contacts SET is_contact=0 WHERE lan_id=?", (lan_id,))
            con.execute("DELETE FROM requests WHERE lan_id=?", (lan_id,))
        return {"ok": True, "lan_id": lan_id}

    def unblock_peer(self, lan_id: str) -> dict[str, Any]:
        lan_id = str(lan_id or "").strip()
        with self._connect() as con:
            con.execute("DELETE FROM blocks WHERE lan_id=?", (lan_id,))
        return {"ok": True, "lan_id": lan_id}

    def _store_request(self, payload: dict[str, Any], direction: str, host: str) -> str:
        request_id = str(payload.get("request_id") or "nxlanreq_" + uuid.uuid4().hex)
        lan_id = str(payload.get("lan_id") or "")
        public_key = str(payload.get("public_key") or "")
        self._validate_peer_identity(lan_id, public_key)
        now = _now()
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO requests(request_id,direction,lan_id,display_name,public_key,host,port,status,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(request_id) DO UPDATE SET
                    display_name=excluded.display_name,public_key=excluded.public_key,host=excluded.host,port=excluded.port,updated_at=excluded.updated_at
                """,
                (
                    request_id, direction, lan_id, _safe_name(str(payload.get("display_name") or "")), public_key,
                    host, int(payload.get("port") or 0), "pending", now, now,
                ),
            )
        return request_id

    def _store_message(
        self,
        *,
        message_id: str,
        peer_id: str,
        direction: str,
        text: str = "",
        file_name: str = "",
        file_path: str = "",
        file_size: int = 0,
        status: str = "sent",
        created_at: int | None = None,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO messages(message_id,peer_id,direction,text,file_name,file_path,file_size,status,created_at)
                VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(message_id) DO UPDATE SET status=excluded.status
                """,
                (
                    str(message_id), str(peer_id), str(direction), str(text or ""), str(file_name or ""), str(file_path or ""),
                    int(file_size or 0), str(status or "sent"), int(created_at or _now()),
                ),
            )

    # ---------- networking ----------

    def start(self) -> "LanService":
        with self._start_lock:
            if self._started:
                return self
            self._stop.clear()
            self._start_tcp()
            if self.enable_discovery:
                self._start_udp()
            self._started = True
            return self

    def stop(self) -> None:
        self._stop.set()
        for sock in (self._tcp_sock, self._udp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._tcp_sock = None
        self._udp_sock = None
        self._started = False

    def _start_tcp(self) -> None:
        last_error: Exception | None = None
        for port in range(self.tcp_port, self.tcp_port + 20):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("0.0.0.0", port))
                sock.listen(32)
                sock.settimeout(1.0)
                self.tcp_port = port
                self._tcp_sock = sock
                break
            except OSError as exc:
                last_error = exc
                sock.close()
        if self._tcp_sock is None:
            raise OSError(f"Не удалось запустить NØXIS LAN: {last_error}")
        thread = threading.Thread(target=self._accept_loop, name="noxis-lan-tcp", daemon=True)
        thread.start()
        self._threads.append(thread)

    def _start_udp(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("0.0.0.0", self.discovery_port))
        except OSError:
            # Discovery is convenience only. Directly known contacts continue to work.
            sock.close()
            return
        sock.settimeout(1.0)
        self._udp_sock = sock
        listener = threading.Thread(target=self._udp_loop, name="noxis-lan-discovery", daemon=True)
        announcer = threading.Thread(target=self._announce_loop, name="noxis-lan-announce", daemon=True)
        listener.start(); announcer.start()
        self._threads.extend([listener, announcer])
        self.announce(probe=True)

    def _hello_packet(self, *, probe: bool = False) -> bytes:
        payload = {
            "magic": DISCOVERY_MAGIC,
            "op": "probe" if probe else "hello",
            **self.identity.public_dict(self.tcp_port),
        }
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    def announce(self, *, probe: bool = False) -> None:
        sock = self._udp_sock
        if sock is None:
            return
        data = self._hello_packet(probe=probe)
        for host in ("255.255.255.255", "127.0.0.1"):
            try:
                sock.sendto(data, (host, self.discovery_port))
            except OSError:
                pass

    def _announce_loop(self) -> None:
        while not self._stop.wait(DISCOVERY_INTERVAL_SEC):
            self.announce(probe=False)
            self._prune_discovered()

    def _prune_discovered(self) -> None:
        cutoff = time.time() - DISCOVERY_TTL_SEC
        with self._discovery_lock:
            stale = [key for key, item in self._discovered.items() if float(item.get("last_seen") or 0) < cutoff]
            for key in stale:
                self._discovered.pop(key, None)

    def _udp_loop(self) -> None:
        sock = self._udp_sock
        if sock is None:
            return
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(64 * 1024)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                payload = json.loads(data.decode("utf-8"))
                if not isinstance(payload, dict) or payload.get("magic") != DISCOVERY_MAGIC:
                    continue
                lan_id = str(payload.get("lan_id") or "")
                if not lan_id or lan_id == self.identity.lan_id:
                    continue
                public_key = str(payload.get("public_key") or "")
                self._validate_peer_identity(lan_id, public_key)
                item = {
                    "lan_id": lan_id,
                    "display_name": _safe_name(str(payload.get("display_name") or "")),
                    "public_key": public_key,
                    "host": str(addr[0]),
                    "port": int(payload.get("port") or DEFAULT_TCP_PORT),
                    "last_seen": time.time(),
                }
                with self._discovery_lock:
                    self._discovered[lan_id] = item
                contact = self._contact(lan_id)
                if contact and hmac.compare_digest(str(contact.get("public_key") or ""), public_key):
                    self._upsert_contact(lan_id, item["display_name"], public_key, item["host"], item["port"])
                if payload.get("op") == "probe":
                    self.announce(probe=False)
            except Exception:
                continue

    def _accept_loop(self) -> None:
        sock = self._tcp_sock
        if sock is None:
            return
        while not self._stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(30.0)
            thread = threading.Thread(target=self._handle_connection, args=(conn, addr), daemon=True)
            thread.start()

    @staticmethod
    def _recv_line(conn: socket.socket, limit: int = MAX_JSON_LINE) -> bytes:
        buf = bytearray()
        while len(buf) < limit:
            chunk = conn.recv(1)
            if not chunk:
                break
            if chunk == b"\n":
                return bytes(buf)
            buf.extend(chunk)
        if len(buf) >= limit:
            raise ValueError("Слишком большой LAN-заголовок.")
        return bytes(buf)

    @staticmethod
    def _send_line(conn: socket.socket, payload: dict[str, Any]) -> None:
        conn.sendall(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")

    @staticmethod
    def _recv_exact(conn: socket.socket, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            chunk = conn.recv(size - len(out))
            if not chunk:
                raise ConnectionError("Соединение LAN было закрыто.")
            out.extend(chunk)
        return bytes(out)

    def _handle_connection(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        try:
            line = self._recv_line(conn)
            if not line:
                return
            request = json.loads(line.decode("utf-8"))
            if not isinstance(request, dict) or request.get("protocol") != LAN_PROTOCOL:
                raise ValueError("Неверный LAN-пакет.")
            op = str(request.get("op") or "")
            if op == "contact_request":
                sender_id = str(request.get("lan_id") or request.get("sender_id") or "")
                if self._is_blocked(sender_id):
                    raise PermissionError("Устройство заблокировано.")
                if not self.privacy().get("allow_contact_requests", True):
                    raise PermissionError("Запросы в контакты отключены.")
                if self._contact(sender_id):
                    self._send_line(conn, {"ok": True, "already_contact": True})
                    return
                request_id = self._store_request(request, "incoming", str(addr[0]))
                self._send_line(conn, {"ok": True, "request_id": request_id})
                return
            if op == "contact_response":
                self._handle_contact_response(request, str(addr[0]))
                self._send_line(conn, {"ok": True})
                return
            if op == "contact_status":
                self._send_line(conn, self._contact_status_reply(request))
                return
            if op == "message":
                self._handle_message(request, str(addr[0]))
                self._send_line(conn, {"ok": True, "message_id": request.get("message_id")})
                return
            if op == "file":
                self._handle_file(conn, request, str(addr[0]))
                self._send_line(conn, {"ok": True, "message_id": request.get("message_id")})
                return
            raise ValueError("Неизвестная LAN-команда.")
        except Exception as exc:
            try:
                self._send_line(conn, {"ok": False, "error": str(exc) or type(exc).__name__})
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _contact_status_reply(self, request: dict[str, Any]) -> dict[str, Any]:
        request_id = str(request.get("request_id") or "")
        sender_id = str(request.get("sender_id") or request.get("lan_id") or "")
        public_key = str(request.get("public_key") or "")
        self._validate_peer_identity(sender_id, public_key)
        if self._is_blocked(sender_id):
            return {"ok": True, "status": "rejected", "accepted": False, **self.identity.public_dict(self.tcp_port)}
        with self._connect() as con:
            row = con.execute("SELECT * FROM requests WHERE request_id=? AND direction='incoming'", (request_id,)).fetchone()
        if not row:
            return {"ok": True, "status": "missing", "accepted": False, **self.identity.public_dict(self.tcp_port)}
        if str(row["lan_id"]) != sender_id or not hmac.compare_digest(str(row["public_key"]), public_key):
            raise PermissionError("Запрос контакта не принадлежит этому устройству.")
        status = str(row["status"] or "pending")
        return {
            "ok": True,
            "status": status,
            "accepted": status == "accepted",
            "request_id": request_id,
            **self.identity.public_dict(self.tcp_port),
        }

    def _incoming_peer(self, request: dict[str, Any], host: str) -> dict[str, Any]:
        sender_id = str(request.get("sender_id") or request.get("lan_id") or "").strip()
        if not sender_id:
            raise ValueError("Отсутствует NØXIS LAN ID отправителя.")
        if self._is_blocked(sender_id):
            raise PermissionError("Устройство заблокировано.")
        policy = str(self.privacy().get("message_policy") or DEFAULT_MESSAGE_POLICY)
        if policy == "nobody":
            raise PermissionError("Входящие LAN-сообщения отключены.")
        trusted = self._contact(sender_id)
        if trusted:
            return trusted
        if policy == "contacts":
            raise PermissionError("Сообщения разрешены только от контактов.")
        public_key = str(request.get("public_key") or "")
        self._validate_peer_identity(sender_id, public_key)
        self._upsert_peer(
            sender_id,
            str(request.get("display_name") or sender_id),
            public_key,
            host,
            int(request.get("port") or 0),
            trusted=False,
        )
        peer = self._peer(sender_id)
        if not peer:
            raise RuntimeError("Не удалось сохранить отправителя.")
        return peer

    def _handle_contact_response(self, request: dict[str, Any], host: str) -> None:
        request_id = str(request.get("request_id") or "")
        lan_id = str(request.get("lan_id") or "")
        public_key = str(request.get("public_key") or "")
        self._validate_peer_identity(lan_id, public_key)
        accepted = bool(request.get("accepted"))
        now = _now()
        with self._connect() as con:
            row = con.execute("SELECT * FROM requests WHERE request_id=? AND direction='outgoing'", (request_id,)).fetchone()
            if not row:
                raise ValueError("Неизвестный запрос контакта.")
            if str(row["lan_id"]) != lan_id or not hmac.compare_digest(str(row["public_key"]), public_key):
                raise ValueError("Ключ контакта изменился.")
            con.execute("UPDATE requests SET status=?,updated_at=? WHERE request_id=?", ("accepted" if accepted else "rejected", now, request_id))
        if accepted:
            self._upsert_contact(lan_id, str(request.get("display_name") or row["display_name"]), public_key, host, int(request.get("port") or row["port"] or 0))

    def _handle_message(self, request: dict[str, Any], host: str) -> None:
        sender_id = str(request.get("sender_id") or "")
        contact = self._incoming_peer(request, host)
        message_id = str(request.get("message_id") or "")
        if not message_id:
            raise ValueError("Отсутствует ID сообщения.")
        aad = f"{LAN_PROTOCOL}|MSG|{sender_id}|{self.identity.lan_id}|{message_id}".encode("utf-8")
        payload = self._open(sender_id, str(contact["public_key"]), request, aad=aad)
        text = str(payload.get("text") or "")[:1024 * 1024]
        created_at = int(payload.get("created_at") or _now())
        self._upsert_peer(sender_id, str(contact["display_name"]), str(contact["public_key"]), host, int(contact["port"] or 0), trusted=bool(contact.get("is_contact")))
        self._store_message(message_id=message_id, peer_id=sender_id, direction="in", text=text, status="received", created_at=created_at)

    def _handle_file(self, conn: socket.socket, request: dict[str, Any], host: str) -> None:
        sender_id = str(request.get("sender_id") or "")
        contact = self._incoming_peer(request, host)
        message_id = str(request.get("message_id") or "")
        if not message_id:
            raise ValueError("Отсутствует ID файла.")
        key = self._shared_key(sender_id, str(contact["public_key"]))
        meta_aad = f"{LAN_PROTOCOL}|FILEMETA|{sender_id}|{self.identity.lan_id}|{message_id}".encode("utf-8")
        meta_raw = ChaCha20Poly1305(key).decrypt(_unb64(str(request.get("meta_nonce") or "")), _unb64(str(request.get("meta_ct") or "")), meta_aad)
        meta = json.loads(meta_raw.decode("utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("Повреждённые метаданные файла.")
        file_size = int(meta.get("size") or 0)
        if file_size < 0 or file_size > MAX_FILE_SIZE:
            raise ValueError("Недопустимый размер файла.")
        filename = _safe_filename(str(meta.get("name") or "file.bin"))
        expected_sha = str(meta.get("sha256") or "").lower()
        text = str(meta.get("text") or "")[:1024 * 1024]
        base_nonce = _unb64(str(request.get("base_nonce") or ""))
        if len(base_nonce) != 8:
            raise ValueError("Повреждённый nonce файла.")
        peer_dir = self.files_dir / sender_id
        peer_dir.mkdir(parents=True, exist_ok=True)
        target = peer_dir / f"{message_id[:32]}_{filename}"
        temp = target.with_suffix(target.suffix + ".part")
        digest = hashlib.sha256()
        total = 0
        counter = 0
        try:
            with temp.open("wb") as out:
                while True:
                    raw_len = self._recv_exact(conn, 4)
                    size = struct.unpack(">I", raw_len)[0]
                    if size == 0:
                        break
                    if size > FILE_CHUNK + 64:
                        raise ValueError("Слишком большой блок файла.")
                    cipher = self._recv_exact(conn, size)
                    nonce = base_nonce + counter.to_bytes(4, "big")
                    aad = f"{LAN_PROTOCOL}|FILE|{message_id}|{counter}".encode("utf-8")
                    chunk = ChaCha20Poly1305(key).decrypt(nonce, cipher, aad)
                    out.write(chunk)
                    digest.update(chunk)
                    total += len(chunk)
                    if total > file_size or total > MAX_FILE_SIZE:
                        raise ValueError("Размер файла не совпадает.")
                    counter += 1
            if total != file_size:
                raise ValueError("Файл получен не полностью.")
            if expected_sha and digest.hexdigest().lower() != expected_sha:
                raise ValueError("Проверка файла не пройдена.")
            os.replace(temp, target)
        finally:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass
        self._upsert_peer(sender_id, str(contact["display_name"]), str(contact["public_key"]), host, int(contact["port"] or 0), trusted=bool(contact.get("is_contact")))
        self._store_message(
            message_id=message_id,
            peer_id=sender_id,
            direction="in",
            text=text,
            file_name=filename,
            file_path=str(target),
            file_size=total,
            status="received",
            created_at=int(meta.get("created_at") or _now()),
        )

    def _connect_peer(self, contact: dict[str, Any], timeout: float = 12.0) -> socket.socket:
        host = str(contact.get("host") or "")
        port = int(contact.get("port") or 0)
        with self._discovery_lock:
            fresh = self._discovered.get(str(contact.get("lan_id") or ""))
        if fresh and str(fresh.get("public_key") or "") == str(contact.get("public_key") or ""):
            host = str(fresh.get("host") or host)
            port = int(fresh.get("port") or port)
        if not host or not port:
            raise ConnectionError("Устройство сейчас не найдено в локальной сети.")
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(max(20.0, timeout))
        return sock

    def _request_json(self, contact: dict[str, Any], payload: dict[str, Any], *, timeout: float = 12.0) -> dict[str, Any]:
        with self._connect_peer(contact, timeout=timeout) as conn:
            self._send_line(conn, payload)
            reply_raw = self._recv_line(conn)
            reply = json.loads(reply_raw.decode("utf-8")) if reply_raw else {}
            if not isinstance(reply, dict) or not reply.get("ok"):
                raise RuntimeError(str(reply.get("error") or "Устройство не приняло запрос."))
            return reply

    # ---------- public operations ----------

    def refresh_discovery(self) -> None:
        self.announce(probe=True)

    def request_contact(self, lan_id: str) -> dict[str, Any]:
        lan_id = str(lan_id or "").strip()
        if not lan_id or lan_id == self.identity.lan_id:
            raise ValueError("Выберите другое устройство.")
        if self._is_blocked(lan_id):
            raise PermissionError("Сначала разблокируйте устройство.")
        if self._contact(lan_id):
            return {"ok": True, "already_contact": True}
        with self._discovery_lock:
            peer = dict(self._discovered.get(lan_id) or {})
        if not peer:
            peer = dict(self._peer(lan_id) or {})
        if not peer:
            raise ConnectionError("Устройство не найдено. Обновите поиск.")
        request_id = "nxlanreq_" + uuid.uuid4().hex
        payload = {
            "protocol": LAN_PROTOCOL,
            "op": "contact_request",
            "request_id": request_id,
            **self.identity.public_dict(self.tcp_port),
        }
        self._store_request({**peer, "request_id": request_id}, "outgoing", str(peer.get("host") or ""))
        self._request_json(peer, payload)
        return {"ok": True, "request_id": request_id}

    def respond_contact(self, request_id: str, accept: bool) -> dict[str, Any]:
        with self._connect() as con:
            row = con.execute("SELECT * FROM requests WHERE request_id=? AND direction='incoming'", (str(request_id),)).fetchone()
        if not row:
            raise ValueError("Запрос контакта не найден.")
        if str(row["status"]) != "pending":
            return {"ok": True, "status": str(row["status"])}
        peer = dict(row)
        if accept:
            self._upsert_contact(str(row["lan_id"]), str(row["display_name"]), str(row["public_key"]), str(row["host"]), int(row["port"] or 0))
        payload = {
            "protocol": LAN_PROTOCOL,
            "op": "contact_response",
            "request_id": str(row["request_id"]),
            "accepted": bool(accept),
            **self.identity.public_dict(self.tcp_port),
        }
        with self._connect() as con:
            con.execute("UPDATE requests SET status=?,updated_at=? WHERE request_id=?", ("accepted" if accept else "rejected", _now(), str(request_id)))
        try:
            self._request_json(peer, payload, timeout=2.5)
        except Exception:
            # The requester can pull the decision later. This is important on
            # phones and asymmetric LANs where the reverse TCP connection is blocked.
            return {"ok": True, "status": "accepted" if accept else "rejected", "peer_offline": True}
        return {"ok": True, "status": "accepted" if accept else "rejected"}

    def _sync_pending_requests(self) -> None:
        try:
            with self._connect() as con:
                rows = con.execute(
                    "SELECT * FROM requests WHERE direction='outgoing' AND status='pending' ORDER BY updated_at DESC LIMIT 8"
                ).fetchall()
            for row in rows:
                peer = dict(row)
                if self._is_blocked(str(row["lan_id"])):
                    with self._connect() as con:
                        con.execute("UPDATE requests SET status='rejected',updated_at=? WHERE request_id=?", (_now(), str(row["request_id"])))
                    continue
                payload = {
                    "protocol": LAN_PROTOCOL,
                    "op": "contact_status",
                    "request_id": str(row["request_id"]),
                    "sender_id": self.identity.lan_id,
                    **self.identity.public_dict(self.tcp_port),
                }
                try:
                    reply = self._request_json(peer, payload, timeout=1.8)
                except Exception:
                    continue
                status = str(reply.get("status") or "pending")
                if status == "accepted" or bool(reply.get("accepted")):
                    response = {
                        "request_id": str(row["request_id"]),
                        "accepted": True,
                        "lan_id": str(reply.get("lan_id") or row["lan_id"]),
                        "display_name": str(reply.get("display_name") or row["display_name"]),
                        "public_key": str(reply.get("public_key") or row["public_key"]),
                        "port": int(reply.get("port") or row["port"] or 0),
                    }
                    self._handle_contact_response(response, str(peer.get("host") or ""))
                elif status in {"rejected", "missing"}:
                    with self._connect() as con:
                        con.execute(
                            "UPDATE requests SET status=?,updated_at=? WHERE request_id=?",
                            ("rejected" if status == "rejected" else "missing", _now(), str(row["request_id"])),
                        )
        finally:
            with self._request_sync_lock:
                self._request_sync_running = False
                self._last_request_sync = time.monotonic()

    def _kick_request_sync(self) -> None:
        with self._request_sync_lock:
            if self._request_sync_running or time.monotonic() - self._last_request_sync < 2.0:
                return
            self._request_sync_running = True
        threading.Thread(target=self._sync_pending_requests, name="noxis-lan-request-sync", daemon=True).start()

    def send_text(self, peer_id: str, text: str) -> dict[str, Any]:
        text = str(text or "").strip()
        if not text:
            raise ValueError("Введите сообщение.")
        if len(text.encode("utf-8")) > 1024 * 1024:
            raise ValueError("Сообщение слишком большое.")
        if self._is_blocked(peer_id):
            raise PermissionError("Устройство заблокировано.")
        contact = self._peer(peer_id)
        if not contact:
            raise ValueError("Собеседник не найден.")
        message_id = "nxlanmsg_" + uuid.uuid4().hex
        created_at = _now()
        aad = f"{LAN_PROTOCOL}|MSG|{self.identity.lan_id}|{peer_id}|{message_id}".encode("utf-8")
        sealed = self._seal(peer_id, str(contact["public_key"]), {"text": text, "created_at": created_at}, aad=aad)
        packet = {
            "protocol": LAN_PROTOCOL,
            "op": "message",
            "sender_id": self.identity.lan_id,
            "message_id": message_id,
            **self.identity.public_dict(self.tcp_port),
            **sealed,
        }
        try:
            self._request_json(contact, packet)
            status = "sent"
        except Exception:
            status = "failed"
            self._store_message(message_id=message_id, peer_id=peer_id, direction="out", text=text, status=status, created_at=created_at)
            raise
        self._store_message(message_id=message_id, peer_id=peer_id, direction="out", text=text, status=status, created_at=created_at)
        return {"ok": True, "message_id": message_id}

    def send_file(self, peer_id: str, path: Path, text: str = "") -> dict[str, Any]:
        if self._is_blocked(peer_id):
            raise PermissionError("Устройство заблокировано.")
        contact = self._peer(peer_id)
        if not contact:
            raise ValueError("Собеседник не найден.")
        source = Path(path).expanduser().resolve()
        if not source.is_file():
            raise FileNotFoundError(source)
        size = source.stat().st_size
        if size > MAX_FILE_SIZE:
            raise ValueError("Файл слишком большой.")
        message_id = "nxlanfile_" + uuid.uuid4().hex
        created_at = _now()
        key = self._shared_key(peer_id, str(contact["public_key"]))
        meta = {
            "name": _safe_filename(source.name),
            "size": size,
            "sha256": "",
            "text": str(text or "")[:1024 * 1024],
            "created_at": created_at,
        }
        meta_nonce = os.urandom(12)
        meta_aad = f"{LAN_PROTOCOL}|FILEMETA|{self.identity.lan_id}|{peer_id}|{message_id}".encode("utf-8")
        meta_ct = ChaCha20Poly1305(key).encrypt(meta_nonce, json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), meta_aad)
        base_nonce = os.urandom(8)
        packet = {
            "protocol": LAN_PROTOCOL,
            "op": "file",
            "sender_id": self.identity.lan_id,
            "message_id": message_id,
            **self.identity.public_dict(self.tcp_port),
            "meta_nonce": _b64(meta_nonce),
            "meta_ct": _b64(meta_ct),
            "base_nonce": _b64(base_nonce),
        }
        status = "failed"
        try:
            with self._connect_peer(contact, timeout=20.0) as conn:
                self._send_line(conn, packet)
                counter = 0
                with source.open("rb") as stream:
                    while True:
                        chunk = stream.read(FILE_CHUNK)
                        if not chunk:
                            break
                        nonce = base_nonce + counter.to_bytes(4, "big")
                        aad = f"{LAN_PROTOCOL}|FILE|{message_id}|{counter}".encode("utf-8")
                        cipher = ChaCha20Poly1305(key).encrypt(nonce, chunk, aad)
                        conn.sendall(struct.pack(">I", len(cipher)))
                        conn.sendall(cipher)
                        counter += 1
                conn.sendall(b"\x00\x00\x00\x00")
                reply_raw = self._recv_line(conn)
                reply = json.loads(reply_raw.decode("utf-8")) if reply_raw else {}
                if not isinstance(reply, dict) or not reply.get("ok"):
                    raise RuntimeError(str(reply.get("error") or "Файл не принят."))
                status = "sent"
        finally:
            self._store_message(
                message_id=message_id,
                peer_id=peer_id,
                direction="out",
                text=str(text or ""),
                file_name=source.name,
                file_path=str(source),
                file_size=size,
                status=status,
                created_at=created_at,
            )
        if status != "sent":
            raise RuntimeError("Не удалось отправить файл.")
        return {"ok": True, "message_id": message_id, "size": size}

    def delete_contact(self, peer_id: str) -> dict[str, Any]:
        peer_id = str(peer_id or "").strip()
        with self._connect() as con:
            count = int(con.execute("SELECT COUNT(*) FROM messages WHERE peer_id=?", (peer_id,)).fetchone()[0])
            if count:
                con.execute("UPDATE contacts SET is_contact=0 WHERE lan_id=?", (peer_id,))
            else:
                con.execute("DELETE FROM contacts WHERE lan_id=?", (peer_id,))
            con.execute("DELETE FROM requests WHERE lan_id=?", (peer_id,))
        return {"ok": True}

    def history(self, peer_id: str, *, after_seq: int = 0, limit: int = 300) -> list[dict[str, Any]]:
        peer_id = str(peer_id or "")
        limit = max(1, min(1000, int(limit or 300)))
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM messages WHERE peer_id=? AND seq>? ORDER BY seq ASC LIMIT ?",
                (peer_id, max(0, int(after_seq or 0)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def recent_history(self, peer_id: str, limit: int = 40) -> list[dict[str, Any]]:
        peer_id = str(peer_id or "")
        limit = max(1, min(200, int(limit or 40)))
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM messages WHERE peer_id=? ORDER BY seq DESC LIMIT ?",
                (peer_id, limit),
            ).fetchall()
        return [dict(row) for row in reversed(rows)]

    def contacts(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                """
                SELECT c.*, EXISTS(SELECT 1 FROM messages m WHERE m.peer_id=c.lan_id LIMIT 1) AS has_history
                FROM contacts c
                WHERE c.is_contact=1 OR EXISTS(SELECT 1 FROM messages m WHERE m.peer_id=c.lan_id LIMIT 1)
                ORDER BY c.is_contact DESC, lower(c.display_name), c.lan_id
                """
            ).fetchall()
        now = time.time()
        with self._discovery_lock:
            discovered = dict(self._discovered)
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            live = discovered.get(str(row["lan_id"]))
            item["online"] = bool(live and now - float(live.get("last_seen") or 0) <= DISCOVERY_TTL_SEC)
            if live:
                item["host"] = str(live.get("host") or item.get("host") or "")
                item["port"] = int(live.get("port") or item.get("port") or 0)
            item["contact"] = bool(item.get("is_contact"))
            item["blocked"] = self._is_blocked(str(item.get("lan_id") or ""))
            item.pop("public_key", None)
            out.append(item)
        return out

    def requests(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT request_id,direction,lan_id,display_name,status,created_at,updated_at FROM requests WHERE status='pending' ORDER BY updated_at DESC LIMIT 100"
            ).fetchall()
        return [dict(row) for row in rows if not self._is_blocked(str(row["lan_id"]))]

    def discovered(self) -> list[dict[str, Any]]:
        self._prune_discovered()
        with self._connect() as con:
            trusted = {str(row[0]) for row in con.execute("SELECT lan_id FROM contacts WHERE is_contact=1").fetchall()}
        with self._discovery_lock:
            items = [dict(value) for value in self._discovered.values()]
        out: list[dict[str, Any]] = []
        for item in items:
            lan_id = str(item.get("lan_id") or "")
            if self._is_blocked(lan_id):
                continue
            item.pop("public_key", None)
            item["contact"] = lan_id in trusted
            item["last_seen_age"] = max(0.0, time.time() - float(item.get("last_seen") or time.time()))
            out.append(item)
        out.sort(key=lambda x: (not bool(x.get("contact")), str(x.get("display_name") or "").lower()))
        return out

    def status(self) -> dict[str, Any]:
        self._kick_request_sync()
        return {
            "ok": True,
            "running": self._started,
            "identity": {"lan_id": self.identity.lan_id, "display_name": self.identity.display_name},
            "port": self.tcp_port,
            "discovery_port": self.discovery_port,
            "contacts": self.contacts(),
            "requests": self.requests(),
            "discovered": self.discovered(),
            "privacy": self.privacy(),
            "blocked": self.blocked(),
        }


_GLOBAL_LOCK = threading.Lock()
_GLOBAL_SERVICE: LanService | None = None


def _default_root() -> Path:
    from tgexport_core.paths import get_paths
    return Path(get_paths().data_root) / "noxis_lan"


def _config_values() -> tuple[int, int, str]:
    try:
        from tgexport_core.config import load_config
        raw = dict(load_config().raw or {})
    except Exception:
        raw = {}
    try:
        tcp_port = int(raw.get("noxis_lan_port") or DEFAULT_TCP_PORT)
    except Exception:
        tcp_port = DEFAULT_TCP_PORT
    try:
        discovery_port = int(raw.get("noxis_lan_discovery_port") or DEFAULT_DISCOVERY_PORT)
    except Exception:
        discovery_port = DEFAULT_DISCOVERY_PORT
    name = str(raw.get("noxis_lan_display_name") or "")
    return tcp_port, discovery_port, name


def ensure_started() -> LanService:
    global _GLOBAL_SERVICE
    with _GLOBAL_LOCK:
        if _GLOBAL_SERVICE is None:
            tcp_port, discovery_port, display_name = _config_values()
            _GLOBAL_SERVICE = LanService(_default_root(), tcp_port=tcp_port, discovery_port=discovery_port, display_name=display_name)
        _GLOBAL_SERVICE.start()
        return _GLOBAL_SERVICE


def service() -> LanService:
    return ensure_started()


def stop() -> None:
    global _GLOBAL_SERVICE
    with _GLOBAL_LOCK:
        if _GLOBAL_SERVICE is not None:
            _GLOBAL_SERVICE.stop()
        _GLOBAL_SERVICE = None
