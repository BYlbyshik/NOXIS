from __future__ import annotations

import base64
import concurrent.futures
import ipaddress
import hashlib
import html
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sqlite3
import sys
import threading
import time
import urllib.parse
import urllib.request
import unicodedata
from dataclasses import asdict, is_dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tgexport_core import server_dashboard as legacy
from tgexport_core.server_dashboard import DashboardHandler, DashboardState
from tgexport_core.paths import get_paths
from tgexport_core.config import load_config, write_config_values

import noxis_ai
import noxis_bridge_client

import noxis_updater
import noxis_lan
import noxis_live_supervisor
import noxis_full_diagnostics
from noxis_notifications import set_app_foreground

from noxis_version import VERSION as NOXIS_VERSION, build_info
BUNDLE_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_ROOT = BUNDLE_ROOT / "noxis_frontend"
_WEB_CSRF_TOKEN = secrets.token_urlsafe(32)

_MESSENGER_AUTH_COOKIE = "noxis_messenger_auth"
_MESSENGER_AUTH_TTL = 4 * 60 * 60
_MESSENGER_AUTH_LOCK = threading.RLock()
_MESSENGER_AUTH_SESSIONS: dict[str, float] = {}

_BIOMETRIC_LOCK = threading.RLock()
_BIOMETRIC_TICKETS: dict[str, tuple[float, str]] = {}
_BIOMETRIC_TICKET_TTL = 120.0

# Fresh Android biometric consent for one Direct Merge operation. Only the
# Android native Keystore bridge may confirm these one-use challenges.
_MERGE_BIO_TICKETS: dict[str, tuple[float, bool]] = {}

def _merge_bio_new() -> str:
    challenge = secrets.token_urlsafe(32)
    with _BIOMETRIC_LOCK:
        now = time.monotonic()
        for token, info in list(_MERGE_BIO_TICKETS.items()):
            if info[0] < now:
                _MERGE_BIO_TICKETS.pop(token, None)
        _MERGE_BIO_TICKETS[challenge] = (now + 120, False)
    return challenge

def _merge_bio_confirm(challenge: str, secret: str) -> bool:
    if not _biometric_verify(secret):
        return False
    with _BIOMETRIC_LOCK:
        info = _MERGE_BIO_TICKETS.get(challenge)
        if not info or info[0] < time.monotonic() or info[1]:
            return False
        _MERGE_BIO_TICKETS[challenge] = (info[0], True)
        return True

def _merge_bio_status(challenge: str, *, consume: bool = False) -> bool:
    with _BIOMETRIC_LOCK:
        info = _MERGE_BIO_TICKETS.get(challenge)
        ok = bool(info and info[0] >= time.monotonic() and info[1])
        if consume and ok:
            _MERGE_BIO_TICKETS.pop(challenge, None)
        return ok

def _biometric_config() -> tuple[bool, str]:
    raw=load_config().raw or {}
    return bool(raw.get("noxis_biometric_enabled")), str(raw.get("noxis_biometric_secret_hash") or "").strip().lower()

def _biometric_hash(secret: str) -> str:
    return hashlib.sha256(("NOXIS-BIOMETRIC-V1|"+str(secret or "")).encode("utf-8")).hexdigest()

def _biometric_ticket_create() -> str:
    ticket=secrets.token_urlsafe(32); secret=secrets.token_urlsafe(48); now=time.time()
    with _BIOMETRIC_LOCK:
        for key,(deadline,_secret) in list(_BIOMETRIC_TICKETS.items()):
            if deadline<=now: _BIOMETRIC_TICKETS.pop(key,None)
        _BIOMETRIC_TICKETS[ticket]=(now+_BIOMETRIC_TICKET_TTL,secret)
    return ticket

def _biometric_ticket_secret(ticket: str) -> str:
    now=time.time()
    with _BIOMETRIC_LOCK:
        item=_BIOMETRIC_TICKETS.get(str(ticket or ""))
        if not item or item[0]<=now:
            _BIOMETRIC_TICKETS.pop(str(ticket or ""),None); return ""
        return item[1]

def _biometric_ticket_confirm(ticket: str, secret: str) -> bool:
    expected=_biometric_ticket_secret(ticket)
    if not expected or not secrets.compare_digest(expected,str(secret or "")): return False
    write_config_values({"noxis_biometric_enabled":True,"noxis_biometric_secret_hash":_biometric_hash(secret)})
    with _BIOMETRIC_LOCK: _BIOMETRIC_TICKETS.pop(str(ticket or ""),None)
    return True

def _biometric_verify(secret: str) -> bool:
    enabled,expected=_biometric_config()
    actual=_biometric_hash(secret) if secret else ""
    return bool(enabled and expected and actual and secrets.compare_digest(expected,actual))

_NETWORK_LOAD_LOCK = threading.Lock()
_NETWORK_LOAD_LAST: tuple[float, int, int] | None = None
_NETWORK_LOAD_HISTORY: list[dict[str, Any]] = []


def _system_network_load(limit: int = 60) -> dict[str, Any]:
    """Cheap local RX/TX sampler used by the Tasks graph.

    It never talks to Telegram and excludes obvious loopback adapters. Values
    are whole-system counters so the operator can see whether NØXIS is actually
    saturating the host link or another process is using the connection.
    """
    global _NETWORK_LOAD_LAST, _NETWORK_LOAD_HISTORY
    limit = max(5, min(180, int(limit or 60)))
    try:
        import psutil  # type: ignore
        pernic = psutil.net_io_counters(pernic=True) or {}
        recv = sent = 0
        used = 0
        for name, counters in pernic.items():
            lname = str(name or '').lower()
            if 'loopback' in lname or lname in {'lo', 'lo0'}:
                continue
            recv += int(getattr(counters, 'bytes_recv', 0) or 0)
            sent += int(getattr(counters, 'bytes_sent', 0) or 0)
            used += 1
        if used == 0:
            counters = psutil.net_io_counters()
            recv = int(getattr(counters, 'bytes_recv', 0) or 0)
            sent = int(getattr(counters, 'bytes_sent', 0) or 0)
        available = True
    except Exception:
        recv = sent = 0
        available = False

    mono = time.monotonic()
    wall = int(time.time())
    with _NETWORK_LOAD_LOCK:
        prev = _NETWORK_LOAD_LAST
        _NETWORK_LOAD_LAST = (mono, recv, sent)
        rx_bps = tx_bps = 0.0
        if available and prev is not None:
            dt = max(0.001, mono - float(prev[0]))
            rx_bps = max(0.0, float(recv - int(prev[1])) / dt)
            tx_bps = max(0.0, float(sent - int(prev[2])) / dt)
        sample = {
            'ts': wall,
            'label': time.strftime('%H:%M:%S', time.localtime(wall)),
            'rx_bps': round(rx_bps, 2),
            'tx_bps': round(tx_bps, 2),
        }
        # Keep bounded in-memory history; no SQLite write is performed here.
        if available:
            _NETWORK_LOAD_HISTORY.append(sample)
            if len(_NETWORK_LOAD_HISTORY) > 180:
                del _NETWORK_LOAD_HISTORY[:-180]
        history = list(_NETWORK_LOAD_HISTORY[-limit:])
    current = history[-1] if history else sample
    return {
        'ok': True,
        'available': available,
        'source': 'system_non_loopback',
        'current': current,
        'samples': history,
        'unit': 'bytes_per_second',
    }


def _desktop_pick_folder() -> dict[str, Any]:
    """Open a native folder picker outside the web UI process.

    Windows Chromium app-mode deliberately avoids pywebview/pythonnet. The
    folder dialog therefore runs in a tiny STA PowerShell child process from the
    HTTP worker thread, so neither the NØXIS server nor Chromium's UI message
    loop can be blocked by a modal Python/.NET bridge call.
    """
    if os.name != "nt":
        return {"ok": False, "error": "Native folder picker is available on Windows desktop only."}
    script = r'''
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Выберите папку экспорта NØXIS'
$dlg.ShowNewFolderButton = $true
$result = $dlg.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Write-Output $dlg.SelectedPath
}
'''
    flags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-Command", script],
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=180,
            creationflags=flags,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Folder picker timed out."}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if proc.returncode not in (0, None):
        err = (proc.stderr or "").strip()
        return {"ok": False, "error": err or f"PowerShell exited with code {proc.returncode}"}
    path = "\n".join(line.strip() for line in (proc.stdout or "").splitlines() if line.strip()).strip()
    if not path:
        return {"ok": True, "cancelled": True, "path": ""}
    try:
        resolved = str(Path(path).expanduser().resolve())
    except Exception:
        resolved = path
    return {"ok": True, "cancelled": False, "path": resolved}


def _messenger_auth_cookie(handler: BaseHTTPRequestHandler) -> str:
    try:
        return str(legacy._parse_cookies(handler.headers.get("Cookie", "")).get(_MESSENGER_AUTH_COOKIE, "") or "")
    except Exception:
        return ""


def _messenger_auth_unlocked(handler: BaseHTTPRequestHandler) -> bool:
    """Messenger endpoints use the application PIN/biometric gate only.

    v0.8 no longer has a second local Messenger password/cookie gate.  The
    remote NØXIS password is verified by the server against the currently
    authenticated Telegram route.  Keeping this helper lets older endpoint
    code remain compact while making Sessions/Settings able to manage VK and
    transport bindings immediately after the normal application unlock.
    """
    return _authorized(handler)


def _messenger_auth_issue() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    with _MESSENGER_AUTH_LOCK:
        _MESSENGER_AUTH_SESSIONS[token] = time.time() + _MESSENGER_AUTH_TTL
    cookie = f"{_MESSENGER_AUTH_COOKIE}={token}; Path=/; Max-Age={_MESSENGER_AUTH_TTL}; HttpOnly; SameSite=Strict"
    return token, cookie


def _messenger_auth_revoke(handler: BaseHTTPRequestHandler) -> str:
    token = _messenger_auth_cookie(handler)
    if token:
        with _MESSENGER_AUTH_LOCK:
            _MESSENGER_AUTH_SESSIONS.pop(token, None)
    return f"{_MESSENGER_AUTH_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"


def _messenger_locked_response(handler: BaseHTTPRequestHandler) -> None:
    legacy._send_json(handler, {"ok": False, "locked": True, "error": "Сначала разблокируйте приложение PIN/биометрией."}, 423)



class NoxisHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server tuned for Android WebView + AI workloads.

    ``socketserver.TCPServer`` defaults to a tiny listen backlog. During local
    model startup the WebView can have several concurrent requests (assets,
    status, task updates), so a short CPU stall could make new localhost
    connections fail with the browser-level ``Failed to fetch`` error.  Keep a
    larger backlog and do not let completed request threads delay shutdown.
    """

    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False


    def handle_error(self, request: Any, client_address: Any) -> None:
        """Persist real request crashes, but ignore normal browser socket aborts.

        Chromium/WebView cancels stale keep-alive requests during navigation and
        retries. On Windows this appears as WinError 10053/10054 before the
        request reaches ``do_GET``. Logging every cancellation as a backend
        crash both obscures real failures and creates avoidable disk/GIL load.
        """
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)) or (
            isinstance(exc, OSError) and getattr(exc, "winerror", None) in {10053, 10054}
        ):
            return
        try:
            if exc is not None:
                from noxis_runtime_diagnostics import log_exception
                log_exception(f"HTTP request worker {client_address}", exc)
        except Exception:
            pass
        super().handle_error(request, client_address)


def _jsonable(value: Any) -> Any:
    if is_dataclass(value):
        return {k: _jsonable(v) for k, v in asdict(value).items()}
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if hasattr(value, "__dict__"):
        return {k: _jsonable(v) for k, v in vars(value).items() if not k.startswith("_")}
    return str(value)


def _authorized(handler: DashboardHandler) -> bool:
    if legacy._setup_required():
        return False
    return legacy._is_authorized(handler)


def _safe_root(root_name: str) -> Path:
    root_name = str(root_name or "data").strip().lower()
    paths = get_paths()
    if root_name in {"exports", "downloads", "zerotrace"}:
        try:
            from storage_paths import export_root as storage_export_root, downloads_root as storage_downloads_root, zerotrace_root as storage_zerotrace_root
            resolver = {
                "exports": storage_export_root,
                "downloads": storage_downloads_root,
                "zerotrace": storage_zerotrace_root,
            }[root_name]
            return Path(resolver(create=True)).expanduser().resolve()
        except Exception:
            # Fall back to the local data tree so diagnostics/UI remain usable
            # even when an optional network storage backend is temporarily down.
            fallback = {
                "exports": paths.exports_dir,
                "downloads": paths.downloads_dir,
                "zerotrace": paths.data_root / "zerotrace",
            }[root_name]
            fallback = Path(fallback).expanduser().resolve()
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback
    return legacy._safe_file_root(root_name)


def _safe_path(root_name: str, sub_path: str, *, must_exist: bool = True) -> Path:
    root = _safe_root(root_name)
    path = legacy._safe_join(root, sub_path)
    if must_exist and not path.exists():
        raise FileNotFoundError(path)
    return path


def _path_token(path: Path) -> str:
    paths = get_paths()
    try:
        from storage_paths import export_root as storage_export_root, downloads_root as storage_downloads_root, zerotrace_root as storage_zerotrace_root
        candidates = {
            "exports": Path(storage_export_root(create=False)).resolve(),
            "downloads": Path(storage_downloads_root(create=False)).resolve(),
            "zerotrace": Path(storage_zerotrace_root(create=False)).resolve(),
            "data": paths.data_root.resolve(),
        }
    except Exception:
        candidates = {
            "exports": paths.exports_dir.resolve(),
            "downloads": paths.downloads_dir.resolve(),
            "zerotrace": (paths.data_root / "zerotrace").resolve(),
            "data": paths.data_root.resolve(),
        }
    rp = path.resolve()
    for root_name, root in candidates.items():
        if rp == root or root in rp.parents:
            rel = str(rp.relative_to(root))
            raw = json.dumps({"r": root_name, "p": rel}, ensure_ascii=False).encode("utf-8")
            return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    raise PermissionError("file is outside NØXIS data roots")


def _path_from_token(token: str) -> Path:
    raw = str(token or "")
    raw += "=" * (-len(raw) % 4)
    obj = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
    return _safe_path(str(obj.get("r") or "data"), str(obj.get("p") or ""), must_exist=True)


def _default_zt_key() -> str:
    cfg = load_config().raw or {}
    return str(cfg.get("encryption_key") or cfg.get("zerotrace_message_key") or "").strip()


def _require_zt_key(explicit: str = "") -> str:
    key = str(explicit or "").strip() or _default_zt_key()
    from noxis_key_utils import validate_key
    ok, err = validate_key(key)
    if not ok:
        raise ValueError(err or "ZeroTrace key is not configured")
    return key


def _run_notified_task(
    title: str,
    stage: str,
    operation,
    *,
    success_stage: str = "Операция завершена",
    failure_stage: str = "Не удалось завершить операцию",
):
    """Run a synchronous backend operation with one lifecycle-aware task notification.

    ``operation`` receives a crypto-compatible progress callback.  The callback
    normalizes arbitrary-size byte counters inside TaskNotificationManager, so
    no Java ``int`` overflow can occur on Android.
    """
    from noxis_notifications import TASK_NOTIFICATIONS

    task_id = f"core:{int(time.time() * 1000)}:{secrets.token_hex(4)}"
    TASK_NOTIFICATIONS.start(task_id, title, stage)

    def _progress(done: int, total: int, current_stage: str) -> None:
        TASK_NOTIFICATIONS.update(
            task_id,
            title=title,
            stage=str(current_stage or stage),
            done=done,
            total=total,
        )

    try:
        result = operation(_progress)
    except Exception:
        TASK_NOTIFICATIONS.finish(task_id, status="failed", stage=failure_stage)
        raise

    if bool(getattr(result, "cancelled", False)):
        TASK_NOTIFICATIONS.finish(task_id, status="cancelled", stage="Операция остановлена")
    elif bool(getattr(result, "ok", False)):
        TASK_NOTIFICATIONS.finish(task_id, status="completed", stage=success_stage)
    else:
        TASK_NOTIFICATIONS.finish(task_id, status="failed", stage=failure_stage)
    return result


def _safe_filename(name: str) -> str:
    raw = Path(str(name or "upload.bin")).name
    cleaned = re.sub(r"[^0-9A-Za-zА-Яа-яЁё_. @()\-]+", "_", raw).strip(" ._")
    return cleaned or "upload.bin"


def _safe_upload_group(group: str) -> str:
    raw = str(group or "").strip()
    cleaned = re.sub(r"[^0-9A-Za-z_.-]+", "_", raw).strip("._-")
    return cleaned[:96]


def _ascii_download_name(name: str) -> str:
    safe = _safe_filename(name)
    source = Path(safe)
    suffix = source.suffix
    stem = unicodedata.normalize("NFKD", source.stem).encode("ascii", "ignore").decode("ascii")
    stem = re.sub(r'[^0-9A-Za-z_. @()\-]+', '_', stem).strip(' ._') or "noxis_file"
    fallback = stem + suffix
    return fallback[:180] or "noxis_file.bin"


def _content_disposition(kind: str, name: str) -> str:
    safe = _safe_filename(name)
    fallback = _ascii_download_name(safe).replace('"', '_').replace('\\', '_')
    encoded = urllib.parse.quote(safe, safe="")
    return f'{kind}; filename="{fallback}"; filename*=UTF-8\'\'{encoded}'


def _upload_root(kind: str) -> Path:
    paths = get_paths()
    kind = re.sub(r"[^a-z0-9_-]+", "_", str(kind or "generic").lower()) or "generic"
    if kind == "model":
        root = paths.data_root / "models"
    else:
        root = paths.data_root / "uploads" / kind
    root.mkdir(parents=True, exist_ok=True)
    return root


def _receive_raw_upload(handler: DashboardHandler, kind: str, filename: str, group: str = "") -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0:
        raise ValueError("empty upload")
    normalized_kind = re.sub(r"[^a-z0-9_-]+", "_", str(kind or "generic").lower()) or "generic"
    if normalized_kind == "bridge_attachment" and length > noxis_bridge_client.MAX_ATTACHMENT_TOTAL_BYTES:
        raise ValueError("NØXIS Messenger attachment is too large")
    root = _upload_root(normalized_kind)
    if normalized_kind=="cloud" and length>max(0,shutil.disk_usage(root).free-16*1024*1024):
        raise ValueError("Недостаточно свободного места для импорта файла Cloud.")
    base = _safe_filename(filename)
    group_name = _safe_upload_group(group)
    if group_name:
        slot = root / f"bundle_{group_name}"
    else:
        stamp = time.strftime("%Y%m%d_%H%M%S")
        slot = root / f"{stamp}_{secrets.token_hex(3)}"
    slot.mkdir(parents=True, exist_ok=True)
    path = slot / base
    if path.exists():
        stem, suffix = path.stem, path.suffix
        for idx in range(2, 10000):
            candidate = slot / f"{stem}_{idx}{suffix}"
            if not candidate.exists():
                path = candidate
                break
    remaining = length
    with path.open("wb") as f:
        while remaining > 0:
            chunk = handler.rfile.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            f.write(chunk)
            remaining -= len(chunk)
    if remaining != 0:
        with contextlib_suppress():
            path.unlink()
        raise IOError("upload interrupted")
    return {
        "ok": True,
        "name": path.name,
        "original_name": base,
        "size": path.stat().st_size,
        "size_human": legacy._human_size(path.stat().st_size),
        "token": _path_token(path),
        "kind": kind,
        "group": group_name,
        "bundle": slot.name,
    }


class contextlib_suppress:
    def __enter__(self):
        return self
    def __exit__(self, *_args):
        return True


def _network_ipv4_interfaces() -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    try:
        import psutil  # type: ignore
        for name, records in psutil.net_if_addrs().items():
            for record in records:
                if getattr(record, "family", None) != socket.AF_INET:
                    continue
                ip = str(getattr(record, "address", "") or "").strip()
                mask = str(getattr(record, "netmask", "") or "").strip()
                if not ip or ip.startswith("127.") or ip == "0.0.0.0":
                    continue
                broadcast = str(getattr(record, "broadcast", "") or "").strip()
                if not broadcast and mask:
                    try:
                        broadcast = str(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False).broadcast_address)
                    except Exception:
                        broadcast = ""
                key = (name, ip)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"name": str(name), "ip": ip, "netmask": mask, "broadcast": broadcast})
    except Exception:
        pass
    if not out:
        try:
            host = socket.gethostname()
            for info in socket.getaddrinfo(host, None, socket.AF_INET):
                ip = str(info[4][0])
                if ip and not ip.startswith("127.") and ("fallback", ip) not in seen:
                    seen.add(("fallback", ip)); out.append({"name": "fallback", "ip": ip, "netmask": "", "broadcast": ""})
        except Exception:
            pass
    return out


def _guess_lan_ips() -> list[str]:
    out = [item["ip"] for item in _network_ipv4_interfaces() if item.get("ip")]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        ip = str(s.getsockname()[0])
        s.close()
        if ip and not ip.startswith("127.") and ip not in out:
            out.append(ip)
    except Exception:
        pass
    return out


def _tailscale_peer_ips() -> set[str]:
    peers: set[str] = set()
    commands = (["tailscale", "status", "--json"], ["tailscale.exe", "status", "--json"])
    for command in commands:
        try:
            proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2.5, check=False)
        except Exception:
            continue
        if proc.returncode != 0 or not proc.stdout.strip():
            continue
        try:
            raw = json.loads(proc.stdout)
        except Exception:
            continue
        peer_map = raw.get("Peer") if isinstance(raw, dict) else None
        values = peer_map.values() if isinstance(peer_map, dict) else []
        for peer in values:
            if not isinstance(peer, dict):
                continue
            for ip in peer.get("TailscaleIPs", []) if isinstance(peer.get("TailscaleIPs"), list) else []:
                try:
                    addr = ipaddress.ip_address(str(ip))
                except Exception:
                    continue
                if addr.version == 4:
                    peers.add(str(addr))
        if peers:
            break
    return peers


def _neighbor_ipv4s() -> set[str]:
    peers: set[str] = set()
    commands = (["ip", "neigh", "show"], ["arp", "-a"])
    for command in commands:
        try:
            proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2.0, check=False)
        except Exception:
            continue
        for hit in re.findall(r"(?<!\d)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?!\d)", proc.stdout or ""):
            try:
                addr = ipaddress.ip_address(hit)
            except Exception:
                continue
            if addr.version == 4 and not addr.is_loopback and not addr.is_unspecified:
                peers.add(str(addr))
    return peers


def _vpnish_interface(name: str, ip: str) -> bool:
    text = str(name or "").lower()
    if any(token in text for token in ("tailscale", "radmin", "hamachi", "zerotier", "wireguard", "wg", "vpn", "tun", "tap")):
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return addr in ipaddress.ip_network("100.64.0.0/10") or addr in ipaddress.ip_network("26.0.0.0/8")
    except Exception:
        return False


def _subnet_scan_hosts(limit: int = 420) -> set[str]:
    hosts: set[str] = set()
    own = set(_guess_lan_ips())
    for item in _network_ipv4_interfaces():
        ip = item.get("ip", ""); mask = item.get("netmask", ""); name = item.get("name", "")
        if not ip or not mask:
            continue
        try:
            network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        except Exception:
            continue
        if network.prefixlen >= 24:
            candidates = network.hosts()
        elif _vpnish_interface(name, ip):
            # Radmin can expose a very large /8 and Tailscale often uses a /32.
            # Never sweep millions of addresses: use the local /24 as a bounded
            # fallback and combine it with peer/neighbor enumeration below.
            local24 = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            candidates = local24.hosts()
        else:
            continue
        for addr in candidates:
            value = str(addr)
            if value not in own:
                hosts.add(value)
            if len(hosts) >= limit:
                return hosts
    return hosts


def _gallery_items(kind: str, query: str, limit: int, source_filter: str = "all") -> list[dict[str, Any]]:
    downloads_root = _safe_root("downloads")
    exports_root = _safe_root("exports")
    telegram_root = downloads_root / "Telegram"
    roots = [("telegram", telegram_root), ("downloads", downloads_root), ("exports", exports_root)]
    image_ext = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".avif"}
    video_ext = {".mp4", ".mkv", ".webm", ".mov", ".avi", ".m4v"}
    audio_ext = {".mp3", ".ogg", ".oga", ".wav", ".flac", ".m4a", ".aac"}
    wanted = kind.strip().lower()
    needle = query.strip().lower()
    source_filter = source_filter.strip().lower()
    items: list[dict[str, Any]] = []
    for source, root in roots:
        if source_filter not in {"", "all", source}:
            continue
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if len(items) >= limit:
                break
            if not p.is_file():
                continue
            if source == "downloads" and telegram_root.exists():
                try:
                    p.resolve().relative_to(telegram_root.resolve())
                    continue
                except Exception:
                    pass
            suffix = p.suffix.lower()
            current = "image" if suffix in image_ext else "video" if suffix in video_ext else "audio" if suffix in audio_ext else "file"
            if wanted and wanted != "all" and current != wanted:
                continue
            if needle and needle not in p.name.lower() and needle not in str(p.parent).lower():
                continue
            try:
                st = p.stat()
                mime, _ = mimetypes.guess_type(str(p))
                items.append({
                    "name": p.name, "source": source, "kind": current, "size": st.st_size,
                    "size_human": legacy._human_size(st.st_size),
                    "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                    "token": _path_token(p), "mime": mime or "application/octet-stream",
                    "relative": str(p.relative_to(root)),
                })
            except Exception:
                continue
    items.sort(key=lambda x: x.get("modified", ""), reverse=True)
    return items[:limit]


_EXPLORER_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".avif"}
_EXPLORER_VIDEO_EXTS = {".mp4", ".mkv", ".webm", ".mov", ".avi", ".m4v"}
_EXPLORER_AUDIO_EXTS = {".mp3", ".ogg", ".oga", ".wav", ".flac", ".m4a", ".aac"}
_EXPLORER_CONTAINER_EXTS = {".zerotrace", ".zt5", ".noxis", ".noxisc"}


def _explorer_file_kind(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in _EXPLORER_IMAGE_EXTS:
        return "image"
    if suffix in _EXPLORER_VIDEO_EXTS:
        return "video"
    if suffix in _EXPLORER_AUDIO_EXTS:
        return "audio"
    if suffix in _EXPLORER_CONTAINER_EXTS:
        return "container"
    return "file"


def _explorer_list(root_name: str, rel_path: str = "") -> dict[str, Any]:
    root_name = str(root_name or "exports").strip().lower()
    if root_name not in {"exports", "downloads", "zerotrace"}:
        raise ValueError("Недоступный корень проводника.")
    root = _safe_root(root_name)
    current = legacy._safe_join(root, str(rel_path or ""))
    if not current.exists():
        raise FileNotFoundError(current)
    if not current.is_dir():
        raise NotADirectoryError(current)
    items: list[dict[str, Any]] = []
    for child in sorted(current.iterdir(), key=lambda item: (not item.is_dir(), item.name.lower())):
        try:
            st = child.stat()
            rel = str(child.relative_to(root)).replace("\\", "/")
            is_dir = child.is_dir()
            mime, _ = mimetypes.guess_type(str(child))
            items.append({
                "name": child.name,
                "relative": rel,
                "is_dir": is_dir,
                "kind": "folder" if is_dir else _explorer_file_kind(child),
                "container": bool((not is_dir) and child.suffix.lower() in _EXPLORER_CONTAINER_EXTS),
                "size": 0 if is_dir else int(st.st_size),
                "size_human": "—" if is_dir else legacy._human_size(st.st_size),
                "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                "mime": mime or "application/octet-stream",
                "token": _path_token(child),
            })
        except Exception:
            continue
    current_rel = "" if current == root else str(current.relative_to(root)).replace("\\", "/")
    parent_rel = ""
    if current_rel:
        parent = Path(current_rel).parent
        parent_rel = "" if str(parent) == "." else str(parent).replace("\\", "/")
    return {
        "root": root_name,
        "root_path": str(root),
        "path": current_rel,
        "parent": parent_rel,
        "items": items,
    }


def _container_children(entries: list[Any], inner_path: str = "") -> list[dict[str, Any]]:
    base = str(inner_path or "").replace("\\", "/").strip("/")
    prefix = (base + "/") if base else ""
    dirs: dict[str, dict[str, Any]] = {}
    files: list[dict[str, Any]] = []
    for entry in entries:
        rel = str(getattr(entry, "rel_path", "") or "").replace("\\", "/").strip("/")
        if not rel or (prefix and not rel.startswith(prefix)):
            continue
        tail = rel[len(prefix):] if prefix else rel
        if not tail:
            continue
        head, sep, rest = tail.partition("/")
        if sep:
            child_path = f"{prefix}{head}".strip("/")
            item = dirs.setdefault(child_path, {
                "name": head, "path": child_path, "is_dir": True, "kind": "folder",
                "size": 0, "size_human": "—", "mime": "inode/directory", "count": 0,
            })
            item["count"] = int(item.get("count") or 0) + 1
            item["size"] = int(item.get("size") or 0) + int(getattr(entry, "size", 0) or 0)
            item["size_human"] = legacy._human_size(int(item["size"]))
            continue
        size = int(getattr(entry, "size", 0) or 0)
        mime = str(getattr(entry, "mime", "") or "application/octet-stream")
        suffix = Path(head).suffix.lower()
        kind = "image" if suffix in _EXPLORER_IMAGE_EXTS else "video" if suffix in _EXPLORER_VIDEO_EXTS else "audio" if suffix in _EXPLORER_AUDIO_EXTS else "file"
        files.append({
            "name": head, "path": rel, "is_dir": False, "kind": kind,
            "size": size, "size_human": legacy._human_size(size), "mime": mime,
            "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(getattr(entry, "mtime", 0) or 0))) if int(getattr(entry, "mtime", 0) or 0) > 0 else "—",
        })
    return sorted(dirs.values(), key=lambda x: str(x.get("name", "")).lower()) + sorted(files, key=lambda x: str(x.get("name", "")).lower())


def _archive_download_temp(directory: Path) -> Path:
    directory = Path(directory).resolve()
    temp_root = get_paths().data_root / "runtime" / "explorer_downloads"
    temp_root.mkdir(parents=True, exist_ok=True)
    base = temp_root / f"{int(time.time())}_{secrets.token_hex(4)}_{_safe_filename(directory.name or 'export')}"
    return Path(shutil.make_archive(str(base), "zip", root_dir=str(directory.parent), base_dir=directory.name))


_MODEL_PRIMARY_EXTS = {"gguf", "onnx", "bin", "safetensors", "pt", "pth", "tflite"}
_MODEL_PROJECTOR_MARKERS = (
    "mmproj", "projector", "vision-projector", "vision_projector",
    "visionproj", "clip-projector", "clip_projector",
)
_MODEL_GENERIC_WORDS = {
    "model", "models", "mmproj", "projector", "vision", "clip", "encoder",
    "adapter", "proj", "gguf", "f16", "f32", "fp16", "fp32", "bf16",
    "q2", "q3", "q4", "q5", "q6", "q8", "iq2", "iq3", "iq4",
    "k", "m", "s", "xs", "xxs", "instruct", "chat",
}


def _is_projector_file(path: Path) -> bool:
    low = path.stem.lower()
    return any(marker in low for marker in _MODEL_PROJECTOR_MARKERS)


def _model_name_words(path: Path) -> set[str]:
    low = path.stem.lower()
    for marker in _MODEL_PROJECTOR_MARKERS:
        low = low.replace(marker, " ")
    words = set(re.findall(r"[a-z0-9]+", low))
    cleaned: set[str] = set()
    for word in words:
        if word in _MODEL_GENERIC_WORDS:
            continue
        if re.fullmatch(r"(?:q|iq)?\d+[a-z0-9]*", word):
            continue
        if re.fullmatch(r"\d+", word):
            continue
        cleaned.add(word)
    return cleaned


def _companion_score(aux: dict[str, Any], model: dict[str, Any]) -> int:
    aux_path = Path(str(aux.get("_path") or ""))
    model_path = Path(str(model.get("_path") or ""))
    score = 0
    if aux_path.parent == model_path.parent:
        score += 10000
    aux_words = _model_name_words(aux_path)
    model_words = _model_name_words(model_path)
    overlap = aux_words & model_words
    score += len(overlap) * 500
    if aux_words and aux_words <= model_words:
        score += 300
    try:
        delta = abs(float(aux.get("_mtime") or 0.0) - float(model.get("_mtime") or 0.0))
        if delta <= 120:
            score += 180
        elif delta <= 600:
            score += 90
        elif delta <= 1800:
            score += 30
    except Exception:
        pass
    return score


def _find_models() -> list[dict[str, Any]]:
    paths = get_paths()
    roots = [paths.data_root / "models", paths.data_root / "ai" / "models"]
    cfg = load_config().raw or {}
    active_token = str(cfg.get("ai_model_token") or "")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for root in roots:
        root.mkdir(parents=True, exist_ok=True)
        for p in root.rglob("*"):
            if not p.is_file() or p.name.startswith(".") or p.suffix.lower() in {".part", ".tmp"}:
                continue
            key = str(p.resolve())
            if key in seen:
                continue
            seen.add(key)
            try:
                st = p.stat()
                fmt = p.suffix.lower().lstrip(".") or "file"
                is_projector = _is_projector_file(p)
                role = "aux" if is_projector or fmt not in _MODEL_PRIMARY_EXTS else "model"
                token = _path_token(p)
                out.append({
                    "name": p.name,
                    "format": fmt,
                    "role": role,
                    "aux_kind": "projector" if is_projector else "file" if role == "aux" else "",
                    "bundle": p.parent.name if p.parent != root else "",
                    "size": st.st_size,
                    "size_human": legacy._human_size(st.st_size),
                    "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                    "token": token,
                    "active": token == active_token,
                    "_path": str(p),
                    "_mtime": float(st.st_mtime),
                })
            except Exception:
                continue

    models = [item for item in out if item.get("role") == "model"]
    aux_items = [item for item in out if item.get("role") == "aux"]

    # First attach files that physically share the same upload bundle. This is
    # exact and covers browsers that support selecting the whole model set at once.
    for aux in aux_items:
        aux_path = Path(str(aux.get("_path") or ""))
        same_bundle = [m for m in models if Path(str(m.get("_path") or "")).parent == aux_path.parent]
        target: dict[str, Any] | None = None
        if len(same_bundle) == 1:
            target = same_bundle[0]
        elif aux.get("aux_kind") == "projector" and models:
            # Android document providers often return only one file even for an
            # HTML <input multiple>. In that case uploads land in separate bundle
            # directories. Pair mmproj/projector files logically instead of
            # requiring them to be physically beside the GGUF.
            ranked = sorted(((_companion_score(aux, model), model) for model in models), key=lambda pair: pair[0], reverse=True)
            if len(models) == 1:
                target = models[0]
            elif ranked and ranked[0][0] >= 180 and (len(ranked) == 1 or ranked[0][0] > ranked[1][0]):
                target = ranked[0][1]
        if target is not None:
            aux["companion_of"] = str(target.get("token") or "")
            aux["companion_name"] = str(target.get("name") or "")
            aux["auto_attached"] = True

    for model in models:
        companions = [aux for aux in aux_items if aux.get("companion_of") == model.get("token")]
        model["companions"] = [
            {
                "name": str(aux.get("name") or ""),
                "format": str(aux.get("format") or ""),
                "size_human": str(aux.get("size_human") or ""),
                "token": str(aux.get("token") or ""),
                "kind": str(aux.get("aux_kind") or "file"),
                "auto_attached": bool(aux.get("auto_attached")),
            }
            for aux in companions
        ]
        projectors = [aux for aux in companions if aux.get("aux_kind") == "projector"]
        if projectors:
            # Prefer the closest-name candidate, then the largest one. For common
            # model + mmproj pairs there is normally exactly one projector.
            projectors.sort(key=lambda aux: (_companion_score(aux, model), int(aux.get("size") or 0)), reverse=True)
            model["mmproj_token"] = str(projectors[0].get("token") or "")
            model["mmproj_name"] = str(projectors[0].get("name") or "")

    # Older builds allowed selecting mmproj itself as if it were a model. Keep
    # those configs working by transferring the active flag to its paired model.
    selected_aux = next((aux for aux in aux_items if aux.get("active") and aux.get("companion_of")), None)
    if selected_aux is not None:
        target_token = str(selected_aux.get("companion_of") or "")
        selected_aux["active"] = False
        for model in models:
            if model.get("token") == target_token:
                model["active"] = True
                model["legacy_aux_selection_repaired"] = True
                break

    # With exactly one real model, make it immediately usable after import. The
    # UI still persists the choice when settings are saved, but a first chat no
    # longer fails just because only an auxiliary file had been selected before.
    if len(models) == 1 and not any(bool(model.get("active")) for model in models):
        models[0]["active"] = True
        models[0]["auto_selected"] = True

    for item in out:
        item.pop("_path", None)
        item.pop("_mtime", None)
    out.sort(key=lambda x: (0 if x.get("role") == "model" else 1, str(x.get("name") or "").lower()))
    return out


AI_DISCOVERY_PORT = 38091
AI_LAN_DEFAULT_PORT = 38092
_AI_DISCOVERY_THREAD: threading.Thread | None = None
_AI_DISCOVERY_LOCK = threading.Lock()
_AI_DISCOVERY_STOP = threading.Event()
_AI_LAN_HTTPD: NoxisHTTPServer | None = None
_AI_LAN_HTTPD_LOCK = threading.Lock()
_AI_NODE_CACHE_LOCK = threading.RLock()
_AI_NODE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_AI_NODE_CACHE_TTL = 15 * 60.0


def _ai_scan_ports() -> list[int]:
    cfg = load_config().raw or {}
    try:
        preferred = max(1024, min(65535, int(cfg.get("ai_lan_port") or AI_LAN_DEFAULT_PORT)))
    except Exception:
        preferred = AI_LAN_DEFAULT_PORT
    ports: list[int] = []
    for start in (preferred, AI_LAN_DEFAULT_PORT):
        for port in range(start, min(65535, start + 20) + 1):
            if port not in ports:
                ports.append(port)
    return ports


def _parse_ai_target(value: str) -> tuple[str, int | None]:
    raw = str(value or "").strip()
    if not raw:
        return "", None
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        return str(parsed.hostname or ""), int(parsed.port) if parsed.port else None
    if raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        try:
            return host.strip(), int(port_text)
        except Exception:
            return raw, None
    return raw, None


def _ai_discovery_allowed_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(value or "").split("%", 1)[0])
    except Exception:
        return False
    if addr.version != 4:
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    return bool(
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr in ipaddress.ip_network("100.64.0.0/10")
        or addr in ipaddress.ip_network("26.0.0.0/8")
    )


def _normalize_discovered_ai_node(item: dict[str, Any], host: str, *, source: str) -> dict[str, Any] | None:
    if not isinstance(item, dict) or item.get("protocol") != "NOXIS_AI_DISCOVERY_1":
        return None
    node = dict(item)
    advertised_host = str(node.get("host") or "").strip()
    node["advertised_host"] = advertised_host
    node["seen_from"] = str(host)
    node["host"] = str(host)
    node["discovery"] = str(source)
    try:
        node["port"] = int(node.get("port") or 0)
    except Exception:
        return None
    if not node["host"] or not node["port"]:
        return None
    return node


def _udp_discover_ai_nodes(*, hosts: set[str], broadcasts: set[str], timeout: float) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 0))
        sock.settimeout(0.08)
        payload = b"NOXIS_AI_DISCOVER 1"
        destinations = {(str(addr), AI_DISCOVERY_PORT) for addr in broadcasts if addr}
        destinations.update((str(host), AI_DISCOVERY_PORT) for host in hosts if host)
        for dest in destinations:
            try:
                sock.sendto(payload, dest)
            except OSError:
                continue
        deadline = time.monotonic() + max(0.12, min(2.5, float(timeout)))
        while time.monotonic() < deadline:
            try:
                raw, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                item = json.loads(raw.decode("utf-8"))
            except Exception:
                continue
            node = _normalize_discovered_ai_node(item, str(addr[0]), source="udp")
            if node is None:
                continue
            found[f"{node['host']}:{node['port']}:{node.get('name','')}"] = node
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return list(found.values())


def _is_android_runtime() -> bool:
    return bool(
        sys.platform == "android"
        or os.environ.get("ANDROID_ARGUMENT")
        or os.environ.get("NOXIS_ANDROID_SERVICE")
    )


def _http_probe_ai_endpoint(host: str, port: int, timeout: float = 0.10) -> dict[str, Any] | None:
    safe_host = str(host or "").strip()
    if not safe_host:
        return None
    try:
        port_i = int(port)
        with socket.create_connection((safe_host, port_i), timeout=max(0.015, float(timeout))):
            pass
    except (OSError, ValueError):
        return None
    try:
        req = urllib.request.Request(
            f"http://{safe_host}:{port_i}/api/noxis/ai/discovery",
            headers={"Accept": "application/json", "X-Noxis-Discovery": "1"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=max(0.22, float(timeout) * 4.0)) as response:
            raw = json.loads(response.read(128 * 1024).decode("utf-8"))
        item = raw.get("node") if isinstance(raw, dict) and isinstance(raw.get("node"), dict) else raw
        return _normalize_discovered_ai_node(item, safe_host, source="scan") if isinstance(item, dict) else None
    except Exception:
        return None


def _http_probe_ai_host(host: str, ports: list[int], timeout: float = 0.10) -> dict[str, Any] | None:
    for port in ports:
        node = _http_probe_ai_endpoint(host, int(port), timeout=timeout)
        if node is not None:
            return node
    return None


def _scan_ai_hosts(hosts: set[str], *, full_ports: bool = False) -> list[dict[str, Any]]:
    candidates = sorted({str(host).strip() for host in hosts if str(host).strip()})
    if not candidates:
        return []

    # A VPN peer is worth scanning across the full NØXIS port window.  A subnet
    # sweep uses the same window too, but probes host/port pairs in parallel so a
    # /24 does not turn into a long sequential wait on Android.
    ports = _ai_scan_ports()
    if not full_ports:
        preferred = ports[:1]
        default_window = list(range(AI_LAN_DEFAULT_PORT, AI_LAN_DEFAULT_PORT + 21))
        ports = preferred + [port for port in default_window if port not in preferred]

    android = _is_android_runtime()
    connect_timeout = 0.045 if full_ports else (0.032 if android else 0.025)
    max_workers = 48 if android else 96
    jobs = [(host, port) for host in candidates for port in ports]
    found_hosts: set[str] = set()
    out: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(jobs)))) as pool:
        future_map = {
            pool.submit(_http_probe_ai_endpoint, host, port, connect_timeout): host
            for host, port in jobs
        }
        for future in concurrent.futures.as_completed(future_map):
            host = future_map[future]
            if host in found_hosts:
                continue
            try:
                node = future.result()
            except Exception:
                node = None
            if node is not None:
                found_hosts.add(host)
                out.append(node)
    return out


def _cache_ai_nodes(values: list[dict[str, Any]]) -> None:
    now = time.monotonic()
    with _AI_NODE_CACHE_LOCK:
        stale = [key for key, (ts, _node) in _AI_NODE_CACHE.items() if now - ts > _AI_NODE_CACHE_TTL]
        for key in stale:
            _AI_NODE_CACHE.pop(key, None)
        for node in values:
            host = str(node.get("host") or node.get("seen_from") or "")
            try:
                port = int(node.get("port") or 0)
            except Exception:
                port = 0
            if host and port:
                _AI_NODE_CACHE[f"{host}:{port}"] = (now, dict(node))


def _system_load() -> dict[str, Any]:
    cpu = None
    ram = None
    try:
        import psutil  # type: ignore
        cpu = float(psutil.cpu_percent(interval=None))
        ram = float(psutil.virtual_memory().percent)
    except Exception:
        try:
            load1 = float(os.getloadavg()[0])
            cpu = min(100.0, (load1 / max(1, os.cpu_count() or 1)) * 100.0)
        except Exception:
            pass
    return {"cpu": cpu, "ram": ram}


def _active_model_info() -> dict[str, Any]:
    """Compatibility view for AI callers; NØXIS v0.6.7 has no local model registry."""
    cfg = load_config().raw or {}
    return {
        "name": str(cfg.get("ai_endpoint_model") or ""),
        "format": "remote",
        "remote_only": True,
        "endpoint": str(cfg.get("ai_endpoint_url") or ""),
    }


class _AiLanHandler(BaseHTTPRequestHandler):
    server_version = "NOXIS-AI/1.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    @staticmethod
    def _disconnect(exc: BaseException) -> bool:
        return isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)) or (isinstance(exc, OSError) and getattr(exc, "winerror", None) in {10053, 10054})

    def _safe_failure(self, exc: BaseException) -> None:
        if self._disconnect(exc):
            return
        print(f"[NOXIS AI LAN] {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        try:
            self._json(503, {"ok": False, "error": "ИИ-сервер временно недоступен"})
        except Exception:
            pass

    def _json(self, status: int, obj: dict[str, Any]) -> None:
        payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        try:
            self._handle_get()
        except BaseException as exc:
            self._safe_failure(exc)

    def _handle_get(self) -> None:
        request_path = urllib.parse.urlparse(self.path).path
        if request_path == "/api/noxis/ai/discovery":
            if not noxis_ai.server_enabled():
                return self._json(403, {"ok": False, "error": "AI server disabled"})
            remote_ip = str(self.client_address[0] if self.client_address else "")
            if not _ai_discovery_allowed_ip(remote_ip):
                return self._json(403, {"ok": False, "error": "AI discovery denied"})
            return self._json(200, {"ok": True, "node": _ai_node_info()})
        if request_path == "/api/noxis/ai/node":
            if not noxis_ai.server_enabled():
                return self._json(403, {"ok": False, "error": "AI server disabled"})
            return self._json(200, {"ok": True, "node": _public_ai_node(_ai_node_info())})
        return self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except BaseException as exc:
            self._safe_failure(exc)

    def _handle_post(self) -> None:
        request_path = urllib.parse.urlparse(self.path).path
        if request_path not in {"/api/noxis/ai/serve/chat", "/api/noxis/ai/serve/chat/stream"}:
            return self._json(404, {"ok": False, "error": "not found"})
        if not noxis_ai.server_enabled():
            return self._json(403, {"ok": False, "error": "AI server disabled"})
        supplied = str(self.headers.get("X-Noxis-Ai-Key") or "")
        expected = noxis_ai.get_server_access_key()
        if not supplied or not secrets.compare_digest(supplied, expected):
            return self._json(403, {"ok": False, "error": "AI access denied"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        if length <= 0 or length > noxis_ai.remote_request_body_limit():
            return self._json(413, {"ok": False, "error": "invalid AI request size"})
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON object required")
        except Exception as exc:
            return self._json(400, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

        if request_path.endswith("/stream"):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

            events: "queue.Queue[dict[str, Any]]" = queue.Queue()
            finished = threading.Event()

            def worker() -> None:
                try:
                    result = noxis_ai.serve_chat_stream(
                        data,
                        _active_model_info(),
                        _path_from_token,
                        on_delta=lambda delta: events.put({"type": "delta", "delta": delta}),
                    )
                    events.put({"type": "done", "result": result})
                except BaseException as exc:
                    events.put({"type": "error", "error": f"{type(exc).__name__}: {exc}"})
                finally:
                    finished.set()

            threading.Thread(target=worker, name="noxis-ai-lan-generation", daemon=True).start()

            def send_event(obj: dict[str, Any]) -> None:
                raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
                self.wfile.write(raw)
                self.wfile.flush()

            try:
                # Send a first byte immediately, then keep the stream alive while
                # a model is loading. This prevents phones from mistaking model
                # startup for a dead HTTP connection.
                send_event({"type": "ready"})
                while True:
                    try:
                        event = events.get(timeout=6.0)
                    except queue.Empty:
                        if finished.is_set():
                            break
                        send_event({"type": "heartbeat", "ts": int(time.time())})
                        continue
                    send_event(event)
                    if str(event.get("type") or "") in {"done", "error"}:
                        break
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                return
            return

        try:
            result = noxis_ai.serve_chat(data, _active_model_info(), _path_from_token)
            return self._json(200, result)
        except Exception as exc:
            return self._json(503, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def _ensure_ai_lan_http_server() -> int:
    global _AI_LAN_HTTPD
    if not noxis_ai.server_enabled():
        return 0
    with _AI_LAN_HTTPD_LOCK:
        if _AI_LAN_HTTPD is not None:
            return int(_AI_LAN_HTTPD.server_address[1])
        cfg = load_config().raw or {}
        try:
            preferred = max(1024, min(65535, int(cfg.get("ai_lan_port") or AI_LAN_DEFAULT_PORT)))
        except Exception:
            preferred = AI_LAN_DEFAULT_PORT
        httpd = None
        for port in range(preferred, min(65535, preferred + 20) + 1):
            try:
                httpd = NoxisHTTPServer(("0.0.0.0", port), _AiLanHandler)
                break
            except OSError:
                continue
        if httpd is None:
            return 0
        _AI_LAN_HTTPD = httpd
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.4}, name="noxis-ai-lan-http", daemon=True).start()
        return int(httpd.server_address[1])



def _stop_ai_lan_http_server() -> bool:
    global _AI_LAN_HTTPD
    with _AI_LAN_HTTPD_LOCK:
        httpd = _AI_LAN_HTTPD
        _AI_LAN_HTTPD = None
    if httpd is None:
        return False
    try:
        httpd.shutdown()
    except Exception:
        pass
    try:
        httpd.server_close()
    except Exception:
        pass
    return True


def _stop_ai_discovery_responder() -> None:
    _AI_DISCOVERY_STOP.set()


def _android_stop_core_service() -> None:
    if not (sys.platform == "android" or os.environ.get("NOXIS_ANDROID_SERVICE")):
        return
    try:
        from jnius import autoclass  # type: ignore

        service = autoclass("org.kivy.android.PythonService").mService
        if service is not None:
            try:
                service.setTypeStartNotSticky()
            except Exception:
                pass
            service.stopSelf()
    except Exception as exc:
        print(f"[NOXIS] Android service stop warning: {type(exc).__name__}: {exc}", flush=True)


def _schedule_runtime_shutdown(httpd: ThreadingHTTPServer, *, full_app: bool) -> None:
    def worker() -> None:
        time.sleep(0.35)
        try:
            noxis_ai.shutdown_engine()
        except Exception:
            pass
        try:
            state = legacy._STATE
            if state is not None:
                state.stop_all()
        except Exception:
            pass
        _stop_ai_discovery_responder()
        _stop_ai_lan_http_server()
        try:
            setattr(httpd, "_noxis_intentional_shutdown", True)
            httpd.shutdown()
        except Exception:
            pass
        is_android = sys.platform == "android" or bool(os.environ.get("NOXIS_ANDROID_SERVICE"))
        _android_stop_core_service()
        if full_app and is_android:
            # The activity process exits through the noxis://exit URL handled by
            # NoxisActivity. The service process is allowed to return normally
            # after stopSelf() so Android does not revive the sticky service.
            return
        if full_app:
            # On desktop the HTTP server normally lives beside a blocking GUI
            # event loop (pywebview). Shutting the HTTP listener alone would
            # leave that GUI process alive, so an explicit full-app shutdown
            # terminates the host process after the response had time to flush.
            time.sleep(0.15)
            os._exit(0)

    threading.Thread(target=worker, name="noxis-runtime-shutdown", daemon=True).start()

def _ai_node_info() -> dict[str, Any]:
    cfg = load_config().raw or {}
    model = _active_model_info()
    try:
        max_clients = max(1, min(64, int(cfg.get("ai_max_clients") or 1)))
    except Exception:
        max_clients = 1
    clients = noxis_ai.active_client_count()
    load = _system_load()
    ips = _guess_lan_ips()
    return {
        "protocol": "NOXIS_AI_DISCOVERY_1",
        "enabled": bool(cfg.get("ai_server_enabled")),
        "name": str(cfg.get("ai_server_name") or socket.gethostname() or "NØXIS AI"),
        "host": ips[0] if ips else "127.0.0.1",
        "port": (_ensure_ai_lan_http_server() or (int(getattr(legacy._require_state(), "port", 8090) or 8090) if legacy._STATE is not None else 8090)),
        "lan_ready": bool(_ensure_ai_lan_http_server()) if bool(cfg.get("ai_server_enabled")) else False,
        "model": str(model.get("name") or "Модель не выбрана"),
        "model_format": str(model.get("format") or ""),
        "context": max(128, int(cfg.get("ai_context_size") or 4096)),
        "clients": clients,
        "max_clients": max_clients,
        "access_key": noxis_ai.get_server_access_key() if bool(cfg.get("ai_server_enabled")) else "",
        "busy": clients >= max_clients or bool(cfg.get("ai_server_busy")),
        "cpu": load.get("cpu"),
        "ram": load.get("ram"),
        "device": socket.gethostname(),
        "ts": int(time.time()),
    }


def _ensure_ai_discovery_responder() -> None:
    global _AI_DISCOVERY_THREAD
    with _AI_DISCOVERY_LOCK:
        if _AI_DISCOVERY_THREAD is not None and _AI_DISCOVERY_THREAD.is_alive():
            return

        _AI_DISCOVERY_STOP.clear()

        def _loop() -> None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.bind(("", AI_DISCOVERY_PORT))
                sock.settimeout(0.8)
                while not _AI_DISCOVERY_STOP.is_set():
                    try:
                        payload, addr = sock.recvfrom(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not payload.startswith(b"NOXIS_AI_DISCOVER"):
                        continue
                    info = _ai_node_info()
                    if not info.get("enabled"):
                        continue
                    try:
                        sock.sendto(json.dumps(info, ensure_ascii=False).encode("utf-8"), addr)
                    except OSError:
                        pass
            finally:
                try:
                    sock.close()
                except Exception:
                    pass

        _AI_DISCOVERY_THREAD = threading.Thread(target=_loop, name="noxis-ai-discovery", daemon=True)
        _AI_DISCOVERY_THREAD.start()


def _discover_ai_nodes(timeout: float = 0.65, target: str = "") -> list[dict[str, Any]]:
    _ensure_ai_discovery_responder()
    found: dict[str, dict[str, Any]] = {}
    own = _ai_node_info()
    if own.get("enabled"):
        own["local"] = True
        found[f"local:{own.get('host')}:{own.get('port')}"] = own

    interfaces = _network_ipv4_interfaces()
    broadcasts: set[str] = {"255.255.255.255"}
    for item in interfaces:
        broadcast = str(item.get("broadcast") or "").strip()
        if broadcast and broadcast not in {"0.0.0.0", "255.255.255.255"}:
            broadcasts.add(broadcast)

    priority_hosts = _tailscale_peer_ips() | _neighbor_ipv4s()
    manual_host, manual_port = _parse_ai_target(target)
    if manual_host:
        priority_hosts.add(manual_host)

    first = _udp_discover_ai_nodes(hosts=priority_hosts, broadcasts=broadcasts, timeout=max(0.20, float(timeout) * 0.65))
    for node in first:
        found[f"{node.get('host')}:{node.get('port')}:{node.get('name')}"] = node

    # VPNs such as Tailscale may not forward broadcast packets. Probe known VPN
    # peers and OS neighbor entries directly across the NØXIS AI port window.
    scan_priority = set(priority_hosts)
    if manual_host and manual_port:
        manual_node = _http_probe_ai_host(manual_host, [manual_port], timeout=0.14)
        if manual_node is not None:
            found[f"{manual_node.get('host')}:{manual_node.get('port')}:{manual_node.get('name')}"] = manual_node
            scan_priority.discard(manual_host)
    for node in _scan_ai_hosts(scan_priority, full_ports=True):
        found[f"{node.get('host')}:{node.get('port')}:{node.get('name')}"] = node

    # Last bounded fallback for normal LAN/Radmin-style virtual LANs: inspect a
    # /24 around each suitable interface, never an entire /8 or CGNAT range.
    if len(found) <= (1 if own.get("enabled") else 0):
        subnet_hosts = _subnet_scan_hosts(limit=420) - set(_guess_lan_ips())
        for node in _scan_ai_hosts(subnet_hosts, full_ports=False):
            found[f"{node.get('host')}:{node.get('port')}:{node.get('name')}"] = node

    values = sorted(found.values(), key=lambda x: (not bool(x.get("local")), bool(x.get("busy")), str(x.get("name") or "").lower()))
    _cache_ai_nodes(values)
    return values


def _find_ai_node(target: str) -> dict[str, Any] | None:
    wanted = str(target or "").strip()
    if not wanted:
        return None
    own = _ai_node_info()
    own_key = f"{own.get('host')}:{own.get('port')}"
    if wanted in {"local", own_key, f"127.0.0.1:{own.get('port')}", f"localhost:{own.get('port')}"}:
        own["local"] = True
        return own
    with _AI_NODE_CACHE_LOCK:
        cached = _AI_NODE_CACHE.get(wanted)
        if cached and time.monotonic() - cached[0] <= _AI_NODE_CACHE_TTL:
            return dict(cached[1])
    host, explicit_port = _parse_ai_target(wanted)
    if host:
        ports = [explicit_port] if explicit_port else _ai_scan_ports()
        direct = _http_probe_ai_host(host, [int(p) for p in ports if p], timeout=0.14)
        if direct is not None:
            _cache_ai_nodes([direct])
            return direct
    for node in _discover_ai_nodes(0.85, target=wanted):
        key = f"{node.get('host')}:{node.get('port')}"
        seen_key = f"{node.get('seen_from')}:{node.get('port')}"
        if wanted in {key, seen_key}:
            return node
    return None


def _public_ai_node(node: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in node.items() if k != "access_key"}


def _parse_text(text: str) -> dict[str, Any]:
    raw = str(text or "")
    urls = sorted(set(re.findall(r"https?://[^\s<>\]\[\"']+", raw, flags=re.I)))
    emails = sorted(set(re.findall(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", raw, flags=re.I)))
    ipv4 = sorted(set(re.findall(r"(?<!\d)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?!\d)", raw)))
    telegram = sorted(set(re.findall(r"(?:https?://)?t\.me/[A-Za-z0-9_+\-/]+|(?<!\w)@[A-Za-z0-9_]{4,}", raw, flags=re.I)))
    domains = sorted(set(re.findall(r"\b(?:[A-Z0-9-]+\.)+[A-Z]{2,}\b", raw, flags=re.I)))
    return {"ok": True, "counts": {"urls": len(urls), "emails": len(emails), "ipv4": len(ipv4), "telegram": len(telegram), "domains": len(domains)}, "groups": [
        {"id": "urls", "title": "URL", "items": urls}, {"id": "emails", "title": "E-mail", "items": emails},
        {"id": "ipv4", "title": "IPv4", "items": ipv4}, {"id": "telegram", "title": "Telegram", "items": telegram},
        {"id": "domains", "title": "Domains", "items": domains},
    ]}


def _quote_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def _sqlite_meta(path: Path) -> list[dict[str, Any]]:
    with sqlite3.connect(str(path), timeout=5) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
        out = []
        for row in rows:
            name = str(row["name"])
            cols = [dict(x) for x in con.execute(f"PRAGMA table_info({_quote_ident(name)})").fetchall()]
            out.append({"name": name, "type": row["type"], "columns": cols, "editable": row["type"] == "table"})
        return out


def _sqlite_summary(path: Path) -> dict[str, Any]:
    st = path.stat()
    with sqlite3.connect(str(path), timeout=5) as con:
        tables = int(con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0])
        views = int(con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='view'").fetchone()[0])
        page_count = int(con.execute("PRAGMA page_count").fetchone()[0])
        page_size = int(con.execute("PRAGMA page_size").fetchone()[0])
        user_version = int(con.execute("PRAGMA user_version").fetchone()[0])
        journal_mode = str(con.execute("PRAGMA journal_mode").fetchone()[0])
    return {
        "size": int(st.st_size),
        "size_human": legacy._human_size(st.st_size),
        "tables": tables,
        "views": views,
        "page_count": page_count,
        "page_size": page_size,
        "user_version": user_version,
        "journal_mode": journal_mode,
        "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
    }


def _sqlite_rows(path: Path, table: str, limit: int, offset: int = 0) -> dict[str, Any]:
    with sqlite3.connect(str(path), timeout=5) as con:
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT type FROM sqlite_master WHERE name=? AND type IN ('table','view')", (table,)).fetchone()
        if not row:
            raise ValueError("table not found")
        cols = [dict(x) for x in con.execute(f"PRAGMA table_info({_quote_ident(table)})").fetchall()]
        names = [str(x["name"]) for x in cols]
        pk = [str(x["name"]) for x in cols if int(x["pk"] or 0) > 0]
        try:
            rows = con.execute(f"SELECT rowid AS __noxis_rowid__, * FROM {_quote_ident(table)} LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            has_rowid = True
        except sqlite3.DatabaseError:
            rows = con.execute(f"SELECT * FROM {_quote_ident(table)} LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            has_rowid = False
        total = int(con.execute(f"SELECT COUNT(*) FROM {_quote_ident(table)}").fetchone()[0])
    return {"columns": cols, "column_names": names, "pk_columns": pk, "has_rowid": has_rowid, "total": total, "rows": [dict(r) for r in rows]}


def _sqlite_update(path: Path, table: str, rowid: Any, pk: dict[str, Any], changes: dict[str, Any]) -> None:
    with sqlite3.connect(str(path), timeout=15) as con:
        con.row_factory = sqlite3.Row
        typ = con.execute("SELECT type FROM sqlite_master WHERE name=?", (table,)).fetchone()
        if not typ or typ[0] != "table":
            raise ValueError("table is not editable")
        cols = {str(x["name"]): dict(x) for x in con.execute(f"PRAGMA table_info({_quote_ident(table)})").fetchall()}
        safe_changes = {str(k): v for k, v in changes.items() if str(k) in cols}
        if not safe_changes:
            raise ValueError("nothing to update")
        set_sql = ", ".join(f"{_quote_ident(k)}=?" for k in safe_changes)
        vals = list(safe_changes.values())
        if rowid is not None and str(rowid) != "":
            where_sql, where_vals = "rowid=?", [rowid]
        else:
            safe_pk = {str(k): v for k, v in pk.items() if str(k) in cols}
            if not safe_pk:
                raise ValueError("row has no editable identity")
            where_sql = " AND ".join(f"{_quote_ident(k)}=?" for k in safe_pk)
            where_vals = list(safe_pk.values())
        con.execute(f"UPDATE {_quote_ident(table)} SET {set_sql} WHERE {where_sql}", vals + where_vals)
        con.commit()


def _internal_databases() -> list[dict[str, Any]]:
    paths = get_paths()
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    preferred = [("Основная база NØXIS", paths.db_path)]
    for title, p in preferred:
        if p.exists() and p.is_file():
            rp = str(p.resolve())
            seen.add(rp)
            out.append({"title": title, "name": p.name, "token": _path_token(p), "size_human": legacy._human_size(p.stat().st_size)})
    for p in paths.data_root.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
            continue
        rp = str(p.resolve())
        if rp in seen:
            continue
        seen.add(rp)
        try:
            rel = str(p.relative_to(paths.data_root))
            out.append({"title": rel, "name": p.name, "token": _path_token(p), "size_human": legacy._human_size(p.stat().st_size)})
        except Exception:
            continue
    return out


_AVATAR_CACHE_LOCK = threading.Lock()
_AVATAR_PREFETCH_LOCK = threading.Lock()
_AVATAR_PREFETCHING: set[str] = set()


def _avatar_root() -> Path:
    root = get_paths().data_root / "cache" / "avatars"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _avatar_key(session_name: str, target: str) -> str:
    raw = f"{session_name}\0{target}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()


def _avatar_paths(session_name: str, target: str) -> tuple[Path, Path]:
    key = _avatar_key(session_name, target)
    root = _avatar_root()
    return root / f"{key}.jpg", root / f"{key}.none"


def _avatar_placeholder(title: str = "", kind: str = "") -> bytes:
    title = re.sub(r"[^0-9A-Za-zА-Яа-яЁё ]+", " ", str(title or "")).strip()
    initials = "".join(x[0] for x in title.split()[:2] if x)[:2].upper() or ("C" if kind == "channel" else "G" if kind == "group" else "U")
    safe = initials.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="96" height="96" viewBox="0 0 96 96">'
        '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#39256f"/><stop offset="1" stop-color="#142b52"/></linearGradient></defs>'
        '<rect width="96" height="96" rx="24" fill="#0b0b16"/><rect x="2" y="2" width="92" height="92" rx="22" fill="url(#g)" opacity=".76"/>'
        '<circle cx="48" cy="48" r="35" fill="none" stroke="#9a68ff" stroke-opacity=".28"/>'
        f'<text x="48" y="57" text-anchor="middle" font-family="sans-serif" font-size="28" font-weight="700" fill="#f3f4ff">{safe}</text></svg>'
    )
    return svg.encode("utf-8")


async def _cache_avatars_async(session_name: str, targets: list[dict[str, Any]]) -> None:
    client = await legacy._telegram_client(session_name)
    try:
        for item in targets[:1000]:
            target = str(item.get("ref") or item.get("target") or "").strip()
            if not target:
                continue
            dst, none = _avatar_paths(session_name, target)
            fresh_after = time.time() - 7 * 24 * 60 * 60
            if dst.exists():
                try:
                    if dst.stat().st_mtime >= fresh_after:
                        continue
                    dst.unlink(missing_ok=True)
                except Exception:
                    pass
            if none.exists():
                try:
                    if none.stat().st_mtime >= fresh_after:
                        continue
                    none.unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                from tgexport_core.entity_resolver import resolve_entity
                username = str(item.get("username") or "").strip().lstrip("@")
                kind = str(item.get("kind") or "").strip().lower()
                entity = await resolve_entity(
                    client,
                    legacy._entity_ref(target),
                    kind=kind,
                    username=username,
                )
                if not getattr(entity, "photo", None):
                    none.touch(exist_ok=True)
                    continue
                tmp = dst.with_suffix(".tmp.jpg")
                with contextlib_suppress():
                    tmp.unlink()
                saved = await client.download_profile_photo(entity, file=str(tmp))
                saved_path = Path(saved).resolve() if saved else tmp
                if saved_path.exists() and saved_path.is_file():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if saved_path != dst:
                        saved_path.replace(dst)
                else:
                    none.touch(exist_ok=True)
            except Exception:
                continue
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass


def _start_avatar_prefetch(session_name: str, targets: list[dict[str, Any]]) -> bool:
    session_name = str(session_name or "").strip()
    if not session_name:
        return False
    with _AVATAR_PREFETCH_LOCK:
        if session_name in _AVATAR_PREFETCHING:
            return False
        _AVATAR_PREFETCHING.add(session_name)

    def worker() -> None:
        try:
            with _AVATAR_CACHE_LOCK:
                legacy._run_async(_cache_avatars_async(session_name, targets))
        finally:
            with _AVATAR_PREFETCH_LOCK:
                _AVATAR_PREFETCHING.discard(session_name)

    threading.Thread(target=worker, daemon=True, name=f"noxis-avatar-cache-{_safe_filename(session_name)}").start()
    return True


async def _send_messenger_files_async(session_name: str, target: str, text: str, encrypt_msg: bool, attachments: list[dict[str, Any]]) -> dict[str, Any]:
    if encrypt_msg and any(item.get("voice") for item in attachments):
        raise ValueError('Для обычного голосового Telegram отключите «Шифр». Зашифрованная запись передаётся файлом-контейнером.')
    client = await legacy._telegram_client(session_name)
    temp_paths: list[Path] = []
    try:
        from tgexport_core.entity_resolver import resolve_entity
        entity = await resolve_entity(client, legacy._entity_ref(target), log=lambda m: legacy._require_state().repo.service_log("telegram_resolve", m))
        cfg = load_config()
        key = _require_zt_key() if encrypt_msg else ""
        payload = str(text or "")
        if encrypt_msg and payload:
            from ztmsg import encrypt_ztmsg
            payload = encrypt_ztmsg(payload, key)
        sent: list[int] = []
        if payload:
            msg = await client.send_message(entity, payload)
            sent.append(int(getattr(msg, "id", 0) or 0))
        for item in attachments[:20]:
            token = str(item.get("token") or "")
            if not token:
                continue
            source = _path_from_token(token)
            send_path = source
            voice_note = bool(item.get("voice")) and not encrypt_msg
            attributes = []
            if voice_note:
                import asyncio
                from noxis_voice import prepare_voice
                from telethon.tl.types import DocumentAttributeAudio
                voice_path = get_paths().data_root / "runtime" / "voice" / (secrets.token_hex(16) + ".ogg")
                send_path, duration, waveform = await asyncio.to_thread(prepare_voice, source, voice_path)
                temp_paths.append(send_path)
                attributes = [DocumentAttributeAudio(duration=duration, voice=True, waveform=waveform)]
            if encrypt_msg:
                from crypto4_core import encrypt_path_to_container
                enc_root = get_paths().data_root / "runtime" / "messenger_encrypted"
                enc_root.mkdir(parents=True, exist_ok=True)
                result = encrypt_path_to_container(
                    str(source), str(enc_root), key,
                    workers=max(1, min(4, os.cpu_count() or 1)),
                    compression_mode=str(cfg.zerotrace_compression_mode),
                    compression_level=int(cfg.zerotrace_compression_level),
                )
                if not getattr(result, "ok", False):
                    raise RuntimeError(getattr(result, "error", "Не удалось зашифровать вложение"))
                send_path = Path(str(getattr(result, "output_path", "")))
                if not send_path.exists():
                    raise RuntimeError("Зашифрованное вложение не создано")
                temp_paths.append(send_path)
            msg = await client.send_file(
                entity,
                str(send_path),
                voice_note=voice_note,
                attributes=attributes or None,
                mime_type="audio/ogg" if voice_note else None,
                force_document=bool(encrypt_msg),
            )
            if isinstance(msg, list):
                sent.extend(int(getattr(x, "id", 0) or 0) for x in msg)
            else:
                sent.append(int(getattr(msg, "id", 0) or 0))
        if not sent:
            raise ValueError("Введите сообщение или добавьте файл")
        return {"ok": True, "ids": [x for x in sent if x], "encrypted": bool(encrypt_msg), "files": len(attachments)}
    finally:
        try:
            await client.disconnect()
        finally:
            for path in temp_paths:
                with contextlib_suppress():
                    path.unlink()


def _send_file_stream(handler: DashboardHandler, path: Path, content_type: str, disposition: str) -> None:
    # Browsers/WebViews routinely cancel media/file requests when a preview is closed,
    # a Range request is superseded, or navigation changes. Treat that as a normal
    # client disconnect instead of bubbling it into DashboardHandler.do_GET(), which
    # would otherwise try to write a JSON error into an already closed socket.
    path = Path(path)
    size = path.stat().st_size
    start, end = 0, max(0, size - 1)
    status = 200
    raw_range = str(handler.headers.get("Range") or "").strip()
    if raw_range.startswith("bytes=") and size > 0:
        spec = raw_range[6:].split(",", 1)[0].strip()
        if "-" in spec:
            a, b = spec.split("-", 1)
            try:
                if a:
                    start = max(0, min(size - 1, int(a)))
                    end = max(start, min(size - 1, int(b) if b else size - 1))
                elif b:
                    length = max(1, int(b))
                    start = max(0, size - length)
                    end = size - 1
                status = 206
            except Exception:
                start, end, status = 0, size - 1, 200
    length = max(0, end - start + 1)
    try:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type or "application/octet-stream")
        handler.send_header("Content-Length", str(length))
        handler.send_header("Accept-Ranges", "bytes")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Content-Disposition", disposition)
        if status == 206:
            handler.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        handler.end_headers()
        with path.open("rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                handler.wfile.write(chunk)
                remaining -= len(chunk)
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        return
    except OSError as exc:
        # WinError 10053/10054 are normal browser-side abort/reset events.
        if getattr(exc, "winerror", None) in {10053, 10054}:
            return
        raise


def _auth_html(mode: str, message: str = "", return_to: str = "/") -> bytes:
    template = (FRONTEND_ROOT / "auth.html").read_text(encoding="utf-8")
    title = "Вход в NØXIS"
    subtitle = "Введите локальный PIN или пароль."
    bio_enabled, _bio_hash = _biometric_config()
    bio = '<input type="hidden" id="noxisBiometricAvailable" value="1"><button id="noxisBiometricUnlock" class="btn biometric-auth" type="button" hidden>◉ Войти по биометрии</button>' if bio_enabled else ''
    fields = f'<input type="hidden" name="csrf" value="{html.escape(_WEB_CSRF_TOKEN, quote=True)}"><input class="auth-input" name="pin" type="password" minlength="4" autofocus placeholder="Пароль / PIN">{bio}'
    from noxis_quick import return_url
    fields += f'<input type="hidden" name="return_to" value="{html.escape(return_url(return_to), quote=True)}">'
    rendered = template.replace("{{TITLE}}", title).replace("{{SUBTITLE}}", subtitle).replace("{{ACTION}}", "/login").replace("{{FIELDS}}", fields).replace("{{MESSAGE}}", message)
    return rendered.encode("utf-8")


def _setup_html(message: str = "", *, reinitialize: bool = False, return_to: str = "/") -> bytes:
    template = (FRONTEND_ROOT / "setup.html").read_text(encoding="utf-8")
    safe_message = html.escape(str(message or ""))
    raw = load_config().raw or {} if reinitialize else {}
    initial = {
        "reinitialize": bool(reinitialize),
        "api_id": int(raw.get("api_id") or 0),
        "has_api_hash": bool(str(raw.get("api_hash") or "").strip()),
        "bridge_bot": str(raw.get("noxis_bridge_bot_username") or raw.get("noxis_messenger_bot_username") or ""),
        "storage_root": str(raw.get("storage_root") or ""),
        "traffic_profile": str(raw.get("traffic_profile") or "balanced"),
        "concurrency": int(raw.get("concurrency") or 5),
        "crypto_workers": int(raw.get("crypto_workers") or max(1, (os.cpu_count() or 2) - 1)),
        "quick_background": __import__("noxis_quick").enabled(raw),
        "android_background_prompt": bool(raw.get("noxis_android_background_prompt")),

        "has_key": bool(str(raw.get("encryption_key") or "").strip()),
        "biometric_enabled": bool(raw.get("noxis_biometric_enabled")),
    }
    payload = html.escape(json.dumps(initial, ensure_ascii=False), quote=True)
    from noxis_quick import return_url
    template=template.replace('</form>',f'<input type="hidden" name="return_to" value="{html.escape(return_url(return_to),quote=True)}"></form>',1)
    return (template
        .replace("{{MESSAGE}}", safe_message)
        .replace("{{REINITIALIZE}}", "1" if reinitialize else "0")
        .replace("{{SETUP_INITIAL}}", payload)
        .replace("{{CSRF}}", html.escape(_WEB_CSRF_TOKEN, quote=True))
    ).encode("utf-8")


def _form_csrf_valid(data: dict[str, Any]) -> bool:
    supplied = str((data or {}).get("csrf") or "")
    return bool(supplied) and secrets.compare_digest(supplied, _WEB_CSRF_TOKEN)


class NoxisHandler(DashboardHandler):
    server_version = "NOXIS/0.11.5"
    protocol_version = "HTTP/1.1"

    @staticmethod
    def _local_hostname(value: str) -> bool:
        raw = str(value or "").strip()
        if not raw:
            return False
        try:
            host = urllib.parse.urlsplit("//" + raw).hostname or ""
        except Exception:
            host = raw.split(":", 1)[0]
        return host.lower().rstrip(".") in {"localhost", "127.0.0.1", "::1"}

    @staticmethod
    def _request_source_is_local(value: str) -> bool:
        raw = str(value or "").strip()
        if not raw:
            return True
        # Android WebView/p4a can use an opaque bootstrap origin before the
        # localhost document is fully committed.  The request still has to pass
        # the loopback socket + localhost Host gate below, and mutating API calls
        # additionally require the per-run CSRF token, so an opaque ``null``
        # origin is safe to tolerate here.
        if raw.lower() == "null":
            return True
        try:
            parsed = urllib.parse.urlsplit(raw)
        except Exception:
            return False
        scheme = str(parsed.scheme or "").lower()
        if scheme in {"http", "https"}:
            return NoxisHandler._local_hostname(parsed.netloc)
        # file:/content:/about: may be emitted by the p4a bootstrap itself.
        # Unknown non-network schemes cannot target another network host and are
        # still constrained by the accepted loopback socket and localhost Host.
        return scheme in {"file", "content", "about", "android-app"}

    def _webview_request_gate(self) -> tuple[bool, str]:
        # Security boundary for the privileged local UI:
        #   1) the accepted TCP peer must be loopback,
        #   2) Host must resolve to an explicit loopback name/address,
        #   3) explicit network Origin/Referer values must also be local.
        # Sec-Fetch-Site is intentionally advisory only. Android WebView/p4a can
        # report same-site/cross-site while transitioning between its bootstrap
        # page and 127.0.0.1/localhost, which previously rejected legitimate UI
        # requests. Unsafe /api/ methods remain protected by the runtime CSRF
        # token in ``_csrf_allowed``.
        try:
            client_ip = ipaddress.ip_address(str(self.client_address[0]))
            if getattr(client_ip, "ipv4_mapped", None) is not None:
                client_ip = client_ip.ipv4_mapped
            if not client_ip.is_loopback:
                return False, "non-loopback peer"
        except Exception:
            return False, "invalid peer"
        if not self._local_hostname(self.headers.get("Host", "")):
            return False, "non-local Host"
        origin = str(self.headers.get("Origin") or "").strip()
        if origin and not self._request_source_is_local(origin):
            return False, "non-local Origin"
        referer = str(self.headers.get("Referer") or "").strip()
        if referer and not self._request_source_is_local(referer):
            return False, "non-local Referer"
        return True, "ok"

    def _webview_request_allowed(self) -> bool:
        return self._webview_request_gate()[0]

    def _reject_webview_request(self) -> None:
        allowed, reason = self._webview_request_gate()
        if allowed:
            return
        try:
            legacy._require_state().repo.service_log(
                "webgui_security",
                f"Local UI request denied: {reason}; path={urllib.parse.urlparse(self.path).path}; "
                f"host={self.headers.get('Host', '')!r}; origin={self.headers.get('Origin', '')!r}; "
                f"referer={self.headers.get('Referer', '')!r}; fetch_site={self.headers.get('Sec-Fetch-Site', '')!r}",
                level="warning",
            )
        except Exception:
            pass
        self._security_reject("local WebView request denied")

    def _csrf_allowed(self) -> bool:
        supplied = str(self.headers.get("X-Noxis-CSRF") or "")
        return bool(supplied) and secrets.compare_digest(supplied, _WEB_CSRF_TOKEN)

    def _security_reject(self, error: str, status: int = 403) -> None:
        # The rejected POST body has not been consumed. Close this connection
        # so it cannot be parsed as the next HTTP request on a keep-alive socket.
        self.close_connection = True
        legacy._send_json(self, {"ok": False, "error": error}, status, headers={"Connection": "close"})

    def end_headers(self) -> None:
        # Browser hardening for the local WebView/Chromium shell.  Inline event
        # handlers are still used by the current UI, hence unsafe-inline remains
        # temporarily limited to script/style while all external origins are
        # denied.
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), payment=(), usb=(), microphone=(self)")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://i.ytimg.com https://i9.ytimg.com; media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        super().end_headers()

    def do_GET(self) -> None:
        if not self._webview_request_allowed():
            return self._reject_webview_request()
        return super().do_GET()

    def do_POST(self) -> None:
        if not self._webview_request_allowed():
            return self._reject_webview_request()
        path = urllib.parse.urlparse(self.path).path
        native_biometric = path.startswith("/api/noxis/biometric/native/")
        if path.startswith("/api/") and not native_biometric and not self._csrf_allowed():
            return self._security_reject("invalid local API CSRF token")
        return super().do_POST()

    def _safe_error_json(self, exc: BaseException) -> None:
        if self._is_client_disconnect(exc):
            return
        try:
            request_path = urllib.parse.urlparse(self.path).path
        except Exception:
            request_path = "?"
        try:
            legacy._require_state().repo.service_log(
                "webgui_error",
                f"HTTP handler error path={request_path} {type(exc).__name__}: {exc}",
                level="error",
            )
        except Exception:
            pass
        try:
            from noxis_runtime_diagnostics import log_exception
            log_exception(f"HTTP {request_path}", exc)
        except Exception:
            pass
        from tgexport_core.network_resilience import telegram_error_message
        friendly = telegram_error_message(exc)
        if friendly:
            return legacy._send_json(self, {"ok": False, "error": friendly, "code": type(exc).__name__}, 503)
        return super()._safe_error_json(exc)

    def _stream_live_events(self, initial_after: int = 0) -> None:
        """Stream the unified event bus to browser/WebView clients.

        This method must live on NoxisHandler. A previous refactor accidentally
        placed it on the LAN AI handler, so /api/noxis/live raised AttributeError
        and WebView2 retried the failing EventSource continuously.
        """
        from tgexport_core.telegram_live import HUB

        try:
            header_after = int(self.headers.get("Last-Event-ID") or 0)
        except Exception:
            header_after = 0
        after = max(0, int(initial_after or 0), header_after)
        if after <= 0:
            after = HUB.current_seq()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True
        deadline = time.monotonic() + 75.0
        try:
            while time.monotonic() < deadline:
                events = HUB.wait(after, timeout=6.0)
                if not events:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                for event in events:
                    seq = int(event.get("seq") or after)
                    raw = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self.wfile.write(f"id: {seq}\n".encode("ascii"))
                    self.wfile.write(b"data: " + raw + b"\n\n")
                    self.wfile.flush()
                    after = max(after, seq)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        except OSError as exc:
            if getattr(exc, "winerror", None) in {10053, 10054}:
                return
            raise

    def _stream_diagnostic_payload(self, size_mb: int = 250) -> None:
        """Stream deterministic zero bytes for localhost browser/backend throughput tests.

        No temporary 250 MiB file is created; the response is generated in
        bounded chunks and is never cached.
        """
        size_mb = max(1, min(250, int(size_mb or 250)))
        total = size_mb * 1024 * 1024
        chunk = b"\0" * (1024 * 1024)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(total))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Content-Disposition", f'attachment; filename="noxis-loopback-{size_mb}MiB.bin"')
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        remaining = total
        try:
            while remaining > 0:
                block = chunk if remaining >= len(chunk) else chunk[:remaining]
                self.wfile.write(block)
                remaining -= len(block)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        except OSError as exc:
            if getattr(exc, "winerror", None) in {10053, 10054}:
                return
            raise

    def _live_poll(self, initial_after: int = 0) -> dict[str, Any]:
        """Non-streaming fallback for WebView runtimes with broken SSE support."""
        from tgexport_core.telegram_live import HUB
        after = max(0, int(initial_after or 0))
        if after <= 0:
            return {"ok": True, "events": [], "seq": HUB.current_seq()}
        events = HUB.wait(after, timeout=0.12)
        seq = after
        if events:
            seq = max(seq, max(int(x.get("seq") or 0) for x in events))
        else:
            seq = max(seq, HUB.current_seq())
        return {"ok": True, "events": events, "seq": seq}

    def _serve_frontend(self, rel: str) -> None:
        rel = rel.lstrip("/") or "index.html"
        if rel == "quick.html" and ("Android" in self.headers.get("User-Agent", "") or os.environ.get("ANDROID_ARGUMENT") or os.environ.get("ANDROID_PRIVATE")):
            rel = "quick_mobile.html"
        path = (FRONTEND_ROOT / rel).resolve()
        root = FRONTEND_ROOT.resolve()
        if path != root and root not in path.parents:
            return legacy._send_json(self, {"ok": False, "error": "bad asset path"}, 400)
        if not path.exists() or not path.is_file():
            return legacy._send_json(self, {"ok": False, "error": "asset not found"}, 404)
        mime, _ = mimetypes.guess_type(str(path))
        body = path.read_bytes()
        if rel in {"quick.html", "quick_mobile.html"}:
            from noxis_version import BUILD_ID
            body=body.replace(b"{{VERSION}}",html.escape(NOXIS_VERSION,quote=True).encode()).replace(b"{{BUILD}}",html.escape(BUILD_ID,quote=True).encode())
            body = body.replace(b"{{CSRF}}", html.escape(_WEB_CSRF_TOKEN, quote=True).encode("ascii"))
        if rel == "index.html":
            # The update is delivered as an overlay patch, so do not require the
            # Base index.html stays authoritative; inject Messenger/Updater page assets.
            # into the existing NØXIS shell at serve time.
            text = body.decode("utf-8", errors="replace")
            css_tag = '<link rel="stylesheet" href="/noxis-static/noxis_bridge.css?v=070-ui2">'
            js_tag = '<script src="/noxis-static/noxis_bridge.js?v=070-ui2"></script>'
            csrf_tag = f'<meta name="noxis-csrf" content="{html.escape(_WEB_CSRF_TOKEN, quote=True)}">'
            if 'name="noxis-csrf"' not in text:
                text = text.replace("</head>", csrf_tag + "\n</head>") if "</head>" in text else csrf_tag + text
            if "noxis_bridge.css" not in text:
                text = text.replace("</head>", css_tag + "\n</head>") if "</head>" in text else css_tag + text
            if "noxis_bridge.js" not in text:
                text = text.replace("</body>", js_tag + "\n</body>") if "</body>" in text else text + js_tag
            body = text.encode("utf-8")
        return legacy._send(
            self, 200, body, mime or "application/octet-stream",
            {"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
        )

    def _stream_ai_job(self, job_id: str) -> None:
        """Stream AI job snapshots over one SSE connection.

        fixed16 replaces the old ~5.5 requests/second polling loop with a
        single localhost connection.  This matters on Android where model
        loading can briefly saturate CPU/RAM and a burst of short-lived WebView
        connections can overflow the small default TCP accept queue.
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True

        last_marker: tuple[Any, ...] | None = None
        last_heartbeat = 0.0
        deadline = time.monotonic() + 90.0

        def emit(payload: dict[str, Any]) -> None:
            raw = ("data: " + json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8")
            self.wfile.write(raw)
            self.wfile.flush()

        try:
            while True:
                snapshot = noxis_ai.get_chat_job(job_id)
                job = snapshot.get("job") if isinstance(snapshot, dict) else None
                now = time.monotonic()
                if not isinstance(job, dict):
                    emit(snapshot if isinstance(snapshot, dict) else {"ok": True, "missing": True, "job": None})
                    return

                marker = (
                    str(job.get("status") or ""),
                    float(job.get("updated_at") or 0.0),
                    int(job.get("chars") or 0),
                    str(job.get("error") or ""),
                )
                if marker != last_marker:
                    emit(snapshot)
                    last_marker = marker
                    last_heartbeat = now
                elif now - last_heartbeat >= 8.0:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_heartbeat = now

                if str(job.get("status") or "") in {"done", "error", "cancelled"}:
                    return
                if now >= deadline:
                    # EventSource will reconnect. Closing periodically also
                    # prevents a stale WebView from holding this handler forever.
                    return
                time.sleep(0.25)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        except OSError:
            return

    def _handle_get(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/noxis-static/"):
            return self._serve_frontend(path[len("/noxis-static/"):])
        if path == "/noxis-icon.png":
            return self._serve_frontend("assets/noxis_icon.png")
        if path == "/quick":
            from noxis_quick import return_url
            target=return_url(self.path)
            if legacy._setup_required():
                return legacy._send(self, 200, _setup_html(return_to=target), "text/html; charset=utf-8")
            if not legacy._is_authorized(self):
                return legacy._send(self, 200, _auth_html("login", return_to=target), "text/html; charset=utf-8")
            return self._serve_frontend("quick.html")
        if path in {"/", "/login", "/setup"}:
            reinitialize = path == "/setup" and str((qs.get("reinitialize") or [""])[0]).strip().lower() in {"1", "true", "yes", "on"}
            if legacy._setup_required():
                if path == "/login":
                    return legacy._send(self, 303, b"", "text/plain", {"Location": "/setup"})
                if path in {"/", "/setup"}:
                    return legacy._send(self, 200, _setup_html(), "text/html; charset=utf-8")
            if not legacy._is_authorized(self):
                return legacy._send(self, 200, _auth_html("login"), "text/html; charset=utf-8")
            if reinitialize:
                return legacy._send(self, 200, _setup_html(reinitialize=True), "text/html; charset=utf-8")
            if path in {"/login", "/setup"}:
                return legacy._send(self, 303, b"", "text/plain", {"Location": "/"})
            return self._serve_frontend("index.html")
        if path == "/legacy":
            if not _authorized(self):
                return legacy._send(self, 303, b"", "text/plain", {"Location": "/login"})
            return legacy._send(self, 200, legacy._dashboard_page().encode("utf-8"), "text/html; charset=utf-8")

        if path == "/api/noxis/integration/ping":
            return legacy._send_json(self, {"ok": True, "app": "NOXIS", "pid": os.getpid()})
        if path.startswith("/api/noxis/") and not _authorized(self):
            return legacy._send_json(self, {"ok": False, "error": "PIN required"}, 403)

        if path == "/api/noxis/live":
            try:
                noxis_live_supervisor.ensure_started()
            except Exception:
                pass
            return self._stream_live_events(legacy._safe_int((qs.get("after") or [0])[0], 0, 0, 2_000_000_000))
        if path == "/api/noxis/live/poll":
            return legacy._send_json(
                self,
                self._live_poll(legacy._safe_int((qs.get("after") or [0])[0], 0, 0, 2_000_000_000)),
            )
        if path == "/api/noxis/live/status":
            try:
                return legacy._send_json(self, {"ok": True, **noxis_live_supervisor.status()})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": type(exc).__name__}, 503)
        if path == "/api/noxis/diagnostics/runtime":
            try:
                from noxis_runtime_diagnostics import runtime_log_path, hang_log_path, latest_log_path
                chunks = []
                for label, log_path in (("latest.log", latest_log_path()), ("desktop_runtime.log", runtime_log_path()), ("desktop_hang.log", hang_log_path())):
                    chunks.append(f"===== {label} =====\n")
                    if log_path.exists():
                        text = log_path.read_text(encoding="utf-8", errors="replace")
                        chunks.append(text[-500_000:])
                    else:
                        chunks.append("(file does not exist yet)\n")
                try:
                    chunks.append("\n===== live_status =====\n" + json.dumps(noxis_live_supervisor.status(), ensure_ascii=False, indent=2))
                except Exception:
                    pass
                payload = "\n".join(chunks).encode("utf-8", errors="replace")
                return legacy._send(
                    self, 200, payload, "text/plain; charset=utf-8",
                    {"Content-Disposition": "attachment; filename=noxis_runtime_diagnostics.txt", "Cache-Control": "no-store"},
                )
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
        if path == "/api/noxis/network/load":
            return legacy._send_json(self, _system_network_load(legacy._safe_int((qs.get("limit") or [60])[0], 60, 5, 180)))
        if path == "/api/noxis/direct-merge/history":
            import noxis_direct_merge as direct
            from project_layout import PROJECT_ROOT
            return legacy._send_json(self, {'ok': True, 'history': direct.merge_history(PROJECT_ROOT, 8)})
        if path == "/api/noxis/direct-merge/status":
            try:
                import noxis_direct_merge as direct
                from project_layout import PROJECT_ROOT
                if direct._is_android():
                    jid = str((qs.get('id') or [''])[0])
                    return legacy._send_json(self, {'ok': True, 'role': 'sender', 'job': direct.sender_status(jid) if jid else {'stage': 'idle'}})
                return legacy._send_json(self, {'ok': True, 'role': 'receiver', 'job': direct.receive_status()})
            except Exception as exc:
                return legacy._send_json(self, {'ok': False, 'error': str(exc)}, 400)
        if path == "/api/noxis/direct-merge/biometric/status":
            import noxis_direct_merge as direct
            if not direct._is_android():
                return legacy._send_json(self, {'ok': False, 'error': 'Только Android'}, 403)
            challenge = str((qs.get('challenge') or [''])[0])
            return legacy._send_json(self, {'ok': True, 'confirmed': _merge_bio_status(challenge)})
        if path == "/api/noxis/transfer/job":
            from noxis_data_transfer import transfer_job_status
            try:
                job_id = str((qs.get("id") or [""])[0])
                return legacy._send_json(self, {"ok": True, "job": transfer_job_status(job_id)})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 404)
        if path == "/api/noxis/transfer/download":
            from noxis_data_transfer import transfer_download_path
            try:
                ticket = str((qs.get("ticket") or [""])[0])
                archive = transfer_download_path(ticket)
                return _send_file_stream(
                    self, archive, "application/octet-stream",
                    _content_disposition("attachment", archive.name),
                )
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 404)
        if path.startswith("/api/noxis/integration/"):
            import noxis_integration
            return noxis_integration.http_get(self, path, qs)
        if path == "/api/noxis/build":
            return legacy._send_json(self, {"ok": True, **build_info()})
        if path == "/api/noxis/youtube/job":
            import noxis_youtube
            try:
                return legacy._send_json(self, {"ok": True, "job": noxis_youtube.job_status(str((qs.get("id") or [""])[0]))})
            except KeyError:
                return legacy._send_json(self, {"ok": False, "error": "Задача не найдена."}, 404)
        if path == "/api/noxis/youtube/file":
            import noxis_youtube
            try:
                file = noxis_youtube.result_file(str((qs.get("id") or [""])[0]))
                return _send_file_stream(self, file, "application/octet-stream", _content_disposition("attachment", file.name))
            except (KeyError, ValueError) as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 404)
        if path == "/api/noxis/status":
            state = legacy._require_state()
            key = _default_zt_key()
            try:
                from noxis_key_utils import validate_key
                key_valid = bool(validate_key(key)[0])
            except Exception:
                key_valid = False
            return legacy._send_json(self, {
                "ok": True, "version": NOXIS_VERSION,
                "uptime_sec": state.uptime_sec(), "lan_ips": _guess_lan_ips(),
                "onboarding_required": not key_valid, "zerotrace_key_configured": key_valid,
                "guide_required": False,
                "capabilities": {"telegram": True, "crypto": True, "gallery": True, "database_editor": True, "parser": True, "ai_registry": True, "lan": True, "noxis_messenger": True, "telegram_updates": True, "ai_activation_wizard": True},
            })
        if path == "/api/noxis/osint/tasks":
            from tgexport_core.osint_tasks import task_manager
            task_id = str((qs.get("id") or [""])[0] or "").strip()
            if task_id:
                task = task_manager().get(task_id)
                if task is None:
                    return legacy._send_json(self, {"ok": False, "error": "OSINT task not found"}, 404)
                return legacy._send_json(self, {"ok": True, "task": task})
            session = str((qs.get("session") or [""])[0] or "").strip()
            limit = legacy._safe_int((qs.get("limit") or [30])[0], 30, 1, 100)
            return legacy._send_json(self, {"ok": True, "tasks": task_manager().list(session=session, limit=limit)})
        if path == "/api/noxis/osint/graph":
            from tgexport_core.osint_store import OsintStore
            session = str((qs.get("session") or [""])[0] or "").strip()
            focus_root = str((qs.get("root") or [""])[0] or "").strip()
            focus_depth = legacy._safe_int((qs.get("depth") or [1])[0], 1, 0, 1200)
            if focus_root:
                nodes = legacy._safe_int((qs.get("nodes") or [20000])[0], 20000, 1, 20000)
                edges = legacy._safe_int((qs.get("edges") or [100000])[0], 100000, 1, 100000)
                return legacy._send_json(self, OsintStore().focused_graph(
                    session_name=session, root_key=focus_root, max_depth=focus_depth,
                    limit_nodes=nodes, limit_edges=edges,
                ))
            nodes = legacy._safe_int((qs.get("nodes") or [500])[0], 500, 1, 5000)
            edges = legacy._safe_int((qs.get("edges") or [2000])[0], 2000, 1, 20000)
            return legacy._send_json(self, OsintStore().graph(session_name=session, limit_nodes=nodes, limit_edges=edges))
        if path == "/api/noxis/osint/messages":
            from tgexport_core.osint_store import OsintStore
            session = str((qs.get("session") or [""])[0] or "").strip()
            query = str((qs.get("q") or [""])[0] or "")
            entity_key = str((qs.get("entity") or [""])[0] or "")
            limit = legacy._safe_int((qs.get("limit") or [300])[0], 300, 1, 5000)
            items = OsintStore().search_messages(session_name=session, query=query, entity_key_value=entity_key, limit=limit)
            return legacy._send_json(self, {"ok": True, "items": items})
        if path == "/api/noxis/osint/stats":
            from tgexport_core.osint_store import OsintStore
            session = str((qs.get("session") or [""])[0] or "").strip()
            return legacy._send_json(self, {"ok": True, "stats": OsintStore().stats(session_name=session)})
        if path=="/api/noxis/cloud/job":
            import noxis_cloud
            try:return legacy._send_json(self,{"ok":True,"job":noxis_cloud.status((qs.get("id") or [""])[0])})
            except ValueError as exc:return legacy._send_json(self,{"ok":False,"error":str(exc)},400)
        if path == "/api/noxis/settings":
            schema = legacy._config_schema()
            cfg = legacy._resolved_config(load_config())
            cfg.update({k: v for k, v in (load_config().raw or {}).items() if (k.startswith("ai_") or k.startswith("noxis_")) and k != "ai_server_access_key" and not k.startswith("noxis_vk_")})
            cfg["noxis_transport_primary"]="telegram"
            return legacy._send_json(self, {"ok": True, "schema": schema, "config": cfg})
        if path == "/api/noxis/gallery":
            kind = (qs.get("kind") or ["all"])[0]
            query = (qs.get("q") or [""])[0]
            source = (qs.get("source") or ["all"])[0]
            limit = legacy._safe_int((qs.get("limit") or [300])[0], 300, 1, 1000)
            return legacy._send_json(self, {"ok": True, "items": _gallery_items(kind, query, limit, source)})
        if path == "/api/noxis/explorer/list":
            root_name = (qs.get("root") or ["exports"])[0]
            rel_path = (qs.get("path") or [""])[0]
            try:
                return legacy._send_json(self, {"ok": True, **_explorer_list(root_name, rel_path)})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path in {"/api/noxis/gallery/file", "/api/noxis/file/download"}:
            file_path = _path_from_token((qs.get("token") or [""])[0])
            requested_name = urllib.parse.unquote((qs.get("name") or [file_path.name])[0]) or file_path.name
            if file_path.is_dir():
                archive = _archive_download_temp(file_path)
                try:
                    download_name = requested_name if requested_name.lower().endswith(".zip") else requested_name + ".zip"
                    return _send_file_stream(self, archive, "application/zip", _content_disposition("attachment", download_name))
                finally:
                    try:
                        archive.unlink(missing_ok=True)
                    except Exception:
                        pass
            mime, _ = mimetypes.guess_type(str(file_path))
            download = path.endswith("/download") or (qs.get("download") or [""])[0] == "1"
            disp = "attachment" if download else ("inline" if (mime or "").startswith(("image/", "video/", "audio/")) else "attachment")
            disposition = _content_disposition(disp, requested_name)
            return _send_file_stream(self, file_path, mime or "application/octet-stream", disposition)
        if path == "/api/noxis/bridge/attachment":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                object_id=(qs.get("object_id") or [""])[0]; index=legacy._safe_int((qs.get("index") or [0])[0],0,0,100)
                file_path,meta=noxis_bridge_client.attachment_file(object_id,index)
                download=(qs.get("download") or [""])[0]=="1"
                disposition=_content_disposition("attachment" if download else ("inline" if str(meta.get("mime") or "").startswith("image/") else "attachment"),str(meta.get("name") or file_path.name))
                return _send_file_stream(self,file_path,str(meta.get("mime") or "application/octet-stream"),disposition)
            except Exception as exc:
                return legacy._send_json(self,{"ok":False,"error":f"{type(exc).__name__}: {exc}"},404)
        if path == "/api/noxis/messenger/avatar":
            session_name = (qs.get("session") or [""])[0]
            target = (qs.get("target") or [""])[0]
            title = (qs.get("title") or [""])[0]
            kind = (qs.get("kind") or [""])[0]
            photo, _none = _avatar_paths(session_name, target)
            if photo.exists() and photo.is_file():
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(photo.stat().st_size))
                self.send_header("Cache-Control", "private, max-age=604800")
                self.end_headers()
                with photo.open("rb") as f:
                    shutil.copyfileobj(f, self.wfile, length=256 * 1024)
                return
            body = _avatar_placeholder(title, kind)
            return legacy._send(self, 200, body, "image/svg+xml; charset=utf-8", {"Cache-Control": "no-store"})
        if path == "/api/noxis/messenger/avatar-cache/status":
            session_name = (qs.get("session") or [""])[0]
            with _AVATAR_PREFETCH_LOCK:
                running = session_name in _AVATAR_PREFETCHING
            return legacy._send_json(self, {"ok": True, "running": running})
        if path == "/api/noxis/bridge/auth/status":
            # v0.8 transport-bound auth removed the second, local Messenger-only
            # password. The application shell already owns PIN/biometric locking;
            # Messenger activation itself is the remote NØXIS password tied to an
            # authenticated Telegram session. Issue a short-lived local API cookie so
            # existing endpoint guards remain useful against cross-origin access.
            _token, cookie = _messenger_auth_issue()
            return legacy._send_json(self, {
                "ok": True, "configured": True, "unlocked": True,
                "mode": "app_lock",
            }, headers={"Set-Cookie": cookie})
        if path == "/api/noxis/bridge/sessions":
            return legacy._send_json(self, {"ok": True, "sessions": noxis_bridge_client.available_sessions(), "settings": noxis_bridge_client.settings()})
        if path == "/api/noxis/bridge/session/info":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            session_name = str((qs.get("session") or [""])[0])
            try:
                result = legacy._run_async(noxis_bridge_client.resolve_session_account(session_name))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or "Не удалось проверить Telegram-аккаунт."}, 503)
        if path == "/api/noxis/bridge/status":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, {"ok": True, "status": noxis_bridge_client.public_status(), "settings": noxis_bridge_client.settings()})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/account/route-info":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            transport = str((qs.get("transport") or [""])[0] or noxis_bridge_client.settings().get("transport_primary") or "telegram").strip().lower()
            session_name = str((qs.get("session") or [""])[0] or noxis_bridge_client.settings().get("session") or "")
            try:
                result = legacy._run_async(noxis_bridge_client.noxis_route_account_info(transport=transport, session_name=session_name))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/account/status":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, {"ok": True, "status": noxis_bridge_client.public_status(), "settings": noxis_bridge_client.settings()})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/transport/status":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, {"ok": True, "transports": legacy._run_async(noxis_bridge_client.transport_status())})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/bridge/contacts":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            return legacy._send_json(self, {"ok": True, "contacts": noxis_bridge_client.list_contacts_local(), "status": noxis_bridge_client.public_status()})
        if path == "/api/noxis/bridge/history":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            peer = (qs.get("peer") or [""])[0]
            limit = legacy._safe_int((qs.get("limit") or [250])[0], 250, 1, 2000)
            return legacy._send_json(self, {"ok": True, "peer": peer, "messages": noxis_bridge_client.history(peer, limit)})
        if path == "/api/noxis/diagnostics/full/job":
            return legacy._send_json(self, noxis_full_diagnostics.get_job((qs.get("id") or [""])[0]))
        if path == "/api/noxis/diagnostics/payload":
            size_mb = legacy._safe_int((qs.get("mb") or [250])[0], 250, 1, 250)
            return self._stream_diagnostic_payload(size_mb)
        if path == "/api/noxis/ai/diagnostics":
            try:
                deep = str((qs.get("deep") or ["0"])[0]).lower() in {"1", "true", "yes", "on"}
                return legacy._send_json(self, noxis_ai.diagnose_engine(_active_model_info(), _path_from_token, endpoint_chat_test=deep))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/ai/models":
            cfg_public = {
                k: v for k, v in (load_config().raw or {}).items()
                if k.startswith("ai_") and k not in {"ai_server_access_key", "ai_lmstudio_api_token", "ai_api_token"}
            }
            return legacy._send_json(self, {"ok": True, "models": [], "remote_only": True, "external": noxis_ai.external_model_catalog(), "config": cfg_public})
        if path == "/api/noxis/ai/external-models":
            return legacy._send_json(self, noxis_ai.external_model_catalog())
        if path == "/api/noxis/ai/servers":
            target = str((qs.get("target") or [""])[0]).strip()
            return legacy._send_json(self, {"ok": True, "servers": [_public_ai_node(x) for x in _discover_ai_nodes(target=target)]})
        if path == "/api/noxis/ai/node":
            return legacy._send_json(self, {"ok": True, "node": _public_ai_node(_ai_node_info())})
        if path == "/api/noxis/ai/engine":
            probe = str((qs.get("probe") or ["0"])[0]).lower() in {"1", "true", "yes", "on"}
            return legacy._send_json(self, noxis_ai.engine_status(_active_model_info(), _path_from_token, probe=probe))
        if path == "/api/noxis/ai/chat/history":
            return legacy._send_json(self, noxis_ai.load_chat_history((qs.get("id") or ["main"])[0]))
        if path == "/api/noxis/ai/chat/job/stream":
            return self._stream_ai_job((qs.get("id") or [""])[0])
        if path == "/api/noxis/ai/chat/job":
            return legacy._send_json(self, noxis_ai.get_chat_job((qs.get("id") or [""])[0]))
        if path == "/api/noxis/lan/status":
            try:
                result = noxis_lan.service().status()
                result["lan_ips"] = _guess_lan_ips()
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/history":
            try:
                peer = str((qs.get("peer") or [""])[0])
                after_seq = legacy._safe_int((qs.get("after") or [0])[0], 0, 0, 2_000_000_000)
                limit = legacy._safe_int((qs.get("limit") or [300])[0], 300, 1, 1000)
                messages = noxis_lan.service().history(peer, after_seq=after_seq, limit=limit)
                for item in messages:
                    raw_path = str(item.get("file_path") or "")
                    if raw_path:
                        fp = Path(raw_path)
                        if fp.is_file():
                            try:
                                item["file_token"] = _path_token(fp)
                            except Exception:
                                item["file_token"] = ""
                    item.pop("file_path", None)
                return legacy._send_json(self, {"ok": True, "peer": peer, "messages": messages})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/db/list":
            return legacy._send_json(self, {"ok": True, "databases": _internal_databases()})
        if path == "/api/noxis/db/tables":
            token = (qs.get("token") or [""])[0]
            db = _path_from_token(token)
            return legacy._send_json(self, {"ok": True, "tables": _sqlite_meta(db), "summary": _sqlite_summary(db), "token": token, "name": db.name, "download_token": token})
        if path == "/api/noxis/db/table":
            token = (qs.get("token") or [""])[0]
            table = (qs.get("table") or [""])[0]
            limit = legacy._safe_int((qs.get("limit") or [100])[0], 100, 1, 500)
            offset = legacy._safe_int((qs.get("offset") or [0])[0], 0, 0, 10_000_000)
            db = _path_from_token(token)
            return legacy._send_json(self, {"ok": True, **_sqlite_rows(db, table, limit, offset)})
        if path == "/api/noxis/crypto/archive/list":
            from crypto4_core import list_container_entries
            p = _path_from_token((qs.get("token") or [""])[0])
            res = list_container_entries(str(p), _require_zt_key())
            return legacy._send_json(self, {"ok": bool(res.ok), "name": p.name, "token": _path_token(p), "entries": [_jsonable(e) for e in getattr(res, "entries", [])], "header": _jsonable(getattr(res, "header", {})), "error": getattr(res, "error", "")}, 200 if getattr(res, "ok", False) else 400)
        return super()._handle_get()

    def _handle_post(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in {"/login", "/setup"}:
            if path == "/setup":
                data = legacy._read_form(self)
                from noxis_quick import return_url
                target=return_url(data.get("return_to"))
                if not _form_csrf_valid(data):
                    return legacy._send(self, 403, _setup_html("Сессия настройки устарела. Обновите страницу и повторите.", reinitialize=False, return_to=target), "text/html; charset=utf-8")
                reinitialize = str(data.get("reinitialize") or "").strip().lower() in {"1", "true", "yes", "on"}
                current_raw = load_config().raw or {}
                if not legacy._setup_required() and not (reinitialize and legacy._is_authorized(self)):
                    return legacy._send(self, 303, b"", "text/plain", {"Location": "/"})
                pin, pin2 = (data.get("pin") or "").strip(), (data.get("pin2") or "").strip()
                if reinitialize and not pin and not pin2:
                    pin = pin2 = str(current_raw.get("lan_pin") or current_raw.get("pin") or "").strip()
                if len(pin) < 4:
                    return legacy._send(self, 400, _setup_html("PIN должен содержать минимум 4 символа.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")
                if pin != pin2:
                    return legacy._send(self, 400, _setup_html("PIN не совпадает.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")

                api_id_raw = (data.get("api_id") or "").strip()
                api_hash = (data.get("api_hash") or "").strip()
                if reinitialize and api_id_raw and not api_hash and str(current_raw.get("api_id") or "").strip() == api_id_raw:
                    api_hash = str(current_raw.get("api_hash") or "").strip()
                if bool(api_id_raw) != bool(api_hash):
                    return legacy._send(self, 400, _setup_html("API ID и API hash нужно заполнить вместе либо оставить оба поля пустыми.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")
                api_id = 0
                if api_id_raw:
                    try:
                        api_id = int(api_id_raw)
                    except Exception:
                        return legacy._send(self, 400, _setup_html("API ID должен быть числом.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")
                    if api_id <= 0 or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
                        return legacy._send(self, 400, _setup_html("Проверьте Telegram API ID и 32-символьный API hash.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")

                bridge_bot = (data.get("noxis_bridge_bot_username") or "").strip()
                if bridge_bot and not bridge_bot.startswith("@"):
                    bridge_bot = "@" + bridge_bot
                if not re.fullmatch(r"@[A-Za-z0-9_]{5,64}", bridge_bot):
                    return legacy._send(self, 400, _setup_html("Укажите корректный username бота NØXIS.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")

                key_mode = (data.get("key_mode") or "auto").strip().lower()
                if reinitialize and key_mode == "keep":
                    key = str(current_raw.get("encryption_key") or current_raw.get("zerotrace_message_key") or "").strip().lower()
                    if not key:
                        from noxis_key_utils import gen_key
                        key = gen_key()
                elif key_mode == "custom":
                    key = (data.get("custom_key") or "").strip().lower()
                    try:
                        from noxis_key_utils import validate_key
                        key_ok, key_error = validate_key(key)
                    except Exception as exc:
                        key_ok, key_error = False, str(exc)
                    if not key_ok:
                        return legacy._send(self, 400, _setup_html(key_error or "Неверный ключ шифрования.", reinitialize=reinitialize, return_to=target), "text/html; charset=utf-8")
                else:
                    from noxis_key_utils import gen_key
                    key = gen_key()

                profile = (data.get("traffic_profile") or "balanced").strip().lower()
                if profile not in {"safe", "balanced", "fast", "max"}:
                    profile = "balanced"

                def _num(name: str, default: int, low: int, high: int) -> int:
                    try:
                        value = int(data.get(name) or default)
                    except Exception:
                        value = default
                    return max(low, min(high, value))

                updates = {
                    "lan_pin": pin,
                    "api_id": api_id,
                    "api_hash": api_hash,
                    "encryption_key": key,
                    "zerotrace_message_key": key,
                    "traffic_profile": profile,
                    "concurrency": _num("concurrency", 5, 1, 32),
                    "crypto_workers": _num("crypto_workers", max(1, (os.cpu_count() or 2) - 1), 1, 32),
                    "crypto_chunk_kb": _num("crypto_chunk_kb", 1024, 128, 262144),
                    "noxis_quick_background": str(data.get("noxis_quick_background") or "0").lower() in {"1","true","on"},

                    "noxis_setup_complete": True,
                    "noxis_setup_version": NOXIS_VERSION,
                    "noxis_guide_complete": False,
                    "noxis_device_class": (data.get("device_class") or "desktop").strip().lower(),
                    "noxis_android_background_prompt": (data.get("android_background_prompt") or "0").strip().lower() in {"1", "true", "yes", "on"},
                    "noxis_biometric_requested": (data.get("biometric_enabled") or "0").strip().lower() in {"1", "true", "yes", "on"},
                    "noxis_bridge_bot_username": bridge_bot,
                    "noxis_messenger_bot_username": bridge_bot,
                }
                if reinitialize and not updates.get("noxis_biometric_requested"):
                    updates["noxis_biometric_enabled"] = False
                    updates["noxis_biometric_secret_hash"] = ""
                storage_root = (data.get("storage_root") or "").strip()
                if storage_root:
                    updates["storage_root"] = storage_root
                try:
                    config_path = write_config_values(updates)


                    persisted = load_config(config_path).raw or {}
                    persisted_pin = str(persisted.get("lan_pin") or persisted.get("pin") or "").strip()
                    persisted_complete = bool(persisted.get("noxis_setup_complete"))
                    if persisted_pin != pin or not persisted_complete:
                        raise RuntimeError("config verification failed after write")
                except Exception as exc:
                    print(f"[NOXIS] setup persistence failed: {type(exc).__name__}: {exc}", flush=True)
                    return legacy._send(
                        self,
                        500,
                        _setup_html(f"Не удалось сохранить первоначальную настройку: {type(exc).__name__}: {exc}", reinitialize=reinitialize, return_to=target),
                        "text/html; charset=utf-8",
                    )
                from noxis_quick import apply_preference
                apply_preference(persisted)
                legacy._require_state().pin = persisted_pin
                print(f"[NOXIS] setup saved: {config_path}", flush=True)
                params = ["guide=1"]
                if updates.get("noxis_android_background_prompt"):
                    params.append("background_setup=1")
                if updates.get("noxis_biometric_requested"):
                    params.append("biometric_setup=1")
                location = target if target!="/" else "/?" + "&".join(params)
                token = legacy._issue_auth_session(persisted_pin)
                return legacy._send(self, 303, b"", "text/plain", {"Location": location, "Set-Cookie": legacy._auth_cookie_header(token)})
            if legacy._setup_required():
                return legacy._send(self, 303, b"", "text/plain", {"Location": "/setup"})
            data = legacy._read_form(self)
            from noxis_quick import return_url
            target = return_url(data.get("return_to"))
            if not _form_csrf_valid(data):
                return legacy._send(self, 403, _auth_html("login", "Сессия входа устарела. Повторите ввод PIN.", target), "text/html; charset=utf-8")
            pin = data.get("pin", "")
            if legacy._secure_text_equal(pin, legacy._require_state().pin):
                token = legacy._issue_auth_session(pin)
                return legacy._send(self, 303, b"", "text/plain", {"Location": target, "Set-Cookie": legacy._auth_cookie_header(token)})
            return legacy._send(self, 403, _auth_html("login", "Неверный пароль/PIN.", target), "text/html; charset=utf-8")

        if path == "/api/noxis/biometric/native/claim":
            data=legacy._read_json(self); ticket=str(data.get("ticket") or "")
            secret=_biometric_ticket_secret(ticket)
            return legacy._send_json(self,{"ok":bool(secret),"secret":secret} if secret else {"ok":False,"error":"biometric enrollment ticket expired"},200 if secret else 403)
        if path == "/api/noxis/biometric/native/confirm":
            data=legacy._read_json(self); ok=_biometric_ticket_confirm(str(data.get("ticket") or ""),str(data.get("secret") or ""))
            return legacy._send_json(self,{"ok":ok} if ok else {"ok":False,"error":"biometric enrollment confirmation failed"},200 if ok else 403)
        if path == "/api/noxis/biometric/native/merge-confirm":
            data = legacy._read_json(self)
            challenge = str(data.get('challenge') or '')
            secret = str(data.get('secret') or '')
            ok = _merge_bio_confirm(challenge, secret)
            return legacy._send_json(self, {'ok': ok} if ok else {'ok': False, 'error': 'Подтверждение биометрией отклонено.'}, 200 if ok else 403)
        if path == "/api/noxis/biometric/native/unlock":
            data=legacy._read_json(self); secret=str(data.get("secret") or "")
            if not _biometric_verify(secret): return legacy._send_json(self,{"ok":False,"error":"biometric credential rejected"},403)
            pin=legacy._state_pin(refresh_from_config=True)
            token=legacy._issue_auth_session(pin)
            return legacy._send_json(self,{"ok":True,"unlocked":True},headers={"Set-Cookie":legacy._auth_cookie_header(token)})

        if path == "/api/noxis/ai/serve/chat":
            if not noxis_ai.server_enabled():
                return legacy._send_json(self, {"ok": False, "error": "NØXIS AI server is disabled"}, 403)
            supplied = str(self.headers.get("X-Noxis-Ai-Key") or "")
            expected = noxis_ai.get_server_access_key()
            if not supplied or not secrets.compare_digest(supplied, expected):
                return legacy._send_json(self, {"ok": False, "error": "AI access denied"}, 403)
            try:
                content_length = int(self.headers.get("Content-Length") or 0)
            except Exception:
                content_length = 0
            if content_length <= 0 or content_length > noxis_ai.remote_request_body_limit():
                return legacy._send_json(self, {"ok": False, "error": "invalid AI request size"}, 413)
            try:
                ai_payload = legacy._read_json(self)
                result = noxis_ai.serve_chat(ai_payload, _active_model_info(), _path_from_token)
                return legacy._send_json(self, result)
            except Exception as exc:
                print(f"[NOXIS AI] {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                return legacy._send_json(self, {"ok": False, "error": "ИИ-сервер временно недоступен."}, 503)

        if path == "/api/noxis/transfer/import":
            # Available during the first-launch wizard, otherwise ONLY after
            # authenticated local UI access. POST still passes the CSRF gate.
            if not legacy._setup_required() and not _authorized(self):
                return legacy._send_json(self, {"ok": False, "error": "PIN required"}, 403)
            from noxis_data_transfer import MAX_UPLOAD, receive_upload, stage_restore
            pin = str(self.headers.get("X-Noxis-Transfer-Pin") or "")
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except (ValueError, TypeError):
                length = 0
            if not 0 < length <= MAX_UPLOAD:
                return legacy._send_json(self, {"ok": False, "error": "Неверный размер архива (не более 8 ГиБ)."}, 413)
            root = get_paths().data_root
            temp = root / "runtime" / ("transfer_upload_" + secrets.token_hex(12) + ".noxispack")
            try:
                receive_upload(self.rfile, length, temp)
                result = stage_restore(temp, pin, root)
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 400)
            finally:
                try:
                    temp.unlink(missing_ok=True)
                except Exception:
                    pass
        if path == "/api/noxis/upload":
            if not _authorized(self):
                return legacy._send_json(self, {"ok": False, "error": "PIN required"}, 403)
            kind = (qs.get("kind") or ["generic"])[0]
            filename = urllib.parse.unquote((qs.get("name") or ["upload.bin"])[0])
            group = urllib.parse.unquote((qs.get("group") or [""])[0])
            if str(kind).strip().lower() == "model":
                return legacy._send_json(self, {"ok": False, "error": "Локальная загрузка AI-моделей удалена в NØXIS v0.6.7. Подключите внешний AI endpoint."}, 410)
            try:
                return legacy._send_json(self, _receive_raw_upload(self, kind, filename, group))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)

        if not path.startswith("/api/noxis/"):
            return super()._handle_post()
        if not _authorized(self):
            return legacy._send_json(self, {"ok": False, "error": "PIN required"}, 403)
        data = legacy._read_json(self)

        if path.startswith('/api/noxis/direct-merge/'):
            import noxis_direct_merge as direct
            from project_layout import PROJECT_ROOT
            action = path.rsplit('/', 1)[-1]
            try:
                if action == 'start-receiver':
                    if direct._is_android():
                        raise direct.MergeError('Приём на телефоне отключён.')
                    pin = str(data.get('pin') or '')
                    if not pin or not secrets.compare_digest(pin, legacy._state_pin(refresh_from_config=True)):
                        raise direct.MergeError('Неверный локальный пароль NOXIS на ПК.')
                    result = direct.start_receiver(PROJECT_ROOT, True, str(data.get('mode') or 'wifi'), int(data.get('port') or direct.DEFAULT_PORT))
                    return legacy._send_json(self, {'ok': True, 'job': result})
                if action == 'stop-receiver':
                    return legacy._send_json(self, {'ok': True, 'job': direct.stop_receiver()})
                if path == '/api/noxis/direct-merge/biometric/challenge':
                    if not direct._is_android():
                        raise direct.MergeError('Доступно только на Android.')
                    return legacy._send_json(self, {'ok': True, 'challenge': _merge_bio_new()})
                if action == 'start-sender':
                    if not direct._is_android():
                        raise direct.MergeError('Отправка с ПК на телефон отключена.')
                    pin = str(data.get('pin') or '')
                    verified = bool(pin and secrets.compare_digest(pin, legacy._state_pin(refresh_from_config=True)))
                    challenge = str(data.get('bio_challenge') or '')
                    if not verified and challenge:
                        verified = _merge_bio_status(challenge, consume=True)
                    if not verified:
                        raise direct.MergeError('Подтвердите отправку паролем NOXIS или свежей биометрией.')
                    result = direct.start_sender(PROJECT_ROOT, host=str(data.get('host') or ''), port=int(data.get('port') or direct.DEFAULT_PORT), pairing_key=str(data.get('pair_key') or ''), mode=str(data.get('mode') or 'wifi'), local_confirmed=True)
                    return legacy._send_json(self, {'ok': True, 'job': result})
                if action == 'cancel-sender':
                    return legacy._send_json(self, {'ok': True, 'job': direct.cancel_sender(str(data.get('id') or ''))})
                raise direct.MergeError('Неизвестная операция прямого переноса.')
            except Exception as exc:
                return legacy._send_json(self, {'ok': False, 'error': str(exc)}, 400)
        if path.startswith('/api/noxis/network/'):
            import noxis_network
            return noxis_network.http_post(self,path,data)

        if path.startswith("/api/noxis/cloud/"):
            import noxis_cloud
            try:return legacy._send_json(self,noxis_cloud.http_post(data,path.rsplit("/",1)[-1]))
            except Exception as exc:return legacy._send_json(self,{"ok":False,"error":str(exc)},400)

        if path.startswith("/api/noxis/integration/"):
            import noxis_integration
            return noxis_integration.http_post(self, path, data)
        if path in {"/api/noxis/youtube/start", "/api/noxis/youtube/cancel"}:
            import noxis_youtube
            try:
                if path.endswith("cancel"):
                    return legacy._send_json(self, {"ok": True, "job": noxis_youtube.cancel_job(str(data.get("id") or ""))})
                job_id = noxis_youtube.start_job(str(data.get("url") or ""), str(data.get("format") or ""))
                return legacy._send_json(self, {"ok": True, "id": job_id})
            except (KeyError, ValueError) as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 400)
        if path == "/api/noxis/transfer/cancel":
            from noxis_data_transfer import cancel_create_job
            try:
                return legacy._send_json(self, {"ok": True, "job": cancel_create_job(str(data.get("job_id") or ""))})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 404)
        if path == "/api/noxis/transfer/export":
            from noxis_data_transfer import start_create_job
            try:
                if data.get("confirm") is not True:
                    return legacy._send_json(self, {"ok": False, "error": "Подтвердите экспорт личных данных."}, 400)
                job_id = start_create_job(get_paths().data_root)
                return legacy._send_json(self, {"ok": True, "job_id": job_id})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 409)
        if path == "/api/noxis/osint/tasks/start":
            from tgexport_core.osint_tasks import task_manager
            try:
                task_type = str(data.get("task_type") or data.get("type") or "").strip().lower()
                task = task_manager().start(task_type, dict(data or {}))
                return legacy._send_json(self, {"ok": True, "task": task})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 409)

        if path == "/api/noxis/osint/gifts":
            from tgexport_core.gifts_service import lookup_gifts, PUBLIC_LOOKUP
            try:
                result = legacy._run_async(lookup_gifts(
                    session_name=str(data.get("session") or data.get("session_name") or ""),
                    target=str(data.get("target") or ""),
                    mode=str(data.get("mode") or PUBLIC_LOOKUP),
                    force=bool(data.get("force", False)),
                    ttl_sec=legacy._safe_int(data.get("ttl_sec"), 180, 0, 86400),
                    page_limit=legacy._safe_int(data.get("page_limit"), 100, 1, 100),
                    log=lambda m: legacy._require_state().repo.service_log("osint_gifts", str(m)),
                ))
                return legacy._send_json(self, {"ok": True, **dict(result or {})})
            except Exception as exc:
                retry_after = int(getattr(exc, "retry_after", 0) or 0)
                status = 429 if retry_after else 400
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}", "retry_after": retry_after}, status)

        if path == "/api/noxis/osint/corpus":
            from tgexport_core.osint_service import index_session_messages
            try:
                result = legacy._run_async(index_session_messages(
                    session_name=str(data.get("session") or data.get("session_name") or ""),
                    date_from=str(data.get("date_from") or ""),
                    max_per_chat=legacy._safe_int(data.get("max_per_chat"), 1000, 1, 10000),
                    include_media=bool(data.get("include_media", False)),
                    max_media_mb=legacy._safe_int(data.get("max_media_mb"), 25, 1, 2048),
                    log=lambda m: legacy._require_state().repo.service_log("osint_corpus", str(m)),
                ))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)

        if path == "/api/noxis/osint/relation":
            from tgexport_core.osint_service import add_manual_relation
            try:
                result = legacy._run_async(add_manual_relation(
                    session_name=str(data.get("session") or data.get("session_name") or ""),
                    source=str(data.get("source") or ""),
                    target=str(data.get("target") or ""),
                    relation=str(data.get("relation") or "owner_of"),
                    evidence=str(data.get("evidence") or "manual_confirmed"),
                    confidence=float(data.get("confidence", 1.0) or 1.0),
                    log=lambda m: legacy._require_state().repo.service_log("osint_relation", str(m)),
                ))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)

        if path == "/api/noxis/osint/media/search":
            from tgexport_core.osint_service import fingerprint_path
            from tgexport_core.osint_store import OsintStore
            try:
                token = str(data.get("token") or "")
                fp = fingerprint_path(_path_from_token(token))
                store = OsintStore()
                session = str(data.get("session") or data.get("session_name") or "")
                exact = store.media_matches(session_name=session, sha256=str(fp.get("sha256") or ""), limit=100)
                similar = [] if exact or not fp.get("dhash") else store.media_matches(
                    session_name=session,
                    dhash=str(fp.get("dhash") or ""),
                    max_hamming=legacy._safe_int(data.get("max_hamming"), 6, 0, 32),
                    limit=100,
                )
                return legacy._send_json(self, {"ok": True, "fingerprint": fp, "exact": exact, "similar": similar})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)

        if path == "/api/noxis/osint/media/index-local":
            from tgexport_core.osint_service import index_local_media
            try:
                roots = data.get("roots") if isinstance(data.get("roots"), list) else []
                if not roots:
                    paths = get_paths()
                    roots = [str(paths.exports_dir), str(paths.downloads_dir)]
                result = index_local_media(
                    session_name=str(data.get("session") or data.get("session_name") or ""),
                    roots=[str(x) for x in roots if str(x).strip()],
                    source_entity_key=str(data.get("source_entity_key") or ""),
                    recursive=bool(data.get("recursive", True)),
                    limit=legacy._safe_int(data.get("limit"), 20000, 1, 100000),
                )
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)

        if path == "/api/noxis/guide/complete":
            completed = bool(data.get("completed", True))
            write_config_values({"noxis_guide_complete": completed, "noxis_guide_version": NOXIS_VERSION if completed else ""})
            return legacy._send_json(self, {"ok": True, "guide_complete": completed})

        if path == "/api/noxis/lifecycle":
            foreground = bool(data.get("foreground"))
            try:
                from noxis_runtime_diagnostics import ui_heartbeat
                ui_heartbeat("foreground" if foreground else "background")
            except Exception:
                pass
            changed = set_app_foreground(foreground)
            # Returning to the app is a cheap opportunity to ensure the unified
            # background transport is alive; it does not create a second client.
            if foreground:
                try:
                    noxis_live_supervisor.ensure_started()
                except Exception:
                    pass
            return legacy._send_json(self, {"ok": True, "foreground": foreground, "changed": changed})
        if path == "/api/noxis/desktop/pick-folder":
            return legacy._send_json(self, _desktop_pick_folder())
        if path == "/api/noxis/live/reconnect":
            reason = str(data.get("reason") or "ui_network_change")[:80]
            try:
                kicked = noxis_live_supervisor.force_reconnect(reason)
                return legacy._send_json(self, {"ok": True, "reconnect_requested": bool(kicked), **noxis_live_supervisor.status()})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": type(exc).__name__}, 503)
        if path == "/api/noxis/ztmsg/decrypt":
            raw_text = str(data.get("text") or "")
            manual_key = str(data.get("key") or "").strip().lower()
            from noxis_key_utils import validate_key
            key_ok, _key_error = validate_key(manual_key)
            if not key_ok:
                return legacy._send_json(self, {"ok": False, "error": "Проверьте ZeroTrace ключ."}, 400)
            from ztmsg import process_ztmsg_text
            model = process_ztmsg_text(raw_text, manual_key, use_cache=False).to_dict()
            if model.get("is_encrypted") and not model.get("decrypted"):
                return legacy._send_json(self, {"ok": False, "error": "Не удалось расшифровать сообщение. Проверьте ключ.", "message": model}, 400)
            return legacy._send_json(self, {"ok": True, "message": model})
        if path in {"/api/noxis/bridge/auth/setup", "/api/noxis/bridge/auth/unlock"}:
            # v0.8 has no independent Messenger-only password. These legacy
            # endpoints are intentionally non-operational so a second password
            # can never diverge from the NØXIS account password used by the
            # transport-bound Messenger entry screen.
            return legacy._send_json(self, {
                "ok": False,
                "deprecated": True,
                "error": "Отдельный пароль Messenger удалён. Войдите через привязанный Telegram аккаунт и пароль NØXIS.",
            }, 410)
        if path == "/api/noxis/bridge/auth/lock":
            return legacy._send_json(self, {"ok": True, "unlocked": False}, headers={"Set-Cookie": _messenger_auth_revoke(self)})
        if path in {"/api/noxis/account/register", "/api/noxis/account/login", "/api/noxis/account/reauthorize"}:
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            password = str(data.get("password") or "")
            display_name = str(data.get("display_name") or "")
            transport = str(data.get("transport") or noxis_bridge_client.settings().get("transport_primary") or "telegram").strip().lower()
            session_name = str(data.get("session") or noxis_bridge_client.settings().get("session") or "")
            try:
                if path.endswith("/register"):
                    result = legacy._run_async(noxis_bridge_client.noxis_route_account_register(password, display_name, transport=transport, session_name=session_name))
                elif path.endswith("/reauthorize"):
                    result = legacy._run_async(noxis_bridge_client.noxis_route_account_reauthorize(password, session_name=session_name))
                else:
                    result = legacy._run_async(noxis_bridge_client.noxis_route_account_login(password, transport=transport, session_name=session_name))
                return legacy._send_json(self, result)
            except Exception as exc:
                message = str(exc) or type(exc).__name__
                status = 403 if "password" in message.lower() or "привязан" in message.lower() or "linked" in message.lower() else 503
                return legacy._send_json(self, {"ok": False, "error": message}, status)
            finally:
                password = ""
                if isinstance(data, dict):
                    data["password"] = ""
        if path == "/api/noxis/account/device/register":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            login = str(data.get("login") or "").strip(); password = str(data.get("password") or "")
            try:
                result = legacy._run_async(noxis_bridge_client.noxis_device_register(login, password, transport=str(data.get("transport") or ""), session_name=noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
            finally:
                password = ""
                if isinstance(data, dict): data["password"] = ""
        if path == "/api/noxis/account/claim-legacy":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            password = str(data.get("password") or "")
            transport = str(data.get("transport") or noxis_bridge_client.settings().get("transport_primary") or "telegram").strip().lower()
            session_name = str(data.get("session") or noxis_bridge_client.settings().get("session") or "")
            try:
                result = legacy._run_async(noxis_bridge_client.noxis_route_account_setup_legacy(
                    password, str(data.get("display_name") or ""), transport=transport, session_name=session_name
                ))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
            finally:
                password = ""
                if isinstance(data, dict): data["password"] = ""
        if path == "/api/noxis/account/bind-transport":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            transport = str(data.get("transport") or "").strip().lower()
            session_name = str(data.get("session") or noxis_bridge_client.settings().get("session") or "")
            password = str(data.get("password") or "")
            try:
                return legacy._send_json(self, legacy._run_async(noxis_bridge_client.bind_current_transport(
                    transport=transport,
                    session_name=session_name,
                    password=password,
                )))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
            finally:
                password = ""
                if isinstance(data, dict):
                    data["password"] = ""
        if path == "/api/noxis/account/me":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, legacy._run_async(noxis_bridge_client.noxis_account_me(session_name=noxis_bridge_client.settings().get("session", ""))))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/account/logout-status":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, {"ok":True,"job":noxis_bridge_client.logout_job_status(str(data.get("job_id") or ""))})
            except ValueError as exc:
                return legacy._send_json(self, {"ok":False,"error":str(exc)}, 404)
        if path == "/api/noxis/account/logout":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, legacy._run_async(noxis_bridge_client.noxis_account_logout(noxis_bridge_client.settings().get("session", ""), transport=str(data.get("transport") or ""))))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/account/devices":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, legacy._run_async(noxis_bridge_client.noxis_device_list(session_name=noxis_bridge_client.settings().get("session", ""))))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/account/device/revoke":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, legacy._run_async(noxis_bridge_client.noxis_device_revoke(str(data.get("device_id") or ""), session_name=noxis_bridge_client.settings().get("session", ""))))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/transport/select":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                settings_result = noxis_bridge_client.save_settings({"transport_primary": str(data.get("transport") or "")})
                return legacy._send_json(self, {"ok": True, "settings": settings_result})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 400)
        if path == "/api/noxis/transport/poll":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.transport_tick(noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/transport/heartbeat":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.presence_heartbeat(online=bool(data.get("online", True)), session_name=noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/bridge/chat/read":
            if not _messenger_auth_unlocked(self): return _messenger_locked_response(self)
            try:
                return legacy._send_json(self, legacy._run_async(noxis_bridge_client.mark_chat_read(str(data.get("peer_uid") or ""), noxis_bridge_client.settings().get("session", ""))))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 503)
        if path == "/api/noxis/bridge/settings":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                settings_result = noxis_bridge_client.save_settings(data)
                if "session" in data:
                    noxis_live_supervisor.switch_session(str(settings_result.get("session") or ""), wait_ready=False)
                elif "bot_username" in data:
                    noxis_live_supervisor.force_reconnect("messenger_bot_changed")
                return legacy._send_json(self, {"ok": True, "settings": settings_result})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or type(exc).__name__}, 400)
        if path == "/api/noxis/bridge/session/select":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.select_messenger_session(str(data.get("session") or "")))
                selected = str((result.get("session_info") or {}).get("session") or data.get("session") or "").strip()
                noxis_live_supervisor.switch_session(selected, wait_ready=False)
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc) or "Не удалось переключить Telegram-аккаунт."}, 503)
        if path == "/api/noxis/bridge/register":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.register(
                    noxis_bridge_client.settings().get("session", ""), noxis_bridge_client.settings().get("bot_username", ""), str(data.get("display_name") or "")
                ))
                return legacy._send_json(self, {"ok": True, "status": result})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/bridge/contact/add":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.add_contact(str(data.get("invite_code") or ""), noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/bridge/refresh":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.refresh(noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/bridge/chat/refresh":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.refresh_chat(
                    str(data.get("peer_uid") or ""),
                    noxis_bridge_client.settings().get("session", ""),
                ))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/bridge/full-sync":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.full_sync(noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/bridge/account/delete":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                result = legacy._run_async(noxis_bridge_client.delete_account(noxis_bridge_client.settings().get("session", "")))
                return legacy._send_json(self, result, headers={"Set-Cookie": _messenger_auth_revoke(self)})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/bridge/send":
            if not _messenger_auth_unlocked(self):
                return _messenger_locked_response(self)
            try:
                raw_attachments=data.get("attachments") if isinstance(data.get("attachments"),list) else []
                attachments=[]
                temporary_sources=[]
                allowed_root=(get_paths().data_root / "uploads" / "bridge_attachment").resolve()
                for item in raw_attachments[:noxis_bridge_client.MAX_MESSAGE_ATTACHMENTS]:
                    if not isinstance(item,dict): continue
                    token=str(item.get("token") or "")
                    if not token: continue
                    source=_path_from_token(token).resolve()
                    if allowed_root != source and allowed_root not in source.parents:
                        raise PermissionError("attachment token is outside the Messenger upload area")
                    temporary_sources.append(source)
                    attachments.append({"path":str(source),"name":str(item.get("name") or source.name),"mime":str(item.get("mime") or mimetypes.guess_type(str(source))[0] or "application/octet-stream")})
                try:
                    result = legacy._run_async(noxis_bridge_client.send_message(
                        str(data.get("peer_uid") or ""), str(data.get("text") or ""),
                        noxis_bridge_client.settings().get("session", ""), encrypt_ztmsg_message=bool(data.get("encrypt")), attachments=attachments,
                    ))
                    return legacy._send_json(self, result)
                finally:
                    for source in temporary_sources:
                        try:
                            source.unlink(missing_ok=True)
                            parent=source.parent
                            if parent != allowed_root and parent.is_dir() and not any(parent.iterdir()): parent.rmdir()
                        except Exception:
                            pass
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/discover":
            try:
                noxis_lan.service().refresh_discovery()
                return legacy._send_json(self, noxis_lan.service().status())
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/name":
            try:
                identity = noxis_lan.service().set_display_name(str(data.get("display_name") or ""))
                write_config_values({"noxis_lan_display_name": identity.display_name})
                return legacy._send_json(self, {"ok": True, "identity": {"lan_id": identity.lan_id, "display_name": identity.display_name}})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/lan/contact/request":
            try:
                return legacy._send_json(self, noxis_lan.service().request_contact(str(data.get("lan_id") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/contact/respond":
            try:
                return legacy._send_json(self, noxis_lan.service().respond_contact(str(data.get("request_id") or ""), bool(data.get("accept"))))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/contact/delete":
            try:
                return legacy._send_json(self, noxis_lan.service().delete_contact(str(data.get("peer") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/lan/privacy":
            try:
                return legacy._send_json(self, noxis_lan.service().set_privacy(
                    message_policy=data.get("message_policy") if "message_policy" in data else None,
                    allow_contact_requests=data.get("allow_contact_requests") if "allow_contact_requests" in data else None,
                ))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/lan/block":
            try:
                return legacy._send_json(self, noxis_lan.service().block_peer(str(data.get("peer") or data.get("lan_id") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/lan/unblock":
            try:
                return legacy._send_json(self, noxis_lan.service().unblock_peer(str(data.get("peer") or data.get("lan_id") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/lan/send":
            try:
                return legacy._send_json(self, noxis_lan.service().send_text(str(data.get("peer") or ""), str(data.get("text") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/send-file":
            try:
                source = _path_from_token(str(data.get("token") or ""))
                return legacy._send_json(self, noxis_lan.service().send_file(str(data.get("peer") or ""), source, str(data.get("text") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/lan/ai":
            try:
                peer = str(data.get("peer") or "")
                action = str(data.get("action") or "reply").strip().lower()
                rows = noxis_lan.service().recent_history(peer, limit=40)
                transcript = []
                for row in rows[-30:]:
                    who = "Вы" if str(row.get("direction") or "") == "out" else "Собеседник"
                    text = str(row.get("text") or "").strip()
                    if text:
                        transcript.append(f"{who}: {text}")
                    if row.get("file_name"):
                        transcript.append(f"{who}: [файл {row.get('file_name')}]" )
                if not transcript:
                    raise ValueError("В чате пока нет сообщений для анализа.")
                if action == "summary":
                    task = "Кратко подведи итог переписки, выдели главное и следующие действия. Не добавляй фактов, которых нет в чате."
                else:
                    task = "Предложи естественный короткий ответ собеседнику от моего имени. Верни только готовый текст ответа без пояснений."
                messages = [
                    {"role": "system", "content": "Ты помощник NØXIS LAN Chat. Работай только с данным контекстом переписки."},
                    {"role": "user", "content": task + "\n\nПереписка:\n" + "\n".join(transcript)},
                ]
                target = str(data.get("server") or "").strip()
                node = _find_ai_node(target) if target else None
                if target and node is None:
                    raise RuntimeError("Выбранный ИИ сейчас недоступен.")
                if node and not bool(node.get("local")):
                    result = noxis_ai._proxy_remote_chat(node, messages)
                else:
                    result = noxis_ai.serve_chat({"messages": messages}, _active_model_info(), _path_from_token)
                return legacy._send_json(self, {"ok": True, "text": str(result.get("content") or "").strip()})
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/diagnostics/full/start":
            try:
                result = noxis_full_diagnostics.start_full_diagnostics(
                    session_name=str(data.get("session") or ""),
                    include_1gb=bool(data.get("include_1gb", True)),
                    include_telegram=bool(data.get("include_telegram", True)),
                )
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
        if path == "/api/noxis/releases/check":
            try:
                return legacy._send_json(self, noxis_updater.check_update(NOXIS_VERSION))
            except noxis_updater.UpdateCheckError as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 503)
        if path == "/api/noxis/biometric/enroll-ticket":
            ticket=_biometric_ticket_create()
            return legacy._send_json(self,{"ok":True,"ticket":ticket,"expires_in":int(_BIOMETRIC_TICKET_TTL)})
        if path == "/api/noxis/biometric/disable":
            write_config_values({"noxis_biometric_enabled":False,"noxis_biometric_secret_hash":"","noxis_biometric_requested":False})
            return legacy._send_json(self,{"ok":True,"enabled":False})
        if path == "/api/noxis/messenger/avatar-cache":
            session_name = str(data.get("session") or "").strip()
            targets = data.get("targets") if isinstance(data.get("targets"), list) else []
            normalized = []
            for item in targets[:1000]:
                if isinstance(item, dict):
                    normalized.append({
                        "ref": str(item.get("ref") or ""),
                        "title": str(item.get("title") or ""),
                        "kind": str(item.get("kind") or ""),
                        "username": str(item.get("username") or ""),
                    })
                else:
                    normalized.append({"ref": str(item), "title": "", "kind": "", "username": ""})
            started = _start_avatar_prefetch(session_name, normalized)
            return legacy._send_json(self, {"ok": True, "started": started, "count": len(normalized)})
        if path == "/api/noxis/messenger/send":
            session_name = str(data.get("session") or "").strip()
            target = str(data.get("target") or "").strip()
            attachments = data.get("attachments") if isinstance(data.get("attachments"), list) else []
            encrypt_flag = bool(data.get("encrypt"))
            result = legacy._run_async(_send_messenger_files_async(
                session_name, target, str(data.get("text") or ""), encrypt_flag, attachments
            ))
            try:
                repo = legacy._require_state().repo
                repo.metric_add("telegram_messages_sent", 1, session_name=session_name, source="noxis_messenger")
                if attachments:
                    repo.metric_add("telegram_files_sent", len(attachments), session_name=session_name, source="noxis_messenger")
                if encrypt_flag:
                    repo.metric_add("zerotrace_text_blocks_encrypted", 1, session_name=session_name, source="noxis_messenger")
            except Exception:
                pass
            return legacy._send_json(self, result)
        if path == "/api/noxis/settings/update":
            allowed = {x["key"] for x in legacy._config_schema()} | {"ai_server_enabled", "ai_server_name", "ai_max_clients", "ai_provider_mode", "ai_endpoint_url", "ai_endpoint_model", "ai_api_token", "ai_lmstudio_url", "ai_ollama_url", "ai_system_prompt", "ai_temperature", "ai_max_tokens", "ai_context_size", "ai_lan_port", "ai_lmstudio_api_token", "active_session", "noxis_theme", "noxis_bridge_bot_username", "noxis_messenger_bot_username", "noxis_messenger_display_name", "noxis_messenger_session", "noxis_messenger_enabled", "noxis_transport_primary", "noxis_lan_display_name", "noxis_lan_port", "noxis_lan_discovery_port"}
            updates = {k: v for k, v in data.items() if k in allowed and not k.startswith("noxis_vk_")}
            key_changed = "encryption_key" in updates or "zerotrace_message_key" in updates
            if key_changed:
                from noxis_key_utils import normalize_key, validate_key
                if "encryption_key" in updates:
                    normalized_key = normalize_key(str(updates.get("encryption_key") or ""))
                    if normalized_key:
                        key_ok, key_error = validate_key(normalized_key)
                        if not key_ok:
                            return legacy._send_json(self, {"ok": False, "error": key_error or "Неверный ключ шифрования"}, 400)
                    updates["encryption_key"] = normalized_key
                    # Preserve the historical one-click key setup: changing the
                    # common key also makes it the default ZTMSG5 key. Users can
                    # still override zerotrace_message_key explicitly afterwards.
                    updates["zerotrace_message_key"] = normalized_key
                elif "zerotrace_message_key" in updates:
                    message_key = normalize_key(str(updates.get("zerotrace_message_key") or ""))
                    if message_key:
                        key_ok, key_error = validate_key(message_key)
                        if not key_ok:
                            return legacy._send_json(self, {"ok": False, "error": key_error or "Неверный ZeroTrace ключ"}, 400)
                    updates["zerotrace_message_key"] = message_key
            if "noxis_quick_background" in updates:
                value=updates["noxis_quick_background"]
                if not isinstance(value,bool):
                    return legacy._send_json(self,{"ok":False,"error":"Неверное значение быстрого запуска."},400)
            written = write_config_values(updates)
            if "noxis_quick_background" in updates:
                from noxis_quick import apply_preference
                apply_preference()

            if key_changed:
                try:
                    from ztmsg import clear_decrypt_cache
                    clear_decrypt_cache()
                except Exception:
                    pass
            if "active_session" in updates:
                try:
                    active = str(updates.get("active_session") or "").strip()
                    noxis_live_supervisor.switch_session(active, wait_ready=False)
                except Exception:
                    pass
            elif "noxis_bridge_bot_username" in updates or "noxis_messenger_bot_username" in updates:
                # Bot identity is bound once per connection. Reconnect the same
                # user session so control-packet validation immediately follows
                # the newly configured bot.
                try:
                    noxis_live_supervisor.force_reconnect("messenger_bot_changed")
                except Exception:
                    pass
            return legacy._send_json(self, {"ok": True, "path": str(written), "config": legacy._resolved_config(load_config())})
        if path == "/api/noxis/settings/import":
            text = str(data.get("text") or "")
            if not text.strip():
                return legacy._send_json(self, {"ok": False, "error": "empty config"}, 400)
            try:
                import yaml
                parsed_cfg = yaml.safe_load(text)
                if not isinstance(parsed_cfg, dict):
                    raise ValueError("config must be a mapping")
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"invalid YAML: {exc}"}, 400)
            from noxis_key_utils import normalize_key, validate_key
            enc = normalize_key(str(parsed_cfg.get("encryption_key") or ""))
            msg = normalize_key(str(parsed_cfg.get("zerotrace_message_key") or ""))
            for label, candidate in (("encryption_key", enc), ("zerotrace_message_key", msg)):
                if candidate and not validate_key(candidate)[0]:
                    return legacy._send_json(self, {"ok": False, "error": f"Некорректный ключ в импортируемой настройке {label}"}, 400)
            shared = enc or msg
            if shared:
                parsed_cfg["encryption_key"] = shared
                parsed_cfg["zerotrace_message_key"] = shared
            # v0.6.9 removed the HTTP/HTTPS update-server setting. Updates are
            # delivered exclusively through the configured Telegram bot.
            normalized_text = yaml.safe_dump(parsed_cfg, allow_unicode=True, sort_keys=False)
            get_paths().config_path.write_text(normalized_text, encoding="utf-8")
            try:
                from ztmsg import clear_decrypt_cache
                clear_decrypt_cache()
            except Exception:
                pass
            return legacy._send_json(self, {"ok": True, "config": legacy._resolved_config(load_config())})
        if path == "/api/noxis/settings/generate-key":
            from noxis_key_utils import gen_key, validate_key
            key = gen_key()
            written = write_config_values({"encryption_key": key, "zerotrace_message_key": key})
            persisted = dict(load_config(written).raw or {})
            stored = str(persisted.get("encryption_key") or persisted.get("zerotrace_message_key") or "").strip()
            if stored != key or not validate_key(stored)[0]:
                return legacy._send_json(self, {"ok": False, "error": "Ключ не удалось подтвердить после сохранения"}, 500)
            try:
                from ztmsg import clear_decrypt_cache
                clear_decrypt_cache()
            except Exception:
                pass
            return legacy._send_json(self, {"ok": True, "key": key, "configured": True})
        if path == "/api/noxis/explorer/container/list":
            from crypto4_core import list_container_entries
            try:
                container = _path_from_token(str(data.get("token") or ""))
                if not container.is_file():
                    raise ValueError("Контейнер должен быть файлом.")
                explicit_key = str(data.get("key") or "").strip()
                key = explicit_key or _default_zt_key()
                result = list_container_entries(str(container), key)
                if not result.ok:
                    return legacy._send_json(self, {
                        "ok": False,
                        "key_required": True,
                        "default_key_tried": bool(not explicit_key and key),
                        "error": result.error or "Не удалось открыть ZeroTrace-контейнер.",
                    }, 401)
                inner = str(data.get("path") or "").replace("\\", "/").strip("/")
                parent = ""
                if inner:
                    pp = Path(inner).parent
                    parent = "" if str(pp) == "." else str(pp).replace("\\", "/")
                return legacy._send_json(self, {
                    "ok": True,
                    "name": container.name,
                    "token": _path_token(container),
                    "path": inner,
                    "parent": parent,
                    "items": _container_children(list(result.entries), inner),
                    "header": _jsonable(result.header),
                    "using_default_key": bool(not explicit_key),
                })
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "key_required": True, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/explorer/container/extract":
            from crypto4_core import extract_container_entries_to_path
            try:
                container = _path_from_token(str(data.get("token") or ""))
                entry = str(data.get("entry") or "").replace("\\", "/").strip("/")
                if not entry:
                    raise ValueError("Не выбран файл или папка внутри контейнера.")
                key = _require_zt_key(str(data.get("key") or ""))
                out_root = _safe_root("downloads") / "container_extract" / f"{int(time.time())}_{secrets.token_hex(3)}"
                out_root.mkdir(parents=True, exist_ok=True)
                result = extract_container_entries_to_path(
                    str(container), str(out_root), key,
                    selected_rel_paths=[entry],
                    workers=max(1, min(8, os.cpu_count() or 1)),
                    preserve_root=False,
                )
                if not result.ok:
                    return legacy._send_json(self, {"ok": False, "key_required": True, "error": result.error or "Не удалось извлечь данные."}, 401)
                output = Path(str(result.output_path or "")).resolve()
                if not output.exists():
                    raise FileNotFoundError("Извлечённый результат не найден.")
                if output.is_dir():
                    zipped = Path(shutil.make_archive(str(output), "zip", root_dir=str(output.parent), base_dir=output.name))
                    output = zipped
                return legacy._send_json(self, {
                    "ok": True,
                    "output": {
                        "name": output.name,
                        "token": _path_token(output),
                        "size_human": legacy._human_size(output.stat().st_size),
                    },
                })
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "key_required": True, "error": f"{type(exc).__name__}: {exc}"}, 400)
        if path == "/api/noxis/data/parse":
            return legacy._send_json(self, _parse_text(str(data.get("text") or "")))
        if path == "/api/noxis/data/hash":
            p = _path_from_token(str(data.get("token") or ""))
            if not p.is_file():
                return legacy._send_json(self, {"ok": False, "error": "path is not a file"}, 400)
            hs = {name: hashlib.new(name) for name in ["sha256", "sha512", "blake2b"]}
            with p.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    for h in hs.values():
                        h.update(chunk)
            return legacy._send_json(self, {"ok": True, "name": p.name, "size_human": legacy._human_size(p.stat().st_size), "hashes": {k: h.hexdigest() for k, h in hs.items()}})
        if path == "/api/noxis/crypto/text/encrypt":
            from ztmsg import encrypt_ztmsg
            value = encrypt_ztmsg(str(data.get("text") or ""), _require_zt_key())
            try:
                legacy._require_state().repo.metric_add("zerotrace_text_blocks_encrypted", 1, source="crypto_text")
            except Exception:
                pass
            return legacy._send_json(self, {"ok": True, "text": value})
        if path == "/api/noxis/crypto/text/decrypt":
            from ztmsg import decrypt_ztmsg
            try:
                value = decrypt_ztmsg(str(data.get("text") or ""), _require_zt_key(), allow_legacy=True)
            except ValueError as exc:
                return legacy._send_json(self, {"ok": False, "error": str(exc)}, 400)
            return legacy._send_json(self, {"ok": True, "text": value})
        if path == "/api/noxis/crypto/file/encrypt":
            from crypto4_core import encrypt_path_to_container
            src = _path_from_token(str(data.get("token") or ""))
            out_dir = _safe_root("downloads") / "encrypted"
            out_dir.mkdir(parents=True, exist_ok=True)
            cfg = load_config()
            res = _run_notified_task(
                "ZeroTrace: шифрование",
                "Подготовка файла...",
                lambda progress_cb: encrypt_path_to_container(
                    str(src), str(out_dir), _require_zt_key(),
                    workers=max(1, min(8, os.cpu_count() or 1)),
                    compression_mode=str(data.get("compression") or cfg.zerotrace_compression_mode),
                    compression_level=legacy._safe_int(data.get("level"), cfg.zerotrace_compression_level, 1, 19),
                    progress_cb=progress_cb,
                ),
                success_stage="Шифрование завершено",
                failure_stage="Не удалось зашифровать файл",
            )
            out = Path(str(getattr(res, "output_path", ""))) if getattr(res, "output_path", "") else None
            if bool(getattr(res, "ok", False)):
                try:
                    source_bytes = int(src.stat().st_size) if src.is_file() else sum(int(x.stat().st_size) for x in src.rglob("*") if x.is_file())
                    repo = legacy._require_state().repo
                    repo.metric_add("zerotrace_files_encrypted", 1, source="crypto_file")
                    repo.metric_add("zerotrace_bytes_encrypted", source_bytes, source="crypto_file")
                    repo.metric_add("zerotrace_containers_created", 1, source="crypto_file")
                except Exception:
                    pass
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "output": {"name": out.name, "token": _path_token(out), "size_human": legacy._human_size(out.stat().st_size)} if out and out.exists() else None}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/file/decrypt":
            from crypto4_core import decrypt_container_to_path
            src = _path_from_token(str(data.get("token") or ""))
            out_dir = _safe_root("downloads") / "decrypted" / f"{int(time.time())}_{secrets.token_hex(2)}"
            out_dir.mkdir(parents=True, exist_ok=True)
            res = _run_notified_task(
                "ZeroTrace: расшифрование",
                "Подготовка контейнера...",
                lambda progress_cb: decrypt_container_to_path(
                    str(src), str(out_dir), _require_zt_key(),
                    workers=max(1, min(8, os.cpu_count() or 1)),
                    progress_cb=progress_cb,
                ),
                success_stage="Расшифрование завершено",
                failure_stage="Не удалось расшифровать контейнер",
            )
            out = Path(str(getattr(res, "output_path", ""))) if getattr(res, "output_path", "") else out_dir
            if out.is_dir():
                zip_path = shutil.make_archive(str(out), "zip", root_dir=str(out))
                out = Path(zip_path)
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "output": {"name": out.name, "token": _path_token(out), "size_human": legacy._human_size(out.stat().st_size)} if out.exists() and out.is_file() else None}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/archive/create":
            from crypto4_core import create_empty_container
            name = _safe_filename(str(data.get("name") or "archive.zerotrace"))
            if not name.lower().endswith((".zerotrace", ".zt5")):
                name += ".zerotrace"
            root = get_paths().data_root / "zerotrace" / "archives"
            root.mkdir(parents=True, exist_ok=True)
            p = root / f"{int(time.time())}_{name}"
            cfg = load_config()
            res = _run_notified_task(
                "ZeroTrace: новый архив",
                "Создание контейнера...",
                lambda progress_cb: create_empty_container(
                    str(p), _require_zt_key(),
                    root_name=str(data.get("root_name") or Path(name).stem),
                    compression_mode=str(data.get("compression") or cfg.zerotrace_compression_mode),
                    compression_level=legacy._safe_int(data.get("level"), cfg.zerotrace_compression_level, 1, 19),
                    progress_cb=progress_cb,
                ),
                success_stage="Архив создан",
                failure_stage="Не удалось создать архив",
            )
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "archive": {"name": p.name, "token": _path_token(p), "size_human": legacy._human_size(p.stat().st_size)} if p.exists() else None}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/archive/modify":
            from crypto4_core import apply_container_changes_streaming
            p = _path_from_token(str(data.get("token") or ""))
            add_paths = [str(_path_from_token(str(x))) for x in (data.get("add_tokens") or [])]
            cfg = load_config()
            res = _run_notified_task(
                "ZeroTrace: изменение архива",
                "Подготовка изменений...",
                lambda progress_cb: apply_container_changes_streaming(
                    str(p), _require_zt_key(),
                    add_paths=add_paths,
                    delete_rel_paths=[str(x) for x in (data.get("delete") or [])],
                    rename_map={str(k): str(v) for k, v in (data.get("rename") or {}).items()},
                    target_dir_rel=str(data.get("target_dir") or ""),
                    workers=max(1, min(8, os.cpu_count() or 1)),
                    compression_mode=str(data.get("compression") or cfg.zerotrace_compression_mode),
                    compression_level=legacy._safe_int(data.get("level"), cfg.zerotrace_compression_level, 1, 19),
                    progress_cb=progress_cb,
                ),
                success_stage="Архив обновлён",
                failure_stage="Не удалось обновить архив",
            )
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "archive": {"name": p.name, "token": _path_token(p), "size_human": legacy._human_size(p.stat().st_size)} if p.exists() else None}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/archive/extract":
            from crypto4_core import extract_container_entries_to_path
            p = _path_from_token(str(data.get("token") or ""))
            out = _safe_root("downloads") / "archive_extract" / f"{int(time.time())}_{secrets.token_hex(2)}"
            out.mkdir(parents=True, exist_ok=True)
            selected = [str(x) for x in (data.get("entries") or [])]
            res = _run_notified_task(
                "ZeroTrace: извлечение",
                "Подготовка архива...",
                lambda progress_cb: extract_container_entries_to_path(
                    str(p), str(out), _require_zt_key(),
                    selected_rel_paths=selected or None,
                    workers=max(1, min(8, os.cpu_count() or 1)),
                    progress_cb=progress_cb,
                ),
                success_stage="Извлечение завершено",
                failure_stage="Не удалось извлечь архив",
            )
            zip_path = Path(shutil.make_archive(str(out), "zip", root_dir=str(out))) if out.exists() else None
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "output": {"name": zip_path.name, "token": _path_token(zip_path), "size_human": legacy._human_size(zip_path.stat().st_size)} if zip_path and zip_path.exists() else None}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/hidden/list":
            from crypto4_core import list_embedded_payloads, scan_embedded_payloads
            p = _path_from_token(str(data.get("token") or ""))
            listed = list_embedded_payloads(str(p))
            scanned = scan_embedded_payloads(str(p), show_full_payload=False, preview_chars=320)
            return legacy._send_json(self, {"ok": bool(getattr(listed, "ok", False)), "file": {"name": p.name, "token": _path_token(p)}, "records": _jsonable(getattr(listed, "records", [])), "scan": _jsonable(scanned)}, 200 if getattr(listed, "ok", False) else 400)
        if path == "/api/noxis/crypto/hidden/embed":
            from crypto4_core import embed_payload_into_path
            p = _path_from_token(str(data.get("token") or ""))
            payload_token = str(data.get("payload_token") or "")
            payload_file = str(_path_from_token(payload_token)) if payload_token else ""
            res = _run_notified_task(
                "ZeroTrace: скрытие данных",
                "Подготовка внедрения...",
                lambda progress_cb: embed_payload_into_path(
                    str(p), _require_zt_key(),
                    payload_mode="file" if payload_file else "text",
                    payload_text=str(data.get("text") or ""),
                    payload_file_path=payload_file,
                    tag=str(data.get("tag") or ""),
                    recursive=False,
                    compression_mode=str(data.get("compression") or "auto"),
                    compression_level=legacy._safe_int(data.get("level"), 3, 1, 19),
                    progress_cb=progress_cb,
                ),
                success_stage="Скрытый блок добавлен",
                failure_stage="Не удалось добавить скрытый блок",
            )
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "file": {"name": p.name, "token": _path_token(p), "size_human": legacy._human_size(p.stat().st_size)}}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/hidden/extract":
            from crypto4_core import extract_embedded_payload
            p = _path_from_token(str(data.get("token") or ""))
            out = _safe_root("downloads") / "hidden_extract" / f"{int(time.time())}_{secrets.token_hex(2)}"
            out.mkdir(parents=True, exist_ok=True)
            res = _run_notified_task(
                "ZeroTrace: извлечение скрытого блока",
                "Чтение скрытого блока...",
                lambda _progress_cb: extract_embedded_payload(
                    str(p), str(out), _require_zt_key(),
                    tag=str(data.get("tag") or ""),
                    record_index=legacy._safe_int(data.get("record_index"), 0, 0, 1_000_000),
                ),
                success_stage="Скрытый блок извлечён",
                failure_stage="Не удалось извлечь скрытый блок",
            )
            output_path = Path(str(getattr(res, "output_path", ""))) if getattr(res, "output_path", "") else None
            payload = {"name": output_path.name, "token": _path_token(output_path), "size_human": legacy._human_size(output_path.stat().st_size)} if output_path and output_path.exists() and output_path.is_file() else None
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "mode": getattr(res, "mode", ""), "text": getattr(res, "text", ""), "tag": getattr(res, "tag", ""), "error": getattr(res, "error", ""), "output": payload}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/crypto/hidden/clean":
            from crypto4_core import clean_embedded_payloads_from_path
            p = _path_from_token(str(data.get("token") or ""))
            res = _run_notified_task(
                "ZeroTrace: очистка скрытого блока",
                "Подготовка очистки...",
                lambda progress_cb: clean_embedded_payloads_from_path(
                    str(p),
                    tag=str(data.get("tag") or ""),
                    record_index=legacy._safe_int(data.get("record_index"), 0, 0, 1_000_000),
                    recursive=False,
                    progress_cb=progress_cb,
                ),
                success_stage="Скрытый блок удалён",
                failure_stage="Не удалось удалить скрытый блок",
            )
            return legacy._send_json(self, {"ok": bool(getattr(res, "ok", False)), "error": getattr(res, "error", ""), "file": {"name": p.name, "token": _path_token(p), "size_human": legacy._human_size(p.stat().st_size)}}, 200 if getattr(res, "ok", False) else 400)
        if path == "/api/noxis/db/update":
            p = _path_from_token(str(data.get("token") or ""))
            _sqlite_update(p, str(data.get("table") or ""), data.get("rowid"), dict(data.get("pk") or {}), dict(data.get("changes") or {}))
            return legacy._send_json(self, {"ok": True})
        if path == "/api/noxis/ai/external-model/switch":
            try:
                return legacy._send_json(self, noxis_ai.switch_external_model(str(data.get("provider") or ""), str(data.get("model") or "")))
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/ai/external-model/unload":
            try:
                return legacy._send_json(self, noxis_ai.unload_external_models())
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/ai/endpoint/test":
            try:
                result = noxis_ai.test_endpoint(str(data.get("url") or data.get("ai_endpoint_url") or ""), str(data.get("model") or data.get("ai_endpoint_model") or ""), chat_test=bool(data.get("chat_test", True)))
                return legacy._send_json(self, result, 200 if result.get("ready") else 503)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "ready": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/ai/activate":
            try:
                result = noxis_ai.activate_engine(data, _active_model_info(), _path_from_token)
                return legacy._send_json(self, result, 200 if result.get("ready") else 503)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "ready": False, "error": f"{type(exc).__name__}: {exc}", "diagnostics": noxis_ai.diagnose_engine(_active_model_info(), _path_from_token)}, 503)
        if path == "/api/noxis/ai/engine/restart":
            try:
                result = noxis_ai.restart_engine(data, _active_model_info(), _path_from_token)
                return legacy._send_json(self, result, 200 if result.get("ready") else 503)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "ready": False, "error": f"{type(exc).__name__}: {exc}", "diagnostics": noxis_ai.diagnose_engine(_active_model_info(), _path_from_token)}, 503)
        if path == "/api/noxis/ai/engine/install":
            return legacy._send_json(self, {"ok": False, "remote_only": True, "error": "Встроенный AI runtime удалён. NØXIS v0.6.7 работает только с внешними AI endpoint."}, 410)
        if path == "/api/noxis/ai/chat/start":
            try:
                result = noxis_ai.start_chat_job(
                    data,
                    path_resolver=_path_from_token,
                    active_model_info=_active_model_info(),
                    find_node=_find_ai_node,
                )
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/ai/chat/cancel":
            return legacy._send_json(self, noxis_ai.cancel_chat_job(str(data.get("job_id") or "")))
        if path == "/api/noxis/ai/chat/send":
            try:
                result = noxis_ai.send_chat(
                    data,
                    path_resolver=_path_from_token,
                    active_model_info=_active_model_info(),
                    find_node=_find_ai_node,
                )
                return legacy._send_json(self, result)
            except Exception as exc:
                return legacy._send_json(self, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 503)
        if path == "/api/noxis/ai/chat/clear":
            return legacy._send_json(self, noxis_ai.clear_chat_history(str(data.get("chat_id") or "main")))
        if path == "/api/noxis/system/control":
            action = str(data.get("action") or "").strip().lower()
            if action == "ai-engine-stop":
                return legacy._send_json(self, {"ok": True, "action": action, "message": "NØXIS работает в remote-only AI режиме; локального inference-процесса нет"})
            if action == "ai-server-stop":
                write_config_values({"ai_server_enabled": False})
                _stop_ai_lan_http_server()
                return legacy._send_json(self, {"ok": True, "action": action, "message": "NØXIS AI-сервер отключён"})
            if action == "services-stop":
                state = legacy._require_state()
                return legacy._send_json(self, {"ok": True, "action": action, "result": state.stop_all(), "message": "Фоновые службы остановлены"})
            if action in {"server-stop", "app-stop"}:
                full_app = action == "app-stop"
                _schedule_runtime_shutdown(self.server, full_app=full_app)
                return legacy._send_json(self, {"ok": True, "action": action, "exit_url": "noxis://exit" if full_app else "", "message": "NØXIS завершает работу" if full_app else "NØXIS-сервер останавливается"})
            return legacy._send_json(self, {"ok": False, "error": "unknown system control action"}, 400)
        if path == "/api/noxis/ai/settings":
            ai_keys = [
                "ai_context_size", "ai_server_enabled", "ai_server_name", "ai_max_clients",
                "ai_provider_mode", "ai_endpoint_url", "ai_endpoint_model", "ai_api_token",
                "ai_lmstudio_url", "ai_ollama_url", "ai_system_prompt",
                "ai_temperature", "ai_max_tokens", "ai_lan_port", "ai_lmstudio_api_token",
            ]
            updates = {k: data[k] for k in ai_keys if k in data}
            for secret_key in ("ai_lmstudio_api_token", "ai_api_token"):
                if secret_key in updates and not str(updates.get(secret_key) or "").strip():
                    updates.pop(secret_key, None)
            write_config_values(updates)
            return legacy._send_json(self, {"ok": True, "config": updates})
        return legacy._send_json(self, {"ok": False, "error": "not found"}, 404)


def run_noxis(host: str = "127.0.0.1", port: int = 8090, pin: str | None = None) -> None:
    """Run the headless backend and recover the listener after unexpected exits."""
    pin_value = legacy.resolve_pin(pin)
    legacy._STATE = DashboardState(host=host, port=int(port), pin=pin_value)
    state = legacy._STATE
    state.repo.service_set("webgui", enabled=True, status="running", pid=os.getpid(), config={"host": host, "port": port, "product": "NOXIS"})
    _ensure_ai_discovery_responder()
    try:
        noxis_lan.ensure_started()
    except Exception as exc:
        print(f"[WARN] NØXIS LAN unavailable: {type(exc).__name__}: {exc}", flush=True)
    try:
        messenger_cfg = noxis_bridge_client.settings()
        messenger_session = str(messenger_cfg.get("session") or "").strip()
        if messenger_session:
            noxis_live_supervisor.ensure_started(messenger_session)
            state.repo.service_log("live_supervisor", f"background unified live bootstrap session={messenger_session}")
    except Exception as exc:
        state.repo.service_log("live_supervisor", f"background unified live bootstrap deferred: {type(exc).__name__}", level="warning")

    print(f"NØXIS {NOXIS_VERSION} started", flush=True)
    print(f"  bind : {host}:{port}", flush=True)
    print("  PIN  : " + (pin_value or "first-run setup required in browser"), flush=True)
    if host in {"0.0.0.0", "::"}:
        for ip in _guess_lan_ips():
            print(f"  URL  : http://{ip}:{port}/", flush=True)
    else:
        print(f"  URL  : http://{host}:{port}/", flush=True)

    retry_delay = 0.25
    try:
        while True:
            server = None
            try:
                server = NoxisHTTPServer((host, int(port)), NoxisHandler)
                state.repo.service_set("webgui", enabled=True, status="running", pid=os.getpid(), config={"host": host, "port": port, "product": "NOXIS"})
                server.serve_forever(poll_interval=0.35)
                if bool(getattr(server, "_noxis_intentional_shutdown", False)):
                    break
                state.repo.service_log("webgui", "HTTP listener returned unexpectedly; restarting", level="error")
            except KeyboardInterrupt:
                print("Stopping NØXIS...", flush=True)
                break
            except BaseException as exc:
                state.repo.service_log("webgui", f"HTTP listener crash: {type(exc).__name__}: {exc}; restarting", level="error")
                try:
                    from noxis_runtime_diagnostics import log_exception
                    log_exception("headless HTTP listener", exc)
                except Exception:
                    pass
            finally:
                if server is not None:
                    try:
                        server.server_close()
                    except Exception:
                        pass
            time.sleep(retry_delay)
            retry_delay = min(2.0, retry_delay * 1.5)
    finally:
        try:
            state.stop_all()
        except Exception:
            pass
        try:
            noxis_live_supervisor.stop()
        except Exception:
            pass
        state.repo.service_set("webgui", enabled=False, status="stopped", pid=os.getpid())

