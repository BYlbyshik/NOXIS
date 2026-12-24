from __future__ import annotations

import argparse
import contextlib
import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

from noxis_core.server import NoxisHandler, NoxisHTTPServer, _ensure_ai_discovery_responder
import noxis_lan
from tgexport_core.server_dashboard import DashboardState, resolve_pin
import tgexport_core.server_dashboard as dashboard
from noxis_runtime_diagnostics import (
    has_recent_ui_heartbeat,
    log as runtime_log,
    log_exception as runtime_log_exception,
)


def _find_free_port(host: str, preferred: int) -> int:
    for port in [preferred] + list(range(preferred + 1, preferred + 30)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((host, port))
                return port
        except OSError:
            continue
    return preferred


def _create_http_server(host: str, port: int) -> NoxisHTTPServer:
    """Create the tuned localhost server through one bootstrap path."""
    return NoxisHTTPServer((host, port), NoxisHandler)


class DesktopServerSupervisor:
    """Keep the localhost backend alive independently from the Chromium shell.

    A request worker exception cannot stop ``ThreadingHTTPServer``, but fatal
    listener errors, accidental ``shutdown()`` calls and rare socket failures can.
    The UI is a separate Chromium process, so without a supervisor it would stay
    visible while the backend silently disappeared.  This object re-binds the
    same localhost port until the desktop launcher explicitly shuts it down.
    """

    def __init__(self, host: str, port: int) -> None:
        self.host = str(host)
        self.port = int(port)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._server: NoxisHTTPServer | None = None
        self._generation = 0

    @property
    def server_address(self):
        with self._lock:
            server = self._server
        return server.server_address if server is not None else (self.host, self.port)

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="noxis-web-server-supervisor", daemon=True)
            self._thread.start()
        if not self._ready.wait(8.0):
            raise RuntimeError(f"NØXIS backend did not bind {self.host}:{self.port}")

    def _run(self) -> None:
        retry_delay = 0.25
        while not self._stop.is_set():
            server: NoxisHTTPServer | None = None
            try:
                server = _create_http_server(self.host, self.port)
                with self._lock:
                    self._server = server
                    self._generation += 1
                    generation = self._generation
                self._ready.set()
                runtime_log(f"desktop HTTP backend online generation={generation} bind={self.host}:{self.port}")
                server.serve_forever(poll_interval=0.25)
                if not self._stop.is_set() and not bool(getattr(server, "_noxis_intentional_shutdown", False)):
                    runtime_log(
                        f"desktop HTTP backend returned unexpectedly generation={generation}; restarting",
                        level="ERROR",
                    )
            except BaseException as exc:
                if not self._stop.is_set():
                    runtime_log_exception("desktop HTTP backend crashed; supervisor will restart", exc)
            finally:
                if server is not None:
                    with contextlib.suppress(Exception):
                        server.server_close()
                with self._lock:
                    if self._server is server:
                        self._server = None
            if self._stop.is_set():
                break
            time.sleep(retry_delay)
            retry_delay = min(2.0, retry_delay * 1.5)

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            server = self._server
            thread = self._thread
        if server is not None:
            setattr(server, "_noxis_intentional_shutdown", True)
            with contextlib.suppress(Exception):
                server.shutdown()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)

    def server_close(self) -> None:
        self.shutdown()


def start_server(host: str, port: int, pin: str | None = None):
    runtime_log(f"desktop start_server requested host={host} port={port}")
    port = _find_free_port(host, int(port))
    pin_value = resolve_pin(pin or os.environ.get("TGEXPORT_PIN") or None)
    dashboard._STATE = DashboardState(host=host, port=port, pin=pin_value)
    dashboard._STATE.repo.service_set(
        "webgui", enabled=True, status="running", pid=os.getpid(),
        config={"host": host, "port": port, "product": "NOXIS"},
    )
    supervisor = DesktopServerSupervisor(host, port)
    supervisor.start()
    from noxis_integration import publish_server
    publish_server(port)
    from noxis_quick import apply_preference
    apply_preference()
    url = f"http://{'localhost' if host in ('127.0.0.1','0.0.0.0','') else host}:{port}/"
    runtime_log(f"desktop HTTP server supervisor started url={url}")

    # LAN discovery and AI discovery are nonessential. They must never be on the
    # native desktop/UI path.
    def warm_optional_services() -> None:
        try:
            _ensure_ai_discovery_responder()
        except Exception as exc:
            runtime_log(f"AI discovery unavailable: {type(exc).__name__}: {exc}", level="WARNING")
        try:
            noxis_lan.ensure_started()
        except Exception as exc:
            runtime_log(f"NØXIS LAN unavailable: {type(exc).__name__}: {exc}", level="WARNING")

    threading.Thread(target=warm_optional_services, name="noxis-optional-services", daemon=True).start()
    return supervisor, url, pin_value


class DesktopApi:
    """Legacy pywebview bridge kept only for ``--embedded`` diagnostics."""

    def __init__(self) -> None:
        self.window = None

    def choose_export_directory(self) -> str:
        window = self.window
        if window is None:
            return ""
        try:
            import webview  # type: ignore
            result = window.create_file_dialog(webview.FOLDER_DIALOG, allow_multiple=False)
            if isinstance(result, (list, tuple)) and result:
                return str(result[0] or "")
            if isinstance(result, str):
                return result
        except Exception as exc:
            runtime_log(f"embedded folder dialog failed: {type(exc).__name__}: {exc}", level="WARNING")
        return ""


def _chromium_candidates() -> list[Path]:
    result: list[Path] = []
    explicit = str(os.environ.get("NOXIS_BROWSER_EXE") or "").strip().strip('"')
    if explicit:
        result.append(Path(explicit))
    if os.name != "nt":
        return result

    env = os.environ
    roots = [
        env.get("PROGRAMFILES(X86)"), env.get("PROGRAMFILES"), env.get("LOCALAPPDATA"),
    ]
    rels = [
        Path("Microsoft/Edge/Application/msedge.exe"),
        Path("Google/Chrome/Application/chrome.exe"),
        Path("Chromium/Application/chrome.exe"),
    ]
    for root in roots:
        if not root:
            continue
        for rel in rels:
            result.append(Path(root) / rel)
    try:
        import winreg  # type: ignore
        for exe in ("msedge.exe", "chrome.exe"):
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                with contextlib.suppress(Exception):
                    with winreg.OpenKey(hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}") as key:
                        value, _kind = winreg.QueryValueEx(key, None)
                        if value:
                            result.append(Path(str(value)))
    except Exception:
        pass
    # Preserve order while removing duplicates.
    seen: set[str] = set()
    unique: list[Path] = []
    for item in result:
        key = os.path.normcase(str(item))
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _find_chromium() -> Path | None:
    for candidate in _chromium_candidates():
        try:
            if candidate.exists() and candidate.is_file():
                return candidate.resolve()
        except Exception:
            continue
    return None


def _app_profile_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or Path.home())
    root = base / "Noxis" / "chromium_app_profiles"
    root.mkdir(parents=True, exist_ok=True)
    # A unique profile forces Chromium to create an independent browser process
    # for this NØXIS run.  Reusing one fixed profile can hand the app window to a
    # stale/background Edge process or fail on a leftover profile lock.
    path = root / f"run-{os.getpid()}-{int(time.time())}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _open_chromium_app(url: str) -> subprocess.Popen | None:
    exe = _find_chromium()
    if exe is None:
        return None
    profile = _app_profile_dir()
    cmd = [
        str(exe),
        f"--app={url}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-mode",
        "--disable-features=msEdgeSidebarV2",
    ]
    creationflags = 0
    if os.name == "nt":
        creationflags = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    runtime_log(f"desktop shell chromium-app exe={exe} profile={profile}")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=str(Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path.cwd()),
        creationflags=creationflags,
        close_fds=(os.name != "nt"),
    )
    try:
        setattr(proc, "_noxis_profile_dir", profile)
    except Exception:
        pass
    return proc


def _open_embedded_webview(url: str) -> tuple[str, None]:
    try:
        import webview  # type: ignore
        api = DesktopApi()
        window = webview.create_window(
            "NØXIS", url, width=1420, height=900, min_size=(420, 460),
            background_color="#06060b", js_api=api,
        )
        api.window = window

        def _browser_rescue() -> None:
            time.sleep(15.0)
            if has_recent_ui_heartbeat(12.0):
                return
            runtime_log("embedded WebView has no UI heartbeat after 15s; opening browser rescue", level="WARNING")
            with contextlib.suppress(Exception):
                webbrowser.open(url)

        threading.Thread(target=_browser_rescue, name="noxis-webview-rescue", daemon=True).start()
        runtime_log("pywebview diagnostic mode start edgechromium")
        try:
            webview.start(gui="edgechromium", debug=False)
        except TypeError:
            webview.start(debug=False)
        runtime_log("pywebview diagnostic mode event loop returned")
        return "embedded", None
    except Exception as exc:
        runtime_log_exception("pywebview diagnostic mode", exc)
        return "failed", None


def open_window(url: str, *, browser: bool = False, embedded: bool = False) -> tuple[str, subprocess.Popen | None]:
    """Open NØXIS without letting Python own the Windows GUI message loop.

    Windows uses the small NOXIS.Quick.exe WinForms/WebView2 host. Python owns
    only the shared core, so opening a window does not reload Python or media
    dependencies. The explicit embedded option remains a diagnostic fallback.
    """
    runtime_log(f"desktop open_window browser={browser} embedded={embedded} url={url}")
    if os.name == "nt" and not embedded:
        from noxis_quick import helper_path
        helper=helper_path()
        if not helper.is_file(): raise RuntimeError("Для запуска окна NOXIS скопируйте всю папку dist, включая NOXIS.Quick.exe и библиотеки WebView2.")
        import urllib.parse
        route='#'+urllib.parse.urlsplit(url).fragment if urllib.parse.urlsplit(url).fragment else ''
        command=[str(helper),'--app']
        if route: command+=['--route',route]
        proc=subprocess.Popen(command,creationflags=0x08000000,close_fds=True)
        return "native",proc
    if browser:
        webbrowser.open(url)
        return "browser",None
    if embedded:
        mode, proc = _open_embedded_webview(url)
        if mode != "failed":
            return mode, proc
    webbrowser.open(url)
    return "browser", None


def _wait_for_shell(mode: str, proc: subprocess.Popen | None) -> None:
    if mode == "chromium-app" and proc is not None:
        # A dedicated --user-data-dir normally keeps the root browser process
        # alive for the app window.  If Chromium hands the window to an existing
        # process anyway, lifecycle heartbeats keep the backend alive until the
        # page really closes.
        process_done_at: float | None = None
        while True:
            if proc.poll() is None:
                process_done_at = None
                time.sleep(0.75)
                continue
            if process_done_at is None:
                process_done_at = time.monotonic()
                runtime_log(f"chromium app launcher process exited rc={proc.returncode}; waiting for UI heartbeat")
            if has_recent_ui_heartbeat(5.0):
                time.sleep(1.0)
                continue
            if time.monotonic() - process_done_at >= 8.0:
                profile = getattr(proc, "_noxis_profile_dir", None)
                if profile:
                    try:
                        import shutil
                        shutil.rmtree(Path(profile), ignore_errors=True)
                    except Exception:
                        pass
                return
            time.sleep(0.75)
    elif mode in {"browser","native"}:
        # Browser mode is deliberately a server process; it can be terminated by
        # the tray/console or Ctrl+C.
        while True:
            time.sleep(3600)


def main() -> int:
    ap = argparse.ArgumentParser(description="NØXIS desktop launcher")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--pin", default="")
    ap.add_argument("--browser", action="store_true")
    ap.add_argument("--background", action="store_true", help="start the local core without opening or focusing a window")
    ap.add_argument("--embedded", action="store_true", help="diagnostic: use legacy pywebview host")
    args = ap.parse_args()
    # A resident shell and the normal launcher must share exactly one core.
    # Hold the lock for the lifetime of the owning process, including startup.
    instance_lock = None
    if os.name == 'nt' and getattr(sys, 'frozen', False):
        import json
        import msvcrt
        import urllib.request
        import psutil
        from noxis_integration import root
        def existing_url():
            try:
                item=json.loads((root()/'runtime/integration_server.json').read_text())
                port=int(item['port']);pid=int(item['pid'])
                if not 1024<=port<=65535 or Path(psutil.Process(pid).exe()).resolve()!=Path(sys.executable).resolve(): return ''
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/api/noxis/integration/ping',timeout=.5) as response:
                    info=json.load(response)
                return f'http://127.0.0.1:{port}/' if info.get('app')=='NOXIS' and info.get('pid')==pid else ''
            except (OSError,ValueError,KeyError,psutil.Error): return ''
        active=existing_url()
        if not active:
            directory=root()/'runtime';directory.mkdir(parents=True,exist_ok=True)
            instance_lock=(directory/'desktop_core.lock').open('a+b')
            if instance_lock.seek(0,2)==0: instance_lock.write(b'0');instance_lock.flush()
            instance_lock.seek(0)
            try: msvcrt.locking(instance_lock.fileno(),msvcrt.LK_NBLCK,1)
            except OSError:
                instance_lock.close();instance_lock=None
                for _ in range(180):
                    active=existing_url()
                    if active: break
                    time.sleep(.5)
                if not active: raise RuntimeError('Ядро NOXIS запускается, но пока не отвечает. Повторите запуск.')
        if active:
            if not args.background:
                route=os.environ.pop('NOXIS_START_ROUTE','')
                open_window(active+route,browser=args.browser,embedded=args.embedded)
            if instance_lock: instance_lock.close()
            return 0
    httpd, url, pin = start_server(args.host, args.port, args.pin or None)
    print("[OK] NØXIS:", url, flush=True)
    print("[OK] PIN:", pin or "first-run setup required", flush=True)
    try:
        start_route = os.environ.pop("NOXIS_START_ROUTE", "")
        mode, proc = ("browser",None) if args.background else open_window(url + start_route, browser=args.browser, embedded=args.embedded)
        runtime_log(f"desktop shell mode={mode}")
        _wait_for_shell(mode, proc)
    except KeyboardInterrupt:
        pass
    finally:
        with contextlib.suppress(Exception):
            httpd.shutdown()
        with contextlib.suppress(Exception):
            httpd.server_close()
        with contextlib.suppress(Exception):
            noxis_lan.stop()
        if instance_lock: instance_lock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
