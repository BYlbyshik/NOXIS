from __future__ import annotations

import http.client
import threading
from pathlib import Path

from noxis_core import server as core_server
from tgexport_core import server_dashboard as dashboard

ROOT = Path(__file__).resolve().parents[1]


def test_local_auth_cookie_is_random_session_not_pin(monkeypatch):
    pin = "2468-test-pin"
    monkeypatch.setattr(dashboard, "_state_pin", lambda refresh_from_config=True: pin)
    monkeypatch.setattr(dashboard, "_setup_required", lambda: False)
    dashboard._WEB_AUTH_SESSIONS.clear()
    token = dashboard._issue_auth_session(pin)
    assert token
    assert pin not in token
    header = dashboard._auth_cookie_header(token)
    assert "tgexport_auth=" in header
    assert pin not in header
    assert "HttpOnly" in header and "SameSite=Strict" in header

    class Handler:
        path = "/api/status"
        headers = {"Cookie": f"tgexport_auth={token}"}

    assert dashboard._is_authorized(Handler()) is True
    dashboard._WEB_AUTH_SESSIONS.clear()
    assert dashboard._is_authorized(Handler()) is False


def test_runtime_csrf_and_local_host_helpers():
    assert core_server._form_csrf_valid({"csrf": core_server._WEB_CSRF_TOKEN}) is True
    assert core_server._form_csrf_valid({"csrf": "wrong"}) is False
    for host in ("localhost:8090", "127.0.0.1:8090", "[::1]:8090"):
        assert core_server.NoxisHandler._local_hostname(host) is True
    for host in ("evil.example", "127.0.0.1.evil.example:8090", "192.168.1.10:8090"):
        assert core_server.NoxisHandler._local_hostname(host) is False


def test_http_security_headers_and_host_rebinding_gate():
    httpd = core_server.NoxisHTTPServer(("127.0.0.1", 0), core_server.NoxisHandler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/noxis-static/app.js", headers={"Host": f"127.0.0.1:{port}"})
        response = conn.getresponse()
        response.read()
        headers = {k.lower(): v for k, v in response.getheaders()}
        assert response.status == 200
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in headers.get("content-security-policy", "")
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/noxis-static/app.js", headers={"Host": "evil.example"})
        response = conn.getresponse()
        response.read()
        assert response.status == 403
        conn.close()

        # Android WebView/p4a may report an opaque bootstrap Origin and even
        # Sec-Fetch-Site: cross-site while the actual connection and Host are
        # loopback. This is legitimate and must not be rejected by Fetch Metadata
        # alone.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "GET",
            "/noxis-static/app.js",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "null",
                "Sec-Fetch-Site": "cross-site",
            },
        )
        response = conn.getresponse()
        response.read()
        assert response.status == 200
        conn.close()

        # localhost and 127.0.0.1 are both trusted aliases for the same loopback
        # application server. A local Referer is enough even if WebView labels
        # the transition as same-site/cross-site.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "GET",
            "/noxis-static/app.js",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Referer": f"http://localhost:{port}/",
                "Sec-Fetch-Site": "same-site",
            },
        )
        response = conn.getresponse()
        response.read()
        assert response.status == 200
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "GET",
            "/noxis-static/app.js",
            headers={"Host": f"127.0.0.1:{port}", "Origin": "https://evil.example"},
        )
        response = conn.getresponse()
        response.read()
        assert response.status == 403
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "GET",
            "/noxis-static/app.js",
            headers={"Host": f"127.0.0.1:{port}", "Referer": "https://evil.example/page"},
        )
        response = conn.getresponse()
        response.read()
        assert response.status == 403
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "POST",
            "/api/noxis/lifecycle",
            body=b"{}",
            headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        response.read()
        assert response.status == 403
        conn.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_frontend_privacy_and_guide_contracts_present():
    app = (ROOT / "noxis_frontend/app.js").read_text(encoding="utf-8")
    css = (ROOT / "noxis_frontend/styles.css").read_text(encoding="utf-8")
    setup = (ROOT / "noxis_frontend/setup.html").read_text(encoding="utf-8")
    assert "X-Noxis-CSRF" in app
    assert "windows-double-alt" in app
    assert "noxis_privacy_locked" in app
    assert "noxis-privacy-shield" in css
    assert "startGuideTour" not in app and "NOXIS_GUIDE_STEPS" not in app
    assert "NoxisHome.view" in app
    assert "Начать инициализацию заново" in app or "Мастер настройки" in (ROOT / "noxis_frontend/settings.js").read_text(encoding="utf-8")
    assert 'name="reinitialize"' in setup
    for route in (
        "home", "telegram-messenger", "noxis-messenger", "telegram-export", "telegram-incremental",
        "telegram-scanner", "telegram-sessions", "crypto-text", "crypto-files", "crypto-archives",
        "crypto-hidden", "data-database", "data-gallery", "data-parser", "ai-models", "lan", "tasks",
        "statistics", "diagnostics", "noxis-updates", "settings", "system-console",
    ):
        assert f"['{route}'" in app


def test_android_flip_privacy_and_webview_hardening_present():
    java = (ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java").read_text(encoding="utf-8")
    for token in (
        "implements SensorEventListener", "TYPE_ACCELEROMETER", "FACE_Z_THRESHOLD", "FLIP_WINDOW_MS",
        "android-flip", "FLAG_SECURE", "setAllowFileAccess(false)", "setAllowUniversalAccessFromFileURLs(false)",
        "MIXED_CONTENT_NEVER_ALLOW", "setSafeBrowsingEnabled(true)", "Block file:, content:, data:, javascript:",
    ):
        assert token in java


def test_auth_html_renders_csrf_field_without_shadowing_html_module():
    body = core_server._auth_html("login", "bad <pin>").decode("utf-8")
    assert 'name="csrf"' in body
    assert core_server._WEB_CSRF_TOKEN in body
    assert 'action="/login"' in body
