from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_frontend_retries_safe_local_fetches_without_retrying_posts_by_default() -> None:
    app = (ROOT / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    assert "function noxisLocalFetch" in app
    assert "window.noxisLocalFetch=noxisLocalFetch" in app
    assert "safe?2:0" in app
    assert "Локальный NØXIS backend временно не ответил" in app
    assert "timeoutMs||15000" in app


def test_bridge_uses_shared_resilient_transport() -> None:
    bridge = (ROOT / "noxis_frontend" / "noxis_bridge.js").read_text(encoding="utf-8")
    assert "window.noxisLocalFetch" in bridge
    assert "const fetcher" in bridge


def test_runtime_diagnostics_keep_telethon_at_warning() -> None:
    source = (ROOT / "noxis_runtime_diagnostics.py").read_text(encoding="utf-8")
    assert 'logging.getLogger(noisy_name).setLevel(logging.WARNING)' in source
    assert '"telethon.client.downloads"' in source


def test_http_server_ignores_normal_browser_abort_errors() -> None:
    source = (ROOT / "noxis_core" / "server.py").read_text(encoding="utf-8")
    assert "request_queue_size = 256" in source
    assert "ConnectionAbortedError" in source
    assert "{10053, 10054}" in source
