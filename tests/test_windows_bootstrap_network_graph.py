from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


def test_system_network_load_uses_non_loopback_and_tracks_rx_tx(monkeypatch) -> None:
    import noxis_core.server as server

    server._NETWORK_LOAD_LAST = None
    server._NETWORK_LOAD_HISTORY = []
    samples = [
        {
            "Ethernet": SimpleNamespace(bytes_recv=1_000, bytes_sent=500),
            "Loopback Pseudo-Interface 1": SimpleNamespace(bytes_recv=900_000, bytes_sent=900_000),
        },
        {
            "Ethernet": SimpleNamespace(bytes_recv=3_000, bytes_sent=1_500),
            "Loopback Pseudo-Interface 1": SimpleNamespace(bytes_recv=1_900_000, bytes_sent=1_900_000),
        },
    ]

    def net_io_counters(pernic: bool = False):
        if pernic:
            return samples.pop(0)
        return SimpleNamespace(bytes_recv=0, bytes_sent=0)

    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(net_io_counters=net_io_counters))
    monotonic_values = iter([10.0, 12.0])
    monkeypatch.setattr(server.time, "monotonic", lambda: next(monotonic_values))
    monkeypatch.setattr(server.time, "time", lambda: 1_700_000_000.0)

    first = server._system_network_load(60)
    second = server._system_network_load(60)

    assert first["available"] is True
    assert second["current"]["rx_bps"] == 1000.0
    assert second["current"]["tx_bps"] == 500.0
    assert len(second["samples"]) == 2


def test_windows_launcher_uses_tuned_http_server_and_defers_optional_services() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "noxis_webview_entry.py").read_text(encoding="utf-8")
    assert "NoxisHTTPServer((host, port), NoxisHandler)" in source
    assert "noxis-optional-services" in source
    assert "ThreadingHTTPServer((host, port), NoxisHandler)" not in source


def test_frontend_first_paint_does_not_wait_for_local_api_or_telegram() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    marker = "// Windows/WebView safe bootstrap"
    pos = source.index(marker)
    tail = source[pos:]
    assert tail.index("renderNav();render();") < tail.index("await loadBase()")
    assert "AbortController" in source
    assert "timeoutMs:5000" in source
    assert "setTimeout(()=>{state.liveStartTimer=null;reportLifecycle" in source


def test_tasks_page_contains_lightweight_network_graph() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    assert "id=\"taskNetworkGraph\"" in source
    assert "/api/noxis/network/load?limit=60" in source
    assert "NØXIS TG" in source
    assert "startTaskNetworkPolling" in source
