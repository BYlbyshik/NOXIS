from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path


def test_waiting_session_guard_queues_same_process_owner(tmp_path: Path) -> None:
    from session_guard import exclusive_session

    session = tmp_path / "queue.session"
    session.write_bytes(b"")
    first_acquired = threading.Event()
    release_first = threading.Event()
    second_acquired = threading.Event()
    errors: list[BaseException] = []

    def first() -> None:
        try:
            with exclusive_session(session, owner="first", wait=False, coordinate_live=False):
                first_acquired.set()
                release_first.wait(3.0)
        except BaseException as exc:  # pragma: no cover - diagnostic capture
            errors.append(exc)

    def second() -> None:
        try:
            assert first_acquired.wait(2.0)
            with exclusive_session(session, owner="second", wait=True, timeout=0.1, coordinate_live=False):
                second_acquired.set()
        except BaseException as exc:  # pragma: no cover - diagnostic capture
            errors.append(exc)

    t1 = threading.Thread(target=first, daemon=True)
    t2 = threading.Thread(target=second, daemon=True)
    t1.start()
    assert first_acquired.wait(2.0)
    t2.start()
    time.sleep(0.15)
    assert not second_acquired.is_set(), "second owner must wait, not steal the SQLite session"
    release_first.set()
    t1.join(2.0)
    t2.join(2.0)
    assert not errors
    assert second_acquired.is_set(), "wait=True should queue instead of raising session busy"


def test_incremental_sync_reuses_unified_live_client(monkeypatch) -> None:
    import tgexport_core.incremental_export as incremental
    import tgexport_core.telegram_live as telegram_live

    fake_client = object()
    seen: dict[str, object] = {}

    async def fake_run(self, options, *, client_override=None):
        seen["client"] = client_override
        return incremental.IncrementalResult(
            ok=True,
            status="done",
            run_uuid="test",
            session_name=options.session_name,
            targets=list(options.target_refs),
            output_paths=[],
            warnings=[],
        )

    class FakeLive:
        def desired_session(self):
            return "main"

        def ensure_session(self, session_name):
            seen["ensured"] = session_name
            return 1

        def wait_until_ready(self, session_name, timeout=12.0):
            seen["ready"] = session_name
            return True

        def run_with_client(self, callback, *, timeout, session_name):
            seen["session"] = session_name
            return asyncio.run(callback(fake_client, session_name))

    monkeypatch.setattr(incremental.IncrementalExporter, "run", fake_run)
    monkeypatch.setattr(telegram_live, "manager", lambda: FakeLive())

    result = incremental.run_incremental_sync(
        incremental.IncrementalOptions(session_name="main", target_refs=["-1001"])
    )
    assert result.ok
    assert seen["client"] is fake_client
    assert seen["session"] == "main"


def test_catchup_security_settings_are_exposed_and_android_stays_webview() -> None:
    from tgexport_core.server_dashboard import _config_schema

    keys = {row["key"] for row in _config_schema()}
    assert "incremental_encrypt_enabled" in keys
    assert "incremental_meta_enabled" in keys

    root = Path(__file__).resolve().parents[1]
    app_js = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    assert 'id="incrementalEncrypt"' in app_js
    assert 'id="incrementalMeta"' in app_js
    assert "encrypt_export" in app_js and "embed_meta" in app_js

    buildozer = (root / "buildozer.spec").read_text(encoding="utf-8", errors="replace")
    activity = (root / "android" / "java" / "com" / "kgstudio" / "noxis" / "NoxisActivity.java").read_text(encoding="utf-8", errors="replace")
    assert "p4a.bootstrap = webview" in buildozer
    assert "WebView" in activity


def test_repeated_hidden_meta_replaces_previous_record(tmp_path: Path) -> None:
    from crypto4_core import gen_key, list_embedded_payloads
    from export_runner import _embed_hidden_meta

    carrier = tmp_path / "media.bin"
    carrier.write_bytes(b"ORIGINAL-MEDIA")
    key = gen_key()

    assert _embed_hidden_meta(carrier, {"revision": 1}, key, None)
    first = list_embedded_payloads(str(carrier))
    assert first.ok
    assert [row["tag"] for row in first.records] == ["TgExportMeta"]

    assert _embed_hidden_meta(carrier, {"revision": 2}, key, None)
    second = list_embedded_payloads(str(carrier))
    assert second.ok
    assert len(second.records) == 1
    assert second.records[0]["tag"] == "TgExportMeta"


def test_desktop_backend_supervisor_restarts_unexpected_listener(monkeypatch) -> None:
    import noxis_webview_entry as launcher

    created: list[object] = []
    second_running = threading.Event()

    class FakeServer:
        def __init__(self, generation: int):
            self.generation = generation
            self.server_address = ("127.0.0.1", 8090)
            self._stop = threading.Event()
            self._noxis_intentional_shutdown = False

        def serve_forever(self, poll_interval=0.25):
            if self.generation == 1:
                return
            second_running.set()
            self._stop.wait(2.0)

        def shutdown(self):
            self._noxis_intentional_shutdown = True
            self._stop.set()

        def server_close(self):
            pass

    def fake_create(host: str, port: int):
        server = FakeServer(len(created) + 1)
        created.append(server)
        return server

    monkeypatch.setattr(launcher, "_create_http_server", fake_create)
    supervisor = launcher.DesktopServerSupervisor("127.0.0.1", 8090)
    try:
        supervisor.start()
        assert second_running.wait(2.0), "supervisor must recreate a listener that returned unexpectedly"
        assert len(created) >= 2
    finally:
        supervisor.shutdown()
