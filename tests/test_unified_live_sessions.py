from __future__ import annotations

import asyncio

import pytest

import noxis_bridge_client
from session_guard import SessionInUseError, exclusive_session, session_lock_status
from tgexport_core.telegram_live import TelegramLiveManager, is_internal_bot_source


def test_pause_lease_is_scoped_to_its_session() -> None:
    manager = TelegramLiveManager()
    manager._desired_session = "session_b"
    token_a = manager.acquire_pause("session_a", owner="export")
    token_b = manager.acquire_pause("session_b", owner="scanner")

    assert manager.status()["paused"] is True
    assert manager.status()["paused_sessions"] == {"session_a": 1, "session_b": 1}

    assert manager.release_pause("session_a", token_a) is True
    # Releasing an old session must never unpause the currently selected one.
    assert manager.status()["paused"] is True
    assert manager.status()["paused_sessions"] == {"session_b": 1}

    assert manager.release_pause("session_b", token_b) is True
    assert manager.status()["paused"] is False


def test_stale_disconnect_generation_cannot_drop_new_client() -> None:
    manager = TelegramLiveManager()

    class Guard:
        def __init__(self) -> None:
            self.released = False

        def __exit__(self, exc_type, exc, tb) -> None:
            self.released = True

    class Client:
        def __init__(self) -> None:
            self._noxis_live_guard = Guard()
            self.disconnected = False

        async def disconnect(self) -> None:
            self.disconnected = True

        def remove_event_handler(self, callback) -> None:
            return None

    client = Client()
    manager._client = client
    manager._connected_session = "session_b"
    manager._client_generation = 22

    result = asyncio.run(manager._disconnect_current("stale", expected_generation=21))
    assert result is False
    assert client.disconnected is False
    assert manager._client is client
    assert manager._connected_session == "session_b"


def test_internal_control_packets_are_bound_to_configured_bot() -> None:
    assert is_internal_bot_source(777, 777, 777, 777) is True
    assert is_internal_bot_source(123, 777, 777, 777) is False
    assert is_internal_bot_source(777, 123, 777, 777) is False
    assert is_internal_bot_source(777, 777, 0, 777) is False


def test_same_process_session_guard_reentry_is_rejected(tmp_path) -> None:
    session = tmp_path / "account.session"
    session.write_bytes(b"")
    with exclusive_session(session, owner="first", coordinate_live=False):
        status = session_lock_status(session)
        assert status["held_in_process"] is True
        assert status["owner"] == "first"
        with pytest.raises(SessionInUseError):
            with exclusive_session(session, owner="second", coordinate_live=False):
                pass
    assert session_lock_status(session)["held_in_process"] is False


def test_messenger_session_selection_updates_single_authoritative_session(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_write(values):
        captured.update(values)

    monkeypatch.setattr(noxis_bridge_client, "write_config_values", fake_write)
    monkeypatch.setattr(noxis_bridge_client, "settings", lambda: {"session": "old", "bot_username": "@bot", "display_name": "N"})

    result = noxis_bridge_client.save_settings({"session": "new_account"})
    assert captured["active_session"] == "new_account"
    assert captured["noxis_messenger_session"] == "new_account"
    assert result["session"] == "old"  # fake settings is intentionally static


def test_guarded_tool_waits_for_unified_live_handoff(tmp_path) -> None:
    import threading
    import time
    import session_guard as sg

    session = tmp_path / "handoff.session"
    session.write_bytes(b"")
    lock_id = str(sg._lock_path_for(session))
    with sg._HELD_LOCK:
        sg._HELD[lock_id] = {
            "owner": "NØXIS unified Telegram live",
            "pid": 1,
            "thread": "noxis-telegram-live",
            "acquired_at": int(time.time()),
        }

    def release_live_tail() -> None:
        time.sleep(0.08)
        with sg._HELD_LOCK:
            sg._HELD.pop(lock_id, None)

    thread = threading.Thread(target=release_live_tail)
    thread.start()
    try:
        with exclusive_session(session, owner="exporter", wait=True, timeout=1.0, coordinate_live=True):
            assert session_lock_status(session)["owner"] == "exporter"
    finally:
        thread.join(timeout=1.0)
        with sg._HELD_LOCK:
            sg._HELD.pop(lock_id, None)


def test_pending_connect_can_be_cancelled_by_exact_generation() -> None:
    manager = TelegramLiveManager()
    cleaned = {"value": False}

    async def fake_connect(session_name: str, generation: int) -> bool:
        try:
            await asyncio.Event().wait()
            return True
        finally:
            cleaned["value"] = True

    async def scenario() -> None:
        manager._loop = asyncio.get_running_loop()
        manager._desired_session = "session_a"
        manager._generation = 7
        manager._connect_once = fake_connect  # type: ignore[method-assign]
        running = asyncio.create_task(manager._connect_for_generation("session_a", 7))
        for _ in range(50):
            if manager.status()["connecting"]:
                break
            await asyncio.sleep(0.001)
        assert manager.status()["connecting_session"] == "session_a"
        manager._schedule_cancel_connect("test-switch", expected_generation=7)
        assert await asyncio.wait_for(running, timeout=1.0) is False
        assert cleaned["value"] is True
        assert manager.status()["connecting"] is False

    asyncio.run(scenario())
