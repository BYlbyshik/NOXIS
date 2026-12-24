from __future__ import annotations

import asyncio
import pytest
import noxis_messenger_live as messenger_live

from noxis_messenger_live import NoxisMessengerLiveCoordinator
from tgexport_core.telegram_live import TelegramLiveManager


@pytest.fixture(autouse=True)
def isolated_live_manager(monkeypatch):
    # These tests exercise queue/dedup semantics, independently of a session
    # selected by an earlier connection/incremental test in the same process.
    manager = TelegramLiveManager()
    monkeypatch.setattr(messenger_live, 'telegram_live_manager', lambda: manager)
    return manager


def test_hints_from_a_different_selected_session_are_rejected(isolated_live_manager):
    isolated_live_manager._desired_session = 'current'
    coordinator = NoxisMessengerLiveCoordinator()
    coordinator._on_telegram_live_event({'type':'noxis_messenger_hint','session':'old','peer_uid':'peer','object_id':'old-event'})
    assert coordinator._queue.qsize() == 0


def test_telegram_manager_listener_registry_does_not_accumulate_duplicates() -> None:
    manager = TelegramLiveManager()
    callback = lambda event: None
    manager.add_listener(callback)
    manager.add_listener(callback)
    assert len(manager._listeners) == 1
    manager.remove_listener(callback)
    assert manager._listeners == []


def test_internal_live_hint_is_deduplicated_before_queue() -> None:
    coordinator = NoxisMessengerLiveCoordinator()
    event = {
        "type": "noxis_messenger_hint",
        "session": "s",
        "peer_uid": "peer",
        "cursor": 100,
        "object_id": "object-123",
    }
    coordinator._on_telegram_live_event(event)
    coordinator._on_telegram_live_event(event)
    assert coordinator._queue.qsize() == 1




def test_live_hints_for_same_peer_are_coalesced_into_one_batch_marker() -> None:
    coordinator = NoxisMessengerLiveCoordinator()
    first = {
        "type": "noxis_messenger_hint",
        "session": "s",
        "peer_uid": "peer",
        "cursor": 101,
        "object_id": "object-101",
    }
    second = {
        "type": "noxis_messenger_hint",
        "session": "s",
        "peer_uid": "peer",
        "cursor": 102,
        "object_id": "object-102",
    }
    coordinator._on_telegram_live_event(first)
    coordinator._on_telegram_live_event(second)
    assert coordinator._queue.qsize() == 1
    assert sum(len(items) for items in coordinator._pending_peer_hints.values()) == 2

def test_reconnect_fallback_event_is_accepted_as_single_pipeline_event() -> None:
    coordinator = NoxisMessengerLiveCoordinator()
    coordinator._on_telegram_live_event({"type": "telegram_live_fallback_sync", "session": "s"})
    assert coordinator._queue.qsize() == 1


def test_live_disconnect_releases_owned_session_guard() -> None:
    manager = TelegramLiveManager()

    class Guard:
        released = False

        def __exit__(self, exc_type, exc, tb):
            self.released = True

    class Client:
        def __init__(self) -> None:
            self._noxis_live_guard = Guard()
            self.disconnected = False

        async def disconnect(self) -> None:
            self.disconnected = True

    client = Client()
    guard = client._noxis_live_guard
    manager._client = client
    manager._connected_session = "s"
    asyncio.run(manager._disconnect_current("test"))

    assert client.disconnected is True
    assert guard.released is True
    assert manager._client is None
    assert manager._connected_session == ""
