from __future__ import annotations

import asyncio

import tgexport_core.entity_resolver as resolver
from tgexport_core.entity_resolver import resolve_entity, resolve_input_peer


class InputPeerChannel:
    def __init__(self, channel_id: int) -> None:
        self.channel_id = channel_id


class Channel:
    def __init__(self, channel_id: int, title: str = "Channel") -> None:
        self.id = channel_id
        self.title = title
        self.username = "channel_name"


class FakeSession:
    def __init__(self, cached=None) -> None:
        self.cached = dict(cached or {})
        self.calls: list[object] = []

    def get_input_entity(self, value):
        self.calls.append(value)
        if value in self.cached:
            return self.cached[value]
        raise ValueError("not cached")


class FakeClient:
    def __init__(self, cached=None, error=None, entities=None) -> None:
        self.session = FakeSession(cached)
        self.get_calls: list[object] = []
        self.error = error
        self.entities = dict(entities or {})

    async def get_entity(self, target):
        self.get_calls.append(target)
        if self.error is not None:
            raise self.error
        if target in self.entities:
            return self.entities[target]
        if isinstance(target, InputPeerChannel):
            return Channel(target.channel_id)
        return ("network", target)


def run(coro):
    return asyncio.run(coro)


def test_known_numeric_full_entity_cache_without_network() -> None:
    cached = Channel(123456789)
    client = FakeClient({123456789: cached})
    result = run(resolve_entity(client, 123456789, username="should_not_resolve"))
    assert result is cached
    assert client.get_calls == []


def test_cached_input_peer_is_upgraded_to_full_entity() -> None:
    peer = InputPeerChannel(123456789)
    client = FakeClient({123456789: peer})
    result = run(resolve_entity(client, 123456789))
    assert isinstance(result, Channel)
    assert result.id == 123456789
    assert client.get_calls == [peer]


def test_resolve_input_peer_keeps_cache_only_path() -> None:
    peer = InputPeerChannel(123456789)
    client = FakeClient({123456789: peer})
    result = run(resolve_input_peer(client, 123456789))
    assert result is peer
    assert client.get_calls == []


def test_numeric_id_uses_direct_integer_before_username() -> None:
    client = FakeClient()
    result = run(resolve_entity(client, "123456789", username="stored_name", allow_username_fallback=True))
    assert result == ("network", 123456789)
    assert client.get_calls == [123456789]


def test_known_channel_checks_marked_cache_first_and_upgrades() -> None:
    raw = 123456789
    marked = -(1_000_000_000_000 + raw)
    peer = InputPeerChannel(raw)
    client = FakeClient({marked: peer})
    result = run(resolve_entity(client, raw, kind="channel", username="chan"))
    assert isinstance(result, Channel)
    assert result.id == raw
    assert client.session.calls[0] == marked
    assert client.get_calls == [peer]


def test_marked_channel_id_from_selector_is_upgraded() -> None:
    raw = 3643471680
    marked = -(1_000_000_000_000 + raw)
    peer = InputPeerChannel(raw)
    client = FakeClient({marked: peer})
    result = run(resolve_entity(client, marked))
    assert isinstance(result, Channel)
    assert result.id == raw
    assert client.session.calls == [marked]
    assert client.get_calls == [peer]


def test_legacy_group_does_not_blindly_add_channel_marker() -> None:
    cached = Channel(123456789)
    client = FakeClient({123456789: cached})
    result = run(resolve_entity(client, 123456789, kind="group"))
    assert result is cached
    assert client.session.calls == [123456789]


def test_explicit_username_resolution_is_allowed() -> None:
    client = FakeClient()
    result = run(resolve_entity(client, "@explicit_user"))
    assert result == ("network", "@explicit_user")
    assert client.get_calls == ["@explicit_user"]


def test_floodwait_is_propagated_without_retry() -> None:
    FloodWaitError = type("FloodWaitError", (RuntimeError,), {})
    exc = FloodWaitError("wait")
    exc.seconds = 42
    client = FakeClient(error=exc)
    try:
        run(resolve_entity(client, "@limited"))
    except FloodWaitError as got:
        assert got is exc
    else:
        raise AssertionError("FloodWaitError was not propagated")
    assert client.get_calls == ["@limited"]


def test_cached_input_peer_floodwait_is_not_retried_by_raw_id() -> None:
    FloodWaitError = type("FloodWaitError", (RuntimeError,), {})
    exc = FloodWaitError("wait")
    exc.seconds = 17
    peer = InputPeerChannel(123)
    client = FakeClient(cached={-1000000000123: peer}, error=exc)
    try:
        run(resolve_entity(client, -1000000000123))
    except FloodWaitError as got:
        assert got is exc
    else:
        raise AssertionError("FloodWaitError was not propagated")
    assert client.get_calls == [peer]


def test_id_first_setting_can_be_explicitly_disabled_for_compatibility(monkeypatch) -> None:
    client = FakeClient()
    original = resolver._setting_bool

    def fake_setting(name: str, default: bool) -> bool:
        if name == "telegram_id_first":
            return False
        return original(name, default)

    monkeypatch.setattr(resolver, "_setting_bool", fake_setting)
    result = run(resolve_entity(client, 123456789, username="stored_name", allow_username_fallback=True))
    assert result == ("network", "@stored_name")
    assert client.get_calls == ["@stored_name"]
