from __future__ import annotations

import asyncio

from tgexport_core.session_manager import _GuardedSessionClient


class FakeGuard:
    def __init__(self) -> None:
        self.exits = 0

    def __exit__(self, exc_type, exc, tb) -> None:
        self.exits += 1


class FakeClient:
    def __init__(self) -> None:
        self.disconnects = 0
        self.value = 123

    async def disconnect(self) -> str:
        self.disconnects += 1
        return "ok"


def test_guarded_session_client_releases_guard_exactly_once() -> None:
    raw = FakeClient()
    guard = FakeGuard()
    client = _GuardedSessionClient(raw, guard)

    assert client.value == 123
    assert asyncio.run(client.disconnect()) == "ok"
    assert asyncio.run(client.disconnect()) == "ok"
    assert raw.disconnects == 2
    assert guard.exits == 1
