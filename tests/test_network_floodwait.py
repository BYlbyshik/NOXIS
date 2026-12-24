from __future__ import annotations

import asyncio

from tgexport_core.network_resilience import call_with_network_wait


class FloodWaitError(Exception):
    def __init__(self, seconds: int):
        super().__init__(f"wait {seconds}")
        self.seconds = seconds


class _Client:
    pass


def test_call_with_network_wait_retries_after_floodwait(monkeypatch):
    calls = {"n": 0}
    sleeps = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    async def operation():
        calls["n"] += 1
        if calls["n"] == 1:
            raise FloodWaitError(4)
        return "ok"

    result = asyncio.run(call_with_network_wait(_Client(), operation))
    assert result == "ok"
    assert calls["n"] == 2
    assert sleeps == [5]
