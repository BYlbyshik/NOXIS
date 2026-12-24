from __future__ import annotations

import asyncio
from pathlib import Path

import tgexport_core.download_queue as download_queue
from tgexport_core.download_queue import DownloadQueueWorker
from tgexport_core.transfer_pool import TelegramTransferPool, TransferPoolUnavailable


class _Repo:
    def service_log(self, *_args, **_kwargs):
        return None


class _IdleClient:
    async def disconnect(self):
        return None


def test_multilane_waiter_never_holds_partial_lease_when_active_lanes_retire() -> None:
    async def run() -> None:
        pool = TelegramTransferPool(object(), max_connections=12, lease_timeout=1.0)
        # Lanes 0..7 model an active 8-stripe file. Lanes 8..11 are free.
        pool._clients = [_IdleClient() for _ in range(12)]
        for idx in range(8, 12):
            pool._available.put_nowait(idx)

        waiter = asyncio.create_task(pool._lease(8))
        await asyncio.sleep(0.05)

        # Regression assertion: the old code consumed these four lanes and then
        # waited forever for four more while holding _lease_lock.
        assert pool._available.qsize() == 4
        assert waiter.done() is False

        # The active transfer fails and retires all eight of its lanes. A robust
        # waiter must immediately shrink to the four still-healthy free lanes.
        for idx in range(8):
            pool._clients[idx] = None

        leased = await asyncio.wait_for(waiter, timeout=0.5)
        assert leased == [8, 9, 10, 11]
        pool._release(leased)

    asyncio.run(run())



def test_waiter_fails_fast_when_every_active_lane_is_retired() -> None:
    async def run() -> None:
        pool = TelegramTransferPool(object(), max_connections=8, lease_timeout=1.0)
        pool._clients = [_IdleClient() for _ in range(8)]

        waiter = asyncio.create_task(pool._lease(8))
        await asyncio.sleep(0.05)
        assert waiter.done() is False

        for idx in range(8):
            pool._clients[idx] = None

        try:
            await asyncio.wait_for(waiter, timeout=0.5)
        except TransferPoolUnavailable as exc:
            assert "no healthy transfer connections" in str(exc)
        else:
            raise AssertionError("retired pool waiter must fail instead of hanging")

        # Most important invariant for the real failure: the lease lock is no
        # longer held forever, so a native/primary fallback can continue.
        assert pool._lease_lock.locked() is False

    asyncio.run(run())

def test_striped_no_progress_watchdog_aborts_instead_of_hanging(tmp_path: Path) -> None:
    class StuckClient:
        def __init__(self) -> None:
            self.cancelled = False
            self.disconnected = False

        def iter_download(self, _msg, **_kwargs):
            async def gen():
                try:
                    await asyncio.sleep(30)
                    yield b"x"
                except asyncio.CancelledError:
                    self.cancelled = True
                    raise
            return gen()

        async def disconnect(self):
            self.disconnected = True

    async def run() -> None:
        one = StuckClient()
        two = StuckClient()
        pool = TelegramTransferPool(object(), max_connections=2)
        pool.stall_timeout = 0.05
        pool._clients = [one, two]
        pool._available.put_nowait(0)
        pool._available.put_nowait(1)

        try:
            await asyncio.wait_for(
                pool.download_striped(
                    object(),
                    tmp_path / "stuck.part",
                    file_size=1024 * 1024,
                    streams=2,
                    progress_callback=lambda _cur, _total: None,
                ),
                timeout=1.0,
            )
        except TransferPoolUnavailable as exc:
            assert "no progress" in str(exc)
        else:
            raise AssertionError("expected transfer-pool stall watchdog")

        assert one.cancelled is True
        assert two.cancelled is True
        assert one.disconnected is True
        assert two.disconnected is True

    asyncio.run(run())


def test_primary_fallback_can_bypass_collapsed_transfer_pool(monkeypatch, tmp_path: Path) -> None:
    def forbidden_pool(*_args, **_kwargs):
        raise AssertionError("collapsed transfer pool must not be re-entered")

    monkeypatch.setattr(download_queue, "get_transfer_pool", forbidden_pool)

    class Client:
        async def download_media(self, _message, *, file: str, progress_callback=None):
            target = Path(file)
            target.write_bytes(b"primary-ok")
            if progress_callback:
                progress_callback(10, 10)
            return str(target)

    worker = DownloadQueueWorker(repo=_Repo())
    target = tmp_path / "primary.part"
    result = asyncio.run(
        worker._download_media_native(
            Client(), object(), target, lambda _c, _t: None, prefer_pool=False, stall_timeout=1.0
        )
    )
    assert Path(result).read_bytes() == b"primary-ok"
