from __future__ import annotations

import asyncio
from pathlib import Path

from noxis_core.server import NoxisHandler, _AiLanHandler
from tgexport_core.download_queue import DownloadQueueWorker
from tgexport_core.transfer_pool import TelegramTransferPool
from tgexport_core.network_resilience import is_network_error, is_telegram_file_timeout


def test_noxis_handler_owns_live_sse_and_frontend_has_poll_fallback() -> None:
    assert hasattr(NoxisHandler, "_stream_live_events")
    assert hasattr(NoxisHandler, "_live_poll")
    # The AI LAN microserver must not accidentally own the main WebView SSE route.
    assert not hasattr(_AiLanHandler, "_stream_live_events")
    app = (Path(__file__).resolve().parents[1] / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    assert "/api/noxis/live/poll" in app
    assert "startNoxisLivePolling" in app
    assert "task_changed" in app
    assert "traffic_changed" in app


def test_getfile_timeout_is_not_misclassified_as_total_network_outage() -> None:
    exc = TimeoutError(
        "Timeout while fetching data (caused by InvokeWithoutUpdatesRequest(GetFileRequest))"
    )
    assert is_telegram_file_timeout(exc) is True
    assert is_network_error(exc) is False
    assert is_network_error(ConnectionError("network is unreachable")) is True


def test_turbo_cancels_sibling_getfile_streams_after_first_timeout(tmp_path: Path) -> None:
    class FakeClient:
        def __init__(self) -> None:
            self.cancelled = False

        def iter_download(self, _msg, *, offset: int, **_kwargs):
            async def gen():
                if offset == 0:
                    await asyncio.sleep(0.01)
                    raise TimeoutError(
                        "Timeout while fetching data (caused by InvokeWithoutUpdatesRequest(GetFileRequest))"
                    )
                try:
                    await asyncio.sleep(30)
                    yield b"x" * (512 * 1024)
                except asyncio.CancelledError:
                    self.cancelled = True
                    raise
            return gen()

    async def run() -> None:
        failing = FakeClient()
        sibling = FakeClient()
        pool = TelegramTransferPool(object(), max_connections=2)
        pool._clients = [failing, sibling]
        pool._available.put_nowait(0)
        pool._available.put_nowait(1)
        async def no_recycle(_indices, _reason=""):
            return None
        pool._recycle = no_recycle  # type: ignore[method-assign]
        try:
            await pool.download_striped(
                object(),
                tmp_path / "file.part",
                file_size=1024 * 1024,
                streams=2,
                progress_callback=lambda _current, _total: None,
            )
        except TimeoutError:
            pass
        else:
            raise AssertionError("expected GetFile timeout")
        assert sibling.cancelled is True

    asyncio.run(run())
