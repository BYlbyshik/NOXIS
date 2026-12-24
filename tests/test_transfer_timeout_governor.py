from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.download_queue import DownloadQueueWorker
from tgexport_core.traffic import _profile_defaults


def test_max_profile_avoids_old_24_rpc_getfile_burst() -> None:
    cfg = _profile_defaults("max")
    assert cfg["download_parallel"] == 6
    assert cfg["turbo_media_streams"] == 6
    assert cfg["turbo_stream_budget"] == 12
    assert cfg["transfer_request_retries"] == 1
    assert cfg["request_retries"] <= 5


def test_download_client_uses_fast_fail_getfile_retries(monkeypatch, tmp_path: Path) -> None:
    import tgexport_core.telegram_client as tc
    import tgexport_core.download_queue as dq

    captured = {}

    class FakeClient:
        pass

    async def fake_connect(session_base, api_id, api_hash, *, base_kwargs=None, proxy_settings=None, log=None):
        captured["session_base"] = session_base
        captured["api_id"] = api_id
        captured["api_hash"] = api_hash
        captured["base_kwargs"] = dict(base_kwargs or {})
        return FakeClient()

    monkeypatch.setattr(tc, "connect_telegram_client", fake_connect)
    monkeypatch.setattr(dq, "session_path", lambda _name: tmp_path / "main.session")

    cfg = SimpleNamespace(
        api_id=123,
        api_hash="abc",
        raw={},
        network_wait_interval_sec=1,
    )
    traffic = SimpleNamespace(
        request_retries=8,
        transfer_request_retries=1,
        connection_retries=10,
        flood_sleep_threshold=120,
    )

    client = asyncio.run(DownloadQueueWorker()._connect_session("main", cfg, traffic))
    assert isinstance(client, FakeClient)
    # Crucial regression check: the old MAX profile passed request_retries=8
    # directly to the file-transfer client, causing one GetFile timeout to be
    # retried internally many times before NØXIS could downshift Turbo.
    assert captured["base_kwargs"]["request_retries"] == 1
    assert captured["base_kwargs"]["connection_retries"] == 10
    assert captured["base_kwargs"]["receive_updates"] is False


def test_getfile_timeout_halves_worker_turbo_cap() -> None:
    worker = DownloadQueueWorker()
    assert worker._effective_turbo_streams(8) == 8
    assert worker._turbo_timeout(8) == 4
    assert worker._effective_turbo_streams(8) == 4
    assert worker._turbo_timeout(4) == 2
    assert worker._effective_turbo_streams(8) == 2
