from __future__ import annotations

import asyncio
from pathlib import Path

import tgexport_core.download_queue as download_queue
from tgexport_core.download_queue import DownloadQueueWorker
from tgexport_core.transfer_pool import TransferPoolUnavailable


class _Repo:
    def service_log(self, *_args, **_kwargs):
        return None


class _Pool:
    async def download_native(self, *_args, **_kwargs):
        raise TransferPoolUnavailable("test lane unavailable")


class _Client:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def download_media(self, _message, *, file: str, progress_callback=None):
        self.calls.append("message")
        target = Path(file)
        target.write_bytes(b"fallback-ok")
        if progress_callback is not None:
            progress_callback(len(b"fallback-ok"), len(b"fallback-ok"))
        return str(target)


def test_native_download_immediately_falls_back_to_primary_client(monkeypatch, tmp_path):
    monkeypatch.setattr(download_queue, "get_transfer_pool", lambda *_args, **_kwargs: _Pool())
    worker = DownloadQueueWorker(repo=_Repo())
    client = _Client()
    output = tmp_path / "media.part"
    progress: list[tuple[int, int]] = []

    result = asyncio.run(
        worker._download_media_native(
            client,
            object(),
            output,
            lambda current, total: progress.append((int(current), int(total))),
        )
    )

    assert Path(result) == output
    assert output.read_bytes() == b"fallback-ok"
    assert client.calls == ["message"]
    assert progress[-1] == (len(b"fallback-ok"), len(b"fallback-ok"))
