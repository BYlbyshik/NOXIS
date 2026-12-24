from __future__ import annotations

import asyncio
from types import SimpleNamespace

from tgexport_core.download_queue import DownloadQueueWorker


class _Session:
    filename = "fake.session"

    def get_input_entity(self, value):
        return None


class _Client:
    def __init__(self) -> None:
        self.session = _Session()
        self.entity_calls = []
        self.message_calls = []

    async def get_entity(self, value):
        self.entity_calls.append(value)
        return SimpleNamespace(id=777)

    async def get_messages(self, peer, ids):
        self.message_calls.append((peer, list(ids) if isinstance(ids, (list, tuple)) else ids))
        if isinstance(ids, (list, tuple)):
            return [SimpleNamespace(id=int(mid)) for mid in ids]
        return SimpleNamespace(id=int(ids))


class _Repo:
    def service_log(self, *_args, **_kwargs):
        return None


def test_downloader_prefetch_resolves_target_once_and_batches_messages():
    worker = DownloadQueueWorker(repo=_Repo())
    client = _Client()
    jobs = [
        {"id": 1, "target_ref": "-1000000000777", "chat_id": -1000000000777, "message_id": 101},
        {"id": 2, "target_ref": "-1000000000777", "chat_id": -1000000000777, "message_id": 102},
        {"id": 3, "target_ref": "-1000000000777", "chat_id": -1000000000777, "message_id": 103},
    ]
    cfg = SimpleNamespace(network_wait_interval_sec=1)

    contexts = asyncio.run(worker._prefetch_job_contexts(client, jobs, cfg=cfg))

    assert len(client.entity_calls) == 1
    assert len(client.message_calls) == 1
    assert client.message_calls[0][1] == [101, 102, 103]
    assert sorted(contexts) == [1, 2, 3]
    assert [contexts[i][1].id for i in [1, 2, 3]] == [101, 102, 103]
