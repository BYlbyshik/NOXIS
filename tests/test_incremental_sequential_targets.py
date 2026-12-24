from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.db_repository import repository
from tgexport_core.incremental_export import IncrementalExporter, IncrementalOptions


def test_incremental_finishes_downloads_before_scanning_next_target(tmp_path: Path, monkeypatch) -> None:
    """Catch-up keeps history target-atomic but defers local post-processing."""
    import session_guard
    import tgexport_core.incremental_export as inc
    import tgexport_core.download_queue as dq

    events: list[str] = []
    cfg = SimpleNamespace(exports_dir=tmp_path / "exports", network_wait_interval_sec=1)
    traffic = SimpleNamespace(download_batch_size=20, download_parallel=4)
    monkeypatch.setattr(inc, "load_config", lambda: cfg)
    monkeypatch.setattr(inc, "load_traffic_settings", lambda: traffic)
    monkeypatch.setattr(dq, "load_config", lambda: cfg)
    monkeypatch.setattr(dq, "load_traffic_settings", lambda: traffic)
    monkeypatch.setattr(inc, "session_path", lambda name: tmp_path / f"{name}.session")
    monkeypatch.setattr(inc, "marked_peer_id", lambda entity: -1_000_000_000_000 - int(entity.id))

    @contextmanager
    def no_lock(*_args, **_kwargs):
        yield

    monkeypatch.setattr(session_guard, "exclusive_session", no_lock)

    Channel = type("Channel", (), {})

    def make_entity(ref: str):
        entity = Channel()
        entity.id = abs(int(ref)) - 1_000_000_000_000
        entity.title = f"Channel {entity.id}"
        entity.username = f"channel_{entity.id}"
        entity.megagroup = False
        entity.participants_count = 100
        return entity

    async def fake_resolve(_client, ref, **_kwargs):
        ref = str(ref)
        events.append(f"resolve:{ref}")
        return make_entity(ref)

    monkeypatch.setattr(inc, "resolve_entity", fake_resolve)

    class Client:
        async def is_user_authorized(self):
            return True

        def iter_messages(self, entity, *, min_id: int, reverse: bool):
            assert reverse is True
            ref = str(-1_000_000_000_000 - int(entity.id))
            events.append(f"scan:{ref}")

            async def gen():
                yield SimpleNamespace(
                    id=max(1, int(min_id) + 1),
                    sender=None,
                    date=datetime.now(timezone.utc),
                    message=f"message from {ref}",
                    text=f"message from {ref}",
                    media=object(),
                    file=SimpleNamespace(name="media.bin", ext=".bin", size=1024),
                )

            return gen()

        async def disconnect(self):
            events.append("disconnect")

    client = Client()

    async def fake_connect(*_args, **_kwargs):
        return client

    monkeypatch.setattr(inc, "_connect_resilient", fake_connect)

    drain_calls: dict[str, int] = {}

    async def fake_process_once(self, _client, options):
        ref = str(options.target_refs[0])
        drain_calls[ref] = drain_calls.get(ref, 0) + 1
        if drain_calls[ref] == 1:
            events.append(f"download:{ref}")
            return {"downloaded": 1, "skipped": 0, "failed": 0}
        events.append(f"drained:{ref}")
        return {"downloaded": 0, "skipped": 0, "failed": 0}

    monkeypatch.setattr(dq.DownloadQueueWorker, "process_once_with_client", fake_process_once)
    monkeypatch.setattr(inc, "_render_incremental_html", lambda _repo, **kw: events.append(f"render:{kw['chat_id']}"))

    repo = repository(tmp_path / "state.db")
    exporter = IncrementalExporter(repo=repo)
    refs = ["-1000000000101", "-1000000000202"]
    result = asyncio.run(exporter.run(IncrementalOptions(session_name="main", target_refs=refs, download_media=True)))

    assert result.ok is True
    assert result.indexed_messages == 2
    assert result.downloaded_media == 2

    # Next entity may be pre-resolved while A's transfer lanes are draining,
    # but B history must not be scanned until A is completely drained. Heavy
    # local rendering is postponed until all Telegram targets have finished.
    second_resolve = events.index("resolve:-1000000000202")
    second_scan = events.index("scan:-1000000000202")
    first_render = events.index("render:101")
    assert events.index("scan:-1000000000101") < events.index("download:-1000000000101")
    assert second_resolve < second_scan
    assert events.index("download:-1000000000101") < events.index("drained:-1000000000101") < second_scan
    assert events.index("scan:-1000000000202") < events.index("download:-1000000000202") < events.index("drained:-1000000000202")
    assert events.index("drained:-1000000000202") < first_render
    assert first_render < events.index("render:202")
