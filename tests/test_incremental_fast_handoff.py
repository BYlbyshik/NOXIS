from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.db_repository import repository
from tgexport_core.download_queue import DownloadQueueWorker


def test_deferred_integrity_hash_does_not_block_media_completion(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.download_queue as dq

    repo = repository(tmp_path / "state.db")
    repo.remember_export_target(
        session_name="s", target_ref="-100123", chat_id=123, chat_title="T", kind="channel"
    )
    repo.record_message(
        session_name="s", chat_id=123, message_id=7, target_ref="-100123", text="", has_media=True
    )
    out = tmp_path / "media" / "7.bin"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(b"payload-for-hash")
    repo.queue_media_job(
        session_name="s", chat_id=123, message_id=7, target_ref="-100123",
        media_kind="document", file_name="7.bin", file_path=str(out), file_size=out.stat().st_size,
    )
    job = repo.claim_download_jobs(limit=1, worker_id="test", session_name="s")[0]
    cfg = SimpleNamespace(media_retry_limit=3, media_retry_base_sec=1, network_wait_interval_sec=1, downloads_dir=tmp_path)
    monkeypatch.setattr(dq, "load_config", lambda: cfg)

    calls: list[str] = []

    def fake_hash(path: Path) -> str:
        calls.append(str(path))
        return "a" * 64

    worker = DownloadQueueWorker(repo=repo)
    monkeypatch.setattr(worker, "_sha256", fake_hash)

    result = asyncio.run(worker._process_job(object(), job, defer_integrity_hash=True))
    assert result == "downloaded"
    assert calls == []
    with repo.connect() as con:
        before = con.execute("SELECT sha256 FROM tg_media WHERE message_id=7").fetchone()[0]
    assert not before

    stats = asyncio.run(worker.flush_deferred_hashes())
    assert stats == {"hashed": 1, "failed": 0}
    assert calls == [str(out)]
    with repo.connect() as con:
        after = con.execute("SELECT sha256 FROM tg_media WHERE message_id=7").fetchone()[0]
    assert after == "a" * 64


def test_known_target_uses_input_peer_fast_path_without_full_entity_rpc(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.incremental_export as inc

    repo = repository(tmp_path / "state.db")
    repo.remember_export_target(
        session_name="main",
        target_ref="-1000000000123",
        chat_id=123,
        chat_title="Cached channel",
        username="cached_channel",
        kind="channel",
        member_count=55,
    )
    cfg = SimpleNamespace(exports_dir=tmp_path / "exports", network_wait_interval_sec=1, raw={})
    traffic = SimpleNamespace(download_batch_size=20, download_parallel=2)
    monkeypatch.setattr(inc, "load_config", lambda: cfg)
    monkeypatch.setattr(inc, "load_traffic_settings", lambda: traffic)
    monkeypatch.setattr(inc, "marked_peer_id", lambda peer: -1_000_000_000_000 - int(peer.id))

    InputPeerChannel = type("InputPeerChannel", (), {})
    peer = InputPeerChannel()
    peer.id = 123
    calls = {"peer": 0, "entity": 0}

    async def fake_peer(_client, ref, **_kwargs):
        calls["peer"] += 1
        assert str(ref) == "-1000000000123"
        return peer

    async def forbidden_entity(*_args, **_kwargs):
        calls["entity"] += 1
        raise AssertionError("full entity RPC must not be used for a cached target")

    monkeypatch.setattr(inc, "resolve_input_peer", fake_peer)
    monkeypatch.setattr(inc, "resolve_entity", forbidden_entity)
    monkeypatch.setattr(inc, "_render_incremental_html", lambda *_args, **_kwargs: None)

    class Client:
        async def is_user_authorized(self):
            return True

        def iter_messages(self, _peer, *, min_id: int, reverse: bool):
            assert reverse is True

            async def gen():
                if False:
                    yield None

            return gen()

    result = asyncio.run(
        inc.IncrementalExporter(repo=repo).run(
            inc.IncrementalOptions(
                session_name="main",
                target_refs=["-1000000000123"],
                download_media=False,
            ),
            client_override=Client(),
        )
    )
    assert result.ok is True
    assert calls == {"peer": 1, "entity": 0}
