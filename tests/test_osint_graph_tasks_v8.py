from __future__ import annotations

import asyncio
import sys
import types as pytypes
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.db_repository import repository
from tgexport_core.osint_store import OsintStore


class User:
    def __init__(self, user_id: int, username: str = "", first_name: str = "", last_name: str = "") -> None:
        self.id = user_id
        self.username = username
        self.first_name = first_name
        self.last_name = last_name


class Channel:
    def __init__(self, channel_id: int, username: str = "", title: str = "") -> None:
        self.id = channel_id
        self.username = username
        self.title = title
        self.megagroup = False
        self.gigagroup = False


def _install_fake_telethon(monkeypatch) -> None:
    telethon = pytypes.ModuleType("telethon")
    tl = pytypes.ModuleType("telethon.tl")

    class GetFullUserRequest:
        def __init__(self, user):
            self.user = user

    class PeerChannel:
        def __init__(self, channel_id: int):
            self.channel_id = channel_id

    tl.functions = SimpleNamespace(users=SimpleNamespace(GetFullUserRequest=GetFullUserRequest))
    tl.types = SimpleNamespace(PeerChannel=PeerChannel)
    telethon.tl = tl
    monkeypatch.setitem(sys.modules, "telethon", telethon)
    monkeypatch.setitem(sys.modules, "telethon.tl", tl)


def test_personal_channel_is_linked_only_from_explicit_user_full(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.osint_service as service

    _install_fake_telethon(monkeypatch)
    store = OsintStore(repository(tmp_path / "state.db"))
    user = User(10, "alice", "Alice")
    channel = Channel(20, "alice_channel", "Alice channel")

    class FakeClient:
        async def __call__(self, request):
            assert request.user is user
            return SimpleNamespace(
                full_user=SimpleNamespace(personal_channel_id=20),
                chats=[channel],
            )

        async def get_entity(self, peer):  # pragma: no cover - fallback should not be needed
            raise AssertionError(f"unexpected fallback: {peer!r}")

    result = asyncio.run(
        service.link_personal_channel_with_client(
            FakeClient(), user, session_name="s", store=store
        )
    )
    assert result["linked"] is True
    assert result["personal_channel_id"] == 20
    assert result["source_key"] == "user:10"
    assert result["target_key"] == "channel:20"

    graph = store.graph(session_name="s")
    assert {row["entity_key"] for row in graph["nodes"]} == {"user:10", "channel:20"}
    edge = next(row for row in graph["edges"] if row["relation"] == "profile_channel")
    assert edge["source_key"] == "user:10"
    assert edge["target_key"] == "channel:20"
    assert edge["evidence_type"] == "telegram_user_full"
    assert edge["evidence_ref"] == "personal_channel_id:20"
    assert float(edge["confidence"]) == 1.0


def test_scanner_can_resolve_profile_channel_without_double_persisting_edge(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.osint_service as service

    _install_fake_telethon(monkeypatch)
    store = OsintStore(repository(tmp_path / "state.db"))
    user = User(11, "bob", "Bob")
    channel = Channel(21, "bob_channel", "Bob channel")

    class FakeClient:
        async def __call__(self, request):
            return SimpleNamespace(full_user=SimpleNamespace(personal_channel_id=21), chats=[channel])

    result = asyncio.run(
        service.link_personal_channel_with_client(
            FakeClient(), user, session_name="s", store=store, persist_edge=False
        )
    )
    assert result["linked"] is True
    assert store.graph(session_name="s")["edges"] == []


def test_corpus_index_emits_live_progress_and_counts(tmp_path: Path, monkeypatch) -> None:
    import tgexport_core.osint_service as service

    store = OsintStore(repository(tmp_path / "state.db"))
    channel = Channel(30, "news", "News")
    sender = User(40, "reader", "Reader")

    class Message:
        def __init__(self, mid: int, text: str) -> None:
            self.id = mid
            self.message = text
            self.raw_text = text
            self.date = datetime(2026, 10, 8, 10, mid, tzinfo=timezone.utc)
            self.sender = sender
            self.from_id = None
            self.media = None
            self.post_author = None
            self.views = 5
            self.forwards = 1

    dialog = SimpleNamespace(entity=channel, name="News")

    class FakeClient:
        async def iter_dialogs(self, limit=5000):
            assert limit == 5000
            yield dialog

        async def iter_messages(self, entity, limit=1000):
            assert entity is channel
            assert limit == 50
            yield Message(1, "one")
            yield Message(2, "two")

    async def fake_with_session(session_name, callback, **kwargs):
        assert session_name == "main"
        return await callback(FakeClient())

    monkeypatch.setattr(service, "OsintStore", lambda: store)
    monkeypatch.setattr(service, "_with_session_client", fake_with_session)
    monkeypatch.setattr(service, "get_paths", lambda: SimpleNamespace(data_root=tmp_path / "data"))

    events: list[dict] = []
    result = asyncio.run(
        service.index_session_messages(
            session_name="main",
            max_per_chat=50,
            progress=lambda payload: events.append(dict(payload)),
        )
    )

    assert result["dialogs_scanned"] == 1
    assert result["messages_indexed"] == 2
    assert any(e.get("stage") == "dialogs" for e in events)
    assert any(e.get("stage") == "index" for e in events)
    assert events[-1]["percent"] == 100
    assert events[-1]["counters"]["messages_indexed"] == 2
    assert events[-1]["counters"]["dialogs_scanned"] == 1
    rows = store.search_messages(session_name="main", query="")
    assert {row["message_id"] for row in rows} == {1, 2}


def test_frontend_has_graph_zoom_pan_task_progress_and_scanner_index_controls() -> None:
    root = Path(__file__).resolve().parents[1]
    app = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    css = (root / "noxis_frontend" / "styles.css").read_text(encoding="utf-8")
    server = (root / "noxis_core" / "server.py").read_text(encoding="utf-8")

    assert "function osintGraphZoom" in app
    assert "setupOsintGraphInteractions" in app
    assert "addEventListener('wheel'" in app
    assert "addEventListener('pointerdown'" in app
    assert "moveNode=(key,x,y)" in app
    assert "osintNodePositions" in app
    assert "focus-related" in app
    assert "focus-dim" in app
    assert "osintGraphResetLayout" in app
    assert "osintGraphFit" in app
    assert "scanIndexMessages" in app
    assert "scanProfileChannels" in app
    assert "scanProgress" in app
    assert "startOsintTaskPolling" in app
    assert "OSINT TASKS" in app
    assert "/api/noxis/osint/tasks/start" in app
    assert "/api/noxis/osint/tasks/start" in server
    assert "/api/noxis/osint/tasks" in server
    assert ".osint-graph-controls" in css
    assert ".osint-svg.dragging" in css
    assert ".osint-edge.focus-active" in css
    assert ".osint-edge.focus-dim" in css
    assert ".osint-node.focus-dim" in css
    assert ".osint-node.dragging-node" in css
    assert ".osint-task-card.active" in css
    assert ".osint-inline-progress" in css


def test_graph_keeps_edge_endpoints_when_many_newer_isolated_nodes(tmp_path: Path) -> None:
    store = OsintStore(repository(tmp_path / "state.db"))
    store.upsert_entity(session_name="s", key="user:1", peer_id=1, kind="user", title="Old A")
    store.upsert_entity(session_name="s", key="channel:2", peer_id=2, kind="channel", title="Old B")
    store.add_edge(
        session_name="s", source_key="user:1", target_key="channel:2",
        relation="profile_channel", evidence_type="test", evidence_ref="old-edge",
    )
    # These entities are newer and would push both edge endpoints out of the old
    # independent `ORDER BY last_seen_at ... LIMIT` node slice.
    for peer_id in range(3, 180):
        store.upsert_entity(
            session_name="s", key=f"user:{peer_id}", peer_id=peer_id,
            kind="user", title=f"Recent {peer_id}", source_tags=["isolated"],
        )

    graph = store.graph(session_name="s", limit_nodes=30, limit_edges=50, repair=False)
    keys = {row["entity_key"] for row in graph["nodes"]}
    assert {"user:1", "channel:2"}.issubset(keys)
    assert any(
        edge["source_key"] == "user:1" and edge["target_key"] == "channel:2"
        for edge in graph["edges"]
    )
    assert graph["meta"]["visible_edges"] >= 1


def test_graph_repairs_scanner_and_indexed_message_relations(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    store = OsintStore(repo)
    repo.remember_scanner_target(
        run_id=None, session_name="s", source_target="-100100",
        found_ref="-100100", chat_id=100, title="Root channel",
        username="root", kind="channel", depth=0, via="root",
    )
    repo.add_discovered_chat(
        run_id=None, session_name="s", source_target="-100100",
        found_ref="200", chat_id=200, title="Found user", username="found",
        kind="user", depth=1, via="message:Root channel",
        parent_ref="-100100", discovery_method="message", evidence_ref="message:77",
    )
    store.upsert_entity(session_name="s", key="channel:100", peer_id=100, kind="channel", title="Root channel")
    store.upsert_entity(session_name="s", key="user:200", peer_id=200, kind="user", title="Found user")
    store.index_message(
        session_name="s", chat_key="channel:100", message_id=88,
        author_key="user:200", text="indexed", message_date="2026-10-08T10:00:00+00:00",
    )

    # Simulate an upgraded database where entities/findings survived but edges did not.
    with repo.connect() as con:
        con.execute("DELETE FROM tg_osint_edges")

    graph = store.graph(session_name="s", limit_nodes=100, limit_edges=100, repair=True)
    relations = {(e["source_key"], e["target_key"], e["relation"]) for e in graph["edges"]}
    assert ("channel:100", "user:200", "referenced") in relations
    assert ("user:200", "channel:100", "authored_in") in relations
    assert graph["meta"]["repaired_edges"] >= 2


def test_frontend_graph_prioritizes_relation_endpoints_instead_of_blind_node_slice() -> None:
    root = Path(__file__).resolve().parents[1]
    app = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    css = (root / "noxis_frontend" / "styles.css").read_text(encoding="utf-8")
    assert "visibleKeys.add(a);visibleKeys.add(b)" in app
    assert "all.slice(0,320)" not in app
    assert "evidence_count" in app
    assert "osintArrow" in app
    assert ".osint-graph-warning" in css
    assert ".osint-edge.authored" in css


def test_graph_repair_uses_depth1_catalog_when_legacy_parent_ref_is_missing(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    store = OsintStore(repo)
    repo.remember_scanner_target(
        run_id=None, session_name="s", source_target="@root",
        found_ref="-100500", chat_id=500, title="Root", username="root",
        kind="channel", depth=0, via="root",
    )
    repo.add_discovered_chat(
        run_id=None, session_name="s", source_target="@root",
        found_ref="600", chat_id=600, title="Child", username="child",
        kind="user", depth=1, via="message:Root",
        parent_ref="", discovery_method="message", evidence_ref="",
    )
    store.upsert_entity(session_name="s", key="channel:500", peer_id=500, kind="channel", username="root", title="Root")
    store.upsert_entity(session_name="s", key="user:600", peer_id=600, kind="user", username="child", title="Child")
    with repo.connect() as con:
        con.execute("DELETE FROM tg_osint_edges")
        con.execute("UPDATE tg_scan_findings SET parent_ref='' WHERE session_name='s'")

    graph = store.graph(session_name="s", repair=True)
    assert any(
        e["source_key"] == "channel:500" and e["target_key"] == "user:600" and e["relation"] == "referenced"
        for e in graph["edges"]
    )
