from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from tgexport_core.db_repository import repository
from tgexport_core.gifts_service import PUBLIC_LOOKUP, _normalize_gift
from tgexport_core.osint_store import OsintStore, entity_key


class User:
    def __init__(self, user_id: int, username: str = "", first_name: str = "", last_name: str = ""):
        self.id = user_id
        self.username = username
        self.first_name = first_name
        self.last_name = last_name


class PeerUser:
    def __init__(self, user_id: int):
        self.user_id = user_id


class StarGift:
    def __init__(self, gift_id: int = 10, stars: int = 50):
        self.id = gift_id
        self.stars = stars
        self.title = "Heart"
        self.limited = False


class SavedStarGift:
    def __init__(self, *, hidden: bool):
        self.gift = StarGift()
        self.saved_id = 33
        self.from_id = PeerUser(42)
        self.name_hidden = hidden
        self.message = type("TextWithEntities", (), {"text": "private hello"})()
        self.date = datetime(2026, 10, 8, tzinfo=timezone.utc)
        self.pinned_to_top = True
        self.unsaved = False
        self.convert_stars = 20
        self.collection_id = [1, 2]

    def to_dict(self):
        return {
            "from_id": {"user_id": 42},
            "sender_id": 42,
            "sender_peer": {"user_id": 42},
            "message": {"text": "private hello"},
            "nested_future": {"sender_username": "alice", "unrelated": 7},
            "future_field": "kept",
        }


def test_entity_key_supports_raw_peer_ids() -> None:
    assert entity_key(PeerUser(42)) == "user:42"


def test_public_hidden_gift_never_leaks_sender_or_message() -> None:
    saved = SavedStarGift(hidden=True)
    info = _normalize_gift(saved, {"user:42": User(42, "alice", "Alice")}, PUBLIC_LOOKUP)
    data = info.to_dict()
    assert data["sender_hidden"] is True
    assert data["sender_id"] is None
    assert data["sender_key"] == ""
    assert data["sender_username"] == ""
    assert data["sender_name"] == ""
    assert data["message"] == ""
    assert "from_id" not in data["raw"]
    assert "message" not in data["raw"]
    assert "sender_id" not in data["raw"]
    assert "sender_peer" not in data["raw"]
    assert "sender_username" not in data["raw"]["nested_future"]
    assert data["raw"]["nested_future"]["unrelated"] == 7
    assert data["raw"]["future_field"] == "kept"


def test_public_visible_gift_uses_users_map_and_keeps_future_fields() -> None:
    saved = SavedStarGift(hidden=False)
    info = _normalize_gift(saved, {"user:42": User(42, "alice", "Alice", "A")}, PUBLIC_LOOKUP)
    data = info.to_dict()
    assert data["sender_id"] == 42
    assert data["sender_key"] == "user:42"
    assert data["sender_username"] == "alice"
    assert data["sender_name"] == "Alice A"
    assert data["message"] == "private hello"
    assert data["collection_ids"] == [1, 2]
    assert data["raw"]["future_field"] == "kept"


def test_osint_store_graph_gifts_messages_and_media_roundtrip(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    store = OsintStore(repo)
    store.upsert_entity(session_name="s", key="user:1", peer_id=1, kind="user", username="u1", title="User 1", source_tags=["scanner"])
    store.upsert_entity(session_name="s", key="channel:2", peer_id=2, kind="channel", username="c2", title="Channel 2", source_tags=["corpus"])
    store.add_edge(session_name="s", source_key="user:1", target_key="channel:2", relation="owner_of", evidence_type="manual", evidence_ref="proof", confidence=1.0)
    store.index_message(session_name="s", chat_key="channel:2", message_id=7, author_key="user:1", message_date="2026-10-08T10:00:00+00:00", text="needle text", has_media=True)
    store.add_media(session_name="s", sha256="a" * 64, dhash="0123456789abcdef", source_entity_key="channel:2", message_id=7, file_name="photo.jpg", mime="image/jpeg", size_bytes=123)
    store.save_gift_lookup(
        session_name="s",
        peer_key="channel:2",
        mode=PUBLIC_LOOKUP,
        result={
            "total_count": 1,
            "loaded_count": 1,
            "gifts": [{"saved_id": "1", "gift_id": "10", "type": "StarGift", "title": "Heart", "received_at": "2026-10-08", "sender_key": "user:1", "sender_hidden": False, "sender_username": "u1", "sender_name": "User 1", "collection_ids": [], "raw": {"future": 1}}],
        },
    )

    graph = store.graph(session_name="s")
    assert {x["entity_key"] for x in graph["nodes"]} == {"user:1", "channel:2"}
    assert graph["edges"][0]["relation"] == "owner_of"
    assert store.search_messages(session_name="s", query="needle")[0]["message_id"] == 7
    matches = store.media_matches(session_name="s", sha256="a" * 64)
    assert matches[0]["source_entity_key"] == "channel:2"
    assert matches[0]["connections"][0]["relation"] == "owner_of"
    stats = store.stats(session_name="s")
    assert stats["entities"] == 2
    assert stats["edges"] == 1
    assert stats["gifts"] == 1
    assert stats["messages"] == 1
    assert stats["media"] == 1
