from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from tgexport_core.db_repository import repository
from tgexport_core.server_dashboard import _job_percent, _job_target_items


def test_mass_job_children_are_enriched_and_keep_individual_progress(tmp_path: Path) -> None:
    repo = repository(tmp_path / "state.db")
    repo.remember_export_target(
        session_name="main",
        target_ref="-1003643471680",
        chat_id=3643471680,
        chat_title="Гуль данил",
        username="gul_danil",
        kind="channel",
        member_count=18420,
    )
    repo.remember_export_target(
        session_name="main",
        target_ref="-1009000000001",
        chat_id=9000000001,
        chat_title="Private group",
        kind="group",
        member_count=37,
    )

    items = _job_target_items(
        repo,
        "main",
        ["-1003643471680", "-1009000000001"],
        provided=[{"ref": "-1003643471680", "title": "Old UI title", "kind": "channel"}],
    )

    assert len(items) == 2
    assert items[0]["username"] == "gul_danil"
    assert items[0]["member_count"] == 18420
    assert items[1]["title"] == "Private group"
    assert items[1]["member_count"] == 37
    assert all(item["status"] == "queued" and item["percent"] == 0 for item in items)

    items[0].update(status="done", percent=100)
    items[1].update(status="running", percent=40)
    assert _job_percent(items) == 70


def test_scanner_avatar_prefetch_resolves_with_username_and_kind(tmp_path: Path, monkeypatch) -> None:
    import noxis_core.server as server
    import tgexport_core.entity_resolver as resolver

    calls: list[dict[str, str]] = []

    class FakeClient:
        async def download_profile_photo(self, _entity, *, file: str):
            path = Path(file)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"jpeg")
            return str(path)

        async def disconnect(self):
            return None

    async def fake_client(_session: str):
        return FakeClient()

    async def fake_resolve(_client, ref, *, kind="", username="", **_kwargs):
        calls.append({"ref": str(ref), "kind": str(kind), "username": str(username)})
        return SimpleNamespace(photo=object())

    def fake_avatar_paths(_session: str, target: str):
        root = tmp_path / "avatars"
        root.mkdir(parents=True, exist_ok=True)
        return root / f"{target.replace('-', '_')}.jpg", root / f"{target.replace('-', '_')}.none"

    monkeypatch.setattr(server.legacy, "_telegram_client", fake_client)
    monkeypatch.setattr(server.legacy, "_entity_ref", lambda value: value)
    monkeypatch.setattr(server, "_avatar_paths", fake_avatar_paths)
    monkeypatch.setattr(resolver, "resolve_entity", fake_resolve)

    asyncio.run(server._cache_avatars_async(
        "main",
        [{"ref": "-1003643471680", "title": "Гуль данил", "kind": "channel", "username": "gul_danil"}],
    ))

    assert calls == [{"ref": "-1003643471680", "kind": "channel", "username": "gul_danil"}]
    avatar, _none = fake_avatar_paths("main", "-1003643471680")
    assert avatar.read_bytes() == b"jpeg"


def test_frontend_contains_nested_mass_task_cards_and_scanner_avatars() -> None:
    root = Path(__file__).resolve().parents[1]
    js = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    css = (root / "noxis_frontend" / "styles.css").read_text(encoding="utf-8")

    assert "function jobGroupCard" in js
    assert "rows.map(x=>jobItemCard(x,j,type))" in js
    assert "function preferredTargetLabel" in js
    assert "if(u)return '@'+u" in js
    assert "scanner-target-avatar" in js
    assert "scanner-avatar" in js
    assert "username:String(x.username||'')" in js
    assert ".job-group-card" in css
    assert ".task-items" in css
    assert ".task-item-progress" in css
    assert ".scanner-avatar" in css
