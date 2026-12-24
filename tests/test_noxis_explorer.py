from types import SimpleNamespace

from noxis_core.server import _container_children


def test_container_children_builds_virtual_directories() -> None:
    entries = [
        SimpleNamespace(rel_path="chat/media/a.jpg", size=10, mime="image/jpeg", mtime=10),
        SimpleNamespace(rel_path="chat/media/b.mp4", size=20, mime="video/mp4", mtime=20),
        SimpleNamespace(rel_path="chat/index.html", size=30, mime="text/html", mtime=30),
    ]

    root = _container_children(entries, "")
    assert len(root) == 1
    assert root[0]["is_dir"] is True
    assert root[0]["path"] == "chat"
    assert root[0]["size"] == 60

    chat = _container_children(entries, "chat")
    assert [item["name"] for item in chat] == ["media", "index.html"]
    assert chat[0]["is_dir"] is True
    assert chat[1]["is_dir"] is False

    media = _container_children(entries, "chat/media")
    assert [item["kind"] for item in media] == ["image", "video"]
