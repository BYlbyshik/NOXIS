from __future__ import annotations

from noxis_notifications import AppLifecycleState, NotificationManager, TaskNotificationManager


class FakeBackend:
    def __init__(self) -> None:
        self.shown: list[tuple[int, str, str, dict]] = []
        self.cancelled: list[int] = []

    def show(self, notification_id: int, title: str, text: str, **kwargs) -> None:
        self.shown.append((notification_id, title, text, dict(kwargs)))

    def cancel(self, notification_id: int) -> None:
        self.cancelled.append(notification_id)


def _stack():
    lifecycle = AppLifecycleState()
    backend = FakeBackend()
    manager = NotificationManager(lifecycle=lifecycle, backend=backend)
    tasks = TaskNotificationManager(manager)
    return lifecycle, backend, manager, tasks


def test_foreground_internal_message_is_suppressed_and_not_replayed() -> None:
    _life, backend, manager, _tasks = _stack()
    manager.set_foreground(True, persist=False)
    first = manager.notify_message(
        source="noxis_messenger", session_id="s", chat_id="c", message_id="1",
        sender="Alice", text="hello",
    )
    assert first is False and backend.shown == []
    manager.set_foreground(False, persist=False)
    replay = manager.notify_message(
        source="noxis_messenger", session_id="s", chat_id="c", message_id="1",
        sender="Alice", text="hello",
    )
    assert replay is False and backend.shown == []


def test_background_internal_message_allowed_but_telegram_hard_blocked() -> None:
    _life, backend, manager, _tasks = _stack()
    manager.set_foreground(False, persist=False)
    assert manager.notify_message(
        source="noxis_messenger", session_id="s", chat_id="c", message_id="2",
        sender="Alice", text="hello",
    ) is True
    assert len(backend.shown) == 1
    assert manager.notify_message(
        source="telegram", session_id="s", chat_id="c", message_id="3",
        sender="Telegram", text="must never notify",
    ) is False
    assert len(backend.shown) == 1


def test_locked_message_notification_never_exposes_ciphertext() -> None:
    _life, backend, manager, _tasks = _stack()
    manager.set_foreground(False, persist=False)
    huge = "ZTMSG5:" + "A" * 10000
    assert manager.notify_message(
        source="noxis_messenger", session_id="s", chat_id="c", message_id="4",
        sender="Bob", text=huge, encrypted=True, decrypted=False,
    )
    assert backend.shown[-1][2] == "🔐 Зашифрованное сообщение"
    assert "A" * 100 not in backend.shown[-1][2]


def test_task_progress_suppressed_foreground_and_restored_on_background() -> None:
    _life, backend, manager, tasks = _stack()
    manager.set_foreground(True, persist=False)
    tasks.start("export-1", "Экспорт", "Подготовка")
    tasks.update("export-1", stage="Скачивание медиа", done=62_000_000_000, total=100_000_000_000)
    assert backend.shown == []
    manager.set_foreground(False, persist=False)
    assert len(backend.shown) == 1
    _nid, title, text, kwargs = backend.shown[-1]
    assert title == "Экспорт"
    assert "62%" in text
    assert kwargs["progress"] == 62
    assert kwargs["ongoing"] is True
    manager.set_foreground(True, persist=False)
    assert backend.cancelled


def test_task_final_background_state_uses_same_notification_id() -> None:
    _life, backend, manager, tasks = _stack()
    manager.set_foreground(False, persist=False)
    tasks.start("export-2", "Экспорт", "Подготовка")
    tasks.update("export-2", stage="Работа", progress=50)
    tasks.finish("export-2", status="completed", stage="Экспорт завершён")
    ids = [row[0] for row in backend.shown]
    assert ids and len(set(ids)) == 1
    assert backend.shown[-1][1] == "Готово"
    assert backend.shown[-1][2] == "Экспорт завершён"
    assert backend.shown[-1][3]["ongoing"] is False
