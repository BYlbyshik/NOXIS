from __future__ import annotations

import threading
from typing import Any

import noxis_bridge_client
import noxis_messenger_live
from tgexport_core.sessions import normalize_session_name
from tgexport_core.telegram_live import HUB, manager as telegram_live_manager


class LiveConnectionSupervisor:
    """One lifecycle entrypoint for all Telegram-backed live features.

    NØXIS Messenger is *not* a second Telegram connection. Its coordinator only
    consumes trusted bot hints and performs cursor sync on the exact same
    long-lived Telethon client that feeds the Telegram Messenger UI.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._started = False

    def _log(self, message: str, level: str = "info") -> None:
        try:
            from tgexport_core.db_repository import repository

            repository().service_log("live_supervisor", str(message), level=level)
        except Exception:
            pass

    @staticmethod
    def _configured_session() -> str:
        try:
            return normalize_session_name(str(noxis_bridge_client.settings().get("session") or ""))
        except Exception:
            return ""

    def ensure_started(self, session_name: str = "") -> dict[str, Any]:
        clean = normalize_session_name(session_name) or self._configured_session()
        with self._lock:
            first_start = not self._started
            self._started = True
            noxis_messenger_live.ensure_started()
            if clean:
                telegram_live_manager().ensure_session(clean)
        if first_start:
            self._log(f"Unified live supervisor started session={clean or '-'}")
            HUB.publish({"type": "noxis_live_started", "session": clean})
        return self.status()

    def switch_session(self, session_name: str, *, wait_ready: bool = False, timeout: float = 12.0) -> bool:
        clean = normalize_session_name(session_name)
        if not clean:
            telegram_live_manager().clear_session()
            HUB.publish({"type": "noxis_live_session_changed", "session": ""})
            return True
        with self._lock:
            self._started = True
            noxis_messenger_live.ensure_started()
            ok = telegram_live_manager().switch_session(clean, wait_ready=wait_ready, timeout=timeout)
        self._log(f"Unified live session selected session={clean}")
        HUB.publish({"type": "noxis_live_session_changed", "session": clean, "ready": bool(ok)})
        return bool(ok)

    def force_reconnect(self, reason: str = "manual") -> bool:
        self.ensure_started()
        kicked = telegram_live_manager().force_reconnect(reason=reason)
        if kicked:
            self._log(f"Unified live reconnect requested reason={str(reason or 'manual')[:80]}")
        return kicked

    def status(self) -> dict[str, Any]:
        live = telegram_live_manager().status()
        with self._lock:
            started = self._started
        return {
            "started": started,
            "transport": "single_telethon_client",
            "routes": ["telegram_chat", "noxis_messenger_bot"],
            "telegram_live": live,
        }

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                # Still stop the manager defensively in case another component
                # started it directly before the supervisor was introduced.
                telegram_live_manager().stop()
                return
            self._started = False
        try:
            noxis_messenger_live.stop()
        finally:
            telegram_live_manager().stop()
        self._log("Unified live supervisor stopped")


_SUPERVISOR = LiveConnectionSupervisor()


def supervisor() -> LiveConnectionSupervisor:
    return _SUPERVISOR


def ensure_started(session_name: str = "") -> dict[str, Any]:
    return _SUPERVISOR.ensure_started(session_name)


def switch_session(session_name: str, *, wait_ready: bool = False, timeout: float = 12.0) -> bool:
    return _SUPERVISOR.switch_session(session_name, wait_ready=wait_ready, timeout=timeout)


def force_reconnect(reason: str = "manual") -> bool:
    return _SUPERVISOR.force_reconnect(reason)


def status() -> dict[str, Any]:
    return _SUPERVISOR.status()


def stop() -> None:
    _SUPERVISOR.stop()
