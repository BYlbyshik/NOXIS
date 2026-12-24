from __future__ import annotations

import asyncio
import contextlib
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .entity_resolver import marked_peer_id
from .sessions import normalize_session_name, require_session, session_path
from .telegram_client import connect_telegram_client


class LiveEventHub:
    def __init__(self, max_events: int = 512) -> None:
        self._cond = threading.Condition()
        self._seq = 0
        self._events: deque[tuple[int, dict[str, Any]]] = deque(maxlen=max(32, int(max_events)))

    def publish(self, event: dict[str, Any]) -> int:
        payload = dict(event)
        with self._cond:
            self._seq += 1
            payload["seq"] = self._seq
            self._events.append((self._seq, payload))
            self._cond.notify_all()
            return self._seq

    def current_seq(self) -> int:
        with self._cond:
            return self._seq

    def wait(self, after: int, timeout: float = 20.0) -> list[dict[str, Any]]:
        floor = max(0, int(after or 0))
        deadline = time.monotonic() + max(0.1, float(timeout or 20.0))
        with self._cond:
            while self._seq <= floor:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(remaining)
            return [dict(payload) for seq, payload in self._events if seq > floor]


HUB = LiveEventHub()


class LiveUnavailableError(RuntimeError):
    """The unified client was unavailable before a callback started."""


def is_internal_bot_source(peer_id: int, sender_id: int, bot_peer_id: int, bot_user_id: int) -> bool:
    """Accept control packets only from the configured bot's private dialog."""
    expected_peer = int(bot_peer_id or 0)
    expected_sender = int(bot_user_id or 0)
    return bool(
        expected_peer
        and int(peer_id or 0) == expected_peer
        and (not expected_sender or int(sender_id or 0) == expected_sender)
    )


class TelegramLiveManager:
    """Single Telegram live transport shared by Telegram chat and NØXIS Messenger.

    Exactly one Telethon client is allowed for the selected user session.  The
    same ``events.NewMessage`` handler routes ordinary Telegram chat events and
    validated internal-messenger bot hints.  Session switching is generation
    based, so callbacks from an old connection cannot mutate the new one.

    Tools that temporarily need the same ``.session`` acquire a *pause lease*.
    Leases are tokenized per session: releasing an old tool lease can never
    accidentally unpause a newly selected session.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._state_cond = threading.Condition(self._lock)
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._client: Any = None
        self._connect_task: asyncio.Task[bool] | None = None
        self._connect_session = ""
        self._connect_generation = 0
        self._desired_session = ""
        self._connected_session = ""
        self._generation = 0
        self._client_generation = 0
        self._stopping = False
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._pause_leases: dict[str, dict[str, tuple[str, float]]] = {}
        self._legacy_pause_tokens: dict[str, list[str]] = {}
        self._connected_once: set[str] = set()
        self._last_error = ""
        self._reconnect_attempt = 0
        self._connected_since = 0.0
        self._bot_peer_id = 0
        self._bot_user_id = 0
        self._bot_username = ""

    def _log(self, message: str, *, level: str = "info") -> None:
        try:
            from .db_repository import repository

            repository().service_log("telegram_live", str(message), level=level)
        except Exception:
            pass

    def add_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            with contextlib.suppress(ValueError):
                self._listeners.remove(callback)

    def _emit(self, event_type: str, **fields: Any) -> None:
        event = {"type": str(event_type), "ts": int(time.time()), **fields}
        HUB.publish(event)
        with self._lock:
            callbacks = list(self._listeners)
        for callback in callbacks:
            try:
                callback(dict(event))
            except Exception:
                pass

    def _ensure_thread_locked(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._thread_main, daemon=True, name="noxis-telegram-live")
            self._thread.start()

    def _session_paused_locked(self, session_name: str) -> bool:
        clean = normalize_session_name(session_name)
        return bool(clean and self._pause_leases.get(clean))

    def ensure_session(self, session_name: str) -> int:
        clean = normalize_session_name(session_name)
        if not clean:
            return self.clear_session()
        old_session = ""
        old_generation = 0
        old_client_generation = 0
        with self._state_cond:
            old_session = self._desired_session
            old_generation = self._generation
            if clean != self._desired_session:
                self._desired_session = clean
                self._generation += 1
                self._last_error = ""
                old_client_generation = self._client_generation
            self._stopping = False
            self._ensure_thread_locked()
            generation = self._generation
            self._state_cond.notify_all()
        self._wake.set()
        if old_session and old_session != clean:
            self._emit("telegram_live_session_switching", from_session=old_session, to_session=clean, generation=generation)
            self._schedule_disconnect("session_switch", expected_generation=old_client_generation)
            self._schedule_cancel_connect("session_switch", expected_generation=old_generation)
        return generation

    def switch_session(self, session_name: str, *, wait_ready: bool = False, timeout: float = 12.0) -> bool:
        clean = normalize_session_name(session_name)
        if not clean:
            self.clear_session()
            return True
        self.ensure_session(clean)
        if not wait_ready:
            return True
        return self.wait_until_ready(clean, timeout=timeout)

    def clear_session(self) -> int:
        with self._state_cond:
            old = self._desired_session
            old_generation = self._generation
            old_client_generation = self._client_generation
            if self._desired_session:
                self._desired_session = ""
                self._generation += 1
            generation = self._generation
            self._state_cond.notify_all()
        self._wake.set()
        if old:
            self._schedule_disconnect("session_cleared", expected_generation=old_client_generation)
            self._schedule_cancel_connect("session_cleared", expected_generation=old_generation)
        return generation

    def desired_session(self) -> str:
        with self._lock:
            return self._desired_session

    def status(self) -> dict[str, Any]:
        with self._lock:
            desired_pause_count = len(self._pause_leases.get(self._desired_session, {})) if self._desired_session else 0
            paused_sessions = {name: len(tokens) for name, tokens in self._pause_leases.items() if tokens}
            connected = bool(self._client is not None and self._connected_session)
            connecting = bool(self._connect_task is not None and not self._connect_task.done())
            age = max(0.0, time.monotonic() - self._connected_since) if connected and self._connected_since else 0.0
            return {
                "desired_session": self._desired_session,
                "connected_session": self._connected_session,
                "connected": connected,
                "connecting": connecting,
                "connecting_session": self._connect_session,
                "connecting_generation": self._connect_generation,
                "paused": desired_pause_count > 0,
                "pause_count": desired_pause_count,
                "paused_sessions": paused_sessions,
                "listener_count": 1 if self._client is not None else 0,
                "generation": self._generation,
                "client_generation": self._client_generation,
                "reconnect_attempt": self._reconnect_attempt,
                "connected_for_sec": round(age, 1),
                "last_error": self._last_error,
                "bot_peer_id": self._bot_peer_id or None,
                "bot_ready": bool(self._bot_peer_id),
            }

    def wait_until_ready(self, session_name: str, timeout: float = 12.0) -> bool:
        clean = normalize_session_name(session_name)
        if not clean:
            return False
        deadline = time.monotonic() + max(0.1, float(timeout or 12.0))
        with self._state_cond:
            while True:
                if (
                    self._client is not None
                    and self._connected_session == clean
                    and self._desired_session == clean
                    and not self._session_paused_locked(clean)
                ):
                    return True
                if self._stopping or self._desired_session != clean:
                    return False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._state_cond.wait(min(remaining, 0.5))

    def acquire_pause(self, session_name: str, *, owner: str = "", timeout: float = 5.0) -> str:
        """Pause live use of one session and return an exact release token.

        A lease is recorded even when the session is currently inactive.  That
        prevents a concurrent UI session switch from connecting live to a
        ``.session`` while another tool is using it.
        """
        clean = normalize_session_name(session_name)
        if not clean:
            return ""
        token = secrets.token_hex(16)
        owner_label = str(owner or "session tool")[:160]
        expected_generation = 0
        expected_connect_generation = 0
        with self._state_cond:
            self._pause_leases.setdefault(clean, {})[token] = (owner_label, time.monotonic())
            if self._connected_session == clean:
                expected_generation = self._client_generation
            if self._connect_session == clean:
                expected_connect_generation = self._connect_generation
            self._state_cond.notify_all()
        self._wake.set()
        if expected_connect_generation:
            self._schedule_cancel_connect("paused_for_session_tool", expected_generation=expected_connect_generation)
        if expected_generation:
            self._schedule_disconnect("paused_for_session_tool", expected_generation=expected_generation)
            deadline = time.monotonic() + max(0.1, float(timeout or 5.0))
            with self._state_cond:
                while self._connected_session == clean and self._client is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._state_cond.wait(min(remaining, 0.2))
        return token

    def release_pause(self, session_name: str, token: str) -> bool:
        clean = normalize_session_name(session_name)
        token = str(token or "")
        if not clean or not token:
            return False
        released = False
        with self._state_cond:
            leases = self._pause_leases.get(clean)
            if leases and token in leases:
                leases.pop(token, None)
                released = True
                if not leases:
                    self._pause_leases.pop(clean, None)
            self._state_cond.notify_all()
        if released:
            self._wake.set()
        return released

    # Backward-compatible API for older internal callers.  New code should use
    # acquire_pause()/release_pause() so a stale resume cannot affect another
    # session or another tool's lease.
    def pause_session(self, session_name: str, timeout: float = 5.0) -> bool:
        clean = normalize_session_name(session_name)
        if not clean:
            return False
        token = self.acquire_pause(clean, owner="legacy pause", timeout=timeout)
        if not token:
            return False
        with self._lock:
            self._legacy_pause_tokens.setdefault(clean, []).append(token)
        return True

    def resume_session(self, session_name: str) -> None:
        clean = normalize_session_name(session_name)
        if not clean:
            return
        token = ""
        with self._lock:
            stack = self._legacy_pause_tokens.get(clean) or []
            if stack:
                token = stack.pop()
            if not stack:
                self._legacy_pause_tokens.pop(clean, None)
        if token:
            self.release_pause(clean, token)

    def force_reconnect(self, reason: str = "manual") -> bool:
        with self._lock:
            if not self._desired_session or self._session_paused_locked(self._desired_session):
                self._wake.set()
                return False
            expected_generation = self._client_generation
            expected_connect_generation = self._connect_generation
        if expected_generation:
            self._schedule_disconnect(f"reconnect:{str(reason or 'manual')[:80]}", expected_generation=expected_generation)
        elif expected_connect_generation:
            self._schedule_cancel_connect(
                f"reconnect:{str(reason or 'manual')[:80]}", expected_generation=expected_connect_generation
            )
        self._wake.set()
        return True

    def stop(self, timeout: float = 4.0) -> None:
        with self._state_cond:
            self._stopping = True
            self._desired_session = ""
            self._generation += 1
            loop = self._loop
            thread = self._thread
            expected_generation = self._client_generation
            expected_connect_generation = self._connect_generation
            self._state_cond.notify_all()
        self._wake.set()
        if expected_connect_generation:
            self._schedule_cancel_connect("stopped", expected_generation=expected_connect_generation)
        if loop is not None and expected_generation:
            with contextlib.suppress(Exception):
                asyncio.run_coroutine_threadsafe(
                    self._disconnect_current(reason="stopped", expected_generation=expected_generation), loop
                )
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.1, float(timeout)))
        with self._state_cond:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None
            self._state_cond.notify_all()

    def submit_with_client(
        self,
        async_callback: Callable[[Any, str], Any],
        *,
        session_name: str = "",
    ) -> Any:
        """Run work on the live client's own loop without opening another client."""
        expected_session = normalize_session_name(session_name)
        with self._lock:
            loop = self._loop
        if loop is None:
            raise LiveUnavailableError("Telegram live loop is not running")

        async def _runner() -> Any:
            with self._lock:
                client = self._client
                session = self._connected_session
                generation = self._client_generation
                current_generation = self._generation
                paused = self._session_paused_locked(session)
            if client is None or not session or not bool(client.is_connected()):
                raise LiveUnavailableError("Telegram live client is not connected")
            if expected_session and session != expected_session:
                raise LiveUnavailableError(f"Telegram live session changed: expected {expected_session}, active {session}")
            if generation != current_generation or paused:
                raise LiveUnavailableError("Telegram live client is switching or paused")
            value = async_callback(client, session)
            if asyncio.iscoroutine(value):
                task=asyncio.create_task(value)
                disconnected=getattr(client,'disconnected',None)
                try:
                    if asyncio.isfuture(disconnected):
                        done,_=await asyncio.wait({task,disconnected},return_when=asyncio.FIRST_COMPLETED)
                        if task not in done:
                            raise ConnectionError('Telegram connection closed during the request; its result is unconfirmed')
                    return await task
                finally:
                    if not task.done():
                        task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):await task
            return value

        return asyncio.run_coroutine_threadsafe(_runner(), loop)

    def run_with_client(self, async_callback, *, timeout: float = 150.0, session_name: str = "") -> Any:
        future = self.submit_with_client(async_callback, session_name=session_name)
        try:
            return future.result(timeout=max(1.0, float(timeout or 150.0)))
        except TimeoutError:
            future.cancel()
            raise

    def _schedule_disconnect(self, reason: str, expected_generation: int = 0) -> None:
        with self._lock:
            loop = self._loop
        if loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self._disconnect_current(reason=reason, expected_generation=expected_generation), loop
            )
        except Exception:
            pass

    def _schedule_cancel_connect(self, reason: str, expected_generation: int = 0) -> None:
        """Cancel only the provisional connect that belongs to this generation."""
        with self._lock:
            loop = self._loop
        if loop is None:
            return

        def _cancel() -> None:
            with self._state_cond:
                task = self._connect_task
                generation = self._connect_generation
                session = self._connect_session
            if task is None or task.done():
                return
            if expected_generation and generation != expected_generation:
                return
            self._log(
                f"Telegram live connect cancelled session={session or '-'} generation={generation} "
                f"reason={str(reason or 'control')[:80]}"
            )
            task.cancel()

        with contextlib.suppress(Exception):
            loop.call_soon_threadsafe(_cancel)

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._state_cond:
            self._loop = loop
            self._state_cond.notify_all()
        try:
            loop.run_until_complete(self._run())
        finally:
            with self._state_cond:
                self._loop = None
                self._client = None
                self._connected_session = ""
                self._client_generation = 0
                self._connect_task = None
                self._connect_session = ""
                self._connect_generation = 0
                self._bot_peer_id = 0
                self._bot_user_id = 0
                self._bot_username = ""
                self._connected_since = 0.0
                self._state_cond.notify_all()
            loop.close()

    async def _disconnect_current(self, reason: str = "", expected_generation: int = 0) -> bool:
        with self._state_cond:
            if expected_generation and self._client_generation != expected_generation:
                return False
            client = self._client
            session = self._connected_session
            handler = getattr(client, "_noxis_live_handler", None) if client is not None else None
            self._client = None
            self._connected_session = ""
            self._client_generation = 0
            self._bot_peer_id = 0
            self._bot_user_id = 0
            self._bot_username = ""
            self._connected_since = 0.0
            self._state_cond.notify_all()
        if client is not None:
            if handler is not None:
                with contextlib.suppress(Exception):
                    client.remove_event_handler(handler)
            try:
                await client.disconnect()
            except Exception:
                pass
            finally:
                await self._release_guard(client)
            self._emit("telegram_live_disconnected", session=session, reason=reason or "disconnect")
            self._log(f"Telegram live disconnected session={session} reason={reason or 'disconnect'}")
            return True
        return False

    async def _wait_for_wake(self, timeout: float) -> None:
        self._wake.clear()
        await asyncio.get_running_loop().run_in_executor(None, self._wake.wait, max(0.05, float(timeout)))

    async def _connect_for_generation(self, session_name: str, generation: int) -> bool:
        task = asyncio.create_task(
            self._connect_once(session_name, generation),
            name=f"noxis-live-connect-{session_name}-{generation}",
        )
        with self._state_cond:
            self._connect_task = task
            self._connect_session = session_name
            self._connect_generation = generation
            self._state_cond.notify_all()
        try:
            return bool(await task)
        except asyncio.CancelledError:
            # Control-path cancellation is expected during session switches,
            # tool handoff and network-reset requests.  The child coroutine
            # always releases its provisional client/session guard first.
            with self._lock:
                stopping = self._stopping
            if stopping:
                return False
            return False
        finally:
            with self._state_cond:
                if self._connect_task is task:
                    self._connect_task = None
                    self._connect_session = ""
                    self._connect_generation = 0
                    self._state_cond.notify_all()

    async def _run(self) -> None:
        backoff = 0.5
        while True:
            with self._lock:
                stopping = self._stopping
                desired = self._desired_session
                generation = self._generation
                paused = self._session_paused_locked(desired)
            if stopping:
                await self._disconnect_current(reason="stopped")
                return
            if not desired or paused:
                await self._disconnect_current(reason="paused" if paused else "no_session")
                await self._wait_for_wake(0.5)
                continue

            try:
                connected = await self._connect_for_generation(desired, generation)
                if not connected:
                    await self._wait_for_wake(0.05)
                    continue
                backoff = 0.5
                with self._state_cond:
                    self._reconnect_attempt = 0
                    self._last_error = ""
                    self._state_cond.notify_all()
                while True:
                    await self._wait_for_wake(0.35)
                    with self._lock:
                        client = self._client
                        changed = (
                            self._stopping
                            or self._desired_session != desired
                            or self._generation != generation
                            or self._session_paused_locked(desired)
                            or client is None
                        )
                    if changed:
                        break
                    if not bool(client.is_connected()):
                        raise ConnectionError("Telethon live connection dropped")
                    disconnected = getattr(client, "disconnected", None)
                    if disconnected is not None and hasattr(disconnected, "done") and disconnected.done():
                        raise ConnectionError("Telethon live disconnected future completed")
                await self._disconnect_current(reason="session_change_or_pause", expected_generation=generation)
            except asyncio.CancelledError:
                await self._disconnect_current(reason="cancelled")
                raise
            except Exception as exc:
                await self._disconnect_current(reason=type(exc).__name__)
                with self._state_cond:
                    self._reconnect_attempt += 1
                    self._last_error = type(exc).__name__
                    attempt = self._reconnect_attempt
                    self._state_cond.notify_all()
                delay=min(20.0,backoff*(0.8+secrets.randbelow(401)/1000.0))
                self._emit(
                    "telegram_live_reconnecting",
                    session=desired,
                    delay_sec=round(delay, 1),
                    attempt=attempt,
                    error=type(exc).__name__,
                )
                self._log(
                    f"Telegram live reconnecting session={desired} delay={delay:.1f}s "
                    f"attempt={attempt} error={type(exc).__name__}",
                    level="warning",
                )
                await self._wait_for_wake(delay)
                backoff = min(20.0, max(0.5, backoff * 1.8))

    async def _resolve_internal_bot(self, client: Any) -> tuple[int, int, str]:
        try:
            import noxis_bridge_client as bridge

            cfg = bridge.settings()
            if not bool(cfg.get("enabled", True)):
                return 0, 0, ""
            username = str(cfg.get("bot_username") or "").strip()
            if not username:
                return 0, 0, ""
            entity = await bridge._bot_entity(client, username)
            peer_id = int(marked_peer_id(entity) or 0)
            user_id = int(getattr(entity, "id", 0) or 0)
            return peer_id, user_id, username
        except Exception as exc:
            self._log(f"Internal Messenger bot resolve deferred: {type(exc).__name__}", level="warning")
            return 0, 0, ""

    async def _connect_once(self, session_name: str, generation: int) -> bool:
        cfg = load_config()
        validate_telegram_credentials(cfg)
        clean = require_session(session_name)
        spath = session_path(clean)

        # Live owns the real session lock for the whole connection lifetime.
        # Other NØXIS tools acquire a pause lease before taking the same lock.
        from session_guard import exclusive_session

        guard = exclusive_session(spath, owner="NØXIS unified Telegram live", wait=False, coordinate_live=False)
        guard.__enter__()
        client = None
        try:
            client = await connect_telegram_client(
                str(Path(spath).with_suffix("")),
                cfg.api_id,
                cfg.api_hash,
                proxy_settings=dict(cfg.raw or {}),
                log=lambda m: self._log(str(m)),
            )
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram live session is not authorized")

            bot_peer_id, bot_user_id, bot_username = await self._resolve_internal_bot(client)

            from telethon import events  # type: ignore
            from noxis_bridge_protocol import decode_packet

            async def _on_new_message(event: Any) -> None:
                try:
                    with self._lock:
                        if (
                            self._client is not client
                            or self._client_generation != generation
                            or self._connected_session != clean
                            or self._desired_session != clean
                        ):
                            return
                    message = event.message
                    peer_id = int(marked_peer_id(getattr(message, "peer_id", None)) or 0)
                    msg_id = int(getattr(message, "id", 0) or 0)
                    sender_id = int(getattr(message, "sender_id", 0) or 0)
                    self._emit(
                        "telegram_message",
                        session=clean,
                        chat_id=peer_id,
                        message_id=msg_id,
                        sender_id=sender_id,
                    )

                    # Only the configured NØXIS bot is allowed to produce control
                    # packets. Ordinary Telegram users/chats can never forge a
                    # messenger_changed wake-up by copying packet-looking text.
                    is_internal_bot = is_internal_bot_source(
                        peer_id, sender_id, bot_peer_id, bot_user_id
                    )
                    if not is_internal_bot:
                        return
                    packet = decode_packet(str(getattr(message, "raw_text", "") or ""))
                    if isinstance(packet, dict) and str(packet.get("type") or "") == "messenger_changed":
                        self._emit(
                            "noxis_messenger_hint",
                            session=clean,
                            peer_uid=str(packet.get("peer_uid") or ""),
                            cursor=int(packet.get("cursor") or 0),
                            object_id=str(packet.get("object_id") or ""),
                            telegram_message_id=msg_id,
                            own_outgoing=bool(packet.get("own_outgoing")),
                            bot_peer_id=bot_peer_id,
                        )
                    elif isinstance(packet, dict) and str(packet.get("type") or "") == "device_keys_changed":
                        self._emit(
                            "noxis_messenger_device_change",
                            session=clean,
                            device_id=str(packet.get("device_id") or ""),
                            device_count=int(packet.get("device_count") or 0),
                            telegram_message_id=msg_id,
                            bot_peer_id=bot_peer_id,
                        )
                except Exception:
                    # Keep Telethon's update dispatcher isolated from UI/sync work.
                    return

            client.add_event_handler(_on_new_message, events.NewMessage(incoming=True))
            setattr(client, "_noxis_live_handler", _on_new_message)
            setattr(client, "_noxis_live_guard", guard)

            # Reject a stale connection created while the selected session was
            # switched or paused during connect/auth/bot resolution.
            with self._state_cond:
                stale = (
                    self._stopping
                    or self._desired_session != clean
                    or self._generation != generation
                    or self._session_paused_locked(clean)
                )
                if not stale:
                    self._client = client
                    self._connected_session = clean
                    self._client_generation = generation
                    self._bot_peer_id = bot_peer_id
                    self._bot_user_id = bot_user_id
                    self._bot_username = bot_username
                    self._connected_since = time.monotonic()
                    self._state_cond.notify_all()
            if stale:
                with contextlib.suppress(Exception):
                    client.remove_event_handler(_on_new_message)
                with contextlib.suppress(Exception):
                    await client.disconnect()
                await self._release_guard(client)
                return False

            was_reconnect = clean in self._connected_once
            self._emit(
                "telegram_live_connected",
                session=clean,
                generation=generation,
                bot_ready=bool(bot_peer_id),
                bot_peer_id=bot_peer_id or None,
            )
            self._log(
                f"Unified Telegram live connected session={clean} generation={generation} "
                f"bot_ready={bool(bot_peer_id)}"
            )
            # Reconcile on every successful connection, including first boot and
            # every Wi-Fi/LTE/server-restart reconnect. Message object_id/cursors
            # make the fallback idempotent and notification-safe.
            self._emit("telegram_live_fallback_sync", session=clean, reconnect=was_reconnect, generation=generation)
            self._connected_once.add(clean)
            return True
        except BaseException:
            if client is not None:
                with contextlib.suppress(Exception):
                    await client.disconnect()
                await self._release_guard(client)
            else:
                with contextlib.suppress(Exception):
                    guard.__exit__(None, None, None)
            raise

    async def _release_guard(self, client: Any) -> None:
        guard = getattr(client, "_noxis_live_guard", None)
        if guard is not None:
            with contextlib.suppress(Exception):
                guard.__exit__(None, None, None)
            with contextlib.suppress(Exception):
                delattr(client, "_noxis_live_guard")


_MANAGER = TelegramLiveManager()


def manager() -> TelegramLiveManager:
    return _MANAGER
