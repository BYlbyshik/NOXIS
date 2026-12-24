from __future__ import annotations

import queue
import threading
import time
from collections import OrderedDict
from typing import Any

from noxis_notifications import NOTIFICATIONS
from tgexport_core.telegram_live import HUB, manager as telegram_live_manager


class NoxisMessengerLiveCoordinator:
    """Consumes existing server `messenger_changed` wake-up hints.

    The hint itself is never treated as message content.  It schedules an
    authoritative cursor sync over the *same* long-lived Telegram client, then
    emits a UI event and optionally one deduplicated internal Messenger system
    notification. Reconnect uses the same pipeline through global fallback sync.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._queue: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=1024)
        self._thread: threading.Thread | None = None
        self._started = False
        self._stopping = threading.Event()
        self._recent: "OrderedDict[str, float]" = OrderedDict()
        # Telegram can deliver several transport wake-up messages for one peer
        # almost simultaneously (message, receipt, fan-out/device wake-ups).
        # Coalesce those hints so a burst performs one authoritative sync rather
        # than one get-history cycle per hint.
        self._pending_peer_hints: dict[str, list[dict[str, Any]]] = {}
        self._scheduled_peer_batches: set[str] = set()

    def _log(self, message: str, level: str = "info") -> None:
        try:
            from tgexport_core.db_repository import repository

            repository().service_log("noxis_messenger_live", str(message), level=level)
        except Exception:
            pass

    def ensure_started(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
            self._stopping.clear()
            telegram_live_manager().add_listener(self._on_telegram_live_event)
            self._thread = threading.Thread(target=self._worker, daemon=True, name="noxis-messenger-live")
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            self._stopping.set()
            thread = self._thread
            self._thread = None
            telegram_live_manager().remove_listener(self._on_telegram_live_event)
        try:
            self._queue.put_nowait({"type": "__stop__"})
        except queue.Full:
            pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.1, float(timeout)))

    def _on_telegram_live_event(self, event: dict[str, Any]) -> None:
        kind = str(event.get("type") or "")
        if kind not in {"noxis_messenger_hint", "noxis_messenger_device_change", "telegram_live_fallback_sync"}:
            return
        event_session = str(event.get("session") or "").strip()
        # Ignore late callbacks from a connection generation that has already
        # been replaced by an account switch. The live manager also guards its
        # handler, but this second boundary keeps queued work session-safe.
        desired = telegram_live_manager().desired_session()
        if event_session and desired and event_session != desired:
            return
        if kind == "noxis_messenger_hint":
            object_id = str(event.get("object_id") or "")
            dedup = object_id or f"{event.get('session')}|{event.get('peer_uid')}|{event.get('cursor')}"
            peer = str(event.get("peer_uid") or "").strip()
            if not peer:
                return
            now = time.monotonic()
            batch_key = f"{event_session}|{peer}"
            should_schedule = False
            with self._lock:
                cutoff = now - 600.0
                while self._recent and next(iter(self._recent.values())) < cutoff:
                    self._recent.popitem(last=False)
                if dedup in self._recent:
                    return
                self._recent[dedup] = now
                while len(self._recent) > 2048:
                    self._recent.popitem(last=False)
                self._pending_peer_hints.setdefault(batch_key, []).append(dict(event))
                if batch_key not in self._scheduled_peer_batches:
                    self._scheduled_peer_batches.add(batch_key)
                    should_schedule = True
            if not should_schedule:
                return
            try:
                self._queue.put_nowait({
                    "type": "__hint_batch__",
                    "batch_key": batch_key,
                    "peer_uid": peer,
                    "session": event_session,
                })
            except queue.Full:
                with self._lock:
                    self._scheduled_peer_batches.discard(batch_key)
                self._log("Live event queue full; reconnect fallback will reconcile state", "warning")
            return
        try:
            self._queue.put_nowait(dict(event))
        except queue.Full:
            self._log("Live event queue full; reconnect fallback will reconcile state", "warning")

    def _worker(self) -> None:
        while not self._stopping.is_set():
            event = self._queue.get()
            try:
                kind = str(event.get("type") or "")
                if kind == "__stop__":
                    return
                if kind == "__hint_batch__":
                    self._handle_hint_batch(event)
                elif kind == "noxis_messenger_device_change":
                    self._handle_device_change(event)
                elif kind == "telegram_live_fallback_sync":
                    self._handle_fallback(event)
            except Exception as exc:
                self._log(f"Live coordinator error: {type(exc).__name__}: {str(exc)[:240]}", "warning")
                try:
                    from noxis_runtime_diagnostics import log_exception
                    log_exception("noxis_messenger_live", exc)
                except Exception:
                    pass
            finally:
                self._queue.task_done()

    @staticmethod
    def _sender_name(peer_uid: str) -> str:
        try:
            import noxis_bridge_client as bridge

            contact = bridge._contact(peer_uid)  # same internal subsystem
            if contact:
                return str(contact.get("display_name") or peer_uid)
        except Exception:
            pass
        return str(peer_uid or "NØXIS")

    def _notify_message(self, session: str, message: dict[str, Any]) -> None:
        if str(message.get("direction") or "") != "in":
            return
        object_id = str(message.get("object_id") or "")
        peer = str(message.get("peer_uid") or message.get("sender_uid") or "")
        NOTIFICATIONS.notify_message(
            source="noxis_messenger",
            session_id=session,
            chat_id=peer,
            message_id=object_id,
            sender=self._sender_name(peer),
            text=str(message.get("display_text") or message.get("text") or ""),
            encrypted=bool(message.get("is_encrypted") or message.get("encrypted")),
            decrypted=bool(message.get("decrypted")),
        )

    def _handle_hint_batch(self, marker: dict[str, Any]) -> None:
        import noxis_bridge_client as bridge

        batch_key = str(marker.get("batch_key") or "").strip()
        peer = str(marker.get("peer_uid") or "").strip()
        session = str(marker.get("session") or "").strip()
        if not batch_key or not peer:
            return

        # A short debounce window is enough to collapse Telegram bursts without
        # making Messenger feel delayed to a human user.
        time.sleep(0.25)
        with self._lock:
            batch = self._pending_peer_hints.pop(batch_key, [])
            self._scheduled_peer_batches.discard(batch_key)
        if not batch:
            return

        # Do not process a stale batch after the user switched Telegram account.
        desired = telegram_live_manager().desired_session()
        if session and desired and session != desired:
            return

        object_ids: list[str] = []
        telegram_message_ids: list[int] = []
        for event in batch:
            object_id = str(event.get("object_id") or "").strip()
            if object_id and object_id not in object_ids:
                object_ids.append(object_id)
            if not bool(event.get("own_outgoing")):
                try:
                    message_id = int(event.get("telegram_message_id") or 0)
                except Exception:
                    message_id = 0
                if message_id > 0 and message_id not in telegram_message_ids:
                    telegram_message_ids.append(message_id)

        self._log(
            f"NOXIS Messenger live batch peer={peer} hints={len(batch)} "
            f"objects={len(object_ids)}"
        )

        async def _sync(client: Any, _live_session: str) -> dict[str, Any]:
            result = await bridge.refresh_chat_on_client(peer, client)
            if telegram_message_ids:
                try:
                    bot = await bridge._bot_entity(client)
                    await bridge._delete_messages(client, bot, telegram_message_ids)
                except Exception:
                    pass
            return result

        result = telegram_live_manager().run_with_client(_sync, timeout=120.0, session_name=session)
        received = int((result or {}).get("received") or 0)
        HUB.publish({
            "type": "noxis_messenger_changed",
            "session": session,
            "peer_uid": peer,
            "object_id": object_ids[-1] if object_ids else "",
            "received": received,
            "coalesced_hints": len(batch),
            "ts": int(time.time()),
        })
        for object_id in object_ids:
            message = bridge.message_by_object_id(object_id)
            if message:
                self._notify_message(session, message)
        self._log(
            f"NOXIS Messenger live batch completed peer={peer} "
            f"hints={len(batch)} received={received}"
        )

    def _handle_device_change(self, event: dict[str, Any]) -> None:
        import noxis_bridge_client as bridge

        session=str(event.get("session") or "")
        device_id=str(event.get("device_id") or "")
        # The newly registered device cannot repair historical messages that
        # were created before its key existed: by definition it does not have a
        # decryptable envelope for those content keys yet.  Only older devices
        # of the same account can perform the sender-side E2EE backfill.
        try:
            identity=bridge.load_identity()
        except Exception:
            identity=None
        if identity is not None and device_id and str(getattr(identity,"device_id","") or "")==device_id:
            self._log(f"NOXIS Messenger device-key change is this device ({device_id[:40]}); waiting for an older device to repair history")
            return
        self._log(f"NOXIS Messenger device-key change device={device_id[:40]}: historical sender re-key started")

        async def _repair(client: Any, _live_session: str) -> dict[str, Any]:
            return await bridge.backfill_own_key_packets_on_client(client)

        result=telegram_live_manager().run_with_client(_repair,timeout=300.0,session_name=session)
        HUB.publish({
            "type":"noxis_messenger_changed",
            "session":session,
            "device_keys_changed":True,
            "repaired":int((result or {}).get("repaired") or 0),
            "scanned":int((result or {}).get("scanned") or 0),
            "ts":int(time.time()),
        })
        self._log(f"NOXIS Messenger device-key backfill completed repaired={int((result or {}).get('repaired') or 0)} scanned={int((result or {}).get('scanned') or 0)}")

    def _handle_fallback(self, event: dict[str, Any]) -> None:
        import noxis_bridge_client as bridge

        session = str(event.get("session") or "")
        if not bool(bridge.settings().get("enabled", True)):
            return
        # A Telegram live connection can be useful even when NØXIS Messenger
        # itself has never been activated. Do not schedule a guaranteed failing
        # fallback sync in that state.
        try:
            identity = bridge.load_identity()
        except Exception:
            identity = None
        if identity is None or not getattr(identity, "server_user_id", "") or not getattr(identity, "device_token", ""):
            return
        before = bridge.local_message_watermark()
        self._log("NOXIS Messenger fallback sync started")

        async def _sync(client: Any, live_session: str) -> dict[str, Any]:
            return await bridge.refresh_on_client(client)

        result = telegram_live_manager().run_with_client(_sync, timeout=150.0, session_name=session)
        new_messages = bridge.incoming_messages_after(before)
        for message in new_messages:
            self._notify_message(session, message)
        HUB.publish({
            "type": "noxis_messenger_changed",
            "session": session,
            "peer_uid": "",
            "object_id": "",
            "received": int((result or {}).get("received") or 0),
            "fallback": True,
            "ts": int(time.time()),
        })
        self._log(f"NOXIS Messenger fallback sync completed received={int((result or {}).get('received') or 0)}")


_COORDINATOR = NoxisMessengerLiveCoordinator()


def ensure_started() -> NoxisMessengerLiveCoordinator:
    _COORDINATOR.ensure_started()
    return _COORDINATOR


def stop() -> None:
    _COORDINATOR.stop()
