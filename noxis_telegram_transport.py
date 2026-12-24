from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, Optional

from noxis_bridge_protocol import MAX_FILE_PACKET_BYTES
from noxis_transport import TransportCapabilities
from noxis_transport_types import TransportHealth, TransportStatus


class TelegramTransport:
    """Telethon-backed NØXIS transport adapter.

    Imports the bridge client lazily to avoid a module cycle while keeping all
    Telegram-specific connection/send/poll behavior behind one concrete
    transport implementation.
    """

    name = "telegram"
    capabilities = TransportCapabilities(
        max_payload_size=MAX_FILE_PACKET_BYTES,
        chunk_size=620,
        retry_policy=(0.6, 1.2, 2.4),
    )

    def __init__(self, session_name: str = "", bot_username: str = "", identity: Any = None):
        self.session_name = str(session_name or "")
        self.bot_username = str(bot_username or "")
        self.identity = identity
        self.client: Any = None
        self.bot: Any = None
        self.clean_session = ""
        self._last_success_at = 0

    async def start(self) -> TransportStatus:
        import time
        import noxis_bridge_client as bridge

        started = time.monotonic()
        # When a concrete session is requested (for example while binding an
        # additional Telegram identity to the current NØXIS account), never
        # fall back to another saved Telegram session: that could bind the wrong
        # external account. Empty session_name keeps the normal resilient
        # candidate/fallback behavior for background operations.
        if str(self.session_name or "").strip():
            self.client, self.clean_session = await bridge._telegram_client_exact(self.session_name)
        else:
            self.client, self.clean_session = await bridge._telegram_client(self.session_name)
        self.bot = await bridge._bot_entity(self.client, self.bot_username)
        self._last_success_at = int(time.time())
        return TransportStatus(
            self.name,
            TransportHealth.CONNECTED,
            rtt_ms=max(0, int((time.monotonic() - started) * 1000)),
            last_success_at=self._last_success_at,
            detail=self.clean_session,
        )

    async def stop(self) -> None:
        client, self.client = self.client, None
        self.bot = None
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass

    async def send(self, packet: Dict[str, Any], *, prefer_file_packet: bool = False) -> int:
        if self.client is None or self.bot is None:
            await self.start()
        import noxis_bridge_client as bridge
        if prefer_file_packet:
            return await bridge._send_file_packet(self.client, self.bot, packet)
        return await bridge._send_packet(self.client, self.bot, packet)

    async def poll(self, *, min_id: int = 0, limit: int = 260) -> list[Dict[str, Any]]:
        if self.client is None or self.bot is None:
            await self.start()
        import noxis_bridge_client as bridge
        rows, _max_id, _text_ids = await bridge._collect_packets(self.client, self.bot, min_id=int(min_id or 0), limit=int(limit or 260))
        return [dict(packet) for _mid, packet, _message in rows if isinstance(packet, dict)]

    async def wait_for(self, predicate: Callable[[Dict[str, Any]], bool], *, min_id: int, timeout: float = 90.0) -> Dict[str, Any]:
        if self.client is None or self.bot is None:
            await self.start()
        import noxis_bridge_client as bridge
        return await bridge._wait_for(
            self.client,
            self.bot,
            predicate,
            min_id=int(min_id or 0),
            timeout=float(timeout),
            identity=self.identity,
        )

    async def health(self) -> TransportStatus:
        import time
        if self.client is None:
            return TransportStatus(self.name, TransportHealth.OFFLINE)
        try:
            await self.client.get_me()
            self._last_success_at = int(time.time())
            return TransportStatus(self.name, TransportHealth.CONNECTED, last_success_at=self._last_success_at, detail=self.clean_session)
        except Exception as exc:
            return TransportStatus(self.name, TransportHealth.OFFLINE, detail=type(exc).__name__)

    def session_state(self) -> Dict[str, Any]:
        return {
            "session": self.clean_session or self.session_name,
            "connected": bool(self.client is not None),
        }
