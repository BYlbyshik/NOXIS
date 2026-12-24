from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from noxis_transport_types import TransportHealth, TransportStatus


@dataclass(frozen=True)
class TransportCapabilities:
    """Per-transport limits used by Store/Updates/Messenger routing."""

    max_payload_size: int
    chunk_size: int
    retry_policy: tuple[float, ...]


@runtime_checkable
class Transport(Protocol):
    """Structural NØXIS transport contract.

    Implementations may be synchronous (hidden VK WebEngine) or asynchronous
    (Telethon). The application layer talks to them only through the central
    transport manager/RPC exchange, so Telegram/VK details do not leak into
    Messenger, Store, Updates or account handlers.
    """

    name: str
    capabilities: TransportCapabilities

    def start(self) -> Any: ...
    def stop(self) -> Any: ...
    def send(self, packet: dict[str, Any], **kwargs: Any) -> Any: ...
    def poll(self, **kwargs: Any) -> Any: ...
    def health(self) -> Any: ...
    def session_state(self) -> Any: ...


__all__ = ["Transport", "TransportCapabilities", "TransportHealth", "TransportStatus"]
