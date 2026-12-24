from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict


class TransportHealth(str, Enum):
    CONNECTED = "CONNECTED"
    DEGRADED = "DEGRADED"
    OFFLINE = "OFFLINE"
    AUTH_REQUIRED = "AUTH_REQUIRED"


@dataclass(frozen=True)
class RouteContext:
    transport: str
    peer_id: str
    device_id: str = ""
    session_id: str = ""
    external_user_id: str = ""

    def normalized_transport(self) -> str:
        value = str(self.transport or "").strip().lower()
        if value not in {"telegram"}:
            raise ValueError(f"unsupported transport: {value or '<empty>'}")
        return value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "transport": self.normalized_transport(),
            "peer_id": str(self.peer_id or ""),
            "device_id": str(self.device_id or ""),
            "session_id": str(self.session_id or ""),
            "external_user_id": str(self.external_user_id or ""),
        }


@dataclass(frozen=True)
class TransportStatus:
    transport: str
    health: TransportHealth
    rtt_ms: int = 0
    detail: str = ""
    last_success_at: int = 0
    account: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "transport": str(self.transport),
            "health": self.health.value,
            "rtt_ms": max(0, int(self.rtt_ms or 0)),
            "detail": str(self.detail or ""),
            "last_success_at": max(0, int(self.last_success_at or 0)),
            "account": str(self.account or ""),
        }
