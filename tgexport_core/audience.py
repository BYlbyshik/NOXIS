from __future__ import annotations

from typing import Any


def extract_member_count(entity: Any) -> int | None:
    """Return a known Telegram audience/member count without a network request."""
    if entity is None:
        return None
    candidates = [
        getattr(entity, "participants_count", None),
        getattr(entity, "members_count", None),
        getattr(entity, "subscribers_count", None),
    ]
    full_chat = getattr(entity, "full_chat", None)
    if full_chat is not None:
        candidates.extend([
            getattr(full_chat, "participants_count", None),
            getattr(full_chat, "members_count", None),
            getattr(full_chat, "subscribers_count", None),
        ])
    for value in candidates:
        try:
            if value is None:
                continue
            number = int(value)
            if number >= 0:
                return number
        except Exception:
            continue
    return None


async def fetch_member_count(client: Any, entity: Any, *, allow_network: bool = True) -> int | None:
    """Best-effort audience count for Telegram groups/channels.

    The entity itself is checked first. A full-chat request is only used when
    explicitly allowed. Any permissions/network/API limitation is treated as
    "count unavailable" rather than breaking the caller.
    """
    known = extract_member_count(entity)
    if known is not None or not allow_network or entity is None:
        return known

    cls = type(entity).__name__
    try:
        if cls == "Channel":
            from telethon.tl.functions.channels import GetFullChannelRequest  # type: ignore

            result = await client(GetFullChannelRequest(entity))
            return extract_member_count(result)
        if cls == "Chat":
            from telethon.tl.functions.messages import GetFullChatRequest  # type: ignore

            result = await client(GetFullChatRequest(int(getattr(entity, "id", 0) or 0)))
            return extract_member_count(result)
    except Exception:
        return None
    return None
