from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class MediaAccess:
    is_paid: bool = False
    locked: bool = False
    stars_amount: int = 0
    purchased_items: int = 0
    preview_items: int = 0
    reason: str = ""


def _type_name(value: Any) -> str:
    return type(value).__name__ if value is not None else ""


def media_access(message: Any) -> MediaAccess:
    """Classify Telegram paid media without depending on a specific Telethon layer.

    Telegram exposes locked paid media as MessageExtendedMediaPreview and
    purchased media as MessageExtendedMedia(media=MessageMedia...).  Type-name
    checks intentionally complement attribute checks so this keeps working
    across Telethon minor releases where generated classes may move.
    """
    media = getattr(message, "media", None)
    if media is None:
        return MediaAccess()
    name = _type_name(media)
    extended = getattr(media, "extended_media", None)
    is_paid = name == "MessageMediaPaidMedia" or isinstance(extended, (list, tuple)) and hasattr(media, "stars_amount")
    if not is_paid:
        return MediaAccess()

    previews = 0
    purchased = 0
    for item in list(extended or []):
        item_name = _type_name(item)
        inner = getattr(item, "media", None)
        if item_name == "MessageExtendedMediaPreview" or inner is None:
            previews += 1
        else:
            purchased += 1
    try:
        stars = max(0, int(getattr(media, "stars_amount", 0) or 0))
    except Exception:
        stars = 0
    locked = previews > 0 and purchased == 0
    reason = "paid media is not purchased" if locked else ""
    return MediaAccess(
        is_paid=True,
        locked=locked,
        stars_amount=stars,
        purchased_items=purchased,
        preview_items=previews,
        reason=reason,
    )


def paid_media_locked(message: Any) -> bool:
    return bool(media_access(message).locked)


def purchased_media_candidates(message: Any) -> list[Any]:
    """Return concrete downloadable media objects for purchased paid posts."""
    access = media_access(message)
    if not access.is_paid or access.locked:
        return []
    media = getattr(message, "media", None)
    out: list[Any] = []
    for item in list(getattr(media, "extended_media", None) or []):
        inner = getattr(item, "media", None)
        if inner is not None:
            out.append(inner)
    return out
