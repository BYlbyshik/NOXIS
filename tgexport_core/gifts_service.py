from __future__ import annotations

import asyncio
import inspect
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .entity_resolver import resolve_entity
from .osint_store import OsintStore, entity_key, json_dumps
from .sessions import session_path

LogCallback = Callable[[str], None]

PUBLIC_LOOKUP = "PUBLIC_LOOKUP"
OWN_ACCOUNT = "OWN_ACCOUNT"


@dataclass(slots=True)
class GiftInfo:
    gift_id: str = ""
    saved_id: str = ""
    type: str = ""
    title: str = ""
    received_at: str = ""
    sender_id: int | None = None
    sender_key: str = ""
    sender_username: str = ""
    sender_name: str = ""
    sender_hidden: bool = False
    message: str = ""
    stars: int | None = None
    convert_stars: int | None = None
    upgrade_stars: int | None = None
    transfer_stars: int | None = None
    limited: bool = False
    collectible: bool = False
    unique_number: int | None = None
    slug: str = ""
    pinned: bool = False
    unsaved: bool = False
    collection_ids: list[int] | None = None
    can_transfer_at: str = ""
    can_export_at: str = ""
    can_resell_at: str = ""
    raw: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class GiftLookupResult:
    peer_id: int | None
    peer_key: str
    username: str
    title: str
    mode: str
    total_count: int
    loaded_count: int
    gifts: list[dict[str, Any]]
    known_senders: int
    hidden_senders: int
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _to_iso(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    try:
        return datetime.fromtimestamp(int(value)).isoformat()
    except Exception:
        return str(value)


def _safe_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except Exception:
        return None


def _title(entity: Any) -> str:
    title = str(getattr(entity, "title", "") or "").strip()
    if title:
        return title
    first = str(getattr(entity, "first_name", "") or "").strip()
    last = str(getattr(entity, "last_name", "") or "").strip()
    return " ".join(x for x in (first, last) if x).strip() or str(getattr(entity, "username", "") or "")


def _peer_plain_id(peer: Any) -> int | None:
    for name in ("user_id", "channel_id", "chat_id", "id"):
        value = getattr(peer, name, None)
        if value not in (None, 0, ""):
            try:
                return int(value)
            except Exception:
                pass
    return None


def _peer_key(peer: Any) -> str:
    if peer is None:
        return ""
    cls = peer.__class__.__name__
    pid = _peer_plain_id(peer)
    if not pid:
        return ""
    if cls in {"PeerUser", "InputPeerUser", "User"}:
        return f"user:{pid}"
    if cls in {"PeerChat", "InputPeerChat", "Chat"}:
        return f"group:{pid}"
    if cls in {"PeerChannel", "InputPeerChannel", "Channel"}:
        return f"channel:{pid}"
    return ""


def _tl_dict(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        return {"bytes_len": len(value)}
    if isinstance(value, (list, tuple)):
        return [_tl_dict(x) for x in value]
    if isinstance(value, dict):
        return {str(k): _tl_dict(v) for k, v in value.items()}
    if hasattr(value, "to_dict"):
        try:
            return _tl_dict(value.to_dict())
        except Exception:
            pass
    return str(value)


def _request_kwargs(request_cls: Any, values: dict[str, Any]) -> dict[str, Any]:
    """Filter flags against the installed Telethon request signature."""
    try:
        sig = inspect.signature(request_cls)
        allowed = set(sig.parameters)
        return {k: v for k, v in values.items() if k in allowed}
    except Exception:
        # Current Telegram layer requires peer/offset/limit. Optional flags may
        # differ between Telethon releases, so keep only the stable core.
        return {k: values[k] for k in ("peer", "offset", "limit") if k in values}


def _extract_message(value: Any) -> str:
    if value is None:
        return ""
    text = getattr(value, "text", None)
    if text is not None:
        return str(text)
    return str(value) if isinstance(value, str) else ""


def _scrub_hidden_sender_raw(value: Any) -> Any:
    """Remove sender/message fields recursively for public anonymous gifts.

    Telegram intentionally hides the sender when ``name_hidden`` is set.  Raw TL
    preservation must not accidentally re-introduce the hidden identity if a
    future layer adds another sender-shaped field.  Unknown unrelated fields are
    preserved for forward compatibility.
    """
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            low = key_text.lower()
            if (
                low in {
                    "from_id",
                    "from_peer",
                    "from_name",
                    "sender",
                    "sender_id",
                    "sender_key",
                    "sender_peer",
                    "sender_username",
                    "sender_name",
                    "message",
                }
                or low.startswith("sender_")
            ):
                continue
            out[key_text] = _scrub_hidden_sender_raw(item)
        return out
    if isinstance(value, list):
        return [_scrub_hidden_sender_raw(item) for item in value]
    return value


def _normalize_gift(saved: Any, peer_map: dict[str, Any], mode: str) -> GiftInfo:
    gift = getattr(saved, "gift", None)
    gift_cls = gift.__class__.__name__ if gift is not None else ""
    collectible = gift_cls == "StarGiftUnique" or bool(getattr(gift, "slug", None))
    gift_id = getattr(gift, "gift_id", None) if collectible else getattr(gift, "id", None)
    if gift_id is None:
        gift_id = getattr(gift, "id", "")
    saved_id = getattr(saved, "saved_id", None)
    if saved_id is None:
        saved_id = getattr(saved, "msg_id", None)
    sender_hidden = bool(getattr(saved, "name_hidden", False))
    from_peer = getattr(saved, "from_id", None)
    sender_key = _peer_key(from_peer)
    sender = peer_map.get(sender_key) if sender_key else None
    sender_id = _peer_plain_id(from_peer) if from_peer is not None else None
    sender_username = str(getattr(sender, "username", "") or "") if sender is not None else ""
    sender_name = _title(sender) if sender is not None else ""
    # PUBLIC_LOOKUP explicitly preserves Telegram anonymity even if a future TL
    # layer happens to carry extra sender-like fields in the raw object.
    if sender_hidden and mode == PUBLIC_LOOKUP:
        sender_key = ""
        sender_id = None
        sender_username = ""
        sender_name = ""
    raw = _tl_dict(saved)
    if not isinstance(raw, dict):
        raw = {"value": raw}
    if sender_hidden and mode == PUBLIC_LOOKUP:
        raw = _scrub_hidden_sender_raw(raw)
    stars = _safe_int(getattr(gift, "stars", None))
    title = str(getattr(gift, "title", "") or gift_cls or "Gift")
    unique_number = _safe_int(getattr(gift, "num", None) or getattr(saved, "gift_num", None))
    collections = getattr(saved, "collection_id", None) or []
    if not isinstance(collections, (list, tuple)):
        collections = [collections]
    return GiftInfo(
        gift_id=str(gift_id or ""),
        saved_id=str(saved_id or ""),
        type=gift_cls or "StarGift",
        title=title,
        received_at=_to_iso(getattr(saved, "date", None)),
        sender_id=sender_id,
        sender_key=sender_key,
        sender_username=sender_username,
        sender_name=sender_name,
        sender_hidden=sender_hidden,
        message="" if (sender_hidden and mode == PUBLIC_LOOKUP) else _extract_message(getattr(saved, "message", None)),
        stars=stars,
        convert_stars=_safe_int(getattr(saved, "convert_stars", None)),
        upgrade_stars=_safe_int(getattr(saved, "upgrade_stars", None)),
        transfer_stars=_safe_int(getattr(saved, "transfer_stars", None)),
        limited=bool(getattr(gift, "limited", False) or collectible),
        collectible=collectible,
        unique_number=unique_number,
        slug=str(getattr(gift, "slug", "") or ""),
        pinned=bool(getattr(saved, "pinned_to_top", False)),
        unsaved=bool(getattr(saved, "unsaved", False)),
        collection_ids=[int(x) for x in collections if _safe_int(x) is not None],
        can_transfer_at=_to_iso(getattr(saved, "can_transfer_at", None)),
        can_export_at=_to_iso(getattr(saved, "can_export_at", None)),
        can_resell_at=_to_iso(getattr(saved, "can_resell_at", None)),
        raw=raw,
    )


async def lookup_gifts_with_client(
    client: Any,
    target: str | int | Any,
    *,
    mode: str = PUBLIC_LOOKUP,
    page_limit: int = 100,
    max_pages: int = 200,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    mode = str(mode or PUBLIC_LOOKUP).upper()
    if mode not in {PUBLIC_LOOKUP, OWN_ACCOUNT}:
        mode = PUBLIC_LOOKUP
    try:
        from telethon import functions  # type: ignore
        from telethon.errors import FloodWaitError, RPCError  # type: ignore
    except Exception as exc:
        raise RuntimeError("Telethon with Telegram Gifts TL support is required") from exc
    request_cls = getattr(getattr(functions, "payments", None), "GetSavedStarGiftsRequest", None)
    if request_cls is None:
        raise RuntimeError("Installed Telethon does not support payments.getSavedStarGifts; update Telethon")

    entity = target if hasattr(target, "id") else await resolve_entity(client, target, log=log)
    input_peer = await client.get_input_entity(entity)
    owner_key = entity_key(entity)
    peer_id = _safe_int(getattr(entity, "id", None))
    username = str(getattr(entity, "username", "") or "")
    title = _title(entity)
    offset = ""
    gifts: list[dict[str, Any]] = []
    total_count = 0
    seen_offsets: set[str] = set()

    for page in range(max(1, int(max_pages or 1))):
        values = {
            "peer": input_peer,
            "offset": offset,
            "limit": max(1, min(100, int(page_limit or 100))),
            "exclude_unsaved": True if mode == PUBLIC_LOOKUP else None,
            "exclude_saved": None,
            "exclude_unlimited": None,
            "exclude_unique": None,
            "sort_by_value": None,
            "collection_id": None,
            "exclude_upgradable": None,
            "exclude_unupgradable": None,
            "peer_color_available": None,
            "exclude_hosted": None,
        }
        kwargs = _request_kwargs(request_cls, values)
        try:
            response = await client(request_cls(**kwargs))
        except FloodWaitError as exc:
            seconds = int(getattr(exc, "seconds", 0) or 0)
            error = RuntimeError(f"FloodWait: повторите запрос примерно через {seconds} сек.")
            setattr(error, "retry_after", seconds)
            raise error from exc
        except RPCError:
            raise

        total_count = max(total_count, int(getattr(response, "count", 0) or 0))
        peer_map: dict[str, Any] = {}
        for obj in list(getattr(response, "users", []) or []) + list(getattr(response, "chats", []) or []):
            for key in {entity_key(obj), _peer_key(obj)}:
                if key:
                    peer_map[key] = obj
        for saved in list(getattr(response, "gifts", []) or []):
            info = _normalize_gift(saved, peer_map, mode)
            gifts.append(info.to_dict())
        next_offset = str(getattr(response, "next_offset", "") or "")
        if log:
            log(f"gifts: page={page + 1} loaded={len(gifts)} total={total_count or '?'} next={bool(next_offset)}")
        if not next_offset or next_offset == offset or next_offset in seen_offsets:
            break
        seen_offsets.add(next_offset)
        offset = next_offset

    result = GiftLookupResult(
        peer_id=peer_id,
        peer_key=owner_key,
        username=username,
        title=title,
        mode=mode,
        total_count=total_count or len(gifts),
        loaded_count=len(gifts),
        gifts=gifts,
        known_senders=sum(1 for x in gifts if x.get("sender_key") and not x.get("sender_hidden")),
        hidden_senders=sum(1 for x in gifts if x.get("sender_hidden")),
        cached=False,
    ).to_dict()
    return result


async def lookup_gifts(
    *,
    session_name: str,
    target: str | int,
    mode: str = PUBLIC_LOOKUP,
    force: bool = False,
    ttl_sec: int = 180,
    page_limit: int = 100,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    session_name = str(session_name or "").strip()
    if not session_name:
        raise ValueError("Не выбрана Telegram-сессия")
    cfg = load_config()
    validate_telegram_credentials(cfg)
    store = OsintStore()

    async def _run(client: Any, _session: str = session_name) -> dict[str, Any]:
        if not await client.is_user_authorized():
            raise RuntimeError(f"session is not authorized: {_session}")
        entity = await resolve_entity(client, target, log=log)
        key = entity_key(entity)
        normalized_mode = str(mode or PUBLIC_LOOKUP).upper()
        if not force and key:
            cached = store.cached_gift_lookup(session_name=session_name, peer_key=key, mode=normalized_mode, ttl_sec=ttl_sec)
            if cached is not None:
                return cached
        result = await lookup_gifts_with_client(client, entity, mode=normalized_mode, page_limit=page_limit, log=log)
        key = str(result.get("peer_key") or key)
        store.upsert_entity(
            session_name=session_name,
            key=key,
            peer_id=result.get("peer_id"),
            kind=key.split(":", 1)[0] if ":" in key else "unknown",
            username=str(result.get("username") or ""),
            title=str(result.get("title") or ""),
            source_tags=["gifts"],
        )
        for gift in result.get("gifts") or []:
            sender_key = str(gift.get("sender_key") or "")
            if not sender_key or gift.get("sender_hidden"):
                continue
            store.upsert_entity(
                session_name=session_name,
                key=sender_key,
                peer_id=gift.get("sender_id"),
                kind=sender_key.split(":", 1)[0],
                username=str(gift.get("sender_username") or ""),
                title=str(gift.get("sender_name") or ""),
                source_tags=["gift_sender"],
            )
            store.add_edge(
                session_name=session_name,
                source_key=sender_key,
                target_key=key,
                relation="gift_sent",
                evidence_type="telegram_gift",
                evidence_ref=str(gift.get("saved_id") or gift.get("gift_id") or ""),
                evidence_text=str(gift.get("title") or "Gift"),
                confidence=1.0,
            )
        store.save_gift_lookup(session_name=session_name, peer_key=key, mode=normalized_mode, result=result)
        return result

    from .live_reuse import try_active_live_client
    used, value = await try_active_live_client(
        session_name,
        _run,
        ready_timeout=5.0,
        operation_timeout=60 * 30.0,
        activate_if_idle=True,
    )
    if used:
        return dict(value or {})

    from session_guard import exclusive_session
    from .telegram_client import connect_telegram_client
    spath = session_path(session_name)
    with exclusive_session(spath, owner="telegram gifts lookup", wait=True, timeout=20.0):
        client = await connect_telegram_client(str(spath.with_suffix("")), cfg.api_id, cfg.api_hash, proxy_settings=dict(cfg.raw or {}), log=log)
        try:
            return await _run(client, session_name)
        finally:
            await client.disconnect()


def run_gifts_lookup(**kwargs: Any) -> dict[str, Any]:
    return asyncio.run(lookup_gifts(**kwargs))
