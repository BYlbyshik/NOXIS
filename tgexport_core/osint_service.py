from __future__ import annotations

import asyncio
import hashlib
import mimetypes
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .entity_resolver import resolve_entity
from .osint_store import OsintStore, entity_key
from .paths import get_paths
from .sessions import session_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[dict[str, Any]], None]


def _title(entity: Any) -> str:
    title = str(getattr(entity, "title", "") or "").strip()
    if title:
        return title
    first = str(getattr(entity, "first_name", "") or "").strip()
    last = str(getattr(entity, "last_name", "") or "").strip()
    return " ".join(x for x in (first, last) if x).strip() or str(getattr(entity, "username", "") or "")


def _kind(entity: Any) -> str:
    cls = entity.__class__.__name__
    if cls == "User":
        return "user"
    if cls == "Chat":
        return "group"
    if cls == "Channel":
        return "group" if bool(getattr(entity, "megagroup", False) or getattr(entity, "gigagroup", False)) else "channel"
    return "unknown"


def _raw_entity(entity: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in ("id", "username", "first_name", "last_name", "title", "verified", "scam", "fake", "bot", "premium"):
        value = getattr(entity, name, None)
        if value not in (None, ""):
            out[name] = value
    return out



def _emit_progress(progress: ProgressCallback | None, **payload: Any) -> None:
    if not progress:
        return
    try:
        progress(dict(payload))
    except Exception:
        pass


async def link_personal_channel_with_client(
    client: Any,
    user: Any,
    *,
    session_name: str,
    store: OsintStore | None = None,
    log: LogCallback | None = None,
    persist_edge: bool = True,
) -> dict[str, Any]:
    """Resolve Telegram's explicit UserFull.personal_channel_id relation.

    ``persist_edge`` is disabled by Scanner because Scanner persists the same
    semantic edge itself with scanner_run_id/depth provenance.
    """
    if _kind(user) != "user":
        return {"ok": True, "linked": False}
    store = store or OsintStore()
    try:
        from telethon.tl import functions, types  # type: ignore
        full = await client(functions.users.GetFullUserRequest(user))
    except Exception as exc:
        if log:
            log(f"osint profile: getFullUser failed for {getattr(user, 'id', '')}: {type(exc).__name__}: {exc}")
        return {"ok": False, "linked": False, "error": f"{type(exc).__name__}: {exc}"}

    full_user = getattr(full, "full_user", None) or getattr(full, "user", None) or full
    channel_id = int(getattr(full_user, "personal_channel_id", 0) or 0)
    if channel_id <= 0:
        return {"ok": True, "linked": False, "personal_channel_id": 0}

    channel = None
    for item in list(getattr(full, "chats", None) or []):
        if int(getattr(item, "id", 0) or 0) == channel_id and _kind(item) in {"channel", "group"}:
            channel = item
            break
    if channel is None:
        try:
            channel = await client.get_entity(types.PeerChannel(channel_id))
        except Exception as exc:
            if log:
                log(f"osint profile: personal channel {channel_id} could not be resolved: {type(exc).__name__}: {exc}")
            return {"ok": True, "linked": False, "personal_channel_id": channel_id, "unresolved": True}

    user_key = entity_key(user)
    channel_key = entity_key(channel)
    if not user_key or not channel_key:
        return {"ok": True, "linked": False, "personal_channel_id": channel_id}
    store.upsert_entity(
        session_name=session_name,
        key=user_key,
        peer_id=getattr(user, "id", None),
        kind="user",
        username=str(getattr(user, "username", "") or ""),
        title=_title(user),
        source_tags=["profile", "personal_channel"],
        raw=_raw_entity(user),
    )
    store.upsert_entity(
        session_name=session_name,
        key=channel_key,
        peer_id=getattr(channel, "id", None),
        kind=_kind(channel),
        username=str(getattr(channel, "username", "") or ""),
        title=_title(channel),
        source_tags=["profile_channel"],
        raw=_raw_entity(channel),
    )
    if persist_edge:
        store.add_edge(
            session_name=session_name,
            source_key=user_key,
            target_key=channel_key,
            relation="profile_channel",
            evidence_type="telegram_user_full",
            evidence_ref=f"personal_channel_id:{channel_id}",
            evidence_text="Telegram UserFull.personal_channel_id",
            confidence=1.0,
        )
    if log:
        log(f"osint profile: linked {user_key} -> {channel_key} via personal_channel_id")
    return {
        "ok": True,
        "linked": True,
        "personal_channel_id": channel_id,
        "source_key": user_key,
        "target_key": channel_key,
        "channel": channel,
        "channel_ref": str(getattr(channel, "id", "") or ""),
        "channel_username": str(getattr(channel, "username", "") or ""),
        "channel_title": _title(channel),
    }


async def inspect_profile(
    *,
    session_name: str,
    target: str,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    store = OsintStore()

    async def _run(client: Any) -> dict[str, Any]:
        entity = await resolve_entity(client, target, log=log)
        key = entity_key(entity)
        store.upsert_entity(
            session_name=session_name,
            key=key,
            peer_id=getattr(entity, "id", None),
            kind=_kind(entity),
            username=str(getattr(entity, "username", "") or ""),
            title=_title(entity),
            source_tags=["profile_lookup"],
            raw=_raw_entity(entity),
        )
        link = await link_personal_channel_with_client(
            client, entity, session_name=session_name, store=store, log=log,
        )
        public_link = {k: v for k, v in link.items() if k != "channel"}
        return {
            "ok": True,
            "entity_key": key,
            "peer_id": getattr(entity, "id", None),
            "kind": _kind(entity),
            "username": str(getattr(entity, "username", "") or ""),
            "title": _title(entity),
            "profile_channel": public_link,
        }

    return await _with_session_client(session_name, _run, log=log, timeout=300.0)


def sha256_path(path: str | Path) -> str:
    p = Path(path)
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def dhash_path(path: str | Path) -> str:
    try:
        from PIL import Image  # type: ignore
        with Image.open(path) as image:
            gray = image.convert("L").resize((9, 8))
            pixels = list(gray.getdata())
        value = 0
        for row in range(8):
            base = row * 9
            for col in range(8):
                value = (value << 1) | (1 if pixels[base + col] > pixels[base + col + 1] else 0)
        return f"{value:016x}"
    except Exception:
        return ""


def fingerprint_path(path: str | Path) -> dict[str, Any]:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(str(p))
    return {
        "path": str(p),
        "file_name": p.name,
        "size_bytes": int(p.stat().st_size),
        "mime": mimetypes.guess_type(str(p))[0] or "application/octet-stream",
        "sha256": sha256_path(p),
        "dhash": dhash_path(p),
    }


def _message_date(value: Any) -> str:
    if value is None:
        return ""
    try:
        return value.isoformat()
    except Exception:
        return str(value)


def _date_from_iso(value: str) -> datetime | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except Exception as exc:
        raise ValueError("Неверная дата. Используйте ISO-дату YYYY-MM-DD или YYYY-MM-DDTHH:MM") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


async def _with_session_client(session_name: str, callback: Callable[[Any], Any], *, log: LogCallback | None = None, timeout: float = 6 * 60 * 60) -> Any:
    cfg = load_config()
    validate_telegram_credentials(cfg)

    async def _live(client: Any, _session: str) -> Any:
        if not await client.is_user_authorized():
            raise RuntimeError(f"session is not authorized: {_session}")
        return await callback(client)

    from .live_reuse import try_active_live_client
    used, value = await try_active_live_client(
        session_name,
        _live,
        ready_timeout=5.0,
        operation_timeout=timeout,
        activate_if_idle=True,
    )
    if used:
        return value

    from session_guard import exclusive_session
    from .telegram_client import connect_telegram_client
    spath = session_path(session_name)
    with exclusive_session(spath, owner="osint", wait=True, timeout=20.0):
        client = await connect_telegram_client(
            str(spath.with_suffix("")), cfg.api_id, cfg.api_hash,
            proxy_settings=dict(cfg.raw or {}), log=log,
        )
        try:
            if not await client.is_user_authorized():
                raise RuntimeError(f"session is not authorized: {session_name}")
            return await callback(client)
        finally:
            await client.disconnect()


async def index_session_messages(
    *,
    session_name: str,
    date_from: str = "",
    max_per_chat: int = 1000,
    include_media: bool = False,
    max_media_mb: int = 25,
    kinds: tuple[str, ...] = ("channel", "group"),
    log: LogCallback | None = None,
    progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    store = OsintStore()
    cutoff = _date_from_iso(date_from)
    max_per_chat = max(1, min(10000, int(max_per_chat or 1000)))
    max_media_bytes = max(1, min(2048, int(max_media_mb or 25))) * 1024 * 1024
    media_root = get_paths().data_root / "osint_media" / str(session_name)
    if include_media:
        media_root.mkdir(parents=True, exist_ok=True)

    async def _run(client: Any) -> dict[str, Any]:
        chats = 0
        indexed = 0
        media_indexed = 0
        media_skipped = 0
        errors: list[str] = []
        wanted_kinds = set(kinds)
        dialogs: list[Any] = []
        _emit_progress(progress, percent=1, stage="dialogs", detail="Reading Telegram dialogs", counters={"dialogs_scanned": 0, "messages_indexed": 0, "media_indexed": 0})
        async for dialog in client.iter_dialogs(limit=5000):
            entity = getattr(dialog, "entity", None)
            if entity is not None and _kind(entity) in wanted_kinds:
                dialogs.append(dialog)
        total_dialogs = max(1, len(dialogs))
        _emit_progress(progress, percent=3, stage="index", detail=f"Found {len(dialogs)} channels/groups", counters={"dialogs_total": len(dialogs)})

        for dialog_index, dialog in enumerate(dialogs, 1):
            entity = getattr(dialog, "entity", None)
            if entity is None:
                continue
            kind = _kind(entity)
            chats += 1
            ckey = entity_key(entity)
            store.upsert_entity(
                session_name=session_name,
                key=ckey,
                peer_id=getattr(entity, "id", None),
                kind=kind,
                username=str(getattr(entity, "username", "") or ""),
                title=str(getattr(dialog, "name", "") or _title(entity)),
                source_tags=["dialog", "corpus"],
                raw=_raw_entity(entity),
            )
            if log:
                log(f"osint corpus: {chats} {ckey} {getattr(dialog, 'name', '')}")
            _emit_progress(
                progress,
                percent=max(3, min(96, int(((dialog_index - 1) / total_dialogs) * 93) + 3)),
                stage="index",
                detail=f"{dialog_index}/{len(dialogs)} · {_title(entity)}",
                counters={"dialogs_scanned": chats, "dialogs_total": len(dialogs), "messages_indexed": indexed, "media_indexed": media_indexed, "media_skipped": media_skipped},
            )
            count = 0
            try:
                async for msg in client.iter_messages(entity, limit=max_per_chat):
                    msg_date = getattr(msg, "date", None)
                    if cutoff is not None and msg_date is not None:
                        comparable = msg_date if getattr(msg_date, "tzinfo", None) is not None else msg_date.replace(tzinfo=timezone.utc)
                        if comparable < cutoff:
                            break
                    sender = getattr(msg, "sender", None)
                    if sender is None and getattr(msg, "from_id", None) is not None:
                        try:
                            sender = await msg.get_sender()
                        except Exception:
                            sender = None
                    akey = entity_key(sender) if sender is not None else ""
                    if akey:
                        store.upsert_entity(
                            session_name=session_name,
                            key=akey,
                            peer_id=getattr(sender, "id", None),
                            kind=_kind(sender),
                            username=str(getattr(sender, "username", "") or ""),
                            title=_title(sender),
                            source_tags=["message_author"],
                            raw=_raw_entity(sender),
                        )
                        store.add_edge(
                            session_name=session_name,
                            source_key=akey,
                            target_key=ckey,
                            relation="authored_in",
                            evidence_type="telegram_message",
                            evidence_ref=str(getattr(msg, "id", "") or ""),
                            evidence_text=str(getattr(msg, "message", "") or "")[:300],
                            confidence=1.0,
                        )
                    text = str(getattr(msg, "message", None) or getattr(msg, "raw_text", None) or "")
                    has_media = getattr(msg, "media", None) is not None
                    store.index_message(
                        session_name=session_name,
                        chat_key=ckey,
                        message_id=int(getattr(msg, "id", 0) or 0),
                        author_key=akey,
                        message_date=_message_date(msg_date),
                        text=text,
                        has_media=has_media,
                        raw={"post_author": getattr(msg, "post_author", None), "views": getattr(msg, "views", None), "forwards": getattr(msg, "forwards", None)},
                    )
                    indexed += 1
                    count += 1
                    if count == 1 or count % 25 == 0:
                        within = min(1.0, count / max(1, max_per_chat))
                        pct = max(3, min(96, int((((dialog_index - 1) + within) / total_dialogs) * 93) + 3))
                        _emit_progress(
                            progress,
                            percent=pct,
                            stage="index",
                            detail=f"{dialog_index}/{len(dialogs)} · {_title(entity)} · {count} msg",
                            counters={"dialogs_scanned": chats, "dialogs_total": len(dialogs), "messages_indexed": indexed, "media_indexed": media_indexed, "media_skipped": media_skipped},
                        )

                    if include_media and has_media:
                        file_size = 0
                        try:
                            file_size = int(getattr(getattr(msg, "file", None), "size", 0) or 0)
                        except Exception:
                            file_size = 0
                        if file_size and file_size > max_media_bytes:
                            media_skipped += 1
                            continue
                        safe_name = f"{ckey.replace(':','_')}_{int(getattr(msg,'id',0) or 0)}"
                        ext = str(getattr(getattr(msg, "file", None), "ext", "") or "")
                        target = media_root / f"{safe_name}{ext}"
                        try:
                            downloaded = await client.download_media(msg, file=str(target))
                            if not downloaded:
                                media_skipped += 1
                                continue
                            fp = Path(str(downloaded)).expanduser().resolve()
                            if fp.stat().st_size > max_media_bytes:
                                fp.unlink(missing_ok=True)
                                media_skipped += 1
                                continue
                            meta = fingerprint_path(fp)
                            store.add_media(
                                session_name=session_name,
                                sha256=meta["sha256"],
                                dhash=meta["dhash"],
                                source_entity_key=ckey,
                                message_id=int(getattr(msg, "id", 0) or 0),
                                file_path=str(fp),
                                file_name=fp.name,
                                mime=meta["mime"],
                                size_bytes=meta["size_bytes"],
                            )
                            media_indexed += 1
                        except Exception as exc:
                            media_skipped += 1
                            errors.append(f"{ckey}/{getattr(msg,'id',0)}: {type(exc).__name__}: {exc}")
                    if count >= max_per_chat:
                        break
            except Exception as exc:
                errors.append(f"{ckey}: {type(exc).__name__}: {exc}")
                if log:
                    log(errors[-1])

        final_counters = {"dialogs_scanned": chats, "dialogs_total": len(dialogs), "messages_indexed": indexed, "media_indexed": media_indexed, "media_skipped": media_skipped}
        _emit_progress(progress, percent=99, stage="finalize", detail="Saving index counters", counters=final_counters)
        _emit_progress(progress, percent=100, stage="done", detail="Index completed", counters=final_counters)
        return {
            "ok": True,
            "session": session_name,
            "dialogs_scanned": chats,
            "messages_indexed": indexed,
            "media_indexed": media_indexed,
            "media_skipped": media_skipped,
            "errors": errors[-100:],
        }

    return await _with_session_client(session_name, _run, log=log)


async def add_manual_relation(
    *,
    session_name: str,
    source: str,
    target: str,
    relation: str = "owner_of",
    evidence: str = "manual_confirmed",
    confidence: float = 1.0,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    store = OsintStore()

    async def _run(client: Any) -> dict[str, Any]:
        src = await resolve_entity(client, source, log=log)
        dst = await resolve_entity(client, target, log=log)
        skey, dkey = entity_key(src), entity_key(dst)
        for obj, key, tag in ((src, skey, "manual_relation"), (dst, dkey, "manual_relation")):
            store.upsert_entity(
                session_name=session_name,
                key=key,
                peer_id=getattr(obj, "id", None),
                kind=_kind(obj),
                username=str(getattr(obj, "username", "") or ""),
                title=_title(obj),
                source_tags=[tag],
                raw=_raw_entity(obj),
            )
        store.add_edge(
            session_name=session_name,
            source_key=skey,
            target_key=dkey,
            relation=str(relation or "owner_of"),
            evidence_type="manual",
            evidence_ref=str(evidence or "manual_confirmed"),
            evidence_text=str(evidence or "manual_confirmed"),
            confidence=confidence,
        )
        return {"ok": True, "source_key": skey, "target_key": dkey, "relation": relation}

    return await _with_session_client(session_name, _run, log=log, timeout=300.0)


def index_local_media(*, session_name: str, roots: list[str], source_entity_key: str = "", recursive: bool = True, limit: int = 20000) -> dict[str, Any]:
    store = OsintStore()
    indexed = 0
    failed = 0
    seen = 0
    errors: list[str] = []
    allowed = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".mp4", ".mov", ".mkv", ".webm", ".mp3", ".ogg", ".wav", ".pdf"}
    for raw in roots:
        root = Path(raw).expanduser().resolve()
        if not root.exists():
            continue
        files = [root] if root.is_file() else (root.rglob("*") if recursive else root.glob("*"))
        for path in files:
            if seen >= max(1, min(100000, int(limit or 20000))):
                break
            if not path.is_file() or path.suffix.lower() not in allowed:
                continue
            seen += 1
            try:
                meta = fingerprint_path(path)
                store.add_media(
                    session_name=session_name,
                    sha256=meta["sha256"],
                    dhash=meta["dhash"],
                    source_entity_key=source_entity_key,
                    file_path=str(path),
                    file_name=path.name,
                    mime=meta["mime"],
                    size_bytes=meta["size_bytes"],
                )
                indexed += 1
            except Exception as exc:
                failed += 1
                errors.append(f"{path}: {type(exc).__name__}: {exc}")
    return {"ok": True, "indexed": indexed, "failed": failed, "seen": seen, "errors": errors[-100:]}
