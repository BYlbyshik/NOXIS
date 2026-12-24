from __future__ import annotations

import asyncio
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .audience import extract_member_count, fetch_member_count
from .config import load_config, validate_telegram_credentials
from .db_repository import TgStateRepository, repository
from .osint_store import OsintStore, entity_key
from .sessions import session_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[dict[str, Any]], None]

_LINK_RE = re.compile(r"(?P<url>(?:https?://)?(?:t\.me|telegram\.me)/[^\s]+)", re.IGNORECASE)
_MENTION_RE = re.compile(r"@([A-Za-z0-9_]{4,})")
_TRAIL_PUNCT = ")]}>.,!?:;\"'“”«»…"


@dataclass(slots=True)
class ScannerOptions:
    session_name: str
    start_target: str
    max_depth: int = 2
    limit_per_chat: int = 500
    max_results: int = 100
    scan_messages: bool = True
    # Gifts are an optional bounded *second phase* after the main message/profile scan.
    # Keeping this disabled by default prevents accidental unbounded graph expansion.
    scan_gifts: bool = False
    gift_depth: int = 1
    gift_max_results: int = 100
    # Hard cap on how many user profiles may be queried during the Gifts phase.
    # This guarantees termination even when many users expose zero useful gifts.
    gift_max_users: int = 500
    index_messages: bool = True
    index_media: bool = False
    max_media_mb: int = 25
    auto_profile_links: bool = True


def _clean_candidate(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    value = value.split("?", 1)[0].split("#", 1)[0].strip(_TRAIL_PUNCT).strip()
    value = re.sub(r"^https?://telegram\.me/", "https://t.me/", value, flags=re.IGNORECASE)
    value = re.sub(r"^telegram\.me/", "https://t.me/", value, flags=re.IGNORECASE)
    if value.startswith("t.me/"):
        value = "https://" + value
    return value


def extract_candidates(text: str, entities: Any = None) -> list[str]:
    out: set[str] = set()
    text = text or ""
    for match in _LINK_RE.finditer(text):
        item = _clean_candidate(match.group("url"))
        if item:
            out.add(item)
    for match in _MENTION_RE.finditer(text):
        out.add("@" + match.group(1))
    for entity in entities or []:
        cls = entity.__class__.__name__
        if cls == "MessageEntityTextUrl":
            item = _clean_candidate(getattr(entity, "url", "") or "")
            if item:
                out.add(item)
        elif cls in {"MessageEntityUrl", "MessageEntityMention"}:
            try:
                frag = text[entity.offset : entity.offset + entity.length]
                item = _clean_candidate(frag)
                if item:
                    out.add(item)
            except Exception:
                pass
    return sorted(out)


def _title(entity: Any) -> str:
    title = str(getattr(entity, "title", "") or "").strip()
    if title:
        return title
    first = str(getattr(entity, "first_name", "") or "").strip()
    last = str(getattr(entity, "last_name", "") or "").strip()
    full = " ".join(x for x in (first, last) if x).strip()
    return full or str(getattr(entity, "username", "") or f"id{getattr(entity, 'id', 'unknown')}")


def _ref(entity: Any) -> str:
    from .entity_resolver import marked_peer_id
    return str(marked_peer_id(entity) or getattr(entity, "id", ""))


def _kind(entity: Any) -> str:
    cls = entity.__class__.__name__
    if cls == "User":
        return "user"
    if cls == "Chat":
        return "group"
    if cls == "Channel":
        if bool(getattr(entity, "megagroup", False) or getattr(entity, "gigagroup", False)):
            return "group"
        return "channel"
    return "unknown"


def _normalize_input_target(value: str) -> Any:
    raw = (value or "").strip()
    if raw.startswith("https://t.me/") or raw.startswith("http://t.me/") or raw.startswith("t.me/"):
        raw = re.sub(r"^https?://", "", raw, flags=re.IGNORECASE)
        parts = raw.split("/", 1)
        if len(parts) == 2:
            tail = parts[1].strip("/")
            if tail.startswith("s/"):
                tail = tail[2:]
            raw = tail.split("/", 1)[0] if tail else raw
            if raw and not raw.startswith("+") and not raw.startswith("joinchat"):
                raw = "@" + raw if not raw.startswith("@") and not raw.startswith("c/") else raw
    if re.fullmatch(r"-?\d+", raw):
        try:
            return int(raw)
        except Exception:
            return raw
    return raw


class RecursiveChatScanner:
    def __init__(self, repo: TgStateRepository | None = None, log: LogCallback | None = None, progress: ProgressCallback | None = None) -> None:
        self.repo = repo or repository()
        self.log = log or (lambda message: None)
        self.progress = progress
        self.osint = OsintStore(self.repo)

    def _progress(self, **payload: Any) -> None:
        if not self.progress:
            return
        try:
            self.progress(dict(payload))
        except Exception:
            pass

    def _log(self, message: str) -> None:
        self.log(message)
        try:
            self.repo.service_log("scanner", message)
        except Exception:
            pass

    async def run_async(self, options: ScannerOptions) -> dict[str, Any]:
        try:
            from telethon.tl.types import Channel, Chat, User  # type: ignore
        except Exception as exc:
            raise RuntimeError("Telethon is not installed; install requirements-server.txt first") from exc

        cfg = load_config()
        validate_telegram_credentials(cfg)
        max_depth = max(1, int(options.max_depth or 1))
        wanted_new = max(1, int(options.max_results or 1))
        gift_max_depth = max(1, min(20, int(options.gift_depth or 1)))
        gift_wanted_new = max(1, min(10000, int(options.gift_max_results or wanted_new)))
        gift_user_budget = max(1, min(10000, int(options.gift_max_users or 500)))
        run_id = self.repo.create_scan_run(
            session_name=options.session_name,
            start_target=options.start_target,
            max_depth=max_depth,
            limit_per_chat=options.limit_per_chat,
            max_results=wanted_new,
        )
        new_count = 0
        gift_new_count = 0
        discovered_total = 0
        indexed_messages = 0
        indexed_media = 0
        media_skipped = 0
        profile_links = 0
        gifts_seen = 0
        gift_users_scanned = 0

        from .entity_resolver import resolve_entity

        # Snapshot before this run. A target found earlier must never consume the
        # requested "find N new" budget even when encountered first in this run.
        known_before = {
            str(row.target_ref)
            for row in self.repo.list_targets(session_name=options.session_name)
            if str(row.target_ref or "").strip()
        }
        new_counted: set[str] = set()

        async def _scan_client(client: Any, _session: str = options.session_name) -> dict[str, Any]:
            nonlocal new_count, gift_new_count, discovered_total, indexed_messages, indexed_media, media_skipped, profile_links, gifts_seen, gift_users_scanned
            if not await client.is_user_authorized():
                raise RuntimeError(f"session is not authorized: {_session}")
            start = await resolve_entity(client, _normalize_input_target(options.start_target), log=self._log)
            queue: deque[tuple[Any, int]] = deque([(start, 0)])
            visited: set[str] = set()
            queued: set[str] = {entity_key(start) or _ref(start)}
            discovered_keys: set[str] = set()
            cache: dict[str, Any] = {}
            audience_network_budget = min(60, max(10, wanted_new))
            profile_checked: set[str] = set()
            gift_seed_entities: dict[str, Any] = {}
            max_media_bytes = max(1, min(2048, int(options.max_media_mb or 25))) * 1024 * 1024
            media_root = None
            if options.index_media:
                from .paths import get_paths
                media_root = get_paths().data_root / "osint_media" / str(options.session_name) / "scanner"
                media_root.mkdir(parents=True, exist_ok=True)

            def emit(stage: str, detail: str = "") -> None:
                if str(stage).startswith("gift"):
                    pct = 96 + min(3, int((gift_new_count / max(1, gift_wanted_new)) * 3))
                else:
                    pct = min(95, max(1, int((new_count / max(1, wanted_new)) * 91) + 3))
                self._progress(
                    percent=pct, stage=stage, detail=detail,
                    counters={
                        "new_found": new_count, "target_new_count": wanted_new,
                        "gift_new_found": gift_new_count, "gift_target_new_count": gift_wanted_new,
                        "gift_users_scanned": gift_users_scanned, "gift_user_budget": gift_user_budget, "gifts_seen": gifts_seen,
                        "discovered": discovered_total, "visited": len(visited),
                        "queued": len(queue), "messages_indexed": indexed_messages,
                        "media_indexed": indexed_media, "media_skipped": media_skipped,
                        "profile_links": profile_links,
                    },
                )

            emit("resolve", f"Resolving {options.start_target}")

            def remember_entity(obj: Any, tags: list[str]) -> str:
                key = entity_key(obj)
                if not key:
                    return ""
                try:
                    self.osint.upsert_entity(
                        session_name=options.session_name,
                        key=key,
                        peer_id=getattr(obj, "id", None),
                        kind=_kind(obj),
                        username=str(getattr(obj, "username", "") or ""),
                        title=_title(obj),
                        source_tags=tags,
                    )
                except Exception:
                    pass
                if options.scan_gifts and _kind(obj) == "user":
                    gift_seed_entities[key] = obj
                return key

            async def record_discovery(
                target: Any,
                *,
                parent: Any,
                depth: int,
                method: str,
                evidence_ref: str,
                evidence_text: str = "",
                phase: str = "main",
            ) -> bool:
                nonlocal new_count, gift_new_count, discovered_total, audience_network_budget
                found_ref = _ref(target)
                if not found_ref:
                    return False
                tkey = remember_entity(target, ["scanner", method])
                pkey = remember_entity(parent, ["scanner"])
                kind = _kind(target)
                username = str(getattr(target, "username", "") or "")
                member_count = extract_member_count(target)
                if member_count is None and kind in {"group", "channel"} and audience_network_budget > 0:
                    audience_network_budget -= 1
                    member_count = await fetch_member_count(client, target, allow_network=True)
                is_new = found_ref not in known_before and found_ref not in new_counted
                if is_new:
                    new_counted.add(found_ref)
                    if phase == "gift":
                        gift_new_count += 1
                    else:
                        new_count += 1
                if kind == "user" and tkey:
                    gift_seed_entities[tkey] = target
                self.repo.add_discovered_chat(
                    run_id=run_id,
                    session_name=options.session_name,
                    source_target=options.start_target,
                    found_ref=found_ref,
                    chat_id=int(getattr(target, "id", 0) or 0) or None,
                    title=_title(target),
                    username=username,
                    kind=kind,
                    member_count=member_count,
                    depth=depth,
                    via=f"{method}:{_title(parent)}",
                    parent_ref=_ref(parent),
                    discovery_method=method,
                    evidence_ref=evidence_ref,
                    is_new=is_new,
                )
                if tkey and pkey:
                    try:
                        if method == "gift":
                            # Traversal is owner -> visible sender, but semantic
                            # relation is sender -> recipient.
                            self.osint.add_edge(
                                session_name=options.session_name,
                                source_key=tkey,
                                target_key=pkey,
                                relation="gift_sent",
                                evidence_type="telegram_gift",
                                evidence_ref=evidence_ref,
                                evidence_text=evidence_text,
                                confidence=1.0,
                                depth=depth,
                                scanner_run_id=run_id,
                            )
                        elif method == "profile_channel":
                            self.osint.add_edge(
                                session_name=options.session_name,
                                source_key=pkey,
                                target_key=tkey,
                                relation="profile_channel",
                                evidence_type="telegram_user_full",
                                evidence_ref=evidence_ref,
                                evidence_text=evidence_text or "Telegram UserFull.personal_channel_id",
                                confidence=1.0,
                                depth=depth,
                                scanner_run_id=run_id,
                            )
                        else:
                            self.osint.add_edge(
                                session_name=options.session_name,
                                source_key=pkey,
                                target_key=tkey,
                                relation="referenced",
                                evidence_type="telegram_message",
                                evidence_ref=evidence_ref,
                                evidence_text=evidence_text[:1000],
                                confidence=1.0,
                                depth=depth,
                                scanner_run_id=run_id,
                            )
                    except Exception:
                        pass
                discovered_total += 1
                emit("gift_discover" if phase == "gift" else "discover", f"{method}: {_title(target)}")
                if member_count is not None:
                    self._log(f"scanner: audience {found_ref} = {member_count}")
                return is_new

            while queue and new_count < wanted_new:
                entity, depth = queue.popleft()
                current_key = entity_key(entity) or _ref(entity)
                if not current_key or current_key in visited:
                    continue
                visited.add(current_key)
                remember_entity(entity, ["scanner_root" if depth == 0 else "scanner"])
                if _kind(entity) == "user":
                    gift_seed_entities[current_key] = entity
                title = _title(entity)
                self._log(f"scanner: depth={depth}/{max_depth} scan {title} ({current_key}); new={new_count}/{wanted_new}")
                emit("scan", f"depth {depth}/{max_depth} · {title}")

                if options.auto_profile_links and _kind(entity) == "user" and current_key not in profile_checked:
                    profile_checked.add(current_key)
                    try:
                        from .osint_service import link_personal_channel_with_client
                        link = await link_personal_channel_with_client(
                            client, entity, session_name=options.session_name, store=self.osint,
                            log=self._log, persist_edge=False,
                        )
                        channel = link.get("channel") if isinstance(link, dict) else None
                        if channel is not None and link.get("linked"):
                            profile_links += 1
                            ckey = entity_key(channel) or _ref(channel)
                            if ckey and ckey != current_key and ckey not in discovered_keys:
                                discovered_keys.add(ckey)
                                await record_discovery(
                                    channel, parent=entity, depth=depth + 1, method="profile_channel",
                                    evidence_ref=f"personal_channel_id:{link.get('personal_channel_id') or ''}",
                                    evidence_text="Telegram profile personal channel",
                                )
                            if depth + 1 < max_depth and ckey and ckey not in visited and ckey not in queued:
                                queue.append((channel, depth + 1))
                                queued.add(ckey)
                    except Exception as exc:
                        self._log(f"scanner: profile channel {title} skipped: {type(exc).__name__}: {exc}")

                if depth >= max_depth:
                    continue

                if options.scan_messages:
                    try:
                        async for msg in client.iter_messages(entity, limit=max(1, int(options.limit_per_chat))):
                            text = str(getattr(msg, "message", None) or getattr(msg, "raw_text", None) or "")
                            if options.index_messages:
                                sender = getattr(msg, "sender", None)
                                if sender is None and getattr(msg, "from_id", None) is not None:
                                    try:
                                        sender = await msg.get_sender()
                                    except Exception:
                                        sender = None
                                author_key = remember_entity(sender, ["scanner_message_author"]) if sender is not None else ""
                                if author_key:
                                    try:
                                        self.osint.add_edge(
                                            session_name=options.session_name, source_key=author_key, target_key=current_key,
                                            relation="authored_in", evidence_type="telegram_message",
                                            evidence_ref=str(getattr(msg, "id", "") or ""),
                                            evidence_text=text[:300], confidence=1.0, depth=depth, scanner_run_id=run_id,
                                        )
                                    except Exception:
                                        pass
                                msg_date = getattr(msg, "date", None)
                                try:
                                    date_text = msg_date.isoformat() if msg_date is not None else ""
                                except Exception:
                                    date_text = str(msg_date or "")
                                has_media = getattr(msg, "media", None) is not None
                                self.osint.index_message(
                                    session_name=options.session_name, chat_key=current_key,
                                    message_id=int(getattr(msg, "id", 0) or 0), author_key=author_key,
                                    message_date=date_text, text=text, has_media=has_media,
                                    raw={"scanner_run_id": run_id, "views": getattr(msg, "views", None), "forwards": getattr(msg, "forwards", None)},
                                )
                                indexed_messages += 1
                                if indexed_messages == 1 or indexed_messages % 25 == 0:
                                    emit("index", f"{title} · {indexed_messages} messages indexed")

                                if options.index_media and has_media and media_root is not None:
                                    try:
                                        size = int(getattr(getattr(msg, "file", None), "size", 0) or 0)
                                    except Exception:
                                        size = 0
                                    if size and size > max_media_bytes:
                                        media_skipped += 1
                                    else:
                                        safe_name = f"{current_key.replace(':','_')}_{int(getattr(msg,'id',0) or 0)}"
                                        ext = str(getattr(getattr(msg, "file", None), "ext", "") or "")
                                        target_path = Path(media_root) / f"{safe_name}{ext}"
                                        try:
                                            downloaded = await client.download_media(msg, file=str(target_path))
                                            if downloaded:
                                                fp = Path(str(downloaded)).expanduser().resolve()
                                                if fp.stat().st_size <= max_media_bytes:
                                                    from .osint_service import fingerprint_path
                                                    meta = fingerprint_path(fp)
                                                    self.osint.add_media(
                                                        session_name=options.session_name, sha256=meta["sha256"], dhash=meta["dhash"],
                                                        source_entity_key=current_key, message_id=int(getattr(msg, "id", 0) or 0),
                                                        file_path=str(fp), file_name=fp.name, mime=meta["mime"], size_bytes=meta["size_bytes"],
                                                    )
                                                    indexed_media += 1
                                                else:
                                                    fp.unlink(missing_ok=True)
                                                    media_skipped += 1
                                            else:
                                                media_skipped += 1
                                        except Exception as exc:
                                            media_skipped += 1
                                            self._log(f"scanner: media index failed {title}/{getattr(msg,'id',0)}: {type(exc).__name__}: {exc}")
                            candidates = extract_candidates(text, getattr(msg, "entities", None))
                            for cand in candidates:
                                target = cache.get(cand)
                                if cand not in cache:
                                    try:
                                        raw = await resolve_entity(client, _normalize_input_target(cand), log=self._log)
                                        target = raw if isinstance(raw, (Channel, Chat, User)) else None
                                    except Exception:
                                        target = None
                                    cache[cand] = target
                                if not target:
                                    continue
                                tkey = entity_key(target) or _ref(target)
                                if not tkey or tkey == current_key:
                                    continue
                                first_this_run = tkey not in discovered_keys
                                if first_this_run:
                                    discovered_keys.add(tkey)
                                    await record_discovery(
                                        target,
                                        parent=entity,
                                        depth=depth + 1,
                                        method="message",
                                        evidence_ref=f"message:{getattr(msg, 'id', 0)}",
                                        evidence_text=text,
                                    )
                                if depth + 1 < max_depth and tkey not in visited and tkey not in queued:
                                    queue.append((target, depth + 1))
                                    queued.add(tkey)
                                if new_count >= wanted_new:
                                    break
                            if new_count >= wanted_new:
                                break
                    except Exception as exc:
                        self._log(f"scanner: messages {title} failed: {type(exc).__name__}: {exc}")

                if new_count >= wanted_new:
                    break


            # Optional bounded second phase: inspect public Gifts only after the
            # main message/profile traversal has finished.  This keeps the
            # primary scanner deterministic and prevents Gifts from recursively
            # expanding the main queue forever.
            main_exhausted = not bool(queue)
            gift_exhausted = True
            if options.scan_gifts and gift_seed_entities:
                from .gifts_service import PUBLIC_LOOKUP, lookup_gifts_with_client

                gift_queue: deque[tuple[Any, int]] = deque((obj, 0) for obj in gift_seed_entities.values())
                gift_checked: set[str] = set()
                gift_queued: set[str] = set(gift_seed_entities)
                gift_exhausted = False
                emit("gifts", f"Gift phase: {len(gift_queue)} seed users · depth {gift_max_depth} · user cap {gift_user_budget}")
                while gift_queue and gift_new_count < gift_wanted_new and gift_users_scanned < gift_user_budget:
                    owner, gift_depth = gift_queue.popleft()
                    owner_key = entity_key(owner) or _ref(owner)
                    if not owner_key or owner_key in gift_checked or _kind(owner) != "user":
                        continue
                    gift_checked.add(owner_key)
                    gift_users_scanned += 1
                    emit("gifts", f"Gifts {gift_users_scanned}: {_title(owner)}")
                    try:
                        lookup = await lookup_gifts_with_client(
                            client, owner, mode=PUBLIC_LOOKUP, page_limit=100, log=self._log
                        )
                        lookup_owner_key = str(lookup.get("peer_key") or owner_key)
                        try:
                            self.osint.save_gift_lookup(
                                session_name=options.session_name,
                                peer_key=lookup_owner_key,
                                mode=PUBLIC_LOOKUP,
                                result=lookup,
                            )
                        except Exception:
                            pass
                        gifts = list(lookup.get("gifts") or [])
                        gifts_seen += len(gifts)
                        for gift in gifts:
                            if gift.get("sender_hidden") or not gift.get("sender_key"):
                                continue
                            sender = None
                            sender_id = gift.get("sender_id")
                            if sender_id:
                                try:
                                    sender = await resolve_entity(client, int(sender_id), log=self._log)
                                except Exception:
                                    sender = None
                            if sender is None:
                                username = str(gift.get("sender_username") or "").strip()
                                if username:
                                    try:
                                        sender = await resolve_entity(client, "@" + username.lstrip("@"), log=self._log)
                                    except Exception:
                                        sender = None
                            if sender is None:
                                continue
                            sender_key = entity_key(sender) or _ref(sender)
                            if not sender_key or sender_key == owner_key:
                                continue
                            first_this_run = sender_key not in discovered_keys
                            if first_this_run:
                                discovered_keys.add(sender_key)
                                await record_discovery(
                                    sender,
                                    parent=owner,
                                    depth=gift_depth + 1,
                                    method="gift",
                                    evidence_ref=f"gift:{gift.get('saved_id') or gift.get('gift_id') or ''}",
                                    evidence_text=str(gift.get("title") or "Gift"),
                                    phase="gift",
                                )
                            # Only visible user senders recurse.  The separate
                            # depth and new-result budgets are hard stops.
                            if (
                                _kind(sender) == "user"
                                and gift_depth + 1 < gift_max_depth
                                and sender_key not in gift_checked
                                and sender_key not in gift_queued
                            ):
                                gift_queue.append((sender, gift_depth + 1))
                                gift_queued.add(sender_key)
                            if gift_new_count >= gift_wanted_new:
                                break
                    except Exception as exc:
                        self._log(f"scanner: gifts {_title(owner)} skipped: {type(exc).__name__}: {exc}")
                gift_exhausted = not bool(gift_queue)


            total_new = new_count + gift_new_count
            self.repo.finish_scan_run(run_id, status="done", found_count=total_new)
            self._progress(
                percent=100, stage="done", detail="Scanner completed",
                counters={
                    "new_found": new_count, "target_new_count": wanted_new,
                    "gift_new_found": gift_new_count, "gift_target_new_count": gift_wanted_new,
                    "gift_users_scanned": gift_users_scanned, "gift_user_budget": gift_user_budget, "gifts_seen": gifts_seen,
                    "discovered": discovered_total, "visited": len(visited), "queued": len(queue),
                    "messages_indexed": indexed_messages, "media_indexed": indexed_media,
                    "media_skipped": media_skipped, "profile_links": profile_links,
                },
            )
            return {
                "ok": True,
                "run_id": run_id,
                "found": total_new,
                "new_found": new_count,
                "gift_new_found": gift_new_count,
                "discovered": discovered_total,
                "visited": len(visited),
                "exhausted": bool(main_exhausted and (not options.scan_gifts or gift_exhausted)),
                "target_new_count": wanted_new,
                "gift_target_new_count": gift_wanted_new,
                "gift_depth": gift_max_depth,
                "gift_users_scanned": gift_users_scanned,
                "gift_user_budget": gift_user_budget,
                "gifts_seen": gifts_seen,
                "messages_indexed": indexed_messages,
                "media_indexed": indexed_media,
                "media_skipped": media_skipped,
                "profile_links": profile_links,
            }

        try:
            from .live_reuse import try_active_live_client
            used_live, value = await try_active_live_client(
                options.session_name,
                _scan_client,
                ready_timeout=5.0,
                operation_timeout=6 * 60 * 60.0,
                activate_if_idle=True,
            )
            if used_live:
                return dict(value or {})

            from .telegram_client import connect_telegram_client
            from session_guard import exclusive_session
            spath = session_path(options.session_name)
            with exclusive_session(spath, owner="recursive scanner", wait=True, timeout=10.0):
                client = await connect_telegram_client(
                    str(spath.with_suffix("")),
                    cfg.api_id,
                    cfg.api_hash,
                    proxy_settings=dict(cfg.raw or {}),
                    log=self._log,
                )
                try:
                    return await _scan_client(client, options.session_name)
                finally:
                    await client.disconnect()
        except Exception as exc:
            self.repo.finish_scan_run(run_id, status="error", found_count=new_count, error=f"{type(exc).__name__}: {exc}")
            raise


def run_scanner(options: ScannerOptions, log: LogCallback | None = None, progress: ProgressCallback | None = None) -> dict[str, Any]:
    return asyncio.run(RecursiveChatScanner(log=log, progress=progress).run_async(options))
