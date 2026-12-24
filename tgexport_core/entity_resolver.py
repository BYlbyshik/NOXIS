from __future__ import annotations

import re
from typing import Any, Callable

from .config import load_config
from .rate_governor import UsernameResolveSuppressed, before_username_resolve, note_flood_wait

LogFn = Callable[[str], None] | None


def _setting_bool(name: str, default: bool) -> bool:
    try:
        value = (load_config().raw or {}).get(name, default)
    except Exception:
        value = default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on", "да"}


def marked_peer_id(entity: Any) -> int:
    """Return Telethon's stable marked peer id (-100... for channels)."""
    try:
        from telethon import utils  # type: ignore

        return int(utils.get_peer_id(entity))
    except Exception:
        try:
            return int(getattr(entity, "id", 0) or 0)
        except Exception:
            return 0


def _flood_wait_seconds(exc: BaseException) -> int:
    try:
        return max(0, int(getattr(exc, "seconds", 0) or 0))
    except Exception:
        return 0


def _is_flood_wait(exc: BaseException) -> bool:
    return type(exc).__name__ == "FloodWaitError" or "FloodWaitError" in type(exc).__name__


def _log(log: LogFn, message: str) -> None:
    if log:
        try:
            log(str(message))
        except Exception:
            pass


def _local_input_entity(client: Any, value: Any) -> Any | None:
    """Read the Telethon session entity cache without a network RPC."""
    session = getattr(client, "session", None)
    getter = getattr(session, "get_input_entity", None)
    if getter is None:
        return None
    try:
        return getter(value)
    except Exception:
        return None


def _is_input_peer(value: Any) -> bool:
    """Return True for Telethon lightweight InputPeer/Peer objects.

    ``session.get_input_entity`` deliberately returns an InputPeer, not a full
    User/Chat/Channel entity.  Returning that object from ``resolve_entity``
    used to look like a successful cache hit, but callers that need metadata or
    type checks (exporter, scanner, monitor, target selector metadata) then saw
    an unsupported object and silently dropped the selected target.

    Keep this helper name-based so the resolver itself remains importable in
    environments where Telethon is optional (build tools/tests).
    """
    name = type(value).__name__
    return name.startswith("InputPeer") or name in {"PeerUser", "PeerChat", "PeerChannel"}


async def _upgrade_input_peer(client: Any, peer: Any, log: LogFn = None) -> Any:
    """Resolve a cached InputPeer into a full Telegram entity.

    This may perform a normal ID/access-hash based Telegram request, but never a
    ResolveUsername request.  That preserves the ID-first policy while restoring
    the contract implied by ``resolve_entity``: callers receive an Entity with
    ``id/title/username`` and a concrete User/Chat/Channel type.
    """
    try:
        entity = await client.get_entity(peer)
        _log(log, f"Telegram cached InputPeer upgraded: {type(peer).__name__} -> {type(entity).__name__}")
        return entity
    except BaseException as exc:
        if _is_flood_wait(exc):
            _log(log, f"Telegram FloodWait respected: {_flood_wait_seconds(exc)}s while upgrading cached InputPeer")
        raise


def _numeric_candidates(value: int, kind: str = "") -> list[int]:
    raw = int(value)
    candidates = [raw]
    normalized_kind = str(kind or "").strip().lower()
    # Only channel/supergroup records may be safely converted to the marked
    # -100... form.  A generic/legacy "group" is deliberately not guessed.
    if raw > 0 and normalized_kind == "channel":
        marked = -(1_000_000_000_000 + raw)
        if marked not in candidates:
            candidates.insert(0, marked)
    return candidates


async def resolve_entity(
    client: Any,
    target: Any,
    *,
    kind: str = "",
    username: str = "",
    allow_username_fallback: bool | None = None,
    log: LogFn = None,
) -> Any:
    """Resolve a Telegram target cache-first and ID-first.

    Resolution order:
      1. already supplied entity/InputPeer;
      2. local Telethon session cache;
      3. direct numeric id/peer id;
      4. username network resolution only when explicitly requested or allowed.

    FloodWait is never retried or bypassed.  It is propagated to the caller.
    """
    if target is not None and not isinstance(target, (str, int)):
        if _is_input_peer(target):
            return await _upgrade_input_peer(client, target, log=log)
        return target

    raw = str(target if target is not None else "").strip()
    if not raw:
        raise ValueError("Telegram target is empty")

    explicit_username = raw.startswith("@")
    if explicit_username:
        try:
            await before_username_resolve(client, explicit=True, log=log)
            return await client.get_entity(raw)
        except BaseException as exc:
            if _is_flood_wait(exc):
                wait_s = _flood_wait_seconds(exc)
                note_flood_wait(client, wait_s, log=log)
                _log(log, f"Telegram FloodWait respected: {wait_s}s while resolving explicit username")
            raise

    numeric = bool(re.fullmatch(r"-?\d+", raw))
    allow_fallback = _setting_bool("telegram_username_network_fallback", False) if allow_username_fallback is None else bool(allow_username_fallback)
    fallback = str(username or "").strip().lstrip("@")
    id_first = _setting_bool("telegram_id_first", True)
    direct_error: BaseException | None = None
    if numeric:
        target_id = int(raw)
        cached_peer: Any | None = None
        for candidate in _numeric_candidates(target_id, kind):
            cached = _local_input_entity(client, candidate)
            if cached is not None:
                _log(log, f"Telegram entity cache hit: peer_id={candidate}")
                if _is_input_peer(cached):
                    cached_peer = cached
                    break
                return cached

        if cached_peer is not None:
            try:
                return await _upgrade_input_peer(client, cached_peer, log=log)
            except BaseException as exc:
                direct_error = exc
                if _is_flood_wait(exc):
                    raise

        # The default and recommended path is direct ID before a stored
        # username. Disabling telegram_id_first is retained only as an explicit
        # compatibility switch; local cache is still always preferred.
        if not id_first and allow_fallback and fallback:
            try:
                _log(log, "Telegram ID-first disabled; using configured username compatibility fallback")
                await before_username_resolve(client, explicit=False, log=log)
                return await client.get_entity("@" + fallback)
            except UsernameResolveSuppressed as exc:
                direct_error = exc
            except BaseException as exc:
                if _is_flood_wait(exc):
                    wait_s = _flood_wait_seconds(exc)
                    note_flood_wait(client, wait_s, log=log)
                    _log(log, f"Telegram FloodWait respected: {wait_s}s; compatibility fallback stopped")
                    raise
                direct_error = exc

        # Direct ID remains the normal network path before any username.
        # Telethon reuses its in-memory/session cache when possible and does not
        # issue ResolveUsernameRequest for an integer id.
        # If a cached InputPeer existed and its full-entity upgrade failed, do
        # not immediately repeat essentially the same request through the raw
        # integer id.  Continue to the explicitly configured username fallback
        # or surface the original error.
        if cached_peer is None:
            try:
                entity = await client.get_entity(target_id)
                _log(log, f"Telegram direct ID resolved: peer_id={target_id}")
                return entity
            except BaseException as exc:
                direct_error = exc
                if _is_flood_wait(exc):
                    _log(log, f"Telegram FloodWait respected: {_flood_wait_seconds(exc)}s during direct ID resolution")
                    raise

    # Non-@ strings such as t.me links/usernames are kept as an explicit user
    # action. Stored DB usernames are passed separately in `username` and obey
    # the fallback setting below.
    if not numeric:
        try:
            await before_username_resolve(client, explicit=True, log=log)
            return await client.get_entity(raw)
        except BaseException as exc:
            if _is_flood_wait(exc):
                wait_s = _flood_wait_seconds(exc)
                note_flood_wait(client, wait_s, log=log)
                _log(log, f"Telegram FloodWait respected: {wait_s}s during explicit target resolution")
            raise

    if allow_fallback and fallback:
        try:
            _log(log, "Telegram ID cache/direct resolution failed; using configured username fallback")
            await before_username_resolve(client, explicit=False, log=log)
            return await client.get_entity("@" + fallback)
        except UsernameResolveSuppressed:
            if direct_error is not None:
                raise direct_error
            raise
        except BaseException as exc:
            if _is_flood_wait(exc):
                wait_s = _flood_wait_seconds(exc)
                note_flood_wait(client, wait_s, log=log)
                _log(log, f"Telegram FloodWait respected: {wait_s}s; username fallback stopped")
            raise

    if direct_error is not None:
        raise direct_error
    raise ValueError(f"Telegram entity is not known in this session cache: {raw}")


async def resolve_input_peer(
    client: Any,
    target: Any,
    *,
    kind: str = "",
    username: str = "",
    allow_username_fallback: bool | None = None,
    log: LogFn = None,
) -> Any:
    # Preserve the zero-extra-RPC cache path for callers that explicitly only
    # need an InputPeer.  ``resolve_entity`` intentionally upgrades cached
    # InputPeers to full entities because many selector consumers inspect the
    # entity type/title/id.
    if target is not None and not isinstance(target, (str, int)):
        if _is_input_peer(target):
            return target

    raw = str(target if target is not None else "").strip()
    if raw and re.fullmatch(r"-?\d+", raw):
        target_id = int(raw)
        for candidate in _numeric_candidates(target_id, kind):
            cached = _local_input_entity(client, candidate)
            if cached is not None:
                _log(log, f"Telegram input-peer cache hit: peer_id={candidate}")
                return cached

    entity = await resolve_entity(
        client,
        target,
        kind=kind,
        username=username,
        allow_username_fallback=allow_username_fallback,
        log=log,
    )
    # Most Telethon high-level methods accept either an Entity or InputPeer.
    # Avoid another network lookup; use a purely local conversion when possible.
    try:
        from telethon import utils  # type: ignore

        return utils.get_input_peer(entity)
    except Exception:
        return entity
