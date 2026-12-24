from __future__ import annotations

import asyncio
from typing import Any, Callable

from .sessions import normalize_session_name


async def try_active_live_client(
    session_name: str,
    callback: Callable[[Any, str], Any],
    *,
    ready_timeout: float = 5.0,
    operation_timeout: float = 6 * 60 * 60,
    activate_if_idle: bool = True,
) -> tuple[bool, Any]:
    """Run a workload on the unified Telethon client when it owns this session.

    Background workers must never switch an already-active UI account merely to
    service another queue.  If no live account is selected yet, callers may let
    this helper activate the requested session.  A callback that actually starts
    is never retried on a second client: only pre-start live-unavailable races
    fall back to the caller's guarded connection path.
    """
    from .telegram_live import LiveUnavailableError, manager as live_manager

    clean = normalize_session_name(session_name)
    if not clean:
        return False, None

    live = live_manager()
    desired = normalize_session_name(live.desired_session())
    if desired and desired != clean:
        return False, None
    if not desired:
        if not activate_if_idle:
            return False, None
        live.ensure_session(clean)

    ready = await asyncio.to_thread(
        live.wait_until_ready,
        clean,
        max(0.5, float(ready_timeout or 5.0)),
    )
    if not ready:
        return False, None
    try:
        value = await asyncio.to_thread(
            live.run_with_client,
            callback,
            timeout=max(1.0, float(operation_timeout or 1.0)),
            session_name=clean,
        )
        return True, value
    except LiveUnavailableError:
        return False, None
