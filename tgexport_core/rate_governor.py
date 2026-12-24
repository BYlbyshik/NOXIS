from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from .config import load_config

LogFn = Callable[[str], None] | None


class UsernameResolveSuppressed(RuntimeError):
    """Raised when background username resolution is disabled by policy."""


@dataclass
class _Bucket:
    tokens: float
    updated_at: float
    blocked_until: float = 0.0
    calls: int = 0
    waited_sec: float = 0.0
    flood_events: int = 0


_LOCK = threading.Lock()
_BUCKETS: dict[str, _Bucket] = {}


def _client_key(client: Any) -> str:
    session = getattr(client, "session", None)
    filename = str(getattr(session, "filename", "") or "").strip()
    return filename or f"client:{id(client)}"


def _mode_defaults(mode: str) -> tuple[int, int]:
    mode = str(mode or "balanced").strip().lower()
    if mode in {"cache", "cache_only", "offline"}:
        return (0, 1)
    if mode in {"safe", "conservative"}:
        return (8, 2)
    if mode in {"fast", "aggressive"}:
        return (35, 6)
    if mode in {"max", "maximum"}:
        # Telethon documents that repeatedly resolving usernames is expensive
        # and flood waits may begin around ~50 in a short interval. Keep even
        # the maximum profile below that line instead of trying to bypass it.
        return (45, 8)
    return (20, 4)


def _settings() -> tuple[str, int, int]:
    cfg = load_config()
    mode = str(getattr(cfg, "telegram_username_resolve_mode", "balanced") or "balanced").strip().lower()
    default_rate, default_burst = _mode_defaults(mode)
    if default_rate <= 0:
        return mode, 0, max(1, default_burst)
    raw = cfg.raw or {}
    configured_rate = int(raw.get("telegram_username_resolve_per_minute") or getattr(cfg, "telegram_username_resolve_per_minute", default_rate) or default_rate)
    configured_burst = int(raw.get("telegram_username_resolve_burst") or getattr(cfg, "telegram_username_resolve_burst", default_burst) or default_burst)
    return mode, max(1, min(45, configured_rate)), max(1, min(8, configured_burst))


def _log(log: LogFn, message: str) -> None:
    if log:
        try:
            log(str(message))
        except Exception:
            pass


async def before_username_resolve(client: Any, *, explicit: bool, log: LogFn = None) -> None:
    """Apply a smooth token-bucket limit before a ResolveUsername-style RPC.

    Explicit usernames entered by the operator are always allowed, but they
    still respect a server-requested FloodWait and the configured pacing. A
    background DB fallback may be completely disabled with ``cache_only``.
    """
    mode, per_minute, burst = _settings()
    if per_minute <= 0 and not explicit:
        raise UsernameResolveSuppressed("Сетевой username-resolve отключён профилем cache_only")
    if per_minute <= 0:
        # Explicit action in cache_only mode: use a deliberately conservative
        # one-request-at-a-time pace rather than silently refusing the user's
        # direct request.
        per_minute, burst = 6, 1

    key = _client_key(client)
    rate_per_sec = float(per_minute) / 60.0
    while True:
        now = time.monotonic()
        wait_for = 0.0
        with _LOCK:
            bucket = _BUCKETS.get(key)
            if bucket is None:
                bucket = _Bucket(tokens=float(burst), updated_at=now)
                _BUCKETS[key] = bucket
            elapsed = max(0.0, now - bucket.updated_at)
            bucket.tokens = min(float(burst), bucket.tokens + elapsed * rate_per_sec)
            bucket.updated_at = now
            if bucket.blocked_until > now:
                wait_for = max(wait_for, bucket.blocked_until - now)
            elif bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                bucket.calls += 1
                return
            else:
                wait_for = max(wait_for, (1.0 - bucket.tokens) / max(rate_per_sec, 1e-9))
            bucket.waited_sec += wait_for
        if wait_for > 0:
            _log(log, f"Telegram username governor [{mode}]: ожидание {wait_for:.1f}s перед resolve")
            await asyncio.sleep(wait_for)


def note_flood_wait(client: Any, seconds: int, *, log: LogFn = None) -> None:
    wait_s = max(1, int(seconds or 1))
    key = _client_key(client)
    now = time.monotonic()
    with _LOCK:
        bucket = _BUCKETS.get(key)
        if bucket is None:
            bucket = _Bucket(tokens=0.0, updated_at=now)
            _BUCKETS[key] = bucket
        bucket.blocked_until = max(bucket.blocked_until, now + wait_s + 1.0)
        bucket.flood_events += 1
        bucket.tokens = 0.0
    _log(log, f"Telegram username governor: FloodWait {wait_s}s сохранён как общий cooldown")
    try:
        from .db_repository import repository
        repo = repository()
        repo.metric_add("telegram_floodwait_events", 1, source="username_resolver")
        repo.metric_add("telegram_floodwait_seconds", wait_s, source="username_resolver")
    except Exception:
        pass


def governor_snapshot(client: Any | None = None) -> dict[str, Any]:
    mode, per_minute, burst = _settings()
    now = time.monotonic()
    with _LOCK:
        if client is not None:
            items = [(_client_key(client), _BUCKETS.get(_client_key(client)))]
        else:
            items = list(_BUCKETS.items())
        rows = []
        for key, bucket in items:
            if bucket is None:
                continue
            rows.append({
                "key": key,
                "tokens": round(bucket.tokens, 2),
                "blocked_for_sec": round(max(0.0, bucket.blocked_until - now), 2),
                "calls": int(bucket.calls),
                "waited_sec": round(bucket.waited_sec, 2),
                "flood_events": int(bucket.flood_events),
            })
    return {"mode": mode, "per_minute": per_minute, "burst": burst, "buckets": rows}
