from __future__ import annotations

import asyncio
import errno
import socket
from typing import Any, Awaitable, Callable, TypeVar

T = TypeVar("T")

_NETWORK_ERRNOS = {
    errno.ECONNABORTED,
    errno.ECONNREFUSED,
    errno.ECONNRESET,
    errno.EHOSTDOWN if hasattr(errno, "EHOSTDOWN") else 112,
    errno.EHOSTUNREACH,
    errno.ENETDOWN,
    errno.ENETRESET,
    errno.ENETUNREACH,
    errno.ENOTCONN,
    errno.EPIPE,
    errno.ETIMEDOUT,
}

_NETWORK_NAME_MARKERS = (
    "connectionerror",
    "connectionreseterror",
    "connectionabortederror",
    "connectionrefusederror",
    "serverdisconnectederror",
    "incompleteReadError".lower(),
    "timeouterror",
    "timedouterror",
    "rpcCallFailError".lower(),
)

_NETWORK_TEXT_MARKERS = (
    "connection reset",
    "connection aborted",
    "connection refused",
    "connection closed",
    "connection lost",
    "not connected",
    "network is unreachable",
    "network unreachable",
    "network is down",
    "host is unreachable",
    "temporary failure in name resolution",
    "name or service not known",
    "nodename nor servname provided",
    "failed to establish a new connection",
    "cannot connect",
    "can't connect",
    "server disconnected",
    "disconnected from server",
    "socket is closed",
    "socket closed",
    "timed out",
    "timeout",
    "broken pipe",
)


def _iter_exception_chain(exc: BaseException):
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        nxt = current.__cause__ or current.__context__
        current = nxt if isinstance(nxt, BaseException) else None




def is_telegram_file_timeout(exc: BaseException) -> bool:
    """Detect a timeout limited to Telegram media-part fetching.

    Telethon may raise ``TimeoutError: Timeout while fetching data`` wrapped in
    ``InvokeWithoutUpdatesRequest(GetFileRequest)`` while the account connection
    itself is healthy. Treating that as a total Internet outage creates an
    infinite reconnect/retry storm, especially with striped Turbo downloads.
    """
    saw_timeout = False
    saw_file_rpc = False
    for item in _iter_exception_chain(exc):
        if isinstance(item, (asyncio.TimeoutError, TimeoutError, socket.timeout)):
            saw_timeout = True
        name = type(item).__name__.lower()
        text = str(item).strip().lower()
        if "timeout" in name or "timed out" in text or "timeout while fetching data" in text:
            saw_timeout = True
        if (
            "getfilerequest" in name
            or "getfilerequest" in text
            or "upload.getfile" in text
            or "invokewithoutupdatesrequest(getfilerequest" in text
            or "timeout while fetching data" in text
        ):
            saw_file_rpc = True
    return bool(saw_timeout and saw_file_rpc)


def is_network_error(exc: BaseException) -> bool:
    """Return True only for transport/connectivity failures.

    File permission/format errors must not be treated as an Internet outage: those
    are retried a finite number of times and then skipped by the downloader.
    A Telegram GetFile timeout is handled separately by the adaptive media
    downloader because the main MTProto connection can still be perfectly healthy.
    """
    if is_telegram_file_timeout(exc):
        return False
    for item in _iter_exception_chain(exc):
        if isinstance(item, (asyncio.TimeoutError, TimeoutError, ConnectionError, socket.timeout)):
            return True
        if isinstance(item, OSError):
            code = getattr(item, "errno", None)
            if code in _NETWORK_ERRNOS:
                return True
        name = type(item).__name__.lower()
        if any(marker in name for marker in _NETWORK_NAME_MARKERS):
            return True
        text = str(item).strip().lower()
        if any(marker in text for marker in _NETWORK_TEXT_MARKERS):
            return True
    return False


async def telegram_connection_ready(client: Any) -> bool:
    try:
        connected = bool(client.is_connected())
    except Exception:
        connected = False
    if not connected:
        await client.connect()
    # A connected socket is not enough; force one small authenticated RPC so a
    # half-open connection does not release the downloader prematurely.
    me = await client.get_me()
    return me is not None


async def wait_for_telegram_network(
    client: Any,
    *,
    log: Callable[[str], None] | None = None,
    stop_cb: Callable[[], bool] | None = None,
    poll_seconds: float = 5.0,
    reason: str = "",
) -> None:
    """Wait indefinitely for Telegram connectivity to return.

    The wait is intentionally unbounded: a network outage must pause exports, not
    burn retry counters and skip the rest of the archive.
    """
    delay = max(1.0, float(poll_seconds or 5.0))
    announced = False
    while True:
        if stop_cb and stop_cb():
            raise asyncio.CancelledError()
        try:
            if await telegram_connection_ready(client):
                if announced and log:
                    log("Сеть восстановлена, продолжаю загрузку.")
                return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Authentication/access errors are not connectivity failures and must
            # not create an infinite wait loop.
            if not is_network_error(exc):
                raise
            if not announced and log:
                suffix = f" Причина: {reason}" if reason else ""
                log(f"Сеть/Telegram недоступны — операция поставлена на паузу до восстановления.{suffix}")
                announced = True
        await asyncio.sleep(delay)


async def call_with_network_wait(
    client: Any,
    operation: Callable[[], Awaitable[T]],
    *,
    log: Callable[[str], None] | None = None,
    stop_cb: Callable[[], bool] | None = None,
    poll_seconds: float = 5.0,
) -> T:
    """Run an operation; connectivity failures pause and retry without a limit."""
    while True:
        if stop_cb and stop_cb():
            raise asyncio.CancelledError()
        try:
            return await operation()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Telegram may raise long FloodWaits above Telethon's automatic
            # flood_sleep_threshold. Treat that as a server-requested pause, not
            # as a failed export/scan. We never shorten or bypass the wait.
            if type(exc).__name__ == "FloodWaitError":
                try:
                    wait_s = max(1, int(getattr(exc, "seconds", 1) or 1) + 1)
                except Exception:
                    wait_s = 2
                if log:
                    log(f"Telegram FloodWait {wait_s}s — безопасная пауза, затем повтор RPC")
                await asyncio.sleep(wait_s)
                continue
            if not is_network_error(exc):
                raise
            if log:
                log(f"Сетевая ошибка: {type(exc).__name__}: {exc}")
            await wait_for_telegram_network(
                client,
                log=log,
                stop_cb=stop_cb,
                poll_seconds=poll_seconds,
                reason=f"{type(exc).__name__}: {exc}",
            )


def telegram_retry_delay(exc: Exception, attempt: int) -> float | None:
    """Bounded retries for transient failures; never bypass Telegram limits."""
    name = type(exc).__name__
    if name in {"FloodWaitError", "FloodPremiumWaitError", "SlowModeWaitError"}:
        seconds = max(1, int(getattr(exc, "seconds", 1)))
        return float(seconds + 1) if seconds <= 15 else None
    if is_network_error(exc) or name in {"ServerError", "RpcCallFailError", "TimedOutError", "InterdcCallError", "InterdcCallRichError"}:
        return min(4.0, 0.6 * 2 ** max(0, attempt - 1))
    return None


def telegram_error_message(exc: BaseException) -> str | None:
    name = type(exc).__name__
    if name in {"FloodWaitError", "FloodPremiumWaitError", "SlowModeWaitError"}:
        return f"Telegram ограничил частоту запросов. Повторите через {max(1, int(getattr(exc, 'seconds', 1)))} с."
    if name in {"AuthKeyUnregisteredError", "SessionRevokedError", "SessionExpiredError", "UserDeactivatedError", "UserDeactivatedBanError"}:
        return "Сессия Telegram недействительна. Откройте «Сессии и вход» и войдите повторно."
    if name in {"ChatWriteForbiddenError", "ChatAdminRequiredError", "UserBannedInChannelError", "ChannelPrivateError"}:
        return "Telegram не разрешает эту операцию в выбранном чате. Проверьте доступ и права аккаунта."
    if is_network_error(exc):
        return "Telegram временно недоступен. Проверьте соединение и повторите операцию."
    return None
