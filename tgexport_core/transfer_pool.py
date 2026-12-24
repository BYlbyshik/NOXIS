from __future__ import annotations

"""Dedicated Telegram media transfer connections for NØXIS.

The normal Telethon client remains responsible for dialogs, history and entity
resolution.  Media traffic is moved onto lightweight in-memory clients that reuse
the same authorization key on the same host/IP but have independent MTProto
senders and session ids.  This prevents several parallel ``GetFileRequest``
streams from queueing behind one sender and poisoning the control connection when
one file/DC stalls.

All private Telethon details are isolated in this module and every entry point has
a safe fallback.  If the installed Telethon version cannot create transfer
clients, callers can fall back to the normal single-stream downloader.
"""

import asyncio
import contextlib
import time
from pathlib import Path
from typing import Any, Callable

LogCallback = Callable[[str], None] | None
ProgressCallback = Callable[[int, int], None]


class TransferPoolUnavailable(RuntimeError):
    pass


def _safe_log(log: LogCallback, message: str) -> None:
    if not log:
        return
    try:
        log(str(message))
    except Exception:
        pass


def _auth_duplicate(exc: BaseException) -> bool:
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    return "authkeyduplicated" in name or "auth_key_duplicated" in text or "auth key duplicated" in text


class TelegramTransferPool:
    """Small pool of independent Telethon media connections.

    The clients use ``MemorySession`` and copy only the current DC and auth key;
    no .session SQLite file is opened, so they cannot contend with NØXIS session
    locks.  A queue leases one transfer client per active lane.  If a lane times
    out, only that lane is disconnected/recreated before being returned.
    """

    def __init__(
        self,
        primary: Any,
        *,
        max_connections: int = 6,
        log: LogCallback = None,
        connect_timeout: float = 12.0,
        lease_timeout: float = 45.0,
        stall_timeout: float = 30.0,
    ) -> None:
        self.primary = primary
        self.max_connections = max(1, min(12, int(max_connections or 1)))
        self.log = log
        self.connect_timeout = max(3.0, float(connect_timeout or 12.0))
        self.lease_timeout = max(5.0, float(lease_timeout or 45.0))
        self.stall_timeout = max(8.0, float(stall_timeout or 30.0))
        self._clients: list[Any | None] = []
        self._available: asyncio.Queue[int] = asyncio.Queue()
        self._create_lock = asyncio.Lock()
        self._lease_lock = asyncio.Lock()
        self._closed = False
        self._disabled_reason = ""
        self._generation = 0

    @property
    def available(self) -> bool:
        return not self._closed and not self._disabled_reason

    async def _clone_primary(self) -> Any:
        if self._closed:
            raise TransferPoolUnavailable("transfer pool is closed")
        try:
            from telethon import TelegramClient  # type: ignore
            from telethon.sessions import MemorySession  # type: ignore
            try:
                from telethon import connection  # type: ignore
                default_connection = connection.ConnectionTcpAbridged
            except Exception:
                default_connection = None
        except Exception as exc:
            raise TransferPoolUnavailable(f"Telethon transfer runtime unavailable: {type(exc).__name__}: {exc}") from exc

        session = getattr(self.primary, "session", None)
        auth_key = getattr(session, "auth_key", None)
        dc_id = int(getattr(session, "dc_id", 0) or 0)
        server = str(getattr(session, "server_address", "") or "")
        port = int(getattr(session, "port", 0) or 0)
        api_id = int(getattr(self.primary, "_api_id", 0) or getattr(self.primary, "api_id", 0) or 0)
        api_hash = str(getattr(self.primary, "_api_hash", "") or getattr(self.primary, "api_hash", "") or "")
        if auth_key is None or not dc_id or not server or not port or not api_id or not api_hash:
            raise TransferPoolUnavailable("primary Telegram session does not expose reusable authorization state")

        mem = MemorySession()
        mem.set_dc(dc_id, server, port)
        mem.auth_key = auth_key

        kwargs: dict[str, Any] = {
            "request_retries": 0,
            "connection_retries": max(2, int(getattr(self.primary, "_connection_retries", 5) or 5)),
            "retry_delay": 1,
            "auto_reconnect": True,
            "flood_sleep_threshold": int(getattr(self.primary, "flood_sleep_threshold", 60) or 60),
            "receive_updates": False,
            "catch_up": False,
            "entity_cache_limit": 256,
        }
        connection_cls = getattr(self.primary, "_connection", None) or default_connection
        if connection_cls is not None:
            kwargs["connection"] = connection_cls
        proxy = getattr(self.primary, "_proxy", None)
        if proxy:
            kwargs["proxy"] = proxy
        timeout = getattr(self.primary, "_timeout", None)
        if timeout:
            kwargs["timeout"] = timeout

        client = TelegramClient(mem, api_id, api_hash, **kwargs)
        try:
            await asyncio.wait_for(client.connect(), timeout=self.connect_timeout)
        except asyncio.TimeoutError as exc:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(client.disconnect(), timeout=2.0)
            raise TransferPoolUnavailable(
                f"transfer connection timed out after {self.connect_timeout:.0f}s"
            ) from exc
        except Exception:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(client.disconnect(), timeout=2.0)
            raise
        return client

    async def ensure(self, count: int) -> None:
        wanted = max(1, min(self.max_connections, int(count or 1)))
        if self._disabled_reason:
            raise TransferPoolUnavailable(self._disabled_reason)
        async with self._create_lock:
            if self._closed:
                raise TransferPoolUnavailable("transfer pool is closed")

            # Recreate dead slots first. A failed lane recycle leaves ``None`` in
            # place so active indices stay stable; simply checking len(_clients)
            # would otherwise make the pool permanently smaller.
            healthy = sum(1 for client in self._clients if client is not None)
            for idx, existing in enumerate(list(self._clients)):
                if healthy >= wanted:
                    break
                if existing is not None:
                    continue
                try:
                    client = await self._clone_primary()
                except Exception as exc:
                    if _auth_duplicate(exc):
                        self._disabled_reason = "Telegram rejected parallel authorization key usage"
                        raise TransferPoolUnavailable(self._disabled_reason) from exc
                    _safe_log(self.log, f"transfer-pool: lane {idx + 1} restore failed: {type(exc).__name__}: {exc}")
                    continue
                self._clients[idx] = client
                healthy += 1
                self._available.put_nowait(idx)
                _safe_log(self.log, f"transfer-pool: lane {idx + 1}/{self.max_connections} restored")

            while healthy < wanted and len(self._clients) < self.max_connections:
                idx = len(self._clients)
                try:
                    client = await self._clone_primary()
                except Exception as exc:
                    if _auth_duplicate(exc):
                        self._disabled_reason = "Telegram rejected parallel authorization key usage"
                    if healthy <= 0:
                        raise TransferPoolUnavailable(
                            f"cannot create transfer connection: {type(exc).__name__}: {exc}"
                        ) from exc
                    _safe_log(self.log, f"transfer-pool: lane {idx + 1} unavailable: {type(exc).__name__}: {exc}")
                    break
                self._clients.append(client)
                healthy += 1
                self._available.put_nowait(idx)
                _safe_log(self.log, f"transfer-pool: lane {idx + 1}/{self.max_connections} connected")

            if healthy <= 0:
                raise TransferPoolUnavailable("no healthy transfer connections")

    async def _lease(self, count: int) -> list[int]:
        requested = max(1, int(count or 1))
        await self.ensure(requested)

        # IMPORTANT: never partially consume the queue and then wait for the
        # remaining lanes. A previous implementation did exactly that while
        # holding ``_lease_lock``. If an active striped transfer retired its
        # lanes instead of releasing them, the waiter could own e.g. 4/8 lanes
        # forever and block every later native fallback behind the same lock.
        # Wait until the whole currently-healthy lease can be taken atomically.
        deadline = time.monotonic() + self.lease_timeout
        async with self._lease_lock:
            while True:
                if self._closed:
                    raise TransferPoolUnavailable("transfer pool is closed")
                healthy = sum(1 for client in self._clients if client is not None)
                if healthy <= 0:
                    raise TransferPoolUnavailable("no healthy transfer connections")
                wanted = max(1, min(requested, healthy))
                if self._available.qsize() >= wanted:
                    result: list[int] = []
                    try:
                        for _ in range(wanted):
                            result.append(self._available.get_nowait())
                    except asyncio.QueueEmpty:
                        # Releases/retires may race with qsize() on the same loop.
                        # Roll back and retry rather than ever holding a partial
                        # lease across an await.
                        for idx in result:
                            self._available.put_nowait(idx)
                    else:
                        return result

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TransferPoolUnavailable(
                        f"timed out waiting for {requested} transfer lane(s); "
                        f"healthy={healthy}, free={self._available.qsize()}"
                    )
                await asyncio.sleep(min(0.05, remaining))

    def _release(self, indices: list[int]) -> None:
        if self._closed:
            return
        for idx in indices:
            if 0 <= idx < len(self._clients) and self._clients[idx] is not None:
                self._available.put_nowait(idx)

    async def _recycle(self, indices: list[int], reason: str = "") -> None:
        """Retire failed lanes; reconnect lazily after the caller's cooldown.

        Immediate reconnect used to create a second connection storm while the
        Telegram DC was already timing out. Keeping the slot as ``None`` lets
        ``ensure()`` rebuild it on the next transfer attempt, after adaptive
        backoff has had time to drain server-side queues.
        """
        if self._closed:
            return
        unique = sorted({int(i) for i in indices if 0 <= int(i) < len(self._clients)})
        retired: list[tuple[int, Any]] = []
        for idx in unique:
            old = self._clients[idx]
            self._clients[idx] = None
            if old is not None:
                retired.append((idx, old))
            self._generation += 1
            _safe_log(
                self.log,
                f"transfer-pool: lane {idx + 1} retired generation={self._generation} "
                f"reason={reason or 'transfer failure'}; reconnect deferred",
            )

        async def _disconnect_one(client: Any) -> None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(client.disconnect(), timeout=2.0)

        if retired:
            await asyncio.gather(*(_disconnect_one(client) for _idx, client in retired), return_exceptions=True)

    async def download_striped(
        self,
        message: Any,
        output: Path,
        *,
        file_size: int,
        streams: int,
        progress_callback: ProgressCallback,
        request_size: int = 512 * 1024,
    ) -> str:
        total = max(0, int(file_size or 0))
        requested = max(2, min(int(streams or 2), self.max_connections))
        if total <= 0:
            raise TransferPoolUnavailable("striped transfer requires known file size")
        indices = await self._lease(requested)
        actual = len(indices)
        if actual < 2:
            self._release(indices)
            raise TransferPoolUnavailable("less than two transfer lanes are available")

        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("wb") as fh:
            fh.truncate(total)

        write_lock = asyncio.Lock()
        progress_lock = asyncio.Lock()
        received = 0
        failed = False
        try:
            with output.open("r+b", buffering=0) as fp:
                async def lane(slot: int, idx: int) -> None:
                    nonlocal received
                    client = self._clients[idx]
                    if client is None:
                        raise TransferPoolUnavailable(f"transfer lane {idx + 1} is unavailable")
                    position = slot * request_size
                    iterator = client.iter_download(
                        message,
                        offset=position,
                        stride=actual * request_size,
                        chunk_size=request_size,
                        request_size=request_size,
                        file_size=total,
                    )
                    async for raw in iterator:
                        data = bytes(raw)
                        if not data:
                            continue
                        remaining = total - position
                        if remaining <= 0:
                            break
                        if len(data) > remaining:
                            data = data[:remaining]
                        async with write_lock:
                            fp.seek(position)
                            fp.write(data)
                        async with progress_lock:
                            received += len(data)
                            current = min(received, total)
                        progress_callback(current, total)
                        position += actual * request_size

                tasks = [
                    asyncio.create_task(lane(slot, idx), name=f"noxis-transfer-lane-{idx}")
                    for slot, idx in enumerate(indices)
                ]
                pending: set[asyncio.Task[Any]] = set(tasks)
                last_activity = time.monotonic()
                last_received = 0
                try:
                    while pending:
                        poll_timeout = min(1.0, max(0.05, self.stall_timeout / 4.0))
                        done, pending = await asyncio.wait(
                            pending, timeout=poll_timeout, return_when=asyncio.FIRST_EXCEPTION
                        )
                        for task in done:
                            if task.cancelled():
                                raise asyncio.CancelledError()
                            exc = task.exception()
                            if exc is not None:
                                raise exc
                        if received > last_received:
                            last_received = received
                            last_activity = time.monotonic()
                        elif pending and time.monotonic() - last_activity >= self.stall_timeout:
                            raise TransferPoolUnavailable(
                                f"striped transfer made no progress for {self.stall_timeout:.0f}s "
                                f"({received}/{total} bytes)"
                            )
                except BaseException:
                    failed = True
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    # Cancellation normally completes immediately for Telethon
                    # socket waits. Do not let a broken coroutine turn cleanup
                    # itself into another permanent hang. Recycling below closes
                    # the actual MTProto senders as a second line of defence.
                    await asyncio.wait(tasks, timeout=2.0)
                    raise
            if received != total:
                failed = True
                raise RuntimeError(f"parallel transfer incomplete: received {received} of {total} bytes")
            return str(output)
        finally:
            if failed:
                await self._recycle(indices, "download failure")
            self._release(indices)

    async def download_native(
        self,
        message: Any,
        output: Path,
        *,
        progress_callback: ProgressCallback,
    ) -> str:
        indices = await self._lease(1)
        idx = indices[0]
        failed = False
        task: asyncio.Task[Any] | None = None
        last_activity = time.monotonic()

        def _progress(current: int, total: int) -> None:
            nonlocal last_activity
            last_activity = time.monotonic()
            progress_callback(current, total)

        try:
            client = self._clients[idx]
            if client is None:
                raise TransferPoolUnavailable("transfer lane unavailable")
            task = asyncio.create_task(
                client.download_media(message, file=str(output), progress_callback=_progress),
                name=f"noxis-native-transfer-lane-{idx}",
            )
            while not task.done():
                poll_timeout = min(1.0, max(0.05, self.stall_timeout / 4.0))
                done, _ = await asyncio.wait({task}, timeout=poll_timeout)
                if done:
                    break
                if time.monotonic() - last_activity >= self.stall_timeout:
                    raise TransferPoolUnavailable(
                        f"native transfer lane {idx + 1} made no progress for {self.stall_timeout:.0f}s"
                    )
            result = await task
            return str(result or output)
        except BaseException:
            failed = True
            if task is not None and not task.done():
                task.cancel()
                await asyncio.wait({task}, timeout=2.0)
            raise
        finally:
            if failed:
                await self._recycle(indices, "native download failure")
            self._release(indices)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        clients = [client for client in self._clients if client is not None]
        self._clients.clear()
        while not self._available.empty():
            with contextlib.suppress(asyncio.QueueEmpty):
                self._available.get_nowait()
        if clients:
            async def _disconnect(client: Any) -> None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(client.disconnect(), timeout=2.0)
            await asyncio.gather(*(_disconnect(client) for client in clients), return_exceptions=True)
        _safe_log(self.log, "transfer-pool: closed")


def get_transfer_pool(primary: Any, *, max_connections: int = 6, log: LogCallback = None) -> TelegramTransferPool:
    existing = getattr(primary, "_noxis_transfer_pool", None)
    if isinstance(existing, TelegramTransferPool) and existing.available:
        if log is not None:
            existing.log = log
        # A single-lane native fallback may be the first caller. Do not let that
        # permanently pin the pool to one connection when a later large file is
        # eligible for striped transfer. Shrinking is intentionally avoided so
        # active leases remain valid.
        existing.max_connections = max(
            int(existing.max_connections),
            max(1, min(12, int(max_connections or 1))),
        )
        return existing
    pool = TelegramTransferPool(primary, max_connections=max_connections, log=log)
    try:
        setattr(primary, "_noxis_transfer_pool", pool)
    except Exception:
        pass
    return pool


async def close_transfer_pool(primary: Any) -> None:
    pool = getattr(primary, "_noxis_transfer_pool", None)
    if isinstance(pool, TelegramTransferPool):
        with contextlib.suppress(Exception):
            await pool.close()
    with contextlib.suppress(Exception):
        setattr(primary, "_noxis_transfer_pool", None)
