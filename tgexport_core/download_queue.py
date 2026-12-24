from __future__ import annotations

import asyncio
import hashlib
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from .config import load_config, validate_telegram_credentials
from .db_repository import TgStateRepository, repository
from .network_resilience import (
    call_with_network_wait,
    is_network_error,
    is_telegram_file_timeout,
    telegram_connection_ready,
    wait_for_telegram_network,
)
from .sessions import normalize_session_name, session_path
from .traffic import load_traffic_settings
from .media_policy import media_access, purchased_media_candidates
from .transfer_pool import TransferPoolUnavailable, get_transfer_pool, close_transfer_pool

LogCallback = Callable[[str], None]
PauseCallback = Callable[[], bool]
EventCallback = Callable[[dict[str, Any]], None]

_PREFETCH_UNSET = object()


class MediaTransferStalled(RuntimeError):
    """A media transfer stopped making progress while Telegram control RPCs may still be healthy."""



@dataclass(slots=True)
class DownloadOptions:
    session_name: str = ""
    once: bool = False
    batch_size: int = 0
    loop_delay_sec: int = 0
    parallel: int = 0
    worker_id: str = "downloader"
    target_refs: tuple[str, ...] = ()
    # Catch-up mode can postpone whole-file SHA-256 reads until all selected
    # Telegram targets have drained. This removes the dead time between targets
    # while keeping the normal standalone downloader fully synchronous.
    defer_integrity_hash: bool = False


class DownloadQueueWorker:
    """Crash-resumable Telegram media downloader.

    Media-specific failures are retried a small finite number of times and then
    marked ``skipped`` so one inaccessible attachment cannot stop a channel.
    Connectivity failures are different: they pause indefinitely and do not spend
    a media retry attempt. When Telegram becomes reachable the same job resumes.
    """

    def __init__(
        self,
        repo: TgStateRepository | None = None,
        log: LogCallback | None = None,
        pause_callback: PauseCallback | None = None,
        event_callback: EventCallback | None = None,
    ) -> None:
        self.repo = repo or repository()
        self.log = log or (lambda message: None)
        self.pause_callback = pause_callback
        self.event_callback = event_callback
        self._stop = False
        # Dynamic Turbo cap protects a healthy Telegram connection from a burst
        # of media-part timeouts. It starts unrestricted and backs off only when
        # GetFileRequest itself times out; successful files gradually restore it.
        self._turbo_dynamic_cap: int | None = None
        self._turbo_success_streak = 0
        self._turbo_breaker_until = 0.0
        self._deferred_hashes: dict[int, Path] = {}

    def _event(self, event: str, **fields: Any) -> None:
        if self.event_callback is None:
            return
        try:
            self.event_callback({"event": str(event), **fields})
        except Exception:
            pass

    def _effective_turbo_streams(self, requested: int) -> int:
        requested = max(1, int(requested or 1))
        if time.monotonic() < float(self._turbo_breaker_until or 0.0):
            return 1
        cap = self._turbo_dynamic_cap
        return requested if cap is None else max(1, min(requested, int(cap)))

    def _trip_turbo_breaker(self, seconds: float = 8.0) -> None:
        """Temporarily keep new files off a transfer pool that just collapsed."""
        self._turbo_breaker_until = max(
            float(self._turbo_breaker_until or 0.0), time.monotonic() + max(1.0, float(seconds or 8.0))
        )
        self._turbo_dynamic_cap = 1
        self._turbo_success_streak = 0

    def _turbo_timeout(self, active_streams: int) -> int:
        current = max(1, int(active_streams or 1))
        reduced = max(1, current // 2)
        if self._turbo_dynamic_cap is None:
            self._turbo_dynamic_cap = reduced
        else:
            self._turbo_dynamic_cap = max(1, min(int(self._turbo_dynamic_cap), reduced))
        self._turbo_success_streak = 0
        return int(self._turbo_dynamic_cap)

    def _turbo_success(self, requested_streams: int) -> None:
        if self._turbo_dynamic_cap is None:
            return
        self._turbo_success_streak += 1
        if self._turbo_success_streak < 3:
            return
        requested = max(1, int(requested_streams or 1))
        self._turbo_dynamic_cap = min(requested, int(self._turbo_dynamic_cap) + 1)
        self._turbo_success_streak = 0
        if self._turbo_dynamic_cap >= requested:
            self._turbo_dynamic_cap = None

    def stop(self) -> None:
        self._stop = True

    def _defer_hash(self, job_id: int, path: Path) -> None:
        self._deferred_hashes[int(job_id)] = Path(path)

    async def flush_deferred_hashes(self) -> dict[str, int]:
        """Finish integrity hashes after the network-critical catch-up phase.

        Hashing a multi-gigabyte file re-reads it from disk. Doing that at the
        end of every target made an otherwise completed target appear to hang
        before the next one started. Catch-up queues those reads here and drains
        them only after Telegram work for all selected targets is finished.
        """
        pending = list(self._deferred_hashes.items())
        self._deferred_hashes.clear()
        stats = {"hashed": 0, "failed": 0}
        if not pending:
            return stats
        self._log(f"downloader: deferred integrity phase: {len(pending)} file(s)")
        for index, (job_id, path) in enumerate(pending):
            try:
                if not path.exists() or not path.is_file():
                    raise FileNotFoundError(str(path))
                sha = await asyncio.to_thread(self._sha256, path)
                self.repo.set_download_job_sha256(int(job_id), sha)
                stats["hashed"] += 1
            except asyncio.CancelledError:
                # Preserve the current and not-yet-processed digests so a caller
                # can resume finalization without silently losing integrity work.
                for pending_job_id, pending_path in pending[index:]:
                    self._deferred_hashes[int(pending_job_id)] = Path(pending_path)
                raise
            except Exception as exc:
                stats["failed"] += 1
                self._log(
                    f"downloader: deferred SHA-256 failed for job #{job_id}: "
                    f"{type(exc).__name__}: {exc}"
                )
        return stats

    def _log(self, message: str) -> None:
        self.log(message)
        try:
            self.repo.service_log("downloader", message)
        except Exception:
            pass

    def _paused(self) -> bool:
        if self.pause_callback is None:
            return False
        try:
            return bool(self.pause_callback())
        except Exception:
            return False

    async def _wait_if_paused(self, context: str = "downloader") -> None:
        announced = False
        while not self._stop and self._paused():
            if not announced:
                self._log(f"downloader: {context}: ручная пауза; ожидаю Resume")
                announced = True
            await asyncio.sleep(0.35)
        if announced and not self._stop:
            self._log(f"downloader: {context}: продолжение после ручной паузы")

    async def run(self, options: DownloadOptions) -> dict[str, Any]:
        self.repo.service_set("downloader", enabled=True, status="running", pid=os.getpid(), config=asdict(options))
        result = {"cycles": 0, "downloaded": 0, "skipped": 0, "failed": 0}
        try:
            while not self._stop:
                await self._wait_if_paused("цикл")
                once = await self.process_once(options)
                result["cycles"] += 1
                for key in ("downloaded", "skipped", "failed"):
                    result[key] += int(once.get(key, 0))
                if options.once:
                    break
                traffic = load_traffic_settings()
                await asyncio.sleep(max(2, int(options.loop_delay_sec or traffic.monitor_delay_sec or 5)))
            self.repo.service_set("downloader", enabled=not options.once, status="stopped" if options.once else "idle", pid=os.getpid())
            return result
        except Exception as exc:
            self.repo.service_set("downloader", enabled=True, status="error", pid=os.getpid(), error=f"{type(exc).__name__}: {exc}")
            raise

    async def _connect_session(self, sess: str, cfg: Any, traffic: Any) -> Any:
        from .telegram_client import connect_telegram_client

        spath = session_path(sess)
        client_kwargs = {
            # Keep file-part retries intentionally low. Telethon logs
            # "Telegram is having internal issues ... GetFileRequest" once per
            # internal retry; with 8 retries a single congested part can stall
            # all striped lanes for a long time. NØXIS owns the media retry and
            # adaptive downshift logic, so transfer RPCs must fail fast here.
            "request_retries": int(getattr(traffic, "transfer_request_retries", 1) or 0),
            "connection_retries": traffic.connection_retries,
            "flood_sleep_threshold": traffic.flood_sleep_threshold,
            # Download workers poll explicitly and never consume live updates.
            # Disabling them saves bandwidth/CPU and keeps the transfer loop lean.
            "receive_updates": False,
            "catch_up": False,
            "entity_cache_limit": 20000,
        }
        try:
            from telethon import connection  # type: ignore
            client_kwargs.setdefault("connection", connection.ConnectionTcpAbridged)
        except Exception:
            pass
        while not self._stop:
            await self._wait_if_paused(f"подключение {sess}")
            try:
                return await connect_telegram_client(
                    str(spath.with_suffix("")),
                    cfg.api_id,
                    cfg.api_hash,
                    base_kwargs=client_kwargs,
                    proxy_settings=dict(cfg.raw or {}),
                    log=self._log,
                )
            except Exception as exc:
                if not is_network_error(exc):
                    raise
                self._log(f"downloader: Telegram недоступен при подключении: {type(exc).__name__}: {exc}; жду сеть")
                await asyncio.sleep(max(1, int(cfg.network_wait_interval_sec)))
        raise asyncio.CancelledError()

    async def _prefetch_job_contexts(
        self,
        client: Any,
        jobs: list[dict[str, Any]],
        *,
        cfg: Any,
    ) -> dict[int, tuple[Any, Any]]:
        """Resolve each target once and fetch its message IDs in batches.

        The old downloader resolved the same peer and issued one ``get_messages``
        RPC for every media file. Large catch-up batches could therefore spend
        more time on entity/message lookups than on the actual transfer and also
        created avoidable Telegram request pressure. This cache-first prefetch
        keeps the hot path ID/InputPeer based and normally reduces N media jobs
        from roughly 2*N lookup RPCs to one peer resolution plus batched message
        reads per target.
        """
        if len(jobs) < 2:
            return {}
        from .entity_resolver import resolve_input_peer

        groups: dict[tuple[str, int], list[dict[str, Any]]] = {}
        for job in jobs:
            target_ref = str(job.get("target_ref") or job.get("chat_id") or "")
            chat_id = int(job.get("chat_id") or 0)
            groups.setdefault((target_ref, chat_id), []).append(job)

        contexts: dict[int, tuple[Any, Any]] = {}
        for (target_ref, chat_id), rows in groups.items():
            target_numeric = target_ref.lstrip("-").isdigit()
            primary: Any = int(target_ref) if target_numeric else chat_id
            kind = "channel" if target_numeric and int(target_ref) <= -1_000_000_000_000 else ""
            stored_username = "" if target_numeric else target_ref.lstrip("@")
            try:
                peer = await call_with_network_wait(
                    client,
                    lambda: resolve_input_peer(
                        client, primary, kind=kind, username=stored_username, log=self._log
                    ),
                    log=self._log,
                    stop_cb=lambda: self._stop,
                    poll_seconds=cfg.network_wait_interval_sec,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._log(
                    f"downloader: batch peer prefetch failed for {target_ref}: "
                    f"{type(exc).__name__}: {exc}; fallback to per-job lookup"
                )
                continue

            by_message_id = {int(row.get("message_id") or 0): row for row in rows}
            ids = [mid for mid in by_message_id if mid > 0]
            for start in range(0, len(ids), 100):
                chunk = ids[start:start + 100]
                try:
                    fetched = await call_with_network_wait(
                        client,
                        lambda chunk=chunk, peer=peer: client.get_messages(peer, ids=chunk),
                        log=self._log,
                        stop_cb=lambda: self._stop,
                        poll_seconds=cfg.network_wait_interval_sec,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._log(
                        f"downloader: batch message prefetch failed for {target_ref} "
                        f"({len(chunk)} ids): {type(exc).__name__}: {exc}; fallback to per-job lookup"
                    )
                    continue

                if fetched is None:
                    fetched_rows: list[Any] = []
                elif isinstance(fetched, (list, tuple)):
                    fetched_rows = list(fetched)
                else:
                    try:
                        fetched_rows = list(fetched)
                    except TypeError:
                        fetched_rows = [fetched]

                fetched_map: dict[int, Any] = {}
                for item in fetched_rows:
                    try:
                        fetched_map[int(getattr(item, "id", 0) or 0)] = item
                    except Exception:
                        pass
                for mid in chunk:
                    row = by_message_id[mid]
                    contexts[int(row["id"])] = (peer, fetched_map.get(mid))

        if contexts:
            self._log(
                f"downloader: batch-prefetched {len(contexts)}/{len(jobs)} media messages "
                f"across {len(groups)} target(s)"
            )
        return contexts

    async def _process_claimed_jobs_with_client(
        self,
        client: Any,
        jobs: list[dict[str, Any]],
        *,
        parallel: int,
        traffic: Any,
        defer_integrity_hash: bool = False,
    ) -> dict[str, int]:
        totals = {"downloaded": 0, "skipped": 0, "failed": 0}
        if not jobs:
            return totals
        parallel = max(1, min(int(parallel or 1), len(jobs)))
        sem = asyncio.Semaphore(parallel)
        stream_budget = max(1, int(getattr(traffic, "turbo_stream_budget", 1) or 1))
        max_streams = max(1, int(getattr(traffic, "turbo_media_streams", 1) or 1))
        # Transfer lanes are now real independent MTProto senders.  The pool
        # itself owns the global connection budget, so a large file may use the
        # configured stripe count while other jobs wait for free lanes instead
        # of multiplying GetFile requests on one Telethon sender.
        turbo_streams = max(1, min(max_streams, stream_budget, 8))
        cfg = load_config()
        prefetched = await self._prefetch_job_contexts(client, jobs, cfg=cfg)

        async def run_job(job: dict[str, Any]) -> str:
            async with sem:
                await self._wait_if_paused(f"job #{job.get('id', '?')}")
                if self._stop:
                    return "failed"
                ctx = prefetched.get(int(job.get("id") or 0))
                return await self._process_job(
                    client, job, traffic=traffic, turbo_streams=turbo_streams,
                    prefetched_peer=(ctx[0] if ctx else None),
                    prefetched_msg=(ctx[1] if ctx else _PREFETCH_UNSET),
                    defer_integrity_hash=bool(defer_integrity_hash),
                )

        results = await asyncio.gather(*(run_job(job) for job in jobs), return_exceptions=True)
        for job, item in zip(jobs, results):
            if isinstance(item, BaseException):
                totals["failed"] += 1
                self._log(f"downloader: worker exception for job #{job.get('id', '?')}: {type(item).__name__}: {item}")
                try:
                    self.repo.mark_download_job(int(job["id"]), status="failed", error=f"{type(item).__name__}: {item}")
                except Exception:
                    pass
            elif item in totals:
                totals[str(item)] += 1
            else:
                totals["failed"] += 1
        return totals

    async def process_once_with_client(self, client: Any, options: DownloadOptions) -> dict[str, int]:
        """Drain one claimed batch using an already connected Telegram client.

        This is used by incremental export so one target can be indexed and then
        fully downloaded before moving to the next target without disconnecting
        or fighting for the same .session lock.
        """
        cfg = load_config()
        traffic = load_traffic_settings()
        await self._wait_if_paused("до получения очереди")
        if self._stop:
            return {"downloaded": 0, "skipped": 0, "failed": 0}
        session_name = str(options.session_name or "").strip()
        if not session_name:
            raise ValueError("process_once_with_client requires session_name")
        batch_size = int(options.batch_size or traffic.download_batch_size)
        jobs = self.repo.claim_download_jobs(
            limit=batch_size,
            worker_id=options.worker_id,
            session_name=session_name,
            target_refs=options.target_refs,
        )
        parallel = max(1, int(options.parallel or traffic.download_parallel))
        return await self._process_claimed_jobs_with_client(
            client, jobs, parallel=parallel, traffic=traffic,
            defer_integrity_hash=bool(options.defer_integrity_hash),
        )

    async def process_once(self, options: DownloadOptions) -> dict[str, int]:
        try:
            import telethon  # noqa: F401  # type: ignore
        except Exception as exc:
            raise RuntimeError("Telethon is not installed; install requirements-server.txt first") from exc

        cfg = load_config()
        validate_telegram_credentials(cfg)
        traffic = load_traffic_settings()
        await self._wait_if_paused("до получения очереди")
        if self._stop:
            return {"downloaded": 0, "skipped": 0, "failed": 0}
        batch_size = int(options.batch_size or traffic.download_batch_size)
        jobs = self.repo.claim_download_jobs(
            limit=batch_size,
            worker_id=options.worker_id,
            session_name=options.session_name or "",
            target_refs=options.target_refs,
        )
        if not jobs:
            return {"downloaded": 0, "skipped": 0, "failed": 0}

        by_session: dict[str, list[dict[str, Any]]] = {}
        for job in jobs:
            by_session.setdefault(str(job["session_name"]), []).append(job)

        totals = {"downloaded": 0, "skipped": 0, "failed": 0}
        for sess, sess_jobs in by_session.items():
            parallel = max(1, int(options.parallel or traffic.download_parallel))

            # The active account already has one authenticated Telethon client.
            # Reuse it instead of pausing realtime updates and reopening the same
            # SQLite .session for every downloader batch.
            used_live = False
            try:
                from .telegram_live import LiveUnavailableError, manager as _live_manager

                live = _live_manager()
                clean = normalize_session_name(sess)
                if clean and normalize_session_name(live.desired_session()) == clean:
                    ready = await asyncio.to_thread(live.wait_until_ready, clean, 4.0)
                    if ready:
                        async def _live_batch(client: Any, _session: str) -> dict[str, int]:
                            authorized = await call_with_network_wait(
                                client,
                                lambda: client.is_user_authorized(),
                                log=self._log,
                                stop_cb=lambda: self._stop,
                                poll_seconds=cfg.network_wait_interval_sec,
                            )
                            if not authorized:
                                raise RuntimeError(f"session is not authorized: {sess}")
                            return await self._process_claimed_jobs_with_client(
                                client, sess_jobs, parallel=parallel, traffic=traffic,
                                defer_integrity_hash=bool(options.defer_integrity_hash),
                            )

                        try:
                            one = await asyncio.to_thread(
                                live.run_with_client,
                                _live_batch,
                                timeout=6 * 60 * 60,
                                session_name=clean,
                            )
                            used_live = True
                        except LiveUnavailableError:
                            used_live = False
            except ImportError:
                used_live = False

            if used_live:
                for key in totals:
                    totals[key] += int(one.get(key, 0))
                continue

            spath = session_path(sess)
            from session_guard import exclusive_session
            with exclusive_session(spath, owner="downloader", wait=True, timeout=10.0):
                client = await self._connect_session(sess, cfg, traffic)
                try:
                    authorized = await call_with_network_wait(
                        client,
                        lambda: client.is_user_authorized(),
                        log=self._log,
                        stop_cb=lambda: self._stop,
                        poll_seconds=cfg.network_wait_interval_sec,
                    )
                    if not authorized:
                        raise RuntimeError(f"session is not authorized: {sess}")
                    one = await self._process_claimed_jobs_with_client(
                        client,
                        sess_jobs,
                        parallel=parallel,
                        traffic=traffic,
                        defer_integrity_hash=bool(options.defer_integrity_hash),
                    )
                    for key in totals:
                        totals[key] += int(one.get(key, 0))
                finally:
                    try:
                        await close_transfer_pool(client)
                    except Exception:
                        pass
                    try:
                        await client.disconnect()
                    except Exception:
                        pass
        return totals

    async def _download_media_turbo(
        self,
        client: Any,
        msg: Any,
        part_path: Path,
        *,
        file_size: int,
        streams: int,
        progress_callback: Callable[[int, int], None],
    ) -> str:
        """Download through independent MTProto transfer connections.

        Earlier NØXIS versions launched several ``iter_download`` coroutines on
        the *same* TelegramClient. They looked parallel in asyncio but all queued
        through one MTProto sender, which explains the characteristic 40-50
        Mbit/s burst followed by a wall of GetFile timeouts.  The transfer pool
        gives every stripe its own sender and recycles only failed lanes.
        """
        total_size = max(0, int(file_size or 0))
        stream_count = max(2, min(int(streams or 2), 8))
        if total_size <= 0:
            raise NotImplementedError("turbo download requires known size")

        pool = get_transfer_pool(
            client,
            max_connections=max(stream_count, min(8, int(getattr(load_traffic_settings(), "turbo_stream_budget", stream_count) or stream_count))),
            log=self._log,
        )
        try:
            return await pool.download_striped(
                msg, Path(part_path), file_size=total_size, streams=stream_count,
                progress_callback=progress_callback,
            )
        except TransferPoolUnavailable as exc:
            # Never re-enter the old multi-stripe-on-one-sender path.  If a
            # dedicated pool cannot be built (old Telethon, unusual proxy, auth
            # duplication), the caller falls back to one native transfer stream.
            raise NotImplementedError(f"dedicated transfer pool unavailable: {exc}") from exc

    async def _download_media_native(
        self,
        client: Any,
        msg: Any,
        part_path: Path,
        progress_callback: Callable[[int, int], None],
        *,
        prefer_pool: bool = True,
        stall_timeout: float = 45.0,
    ) -> str:
        """Single-stream fallback with a finite no-progress watchdog.

        After a striped-pool collapse we deliberately bypass the same pool for
        the current file. Re-entering it used to put the fallback behind a
        multi-lane waiter and was the final step of the hard deadlock observed
        in the v0.6.9 pre-release logs.
        """
        traffic = load_traffic_settings()
        errors: list[str] = []
        if prefer_pool:
            pool = get_transfer_pool(
                client, max_connections=max(1, min(8, int(getattr(traffic, "turbo_stream_budget", 4) or 4))), log=self._log
            )
            try:
                return await pool.download_native(msg, Path(part_path), progress_callback=progress_callback)
            except asyncio.CancelledError:
                raise
            except TransferPoolUnavailable as exc:
                errors.append(f"transfer-pool:{type(exc).__name__}:{exc}")
                self._log(f"downloader: native transfer lane unavailable: {exc}; using primary client")
            except Exception as exc:
                if is_network_error(exc) and not is_telegram_file_timeout(exc):
                    raise
                errors.append(f"transfer-pool:{type(exc).__name__}:{exc}")
                self._log(f"downloader: transfer lane failed; immediate primary-client fallback: {type(exc).__name__}: {exc}")
        else:
            self._log("downloader: bypassing transfer-pool for this fallback after Turbo collapse")

        async def _guarded_download(label: str, operation: Callable[[Callable[[int, int], None]], Any]) -> str:
            last_activity = time.monotonic()

            def _progress(current: int, total: int) -> None:
                nonlocal last_activity
                last_activity = time.monotonic()
                progress_callback(current, total)

            task = asyncio.create_task(operation(_progress), name=f"noxis-primary-media-{label}")
            try:
                while not task.done():
                    done, _ = await asyncio.wait({task}, timeout=1.0)
                    if done:
                        break
                    if time.monotonic() - last_activity >= max(10.0, float(stall_timeout or 45.0)):
                        task.cancel()
                        await asyncio.wait({task}, timeout=2.0)
                        raise MediaTransferStalled(
                            f"{label} made no progress for {max(10.0, float(stall_timeout or 45.0)):.0f}s"
                        )
                result = await task
                return str(result or part_path)
            except asyncio.CancelledError:
                if not task.done():
                    task.cancel()
                raise

        def _reset_partial() -> None:
            try:
                part_path.unlink(missing_ok=True)
            except Exception:
                pass

        _reset_partial()
        try:
            saved = await _guarded_download(
                "primary download_media",
                lambda cb: client.download_media(msg, file=str(part_path), progress_callback=cb),
            )
            if saved or part_path.exists():
                return str(saved or part_path)
        except asyncio.CancelledError:
            raise
        except MediaTransferStalled:
            raise
        except Exception as exc:
            errors.append(f"message:{type(exc).__name__}:{exc}")

        candidates = purchased_media_candidates(msg)
        if len(candidates) == 1:
            _reset_partial()
            try:
                saved = await _guarded_download(
                    "paid-media fallback",
                    lambda cb: client.download_media(candidates[0], file=str(part_path), progress_callback=cb),
                )
                if saved or part_path.exists():
                    return str(saved or part_path)
            except asyncio.CancelledError:
                raise
            except MediaTransferStalled:
                raise
            except Exception as exc:
                errors.append(f"paid-inner:{type(exc).__name__}:{exc}")

        document = getattr(msg, "document", None)
        if document is not None and hasattr(client, "download_file"):
            _reset_partial()
            try:
                await _guarded_download(
                    "document fallback",
                    lambda cb: client.download_file(document, file=str(part_path), progress_callback=cb),
                )
                if part_path.exists():
                    return str(part_path)
            except asyncio.CancelledError:
                raise
            except MediaTransferStalled:
                raise
            except Exception as exc:
                errors.append(f"document:{type(exc).__name__}:{exc}")

        photo = getattr(msg, "photo", None)
        if photo is not None:
            _reset_partial()
            try:
                saved = await _guarded_download(
                    "photo fallback",
                    lambda cb: client.download_media(photo, file=str(part_path), progress_callback=cb),
                )
                if saved or part_path.exists():
                    return str(saved or part_path)
            except asyncio.CancelledError:
                raise
            except MediaTransferStalled:
                raise
            except Exception as exc:
                errors.append(f"photo:{type(exc).__name__}:{exc}")
        raise RuntimeError("all Telegram media fallbacks failed: " + " | ".join(errors[-4:]))

    async def _process_job(
        self, client: Any, job: dict[str, Any], *, traffic: Any | None = None,
        turbo_streams: int = 1, prefetched_peer: Any = None, prefetched_msg: Any = _PREFETCH_UNSET,
        defer_integrity_hash: bool = False,
    ) -> str:
        job_id = int(job["id"])
        cfg = load_config()
        max_attempts = max(1, min(10, int(cfg.media_retry_limit or 3)))
        retry_base = max(1, int(cfg.media_retry_base_sec or 1))
        chat_id = int(job["chat_id"])
        msg_id = int(job["message_id"])
        session_name = str(job.get("session_name") or "")
        target_ref = str(job.get("target_ref") or chat_id)
        out_path = Path(str(job.get("file_path") or "")).expanduser()
        if not out_path.is_absolute():
            out_path = cfg.downloads_dir / self._safe_name(target_ref) / (str(job.get("file_name") or f"{msg_id}.bin"))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = out_path.with_name(out_path.name + ".part")
        self._event("media_start", target_ref=target_ref, message_id=msg_id, job_id=job_id, file_path=str(out_path))

        def update_message(status: str, path: str = "", error: str = "") -> None:
            try:
                self.repo.set_export_message_media(
                    session_name=session_name,
                    chat_id=chat_id,
                    message_id=msg_id,
                    media_path=path,
                    media_status=status,
                    error=error,
                )
            except Exception:
                pass

        if out_path.exists() and out_path.stat().st_size > 0:
            completed_size = int(out_path.stat().st_size)
            if defer_integrity_hash:
                self.repo.mark_download_job(job_id, status="done", file_path=str(out_path), file_size=completed_size)
                self._defer_hash(job_id, out_path)
            else:
                # Hashing a multi-gigabyte file is disk/CPU work; keep it off the
                # event loop. Standalone downloader retains immediate integrity.
                sha = await asyncio.to_thread(self._sha256, out_path)
                self.repo.mark_download_job(job_id, status="done", file_path=str(out_path), file_size=completed_size, sha256=sha)
            update_message("downloaded", str(out_path))
            self._log(f"downloader: already exists {out_path}")
            self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="downloaded", file_path=str(out_path), cached=True)
            return "downloaded"

        from .entity_resolver import resolve_input_peer
        target_numeric = target_ref.lstrip("-").isdigit()
        primary = int(target_ref) if target_numeric else chat_id
        kind = "channel" if target_numeric and int(target_ref) <= -1_000_000_000_000 else ""
        stored_username = "" if target_numeric else target_ref.lstrip("@")

        await self._wait_if_paused(f"{target_ref}/{msg_id}")
        try:
            peer = prefetched_peer
            msg = prefetched_msg
            if peer is None:
                peer = await call_with_network_wait(
                    client,
                    lambda: resolve_input_peer(client, primary, kind=kind, username=stored_username, log=self._log),
                    log=self._log,
                    stop_cb=lambda: self._stop,
                    poll_seconds=cfg.network_wait_interval_sec,
                )
            if msg is _PREFETCH_UNSET:
                msg = await call_with_network_wait(
                    client,
                    lambda: client.get_messages(peer, ids=msg_id),
                    log=self._log,
                    stop_cb=lambda: self._stop,
                    poll_seconds=cfg.network_wait_interval_sec,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            self.repo.mark_download_job(job_id, status="failed", error=error)
            update_message("failed", error=error)
            self._log(f"downloader: job {job_id} resolve failed: {error}")
            self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="failed", error=error)
            return "failed"

        access = media_access(msg)
        if access.locked:
            error = f"paid media locked; {access.stars_amount} Stars; skipped without retries"
            self.repo.mark_download_job(job_id, status="skipped", error=error)
            update_message("skipped_paid", error=error)
            try:
                self.repo.metric_add("telegram_paid_media_skipped", 1, session_name=session_name, source="downloader")
            except Exception:
                pass
            self._log(f"downloader: paid media {target_ref}/{msg_id} is locked ({access.stars_amount} Stars); skipped")
            self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="skipped_paid", error=error)
            return "skipped"

        if not msg:
            with self.repo.connect() as con:
                con.execute(
                    "UPDATE tg_messages SET seen_in_telegram=0, deleted_in_telegram=1, media_status='skipped', export_error=?, updated_at=datetime('now') WHERE session_name=? AND chat_id=? AND message_id=?",
                    ("message not found in Telegram", session_name, chat_id, msg_id),
                )
            self.repo.mark_download_job(job_id, status="skipped", error="message not found in Telegram")
            self._log(f"downloader: message {target_ref}/{msg_id} no longer exists; skipped")
            self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="skipped", error="message not found in Telegram")
            return "skipped"

        last_progress = {"current": 0}
        traffic_buffer = {"bytes": 0, "last_flush": time.monotonic()}
        ui_progress = {"last_emit": 0.0, "last_bytes": 0}

        def _flush_traffic(force: bool = False) -> None:
            """Persist telemetry in coarse batches, never one SQLite tx per chunk."""
            pending = int(traffic_buffer.get("bytes", 0) or 0)
            if pending <= 0:
                return
            now = time.monotonic()
            if not force and pending < 8 * 1024 * 1024 and now - float(traffic_buffer.get("last_flush", now)) < 0.75:
                return
            traffic_buffer["bytes"] = 0
            traffic_buffer["last_flush"] = now
            try:
                self.repo.add_traffic_delta(
                    bytes_delta=pending,
                    source="downloader",
                    job_id=job_id,
                    session_name=session_name,
                    target_ref=target_ref,
                    note="buffered Telegram media traffic",
                )
                try:
                    from .telegram_live import HUB
                    HUB.publish({
                        "type": "traffic_changed",
                        "source": "downloader",
                        "job_id": job_id,
                        "session": session_name,
                        "target_ref": target_ref,
                        "bytes_delta": pending,
                        "ts": int(time.time()),
                    })
                except Exception:
                    pass
            except Exception:
                # Telemetry must never be allowed to slow or fail a download.
                pass

        def _progress(current: int, total: int) -> None:
            try:
                cur = int(current or 0)
                total_i = int(total or 0)
                delta = max(0, cur - int(last_progress.get("current", 0)))
                last_progress["current"] = cur
                if delta:
                    traffic_buffer["bytes"] = int(traffic_buffer.get("bytes", 0)) + delta
                    _flush_traffic(False)

                # Task cards do not need hundreds of DOM/state updates per second.
                # Keep the hot path light while still looking live to the operator.
                now = time.monotonic()
                should_emit = (
                    cur >= total_i > 0
                    or cur - int(ui_progress.get("last_bytes", 0)) >= 1024 * 1024
                    or now - float(ui_progress.get("last_emit", 0.0)) >= 0.12
                )
                if should_emit:
                    ui_progress["last_emit"] = now
                    ui_progress["last_bytes"] = cur
                    self._event("media_progress", target_ref=target_ref, message_id=msg_id, job_id=job_id, current=cur, total=total_i)
            except Exception:
                pass

        media_attempt = 0
        last_error = ""
        file_timeout_streak = 0
        requested_turbo_streams = max(1, int(turbo_streams or 1))
        adaptive_turbo_streams = self._effective_turbo_streams(requested_turbo_streams)
        while media_attempt < max_attempts and not self._stop:
            await self._wait_if_paused(f"медиа {target_ref}/{msg_id}")
            if self._stop:
                break
            try:
                try:
                    part_path.unlink(missing_ok=True)
                except Exception:
                    pass
                last_progress["current"] = 0
                traffic_settings = traffic or load_traffic_settings()
                # Another parallel job may have tripped the shared Turbo circuit
                # since this job started. Re-read the effective cap on every
                # attempt so queued jobs immediately degrade to one safe stream.
                adaptive_turbo_streams = min(
                    adaptive_turbo_streams, self._effective_turbo_streams(requested_turbo_streams)
                )
                known_size = max(0, int(job.get("file_size") or 0))
                turbo_threshold = max(1, int(getattr(traffic_settings, "turbo_media_threshold_mb", 8) or 8)) * 1024 * 1024
                use_turbo = bool(
                    getattr(traffic_settings, "turbo_download_enabled", False)
                    and adaptive_turbo_streams > 1
                    and known_size >= turbo_threshold
                )
                saved = ""
                if use_turbo:
                    try:
                        self._log(
                            f"downloader: TURBO {target_ref}/{msg_id}: {adaptive_turbo_streams} streams, "
                            f"{known_size / (1024 * 1024):.1f} MiB"
                        )
                        saved = await self._download_media_turbo(
                            client, msg, part_path, file_size=known_size,
                            streams=adaptive_turbo_streams, progress_callback=_progress,
                        )
                    except (AttributeError, TypeError, ValueError, NotImplementedError, TransferPoolUnavailable) as turbo_exc:
                        self._trip_turbo_breaker(8.0)
                        adaptive_turbo_streams = 1
                        self._log(
                            f"downloader: TURBO unavailable for {target_ref}/{msg_id}: "
                            f"{type(turbo_exc).__name__}: {turbo_exc}; immediate primary-client fallback; "
                            "Turbo circuit open for 8s"
                        )
                        try:
                            part_path.unlink(missing_ok=True)
                        except Exception:
                            pass
                        last_progress["current"] = 0
                        saved = await self._download_media_native(
                            client, msg, part_path, _progress, prefer_pool=False, stall_timeout=45.0
                        )
                else:
                    breaker_active = time.monotonic() < float(self._turbo_breaker_until or 0.0)
                    saved = await self._download_media_native(
                        client, msg, part_path, _progress, prefer_pool=not breaker_active, stall_timeout=45.0
                    )
                if saved and not part_path.exists():
                    candidate = Path(str(saved)).expanduser()
                    if candidate.exists() and candidate.is_file():
                        part_path = candidate
                if not part_path.exists() or part_path.stat().st_size <= 0:
                    raise RuntimeError("Telethon did not create output file")
                if requested_turbo_streams > 1:
                    # Native fallback successes also prove that Telegram has
                    # recovered; after several clean files the dynamic cap ramps
                    # back up toward the configured Turbo value.
                    self._turbo_success(requested_turbo_streams)
                file_timeout_streak = 0
                part_path.replace(out_path)
                _flush_traffic(True)
                completed_size = int(out_path.stat().st_size)
                if defer_integrity_hash:
                    self.repo.mark_download_job(job_id, status="done", file_path=str(out_path), file_size=completed_size)
                    self._defer_hash(job_id, out_path)
                else:
                    sha = await asyncio.to_thread(self._sha256, out_path)
                    self.repo.mark_download_job(job_id, status="done", file_path=str(out_path), file_size=completed_size, sha256=sha)
                update_message("downloaded", str(out_path))
                try:
                    self.repo.metric_add("telegram_files_downloaded", 1, session_name=session_name, source="downloader")
                    self.repo.metric_add("telegram_bytes_downloaded", completed_size, session_name=session_name, source="downloader")
                except Exception:
                    pass
                self._log(f"downloader: downloaded {out_path}")
                self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="downloaded", file_path=str(out_path), file_size=int(out_path.stat().st_size))
                return "downloaded"
            except asyncio.CancelledError:
                _flush_traffic(True)
                raise
            except Exception as exc:
                _flush_traffic(True)
                if isinstance(exc, MediaTransferStalled):
                    # A stalled media coroutine is not automatically an Internet
                    # outage. Probe the control channel once. If it is healthy,
                    # spend one finite media attempt and move on rather than
                    # allowing one attachment to freeze the whole catch-up run.
                    probe_ok = False
                    try:
                        probe_ok = bool(await asyncio.wait_for(telegram_connection_ready(client), timeout=8.0))
                    except asyncio.CancelledError:
                        raise
                    except Exception as probe_exc:
                        if is_network_error(probe_exc):
                            self._log(
                                f"downloader: media watchdog fired for {target_ref}/{msg_id} and Telegram is offline; "
                                "waiting for network"
                            )
                            await wait_for_telegram_network(
                                client, log=self._log, stop_cb=lambda: self._stop,
                                poll_seconds=cfg.network_wait_interval_sec,
                                reason=f"{type(probe_exc).__name__}: {probe_exc}",
                            )
                            continue
                    if probe_ok:
                        self._trip_turbo_breaker(12.0)
                        self._event(
                            "media_stall_recovery", target_ref=target_ref, message_id=msg_id, job_id=job_id,
                            reason=str(exc),
                        )
                        self._log(
                            f"downloader: watchdog recovered stalled media {target_ref}/{msg_id}: {exc}; "
                            "control RPC is healthy, retry will be finite"
                        )
                if is_telegram_file_timeout(exc):
                    # A GetFileRequest timeout is not automatically a global
                    # Internet outage. Probe one lightweight authenticated RPC:
                    # if it succeeds, reduce striped concurrency and retry the
                    # same file without burning the user's media retry budget.
                    probe_ok = False
                    try:
                        probe_ok = bool(await asyncio.wait_for(telegram_connection_ready(client), timeout=12.0))
                    except asyncio.CancelledError:
                        raise
                    except Exception as probe_exc:
                        if is_network_error(probe_exc):
                            self._log(
                                f"downloader: Telegram connection lost after GetFile timeout for {target_ref}/{msg_id}; "
                                "waiting for network"
                            )
                            await wait_for_telegram_network(
                                client,
                                log=self._log,
                                stop_cb=lambda: self._stop,
                                poll_seconds=cfg.network_wait_interval_sec,
                                reason=f"{type(probe_exc).__name__}: {probe_exc}",
                            )
                            continue
                    if probe_ok:
                        file_timeout_streak += 1
                        try:
                            self.repo.metric_add("telegram_getfile_timeouts", 1, session_name=session_name, source="downloader")
                        except Exception:
                            pass
                        old_streams = adaptive_turbo_streams
                        if adaptive_turbo_streams > 1:
                            adaptive_turbo_streams = self._turbo_timeout(adaptive_turbo_streams)
                            # Let Telegram's file queue drain before reopening the
                            # same ranges. This is congestion backoff, not a media
                            # retry, so the user's 3-attempt budget is untouched.
                            backoff = min(3.0, 0.35 * (2 ** min(file_timeout_streak - 1, 3)))
                            self._log(
                                f"downloader: Telegram GetFile timeout {target_ref}/{msg_id}; connection is healthy, "
                                f"Turbo streams {old_streams}->{adaptive_turbo_streams}; cooldown {backoff:.1f}s; "
                                "retry counter unchanged"
                            )
                            await asyncio.sleep(backoff)
                            continue
                        if file_timeout_streak <= 2:
                            self._log(
                                f"downloader: Telegram GetFile timeout {target_ref}/{msg_id} on native stream; "
                                f"short server backoff {file_timeout_streak}/2"
                            )
                            await asyncio.sleep(min(2.0, 0.4 + 0.55 * file_timeout_streak))
                            continue
                        # A persistent per-file timeout with a healthy account
                        # connection is treated as a media failure from here on,
                        # so the normal finite 3-attempt policy can eventually
                        # skip one pathological attachment instead of hanging.
                        file_timeout_streak = 0
                if type(exc).__name__ == "FloodWaitError":
                    wait_s = max(1, int(getattr(exc, "seconds", 5) or 5) + 1)
                    self._log(f"downloader: FloodWait {wait_s}s for {target_ref}/{msg_id}; retry counter unchanged")
                    try:
                        self.repo.metric_add("telegram_floodwait_events", 1, session_name=session_name, source="downloader")
                        self.repo.metric_add("telegram_floodwait_seconds", wait_s, session_name=session_name, source="downloader")
                    except Exception:
                        pass
                    await asyncio.sleep(wait_s)
                    continue
                if is_network_error(exc):
                    self._log(f"downloader: network lost during {target_ref}/{msg_id}; waiting without skipping")
                    try:
                        self.repo.metric_add("telegram_network_waits", 1, session_name=session_name, source="downloader")
                    except Exception:
                        pass
                    await wait_for_telegram_network(
                        client,
                        log=self._log,
                        stop_cb=lambda: self._stop,
                        poll_seconds=cfg.network_wait_interval_sec,
                        reason=f"{type(exc).__name__}: {exc}",
                    )
                    continue

                media_attempt += 1
                try:
                    self.repo.metric_add("telegram_media_retries", 1, session_name=session_name, source="downloader")
                except Exception:
                    pass
                last_error = f"{type(exc).__name__}: {exc}"
                # A stale Telegram file reference is often recoverable after
                # refetching the message; it still counts as one media attempt.
                if type(exc).__name__ == "FileReferenceExpiredError":
                    try:
                        fresh = await call_with_network_wait(
                            client,
                            lambda: client.get_messages(peer, ids=msg_id),
                            log=self._log,
                            stop_cb=lambda: self._stop,
                            poll_seconds=cfg.network_wait_interval_sec,
                        )
                        if fresh:
                            msg = fresh
                    except Exception as refresh_exc:
                        if is_network_error(refresh_exc):
                            await wait_for_telegram_network(client, log=self._log, stop_cb=lambda: self._stop, poll_seconds=cfg.network_wait_interval_sec)
                        else:
                            last_error += f"; refresh: {type(refresh_exc).__name__}: {refresh_exc}"
                if media_attempt < max_attempts:
                    delay = min(8, retry_base * (2 ** (media_attempt - 1)))
                    self._log(
                        f"downloader: media {target_ref}/{msg_id} failed ({media_attempt}/{max_attempts}): "
                        f"{last_error}; retry in {delay}s"
                    )
                    await asyncio.sleep(delay)

        if self._stop:
            self.repo.mark_download_job(job_id, status="queued", error="worker stopped before completion")
            update_message("queued", error="worker stopped before completion")
            self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="queued", error="worker stopped before completion")
            return "failed"

        try:
            part_path.unlink(missing_ok=True)
        except Exception:
            pass
        error = f"after {max_attempts} attempts: {last_error or 'media unavailable'}"
        self.repo.mark_download_job(job_id, status="skipped", error=error)
        update_message("skipped", error=error)
        try:
            self.repo.metric_add("telegram_media_skipped", 1, session_name=session_name, source="downloader")
        except Exception:
            pass
        self._log(f"downloader: media {target_ref}/{msg_id} skipped after {max_attempts} attempts: {last_error}")
        self._event("media_result", target_ref=target_ref, message_id=msg_id, job_id=job_id, status="skipped", error=error)
        return "skipped"

    @staticmethod
    def _safe_name(value: str) -> str:
        clean = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in value.strip())
        return clean.strip("._") or "target"

    @staticmethod
    def _sha256(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()


def run_downloader(options: DownloadOptions, log: LogCallback | None = None) -> dict[str, Any]:
    return asyncio.run(DownloadQueueWorker(log=log).run(options))
