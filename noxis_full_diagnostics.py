from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import platform
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from tgexport_core.config import load_config
from tgexport_core.paths import get_paths
from tgexport_core.sessions import normalize_session_name, session_path

_LOCK = threading.RLock()
_JOBS: dict[str, dict[str, Any]] = {}
_MAX_JOBS = 12


def _public(job: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(job, ensure_ascii=False, default=str))


def get_job(job_id: str) -> dict[str, Any]:
    with _LOCK:
        job = _JOBS.get(str(job_id or ""))
        return {"ok": True, "missing": job is None, "job": _public(job) if job else None}


def _update(job_id: str, **values: Any) -> None:
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return
        job.update(values)
        job["updated_at"] = time.time()


def _append(job_id: str, key: str, item: Any) -> None:
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return
        rows = job.setdefault(key, [])
        if isinstance(rows, list):
            rows.append(item)
        job["updated_at"] = time.time()


def _mbps(byte_count: int, elapsed: float) -> float:
    return round((max(0, int(byte_count)) * 8.0) / max(0.001, float(elapsed)) / 1_000_000.0, 2)


def _sparse_file(path: Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        if size > 0:
            fh.seek(size - 1)
            fh.write(b"\0")
        fh.flush()
        os.fsync(fh.fileno())


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _network_error(exc: BaseException | str) -> dict[str, str]:
    text = str(exc or "").strip()
    low = text.lower()
    name = type(exc).__name__ if isinstance(exc, BaseException) else "NetworkError"
    category = "unknown"
    advice = "Проверьте latest.log и повторите тест."
    if "floodwait" in low or "flood wait" in low or "too many requests" in low:
        category, advice = "telegram_floodwait", "Telegram ограничил частоту. Уменьшите параллельность/частоту запросов и дождитесь указанного FloodWait."
    elif "timeout" in low or "timed out" in low:
        category, advice = "timeout", "Соединение не уложилось в таймаут. Проверьте стабильность сети, прокси и загрузку системы."
    elif "10053" in low or "10054" in low or "connection reset" in low or "connection aborted" in low:
        category, advice = "connection_reset", "Соединение было сброшено. Проверьте firewall/антивирус/прокси и сетевой адаптер."
    elif "network is unreachable" in low or "no route" in low or "name or service not known" in low or "dns" in low:
        category, advice = "route_or_dns", "Проверьте DNS, маршрут, VPN/прокси и доступ к Telegram."
    elif "auth" in low or "unauthorized" in low or "session" in low:
        category, advice = "telegram_auth", "Проверьте выбранную Telegram-сессию и её авторизацию."
    return {"type": name, "category": category, "detail": text, "advice": advice}


def _http_probe(url: str, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "NOXIS-Diagnostics/0.6.10"}, method="GET")
        started = time.perf_counter()
        with urllib.request.urlopen(req, timeout=timeout) as response:
            response.read(4096)
            code = int(getattr(response, "status", 200) or 200)
        return 200 <= code < 500, f"HTTP {code} · {(time.perf_counter()-started)*1000:.0f} ms"
    except Exception as exc:
        info = _network_error(exc)
        return False, f"{info['category']}: {info['detail']}"


def _config_audit() -> dict[str, Any]:
    cfg = load_config()
    raw = dict(cfg.raw or {})
    paths = get_paths()
    checks: list[dict[str, Any]] = []
    recommendations: list[str] = []
    score = 100

    def add(key: str, ok: bool, title: str, detail: str, penalty: int = 0, recommendation: str = "") -> None:
        nonlocal score
        checks.append({"id": key, "ok": bool(ok), "title": title, "detail": detail})
        if not ok:
            score = max(0, score - max(0, int(penalty)))
            if recommendation:
                recommendations.append(recommendation)

    add("telegram_api", bool(cfg.api_id and cfg.api_hash), "Telegram API", "API ID/Hash настроены" if cfg.api_id and cfg.api_hash else "API ID/Hash отсутствуют", 22, "Укажите корректные Telegram API ID и API Hash.")
    active = normalize_session_name(str(raw.get("active_session") or raw.get("noxis_messenger_session") or ""))
    session_ok = bool(active and session_path(active).exists())
    add("session", session_ok, "Telegram session", f"{active or 'не выбрана'} · {'найдена' if session_ok else 'не найдена'}", 18, "Выберите авторизованную Telegram-сессию.")

    try:
        from noxis_key_utils import validate_key
        key_ok, key_err = validate_key(str(raw.get("encryption_key") or ""))
    except Exception as exc:
        key_ok, key_err = False, str(exc)
    add("crypto_key", bool(key_ok), "ZeroTrace key", "валидный 256-bit key" if key_ok else str(key_err or "ключ отсутствует"), 15, "Создайте или импортируйте корректный ZeroTrace ключ.")

    for key, path in (("exports", Path(cfg.exports_dir)), ("downloads", Path(cfg.downloads_dir)), ("data", Path(paths.data_root))):
        writable = False
        detail = str(path)
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / f".noxis_diag_{os.getpid()}_{secrets.token_hex(2)}"
            probe.write_bytes(b"ok")
            probe.unlink(missing_ok=True)
            writable = True
        except Exception as exc:
            detail += f" · {type(exc).__name__}: {exc}"
        add(f"path_{key}", writable, f"Хранилище {key}", detail, 7, f"Исправьте права записи для {path}.")

    try:
        free = shutil.disk_usage(paths.data_root).free
    except Exception:
        free = 0
    add("disk", free >= 3 * 1024**3, "Свободное место", f"{free / 1024**3:.2f} GiB", 8, "Для полного 1 GiB crypto benchmark желательно минимум 3 GiB свободного места.")

    try:
        import cryptg  # type: ignore # noqa:F401
        cryptg_ok = True
    except Exception:
        cryptg_ok = False
    add("cryptg", cryptg_ok, "Telegram crypto accelerator", "cryptg доступен" if cryptg_ok else "cryptg не найден", 5, "На Android используйте NØXIS-сборку с native cryptg recipe; на ПК установите cryptg для ускорения MTProto crypto.")

    perf_ok = 3 <= int(cfg.download_parallel) <= 8 and 3 <= int(cfg.turbo_media_streams) <= 8 and int(cfg.transfer_request_retries) <= 1
    add("telegram_transfer", perf_ok, "Telegram transfer profile", f"parallel={cfg.download_parallel}, turbo={cfg.turbo_media_streams}, budget={cfg.turbo_stream_budget}, GetFile retries={cfg.transfer_request_retries}", 6, "Для быстрой и стабильной загрузки используйте parallel 4-6, Turbo 4-6 и GetFile retries 0-1.")
    retry_ok = int(cfg.media_retry_base_sec) <= 2 and 2 <= int(cfg.media_retry_limit) <= 4
    add("retry_policy", retry_ok, "Media retry", f"attempts={cfg.media_retry_limit}, base={cfg.media_retry_base_sec}s", 4, "Рекомендуется 3 попытки с базовой паузой 1-2 секунды; FloodWait всё равно соблюдается отдельно.")

    update_bot = str(raw.get("noxis_bridge_bot_username") or raw.get("noxis_messenger_bot_username") or "").strip()
    update_ok = bool(update_bot and session_ok)
    update_detail = f"{update_bot or 'бот не указан'} · {active or 'сессия не выбрана'} · Telegram transport"
    add(
        "updates",
        update_ok,
        "Обновления через Telegram-бота",
        update_detail,
        5,
        "Укажите NØXIS Telegram-бота и авторизованную Telegram-сессию. HTTP/HTTPS update transport в клиенте не используется.",
    )

    ai_url = str(raw.get("ai_endpoint_url") or "").strip()
    ai_mode = str(raw.get("ai_provider_mode") or "auto")
    ai_ok = bool(ai_url or ai_mode == "auto")
    ai_detail = f"mode={ai_mode}; endpoint={ai_url or 'autodetect'}"
    try:
        import noxis_ai
        diag = noxis_ai.engine_status({}, lambda _x: Path("."), probe=True)
        ai_ok = bool(diag.get("ready"))
        ai_detail += f" · {'READY' if ai_ok else diag.get('probe_error') or 'not detected'}"
    except Exception as exc:
        ai_detail += f" · {type(exc).__name__}: {exc}"
    add("ai_remote", ai_ok, "AI remote-first", ai_detail, 3, "Запустите внешний LM Studio/Ollama либо укажите доступный OpenAI-compatible URL.")

    db_detail = ""
    db_ok = False
    try:
        with sqlite3.connect(str(paths.db_path), timeout=5) as con:
            journal = str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            integrity = str(con.execute("PRAGMA quick_check").fetchone()[0]).lower()
            db_ok = integrity == "ok" and journal == "wal"
            db_detail = f"quick_check={integrity}; journal={journal}"
    except Exception as exc:
        db_detail = f"{type(exc).__name__}: {exc}"
    add("state_db", db_ok, "State DB", db_detail, 7, "Проверьте tg_export_index.db; для параллельной работы рекомендуется WAL и quick_check=ok.")

    return {
        "score": score,
        "grade": "A" if score >= 92 else "B" if score >= 82 else "C" if score >= 70 else "D",
        "checks": checks,
        "recommendations": recommendations,
        "platform": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": sys.version.split()[0]},
        "free_disk_bytes": int(free),
        "active_session": active,
    }


def _crypto_benchmark(job_id: str, sizes_mb: list[int], temp_root: Path) -> list[dict[str, Any]]:
    from crypto4_core import encrypt_path_to_container
    from noxis_key_utils import gen_key, validate_key

    cfg = load_config()
    configured_key = str((cfg.raw or {}).get("encryption_key") or "")
    valid, _ = validate_key(configured_key)
    key = configured_key if valid else gen_key()
    results: list[dict[str, Any]] = []
    for size_mb in sizes_mb:
        size = int(size_mb) * 1024 * 1024
        free = shutil.disk_usage(temp_root).free
        # Encryption produces a container roughly the size of the input. Keep a
        # safety margin for the source, output and temporary records.
        if free < size * 2 + 700 * 1024 * 1024:
            results.append({"size_mb": size_mb, "skipped": True, "error": "Недостаточно свободного места для безопасного benchmark."})
            continue
        source = temp_root / f"crypto-{size_mb}mb.bin"
        out_dir = temp_root / f"crypto-out-{size_mb}mb"
        out_dir.mkdir(parents=True, exist_ok=True)
        _sparse_file(source, size)
        _update(job_id, phase=f"ZeroTrace {size_mb} MiB", message=f"Шифрование тестового файла {size_mb} MiB…")
        started = time.perf_counter()
        res = encrypt_path_to_container(
            str(source), str(out_dir), key,
            chunk_kb=max(256, int(cfg.crypto_chunk_kb or 1024)),
            workers=max(1, min(8, int(cfg.crypto_workers or 1))),
            recursive=False,
            metadata_mode="ignore",
            compression_mode="none",
            compression_level=0,
        )
        elapsed = time.perf_counter() - started
        item = {
            "size_mb": size_mb,
            "ok": bool(res.ok),
            "elapsed_sec": round(elapsed, 3),
            "mbit_s": _mbps(size, elapsed),
            "backend": str(getattr(__import__("noxis_crypto_aead"), "CRYPTO_BACKEND", "unknown")),
            "error": str(getattr(res, "error", "") or ""),
        }
        results.append(item)
        with contextlib.suppress(Exception):
            source.unlink(missing_ok=True)
        with contextlib.suppress(Exception):
            shutil.rmtree(out_dir, ignore_errors=True)
    return results


async def _telegram_benchmark_on_client(client: Any, path: Path, job_id: str) -> dict[str, Any]:
    size = int(path.stat().st_size)
    marker = f"NØXIS DIAGNOSTICS {secrets.token_hex(6)}"
    sent = None
    download_path = path.with_name("telegram-download.bin")
    result: dict[str, Any] = {"size_bytes": size, "size_mb": round(size / 1024 / 1024, 1)}
    try:
        result["source_sha256"] = await asyncio.to_thread(_sha256_file, path)
        t0 = time.perf_counter()
        await client.get_me()
        result["rtt_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)

        _update(job_id, phase="Telegram upload", message="Отправляю 250 MiB в Избранное…")
        t0 = time.perf_counter()
        sent = await client.send_file("me", str(path), caption=marker, force_document=True)
        upload_elapsed = time.perf_counter() - t0
        result.update({"upload_ok": True, "upload_sec": round(upload_elapsed, 3), "upload_mbit_s": _mbps(size, upload_elapsed)})

        _update(job_id, phase="Telegram download", message="Скачиваю тестовый файл обратно из Избранного…")
        t0 = time.perf_counter()
        saved = await client.download_media(sent, file=str(download_path))
        download_elapsed = time.perf_counter() - t0
        candidate = Path(str(saved or download_path))
        got = int(candidate.stat().st_size) if candidate.exists() else 0
        hash_ok = False
        downloaded_sha = ""
        if got == size and candidate.exists():
            _update(job_id, phase="Telegram verify", message="Проверяю целостность скачанного 250 MiB файла…")
            downloaded_sha = await asyncio.to_thread(_sha256_file, candidate)
            hash_ok = downloaded_sha == result.get("source_sha256")
        result.update({
            "download_ok": got == size and hash_ok,
            "download_bytes": got,
            "download_sec": round(download_elapsed, 3),
            "download_mbit_s": _mbps(got, download_elapsed),
            "download_sha256": downloaded_sha,
            "integrity_ok": hash_ok,
        })
        if got != size:
            result["download_error"] = f"size mismatch: expected {size}, got {got}"
        elif not hash_ok:
            result["download_error"] = "SHA-256 mismatch после Telegram download"
    except Exception as exc:
        result["ok"] = False
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["network_error"] = _network_error(exc)
    finally:
        if sent is not None:
            sent_id = int(getattr(sent, "id", 0) or 0)
            if sent_id > 0:
                try:
                    await client.delete_messages("me", [sent_id], revoke=True)
                    result["message_deleted"] = True
                except Exception as exc:
                    result["delete_warning"] = f"{type(exc).__name__}: {exc}"
        with contextlib.suppress(Exception):
            download_path.unlink(missing_ok=True)
    result.setdefault("ok", bool(result.get("upload_ok") and result.get("download_ok")))
    return result


def _telegram_benchmark(job_id: str, session_name: str, temp_root: Path) -> dict[str, Any]:
    from tgexport_core.telegram_live import LiveUnavailableError, manager

    clean = normalize_session_name(session_name)
    if not clean:
        return {"ok": False, "skipped": True, "error": "Telegram session не выбрана."}
    path = temp_root / "telegram-250mb.bin"
    _sparse_file(path, 250 * 1024 * 1024)
    live = manager()

    async def work(client: Any, _session: str) -> dict[str, Any]:
        return await _telegram_benchmark_on_client(client, path, job_id)

    try:
        if normalize_session_name(live.desired_session()) != clean:
            live.start(clean)
        if not live.wait_until_ready(clean, 15.0):
            return {"ok": False, "error": "Unified Telegram client не готов за 15 секунд."}
        return live.run_with_client(work, timeout=30 * 60, session_name=clean)
    except LiveUnavailableError as exc:
        return {"ok": False, "error": f"LiveUnavailableError: {exc}"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        with contextlib.suppress(Exception):
            path.unlink(missing_ok=True)


def start_full_diagnostics(*, session_name: str = "", include_1gb: bool = True, include_telegram: bool = True) -> dict[str, Any]:
    job_id = "diag_" + secrets.token_hex(10)
    job = {
        "id": job_id,
        "status": "queued",
        "phase": "queued",
        "message": "Диагностика поставлена в очередь.",
        "percent": 0,
        "created_at": time.time(),
        "updated_at": time.time(),
        "config": None,
        "crypto": [],
        "telegram": None,
        "errors": [],
    }
    with _LOCK:
        _JOBS[job_id] = job
        if len(_JOBS) > _MAX_JOBS:
            old = sorted(_JOBS.values(), key=lambda x: float(x.get("updated_at") or 0))[:-_MAX_JOBS]
            for item in old:
                _JOBS.pop(str(item.get("id") or ""), None)

    def worker() -> None:
        root = Path(tempfile.mkdtemp(prefix="noxis-full-diagnostics-"))
        try:
            _update(job_id, status="running", phase="config", message="Проверяю конфигурацию…", percent=5)
            audit = _config_audit()
            _update(job_id, config=audit, percent=12)

            sizes = [100] + ([1024] if include_1gb else [])
            crypto_rows: list[dict[str, Any]] = []
            for index, size_mb in enumerate(sizes):
                rows = _crypto_benchmark(job_id, [size_mb], root)
                crypto_rows.extend(rows)
                _update(job_id, crypto=crypto_rows, percent=25 if size_mb == 100 else 58)

            telegram = None
            if include_telegram:
                active = normalize_session_name(session_name or str(audit.get("active_session") or ""))
                _update(job_id, phase="telegram", message="Проверяю Telegram и 250 MiB transfer…", percent=65)
                telegram = _telegram_benchmark(job_id, active, root)
                _update(job_id, telegram=telegram, percent=92)

            failed_crypto = any(not x.get("ok") and not x.get("skipped") for x in crypto_rows)
            telegram_failed = bool(include_telegram and telegram and not telegram.get("ok"))
            final_status = "partial" if failed_crypto or telegram_failed else "done"
            _update(job_id, status=final_status, phase="complete", message="Диагностика завершена.", percent=100, finished_at=time.time())
        except BaseException as exc:
            _append(job_id, "errors", f"{type(exc).__name__}: {exc}")
            _update(job_id, status="error", phase="error", message=f"{type(exc).__name__}: {exc}", finished_at=time.time())
        finally:
            shutil.rmtree(root, ignore_errors=True)

    threading.Thread(target=worker, name=f"noxis-diag-{job_id[-8:]}", daemon=True).start()
    return {"ok": True, "job": _public(job)}
