from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from typing import Any

from .config import load_config


@dataclass(frozen=True, slots=True)
class TrafficSettings:
    """Network/Telegram throughput settings shared by CLI, Web GUI and services.

    Telegram may still throttle the account with FloodWait. These values do not
    bypass Telegram limits; they only prevent TgExport itself from accidentally
    running slower than configured.
    """

    profile: str = "balanced"
    export_concurrency: int = 5
    download_batch_size: int = 12
    download_parallel: int = 4
    turbo_download_enabled: bool = True
    turbo_media_threshold_mb: int = 8
    turbo_media_streams: int = 6
    turbo_stream_budget: int = 16
    monitor_limit_per_target: int = 300
    monitor_delay_sec: int = 8
    tg_chunk_size: int = 1024 * 1024
    request_retries: int = 5
    transfer_request_retries: int = 1
    connection_retries: int = 6
    flood_sleep_threshold: int = 60

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _profile_defaults(profile: str) -> dict[str, int]:
    profile = (profile or "balanced").strip().lower()
    if profile in {"safe", "slow", "mobile"}:
        return {
            "export_concurrency": 3,
            "download_batch_size": 6,
            "download_parallel": 2,
            "turbo_media_threshold_mb": 16,
            "turbo_media_streams": 2,
            "turbo_stream_budget": 4,
            "monitor_limit_per_target": 120,
            "monitor_delay_sec": 15,
            "tg_chunk_size": 512 * 1024,
            "request_retries": 5,
            "transfer_request_retries": 1,
            "connection_retries": 6,
            "flood_sleep_threshold": 60,
        }
    if profile in {"fast", "server"}:
        return {
            "export_concurrency": 7,
            "download_batch_size": 24,
            "download_parallel": 6,
            "turbo_media_threshold_mb": 8,
            "turbo_media_streams": 6,
            "turbo_stream_budget": 18,
            "monitor_limit_per_target": 700,
            "monitor_delay_sec": 6,
            "tg_chunk_size": 1024 * 1024,
            "request_retries": 6,
            "transfer_request_retries": 1,
            "connection_retries": 8,
            "flood_sleep_threshold": 90,
        }
    if profile in {"max", "aggressive"}:
        return {
            "export_concurrency": 10,
            "download_batch_size": 40,
            "download_parallel": 6,
            "turbo_media_threshold_mb": 4,
            "turbo_media_streams": 6,
            "turbo_stream_budget": 12,
            "monitor_limit_per_target": 1200,
            "monitor_delay_sec": 4,
            "tg_chunk_size": 1024 * 1024,
            "request_retries": 5,
            "transfer_request_retries": 1,
            "connection_retries": 10,
            "flood_sleep_threshold": 120,
        }
    return {
        "export_concurrency": 5,
        "download_batch_size": 12,
        "download_parallel": 4,
        "turbo_media_threshold_mb": 8,
        "turbo_media_streams": 4,
        "turbo_stream_budget": 12,
        "monitor_limit_per_target": 300,
        "monitor_delay_sec": 8,
        "tg_chunk_size": 1024 * 1024,
        "request_retries": 5,
        "transfer_request_retries": 1,
        "connection_retries": 6,
        "flood_sleep_threshold": 60,
    }


def load_traffic_settings() -> TrafficSettings:
    cfg = load_config()
    raw = cfg.raw or {}
    profile = str(os.environ.get("TGEXPORT_TRAFFIC_PROFILE") or raw.get("traffic_profile") or "balanced").strip().lower()
    defaults = _profile_defaults(profile)
    export_concurrency = _as_int(os.environ.get("TG_CONCURRENCY") or raw.get("concurrency") or raw.get("export_concurrency"), defaults["export_concurrency"])
    return TrafficSettings(
        profile=profile,
        export_concurrency=max(1, export_concurrency),
        download_batch_size=max(1, _as_int(os.environ.get("TGEXPORT_DOWNLOAD_BATCH") or raw.get("download_batch_size"), defaults["download_batch_size"])),
        download_parallel=max(1, min(32, _as_int(os.environ.get("TGEXPORT_DOWNLOAD_PARALLEL") or raw.get("download_parallel"), defaults["download_parallel"]))),
        turbo_download_enabled=str(raw.get("turbo_download_enabled", True)).strip().lower() not in {"0","false","no","off","нет"},
        turbo_media_threshold_mb=max(1, min(4096, _as_int(raw.get("turbo_media_threshold_mb"), defaults.get("turbo_media_threshold_mb", 8)))),
        turbo_media_streams=max(1, min(16, _as_int(raw.get("turbo_media_streams"), defaults.get("turbo_media_streams", 4)))),
        turbo_stream_budget=max(1, min(64, _as_int(raw.get("turbo_stream_budget"), defaults.get("turbo_stream_budget", 12)))),
        monitor_limit_per_target=max(1, _as_int(os.environ.get("TGEXPORT_MONITOR_LIMIT") or raw.get("monitor_limit_per_target"), defaults["monitor_limit_per_target"])),
        monitor_delay_sec=max(2, _as_int(os.environ.get("TGEXPORT_MONITOR_DELAY") or raw.get("monitor_delay_sec"), defaults["monitor_delay_sec"])),
        tg_chunk_size=max(64 * 1024, _as_int(os.environ.get("TG_CHUNK_SIZE") or raw.get("tg_chunk_size"), defaults["tg_chunk_size"])),
        request_retries=max(0, _as_int(raw.get("request_retries"), defaults["request_retries"])),
        transfer_request_retries=max(0, min(3, _as_int(raw.get("transfer_request_retries"), defaults["transfer_request_retries"]))),
        connection_retries=max(0, _as_int(raw.get("connection_retries"), defaults["connection_retries"])),
        flood_sleep_threshold=max(0, _as_int(raw.get("flood_sleep_threshold"), defaults["flood_sleep_threshold"])),
    )


def apply_traffic_env(settings: TrafficSettings | None = None) -> TrafficSettings:
    st = settings or load_traffic_settings()
    os.environ["TG_CONCURRENCY"] = str(st.export_concurrency)
    os.environ["TG_CHUNK_SIZE"] = str(st.tg_chunk_size)
    os.environ["TGEXPORT_DOWNLOAD_BATCH"] = str(st.download_batch_size)
    os.environ["TGEXPORT_DOWNLOAD_PARALLEL"] = str(st.download_parallel)
    os.environ["TGEXPORT_MONITOR_LIMIT"] = str(st.monitor_limit_per_target)
    os.environ["TGEXPORT_MONITOR_DELAY"] = str(st.monitor_delay_sec)
    return st


def audit_traffic_settings() -> dict[str, Any]:
    st = load_traffic_settings()
    warnings: list[str] = []
    notes: list[str] = []
    if st.export_concurrency < 5:
        warnings.append("export_concurrency ниже старого дефолта 5: экспорт медиа может быть заметно медленнее")
    if st.download_parallel < 2:
        warnings.append("download_parallel=1: очередь медиа скачивается строго последовательно")
    if st.download_batch_size < st.download_parallel:
        warnings.append("download_batch_size меньше download_parallel: параллельность не будет использована полностью")
    if st.monitor_delay_sec < 4:
        notes.append("monitor_delay_sec очень мал: быстрее реагирует, но повышает риск FloodWait")
    if st.profile in {"max", "aggressive"}:
        notes.append("MAX использует быстрый адаптивный transfer budget без 24-RPC стартового всплеска")
    notes.append("Скорость Telegram всё равно ограничивается сетью, дата-центром Telegram, типом медиа и FloodWait")
    if st.turbo_download_enabled:
        notes.append(f"Turbo media: ON, threshold={st.turbo_media_threshold_mb} MB, streams/file<= {st.turbo_media_streams}, dedicated transfer pool<= {min(8, st.turbo_stream_budget)} connections")
    else:
        warnings.append("Turbo media отключён: большие одиночные файлы скачиваются одним Telethon stream")
    try:
        import cryptg  # type: ignore  # noqa: F401
        notes.append("cryptg доступен: MTProto AES ускорен нативным модулем")
    except Exception:
        warnings.append("cryptg не установлен: MTProto AES работает медленнее в Python")
    notes.append(f"File-transfer request retries: {st.transfer_request_retries}; GetFile timeouts быстро передаются адаптивному контроллеру")
    notes.append("Downloader использует отдельные MTProto media-соединения; основной sender оставлен для control/history RPC")
    return {"settings": st.to_dict(), "warnings": warnings, "notes": notes}
