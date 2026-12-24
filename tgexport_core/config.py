from __future__ import annotations

from dataclasses import dataclass
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from .errors import ConfigError
from .paths import get_paths


@dataclass(frozen=True)
class ProxyConfig:
    enabled: bool = False
    type: str = "socks5"
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""


@dataclass(frozen=True)
class TgExportConfig:
    api_id: int = 0
    api_hash: str = ""
    bot_token: str = ""
    channel_id: str = ""
    sessions_dir: Path = Path("sessions")
    exports_dir: Path = Path("exports")
    downloads_dir: Path = Path("downloads")
    db_path: Path = Path("tg_export_index.db")
    encryption_key: str = ""
    crypto_workers: int = 1
    crypto_chunk_kb: int = 1024
    zerotrace_metadata_mode: str = "encrypt"
    zerotrace_compression_mode: str = "auto"
    zerotrace_compression_level: int = 3
    traffic_profile: str = "balanced"
    concurrency: int = 5
    download_batch_size: int = 12
    download_parallel: int = 4
    incremental_encrypt_enabled: bool = False
    incremental_meta_enabled: bool = False
    turbo_download_enabled: bool = True
    turbo_media_threshold_mb: int = 8
    turbo_media_streams: int = 6
    turbo_stream_budget: int = 16
    media_retry_limit: int = 3
    media_retry_base_sec: int = 1
    network_wait_interval_sec: int = 5
    monitor_limit_per_target: int = 300
    monitor_delay_sec: int = 8
    tg_chunk_size: int = 1024 * 1024
    request_retries: int = 5
    transfer_request_retries: int = 1
    connection_retries: int = 6
    flood_sleep_threshold: int = 60
    telegram_id_first: bool = True
    telegram_username_network_fallback: bool = False
    telegram_username_resolve_mode: str = "balanced"
    telegram_username_resolve_per_minute: int = 20
    telegram_username_resolve_burst: int = 4
    messenger_notifications: bool = True
    task_notifications: bool = True
    ztmsg_auto_decrypt: bool = True
    raw: Dict[str, Any] = None  # type: ignore[assignment]


def load_config_dict(config_path: Optional[Path] = None) -> Dict[str, Any]:
    paths = get_paths()
    path = Path(config_path or paths.config_path)
    if not path.exists():
        return {}
    try:
        import yaml
    except Exception as exc:  # pragma: no cover
        raise ConfigError("PyYAML не установлен. Установите зависимость pyyaml.") from exc
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError(f"Не удалось прочитать config.yaml: {exc}") from exc
    if not isinstance(raw, dict):
        return {}
    # v0.6.9: application updates are Telegram-bot only.  Keep stale config
    # files backward-readable, but never expose the removed HTTP update URL to
    # runtime code or exported settings.
    raw.pop("noxis_update_server_url", None)
    return raw


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return bool(default)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on", "да"}:
        return True
    if text in {"0", "false", "no", "off", "нет", ""}:
        return False
    return bool(default)


def load_config(config_path: Optional[Path] = None) -> TgExportConfig:
    paths = get_paths()
    raw = load_config_dict(config_path)
    exports_dir = paths.exports_dir
    downloads_dir = paths.downloads_dir
    try:
        from storage_paths import export_root as resolve_export_root, downloads_root as resolve_downloads_root
        exports_dir = resolve_export_root(raw, create=False)
        downloads_dir = resolve_downloads_root(raw, create=False)
    except Exception:
        pass
    return TgExportConfig(
        api_id=_as_int(raw.get("api_id"), 0),
        api_hash=str(raw.get("api_hash") or ""),
        bot_token=str(raw.get("bot_token") or ""),
        channel_id=str(raw.get("channel_id") or ""),
        sessions_dir=paths.sessions_dir,
        exports_dir=Path(exports_dir),
        downloads_dir=Path(downloads_dir),
        db_path=paths.db_path,
        encryption_key=str(raw.get("encryption_key") or ""),
        crypto_workers=max(1, _as_int(raw.get("crypto_workers"), 1)),
        crypto_chunk_kb=max(64, _as_int(raw.get("crypto_chunk_kb"), 1024)),
        zerotrace_metadata_mode=str(raw.get("zerotrace_metadata_mode") or raw.get("zerotrace_metadata") or "encrypt"),
        zerotrace_compression_mode=str(raw.get("zerotrace_compression_mode") or raw.get("zerotrace_compression") or "auto"),
        zerotrace_compression_level=_as_int(raw.get("zerotrace_compression_level"), 3),
        traffic_profile=str(raw.get("traffic_profile") or "balanced"),
        concurrency=max(1, _as_int(raw.get("concurrency") or raw.get("export_concurrency"), 5)),
        download_batch_size=max(1, _as_int(raw.get("download_batch_size"), 12)),
        download_parallel=max(1, min(32, _as_int(raw.get("download_parallel"), 4))),
        incremental_encrypt_enabled=_as_bool(raw.get("incremental_encrypt_enabled"), False),
        incremental_meta_enabled=_as_bool(raw.get("incremental_meta_enabled"), False),
        turbo_download_enabled=_as_bool(raw.get("turbo_download_enabled"), True),
        turbo_media_threshold_mb=max(1, min(4096, _as_int(raw.get("turbo_media_threshold_mb"), 8))),
        turbo_media_streams=max(1, min(16, _as_int(raw.get("turbo_media_streams"), 6))),
        turbo_stream_budget=max(1, min(64, _as_int(raw.get("turbo_stream_budget"), 16))),
        media_retry_limit=max(1, min(10, _as_int(raw.get("media_retry_limit"), 3))),
        media_retry_base_sec=max(1, min(60, _as_int(raw.get("media_retry_base_sec"), 1))),
        network_wait_interval_sec=max(1, min(60, _as_int(raw.get("network_wait_interval_sec"), 5))),
        monitor_limit_per_target=max(1, _as_int(raw.get("monitor_limit_per_target"), 300)),
        monitor_delay_sec=max(2, _as_int(raw.get("monitor_delay_sec"), 8)),
        tg_chunk_size=max(64 * 1024, _as_int(raw.get("tg_chunk_size"), 1024 * 1024)),
        request_retries=max(0, _as_int(raw.get("request_retries"), 5)),
        # File-part requests need to fail fast so NØXIS can reduce Turbo
        # concurrency itself. A large Telethon request_retries value causes the
        # same GetFileRequest to sit inside Telethon for many timeout cycles,
        # collapsing throughput before our adaptive controller can react.
        transfer_request_retries=max(0, min(3, _as_int(raw.get("transfer_request_retries"), 1))),
        connection_retries=max(0, _as_int(raw.get("connection_retries"), 6)),
        flood_sleep_threshold=max(0, _as_int(raw.get("flood_sleep_threshold"), 60)),
        telegram_id_first=_as_bool(raw.get("telegram_id_first"), True),
        telegram_username_network_fallback=_as_bool(raw.get("telegram_username_network_fallback"), False),
        telegram_username_resolve_mode=str(raw.get("telegram_username_resolve_mode") or "balanced").strip().lower(),
        telegram_username_resolve_per_minute=max(1, min(45, _as_int(raw.get("telegram_username_resolve_per_minute"), 20))),
        telegram_username_resolve_burst=max(1, min(8, _as_int(raw.get("telegram_username_resolve_burst"), 4))),
        messenger_notifications=_as_bool(raw.get("messenger_notifications"), True),
        task_notifications=_as_bool(raw.get("task_notifications"), True),
        ztmsg_auto_decrypt=_as_bool(raw.get("ztmsg_auto_decrypt"), True),
        raw=raw,
    )


def write_config_values(updates: Dict[str, Any], config_path: Optional[Path] = None) -> Path:
    """Safely update config.yaml keys while preserving unrelated values.

    This is intentionally small and YAML-based so it works in Windows portable,
    Linux server and Termux builds without a database migration step.
    """
    paths = get_paths()
    path = Path(config_path or paths.config_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import yaml
    except Exception as exc:  # pragma: no cover
        raise ConfigError("PyYAML не установлен. Установите зависимость pyyaml.") from exc
    raw: Dict[str, Any] = {}
    if path.exists():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw.update(loaded)
    if path==paths.config_path.expanduser().resolve() and "encryption_key" in updates:
        old=str(raw.get("encryption_key") or raw.get("zerotrace_message_key") or "").strip()
        new=str(updates.get("encryption_key") or "").strip()
        from noxis_cloud import prepare_key_change
        prepare_key_change(old,new)
    raw.update(updates)
    raw.pop("noxis_update_server_url", None)
    payload = yaml.safe_dump(raw, allow_unicode=True, sort_keys=False)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent), text=True)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        fd = -1
        os.replace(tmp, path)
        # On POSIX/Android, also sync the directory entry so a service/process
        # restart immediately after setup cannot lose the rename.
        if os.name != "nt":
            dir_fd = None
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                os.fsync(dir_fd)
            except OSError:
                # The file itself is already fsynced. Some filesystems do not
                # support fsync on directories, so treat this as best-effort.
                pass
            finally:
                if dir_fd is not None:
                    os.close(dir_fd)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return path


def validate_telegram_credentials(config: Optional[TgExportConfig] = None) -> None:
    cfg = config or load_config()
    if not cfg.api_id or not cfg.api_hash:
        raise ConfigError("В config.yaml не заполнены api_id/api_hash Telegram.")
    if len(cfg.api_hash) != 32:
        raise ConfigError("api_hash должен быть 32-символьной hex-строкой.")
