# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import re
import socket
import time
from pathlib import Path
from typing import Any, Dict, Optional

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _cfg_first(cfg: dict, key: str, default: Any = None) -> Any:
    if not isinstance(cfg, dict):
        return default
    for k in (key, key.lower(), key.upper()):
        if k in cfg:
            return cfg[k]
    return default


def _bool_cfg(cfg: dict, key: str, default: bool) -> bool:
    v = _cfg_first(cfg, key, default)
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in {"1", "true", "yes", "y", "да", "on"}:
        return True
    if s in {"0", "false", "no", "n", "нет", "off"}:
        return False
    return bool(default)


def _int_cfg(cfg: dict, key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_cfg_first(cfg, key, default) or default)
    except Exception:
        value = default
    return max(low, min(high, value))


def _normalize_mode(value: Any) -> str:
    mode = str(value or "none").strip().lower().replace("-", "_")
    aliases = {
        "socks": "socks5",
        "socks_5": "socks5",
        "http_proxy": "http",
        "https": "http",
        "mtproto": "mtproxy",
        "mtp": "mtproxy",
        "proto": "mtproxy",
        "disabled": "none",
        "off": "none",
        "false": "none",
        "ws": "none",
        "tg_ws": "none",
        "tg-ws": "none",
    }
    mode = aliases.get(mode, mode)
    return mode if mode in {"none", "socks5", "socks4", "http", "mtproxy"} else "none"


def _normalize_transport(value: Any) -> str:
    value = str(value or "auto").strip().lower().replace("-", "_")
    aliases = {
        "": "auto",
        "none": "default",
        "standard": "default",
        "tcp": "default",
        "tcp_full": "full",
        "tcp_abridged": "abridged",
        "tcp_intermediate": "intermediate",
        "randomized_intermediate": "obfuscated",
        "obf": "obfuscated",
    }
    value = aliases.get(value, value)
    return value if value in {"auto", "default", "abridged", "intermediate", "full", "obfuscated"} else "auto"


def _normalize_secret(secret: str) -> str:
    secret = (secret or "").strip().lower()
    if not secret:
        return ""
    if not _HEX_RE.fullmatch(secret):
        return secret
    # Telethon expects the dd-prefixed form for the common 32-byte MTProxy secret.
    if len(secret) == 32:
        return "dd" + secret
    return secret


def _load_current_cfg() -> tuple[Dict[str, Any], Optional[Path]]:
    """Load the same config.yaml that the new TgExport core uses.

    This avoids a dangerous old bug: proxy settings could be read from a wrong
    config file, so TelegramClient silently connected directly even though the UI
    showed proxy_enabled=true.
    """
    try:
        from tgexport_core.config import load_config_dict
        from tgexport_core.paths import get_paths
        paths = get_paths()
        cfg = load_config_dict(paths.config_path)
        if isinstance(cfg, dict):
            return cfg, Path(paths.config_path)
    except Exception:
        pass

    try:
        from tgexport_config import load_cfg
        env = (os.environ.get("TGEXPORT_CONFIG") or "").strip()
        candidates = [env] if env else []
        candidates.extend(["config.yaml", "config.yml", "config.json", "config.txt"])
        cfg, used = load_cfg(candidates)
        return (cfg if isinstance(cfg, dict) else {}), used
    except Exception:
        return {}, None


def normalize_proxy_cfg(raw: Optional[Dict[str, Any]] = None, *, used_path: str = "") -> Dict[str, Any]:
    cfg = dict(raw or {})
    mode = _normalize_mode(_cfg_first(cfg, "proxy_mode", _cfg_first(cfg, "mode", "none")))
    enabled_raw = _cfg_first(cfg, "proxy_enabled", _cfg_first(cfg, "enabled", False))
    if isinstance(enabled_raw, bool):
        enabled = enabled_raw and mode != "none"
    else:
        enabled = str(enabled_raw).strip().lower() in {"1", "true", "yes", "y", "да", "on"} and mode != "none"
    host = str(_cfg_first(cfg, "proxy_host", _cfg_first(cfg, "host", "")) or "").strip()
    try:
        port = int(_cfg_first(cfg, "proxy_port", _cfg_first(cfg, "port", 0)) or 0)
    except Exception:
        port = 0
    if port < 0 or port > 65535:
        port = 0
    return {
        "enabled": enabled,
        "mode": mode,
        "host": host,
        "port": port,
        "username": str(_cfg_first(cfg, "proxy_username", _cfg_first(cfg, "username", "")) or "").strip(),
        "password": str(_cfg_first(cfg, "proxy_password", _cfg_first(cfg, "password", "")) or "").strip(),
        "rdns": _bool_cfg(cfg, "proxy_rdns", bool(_cfg_first(cfg, "rdns", True))),
        "secret": _normalize_secret(str(_cfg_first(cfg, "proxy_secret", _cfg_first(cfg, "secret", "")) or "")),
        "transport": _normalize_transport(_cfg_first(cfg, "proxy_transport", _cfg_first(cfg, "transport", "auto"))),
        "timeout_sec": _int_cfg(cfg, "proxy_timeout_sec", int(_cfg_first(cfg, "timeout_sec", 25) or 25), 3, 120),
        "retry_delay_sec": _int_cfg(cfg, "proxy_retry_delay_sec", int(_cfg_first(cfg, "retry_delay_sec", 2) or 2), 0, 30),
        "config_path": used_path or str(_cfg_first(cfg, "config_path", "") or ""),
    }


def load_proxy_cfg() -> Dict[str, Any]:
    cfg, used_path = _load_current_cfg()
    return normalize_proxy_cfg(cfg if isinstance(cfg, dict) else {}, used_path=str(used_path or ""))


def _resolve_socks_proxy_type(mode: str) -> Any:
    """Return PySocks constants expected by Telethon/PySocks."""
    try:
        import socks  # type: ignore
    except Exception as exc:
        raise RuntimeError(
            "Для SOCKS/HTTP-прокси не установлен PySocks. "
            "Установите зависимость: pip install pysocks"
        ) from exc
    if mode == "socks4":
        return socks.SOCKS4
    if mode == "http":
        return socks.HTTP
    return socks.SOCKS5


def _transport_connection_class(transport: str) -> Any:
    transport = _normalize_transport(transport)
    if transport in {"auto", "default"}:
        return None
    try:
        from telethon import connection  # type: ignore
    except Exception as exc:
        raise RuntimeError(f"Telethon connection classes unavailable: {type(exc).__name__}: {exc}") from exc
    mapping = {
        "abridged": "ConnectionTcpAbridged",
        "intermediate": "ConnectionTcpIntermediate",
        "full": "ConnectionTcpFull",
        "obfuscated": "ConnectionTcpObfuscated",
    }
    cls_name = mapping.get(transport)
    cls = getattr(connection, cls_name or "", None)
    if cls is None:
        raise RuntimeError(f"Текущая версия Telethon не поддерживает transport={transport}")
    return cls


def _apply_transport(kwargs: Dict[str, Any], transport: str) -> None:
    cls = _transport_connection_class(transport)
    if cls is not None:
        kwargs["connection"] = cls


def build_telethon_client_kwargs(settings: Optional[Dict[str, Any]] = None, *, transport: str | None = None) -> Dict[str, Any]:
    """Build kwargs for TelegramClient.

    If proxy is enabled we never fall back to direct connection here. Direct
    fallback would be unsafe because it can expose the real IP while the user
    believes Telegram is going through proxy.
    """
    cfg = normalize_proxy_cfg(settings) if settings is not None else load_proxy_cfg()
    timeout_sec = int(cfg.get("timeout_sec") or 25)
    out: Dict[str, Any] = {"timeout": timeout_sec}
    if not cfg["enabled"]:
        return out

    mode = _normalize_mode(cfg.get("mode"))
    host = str(cfg.get("host") or "").strip()
    port = int(cfg.get("port") or 0)
    if not host or not (1 <= port <= 65535):
        raise RuntimeError(f"Прокси включён, но адрес или порт не заполнены: {mode}")

    selected_transport = _normalize_transport(transport or cfg.get("transport") or "auto")
    if mode == "mtproxy":
        secret = str(cfg.get("secret") or "").strip()
        if not secret:
            raise RuntimeError("MTProto-прокси включён, но proxy_secret не заполнен.")
        from telethon import connection  # type: ignore
        out.update({
            "proxy": (host, port, secret),
            "connection": connection.ConnectionTcpMTProxyRandomizedIntermediate,
        })
        return out

    if mode in {"socks5", "socks4", "http"}:
        proxy: Dict[str, Any] = {
            "proxy_type": _resolve_socks_proxy_type(mode),
            "addr": host,
            "port": int(port),
            "rdns": bool(cfg.get("rdns", True)),
        }
        username = str(cfg.get("username") or "").strip()
        password = str(cfg.get("password") or "").strip()
        if username:
            proxy["username"] = username
        if password:
            proxy["password"] = password
        out["proxy"] = proxy
        if selected_transport != "auto":
            _apply_transport(out, selected_transport)
        else:
            # Abridged is usually the most compatible with SOCKS/HTTP proxies
            # and avoids several short-read failures seen with default transport.
            _apply_transport(out, "abridged")
        return out

    return out


def candidate_telethon_client_kwargs(base: Optional[Dict[str, Any]] = None, settings: Optional[Dict[str, Any]] = None) -> list[tuple[str, Dict[str, Any]]]:
    base_kwargs = dict(base or {})
    cfg = normalize_proxy_cfg(settings) if settings is not None else load_proxy_cfg()
    if not cfg.get("enabled"):
        merged = dict(base_kwargs)
        merged.update(build_telethon_client_kwargs(cfg, transport="default"))
        return [("direct/default", merged)]

    mode = str(cfg.get("mode") or "none")
    selected = _normalize_transport(cfg.get("transport") or "auto")
    if mode == "mtproxy":
        transports = ["mtproxy"]
    elif selected == "auto":
        transports = ["abridged", "intermediate", "full", "obfuscated", "default"]
    else:
        transports = [selected]

    out: list[tuple[str, Dict[str, Any]]] = []
    seen: set[str] = set()
    errors: list[str] = []
    for transport in transports:
        try:
            kwargs = dict(base_kwargs)
            kwargs.update(build_telethon_client_kwargs(cfg, transport=("default" if transport == "mtproxy" else transport)))
        except Exception as exc:
            errors.append(f"{transport}: {type(exc).__name__}: {exc}")
            continue
        label = f"{mode}/{transport} {cfg.get('host')}:{cfg.get('port')}"
        sig = repr((kwargs.get("proxy"), getattr(kwargs.get("connection"), "__name__", str(kwargs.get("connection"))), kwargs.get("timeout")))
        if sig in seen:
            continue
        seen.add(sig)
        out.append((label, kwargs))
    if not out and errors:
        raise RuntimeError("; ".join(errors))
    return out


def merge_client_kwargs(base: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out = dict(base or {})
    out.update(build_telethon_client_kwargs())
    return out


def proxy_summary(mask_password: bool = True) -> Dict[str, Any]:
    cfg = load_proxy_cfg()
    out = dict(cfg)
    if mask_password and out.get("password"):
        out["password"] = "***"
    if mask_password and out.get("secret"):
        sec = str(out.get("secret") or "")
        out["secret"] = (sec[:4] + "…" + sec[-4:]) if len(sec) > 10 else "***"
    out["label"] = "disabled"
    if out.get("enabled"):
        suffix = f" transport={out.get('transport', 'auto')}" if out.get("mode") != "mtproxy" else ""
        out["label"] = f"{out.get('mode')}://{out.get('host')}:{out.get('port')}{suffix}"
    return out


def tcp_probe(settings: Optional[Dict[str, Any]] = None, timeout: float = 7.0) -> Dict[str, Any]:
    cfg = normalize_proxy_cfg(settings) if settings is not None else load_proxy_cfg()
    if not cfg.get("enabled"):
        return {"ok": True, "enabled": False, "message": "Прокси выключен."}
    host = str(cfg.get("host") or "").strip()
    port = int(cfg.get("port") or 0)
    if not host or not (1 <= port <= 65535):
        return {"ok": False, "enabled": True, "error": "host/port required", "mode": cfg.get("mode")}
    started = time.time()
    try:
        with socket.create_connection((host, port), timeout=float(timeout)):
            pass
        return {
            "ok": True,
            "enabled": True,
            "mode": cfg.get("mode"),
            "host": host,
            "port": port,
            "tcp": "connected",
            "latency_ms": int((time.time() - started) * 1000),
        }
    except Exception as exc:
        return {"ok": False, "enabled": True, "mode": cfg.get("mode"), "host": host, "port": port, "error": f"{type(exc).__name__}: {exc}"}


def connection_error_hint(exc: BaseException) -> str:
    text = str(exc)
    cfg = proxy_summary()
    if "0 bytes read" in text or "Server closed the connection" in text or "ConnectionResetError" in text:
        if cfg.get("enabled"):
            return (
                "Telegram закрыл соединение. Прокси включён: "
                f"{cfg.get('label')} из {cfg.get('config_path')}. "
                "Включён auto-transport: TgExport попробует abridged/intermediate/full/obfuscated. "
                "Если все варианты падают, почти всегда неверный тип proxy_mode, мёртвый host/port, "
                "неверный логин/пароль или прокси не пропускает Telegram MTProto."
            )
        return (
            "Telegram закрыл прямое соединение. Если Telegram должен работать только через прокси, "
            "включи proxy_enabled и заполни proxy_mode/proxy_host/proxy_port в настройках."
        )
    return ""
