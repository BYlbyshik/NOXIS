# -*- coding: utf-8 -*-
"""Shared config loader + validation for TgExport tools.

Supports:
  - ENV overrides
  - config.{txt,cfg,yml,yaml,json}

Design goal (per project requirements):
  - The tools MUST NOT silently work with placeholder/invalid credentials.
  - If the config file exists and contains placeholder credentials, we fail fast
    even if environment variables are set (prevents the "болванки, но работает" bug).
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Optional


DEFAULT_CONFIG_CANDIDATES = (
    os.environ.get("TGEXPORT_CONFIG") or "config.txt",
    "config.yml",
    "config.yaml",
    "config.json",
)


def _parse_kv_text(path: Path) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    with path.open("r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if "#" in v:
                v = v.split("#", 1)[0].strip()
            v = v.strip("\"'")
            lv = v.lower()
            if lv in ("true", "false"):
                data[k] = (lv == "true")
            else:
                # int if possible
                try:
                    data[k] = int(v)
                except Exception:
                    data[k] = v
    return data


def _load_one(path: Path) -> Dict[str, Any]:
    suf = path.suffix.lower()
    if suf in (".yml", ".yaml"):
        try:
            import yaml  # optional

            with path.open("r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception:
            return {}
    if suf == ".json":
        try:
            with path.open("r", encoding="utf-8") as f:
                return json.load(f) or {}
        except Exception:
            return {}
    # txt/cfg fallback
    try:
        return _parse_kv_text(path)
    except Exception:
        return {}


def load_cfg(candidates: Iterable[str] = DEFAULT_CONFIG_CANDIDATES) -> tuple[Dict[str, Any], Optional[Path]]:
    """Returns (cfg_dict, cfg_path_used).

    Search order:
      1) As provided (current working directory or absolute paths)
      2) If not found and path is relative: рядом со скриптами (директория этого модуля)
    """
    script_dir = Path(__file__).resolve().parent
    for c in candidates:
        if not c:
            continue
        p = Path(c)
        if not p.is_absolute() and not p.exists():
            alt = script_dir / p
            if alt.exists():
                p = alt
        if not p.exists():
            continue
        cfg = _load_one(p)
        if isinstance(cfg, dict):
            return cfg, p
    return {}, None


def _norm_keys(cfg: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in (cfg or {}).items():
        if not isinstance(k, str):
            continue
        out[k] = v
        out[k.lower()] = v
        out[k.upper()] = v
    return out


def _env_first(keys: Iterable[str]) -> Optional[str]:
    for k in keys:
        v = os.environ.get(k)
        if v is not None and str(v).strip() != "":
            return str(v).strip()
    return None


def _cfg_first(cfg: Dict[str, Any], keys: Iterable[str]) -> Optional[Any]:
    n = _norm_keys(cfg)
    for k in keys:
        for kk in (k, str(k).lower(), str(k).upper()):
            if kk in n:
                return n[kk]
    return None


def die(msg: str, code: int = 2) -> None:
    print(msg, file=sys.stderr)
    raise SystemExit(code)


_API_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_BOT_TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]{20,}$")


def _looks_like_placeholder_api_id(api_id: int) -> bool:
    return api_id in (0, 12345678, 11111111, 22222222)


def _looks_like_placeholder_hash(api_hash: str) -> bool:
    h = (api_hash or "").strip()
    if not h:
        return True
    if h == "12345678":
        return True
    # common "dummy" patterns
    if len(h) < 16:
        return True
    if re.fullmatch(r"\d+", h):
        return True
    return False


@dataclass(frozen=True)
class ApiCreds:
    api_id: int
    api_hash: str
    cfg_path: Optional[str]


def get_api_creds(strict_cfg: bool = True) -> ApiCreds:
    """Loads API creds from config/env.

    strict_cfg=True: if config exists and explicitly contains api_id/api_hash, they MUST be valid,
    even if env vars provide valid values.
    """
    cfg, used_path = load_cfg()
    cfg_path = str(used_path) if used_path else None

    cfg_api_id_raw = _cfg_first(cfg, ("api_id", "tg_api_id"))
    cfg_api_hash_raw = _cfg_first(cfg, ("api_hash", "tg_api_hash"))

    env_api_id_raw = _env_first(("TG_API_ID", "API_ID"))
    env_api_hash_raw = _env_first(("TG_API_HASH", "API_HASH"))

    # If config explicitly contains the keys and strict mode is enabled, validate config first.
    if strict_cfg and used_path and (cfg_api_id_raw is not None or cfg_api_hash_raw is not None):
        try:
            api_id = int(cfg_api_id_raw) if cfg_api_id_raw is not None else 0
        except Exception:
            api_id = 0
        api_hash = str(cfg_api_hash_raw or "").strip()

        if _looks_like_placeholder_api_id(api_id) or _looks_like_placeholder_hash(api_hash) or not _API_HASH_RE.fullmatch(api_hash):
            die(
                "\n❌ Невалидные Telegram API креды в конфиге.\n"
                "Заполни config.* своими значениями (api_id и api_hash), иначе инструменты работать не будут.\n"
                f"Использован конфиг: {cfg_path}\n"
            )
        return ApiCreds(api_id=api_id, api_hash=api_hash, cfg_path=cfg_path)

    # Otherwise: env overrides, then cfg.
    api_id = 0
    api_hash = ""
    if env_api_id_raw is not None:
        try:
            api_id = int(env_api_id_raw)
        except Exception:
            api_id = 0
    if api_id <= 0 and cfg_api_id_raw is not None:
        try:
            api_id = int(cfg_api_id_raw)
        except Exception:
            api_id = 0

    api_hash = (env_api_hash_raw or "").strip() or str(cfg_api_hash_raw or "").strip()

    if _looks_like_placeholder_api_id(api_id) or _looks_like_placeholder_hash(api_hash) or not _API_HASH_RE.fullmatch(api_hash):
        # If there is no config at all, mention that.
        hint = (
            "\nПодсказка: создай config.txt рядом со скриптами и укажи:\n"
            "  api_id: 123\n  api_hash: 0123456789abcdef0123456789abcdef\n"
            if not used_path else ""
        )
        die(
            "\n❌ Не найдены/невалидны Telegram API креды (api_id/api_hash).\n"
            + (f"Конфиг: {cfg_path}\n" if cfg_path else "Конфиг не найден.\n")
            + hint
        )

    return ApiCreds(api_id=api_id, api_hash=api_hash, cfg_path=cfg_path)


@dataclass(frozen=True)
class BotCfg:
    token: str
    channel: str
    api_base_url: str
    part_size_mb: int


def get_bot_cfg() -> BotCfg:
    cfg, _ = load_cfg()

    token = (
        _env_first(("TGEXPORT_BOT_TOKEN", "BOT_TOKEN"))
        or str(_cfg_first(cfg, ("bot_token", "tgexport_bot_token", "BOT_TOKEN")) or "")
    ).strip()

    # Neutral naming (no "database" in UI), but we still accept legacy keys.
    channel = (
        _env_first(
            (
                "TGEXPORT_CHANNEL",
                "TGEXPORT_TARGET_CHANNEL",
                "TGEXPORT_UPLOAD_CHANNEL",
                "TGEXPORT_DATABASE_CHANNEL",  # legacy
                "DATABASE_CHANNEL_ID",        # legacy
                "DATABASE_CHANNEL",           # legacy
            )
        )
        or str(
            _cfg_first(
                cfg,
                (
                    "channel",
                    "channel_id",
                    "target_channel",
                    "target_channel_id",
                    "upload_channel",
                    "upload_channel_id",
                    "database_channel",     # legacy
                    "database_channel_id",  # legacy
                    "tgexport_database_channel",
                ),
            )
            or ""
        ).strip()
    )

    api_base_url = (
        _env_first(("TGEXPORT_BOT_API_BASE_URL", "BOT_API_BASE_URL"))
        or str(_cfg_first(cfg, ("bot_api_base_url", "tgexport_bot_api_base_url")) or "").strip()
        or "https://api.telegram.org"
    )

    try:
        part_size_mb = int(
            _env_first(("TGEXPORT_PART_SIZE_MB",))
            or _cfg_first(cfg, ("upload_part_size_mb", "part_size_mb"))
            or 1800
        )
    except Exception:
        part_size_mb = 1800

    if (not token) or (token.lower() in ("12345678", "token", "bot_token")) or (not _BOT_TOKEN_RE.fullmatch(token)):
        die("\n❌ Не задан bot_token для отправки архивов. Заполни bot_token в config.* или TGEXPORT_BOT_TOKEN в env.\n")
    if not channel:
        die("\n❌ Не задан channel_id (куда отправлять архивы). Заполни channel_id в config.*\n")

    api_base_url = api_base_url.rstrip("/")

    return BotCfg(
        token=token,
        channel=channel,
        api_base_url=api_base_url,
        part_size_mb=max(50, part_size_mb),
    )



def get_local_copy_root() -> str:
    cfg, _ = load_cfg()
    env = _env_first(("TGEXPORT_LOCAL_COPY_ROOT", "LOCAL_COPY_ROOT"))
    cfgv = _cfg_first(cfg, ("local_copy_root", "phone_export_root", "export_copy_root"))
    if env:
        return env
    if cfgv:
        return str(cfgv)
    # sensible defaults
    if os.name == "nt":
        return r"C:\\storage\\emulated\\0\\tgexport"
    return "/storage/emulated/0/tgexport"