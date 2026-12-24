from __future__ import annotations

import asyncio
from typing import Any, Callable, Optional


LogFn = Optional[Callable[[str], None]]


def telethon_available() -> tuple[bool, str]:
    try:
        import telethon  # type: ignore
        return True, str(getattr(telethon, "__version__", "unknown"))
    except ModuleNotFoundError as exc:
        if str(getattr(exc, "name", "") or "").split(".", 1)[0] == "telethon":
            return False, "Telethon не установлен"
        return False, f"Ошибка импорта зависимости Telethon: {type(exc).__name__}: {exc}"
    except Exception as exc:
        return False, f"Ошибка инициализации Telethon: {type(exc).__name__}: {exc}"


def _safe_log(log: LogFn, message: str) -> None:
    if not log:
        return
    try:
        log(str(message))
    except Exception:
        pass


def _error_hint(exc: BaseException) -> str:
    try:
        from proxy_support import connection_error_hint
        return connection_error_hint(exc)
    except Exception:
        return ""


async def connect_telegram_client(
    session_base: str,
    api_id: int,
    api_hash: str,
    *,
    base_kwargs: Optional[dict[str, Any]] = None,
    proxy_settings: Optional[dict[str, Any]] = None,
    log: LogFn = None,
):
    """Create and connect Telethon client with strict proxy handling.

    When proxy is enabled this tries several MTProto transport classes through
    the same proxy and never falls back to a direct connection. This is the core
    fix for errors like: "Server closed the connection: 0 bytes read on a total
    of 4 expected bytes".
    """
    try:
        from telethon import TelegramClient  # type: ignore
    except ModuleNotFoundError as exc:
        if str(getattr(exc, "name", "") or "").split(".", 1)[0] == "telethon":
            raise RuntimeError("Telethon не установлен в Android/Python runtime") from exc
        raise RuntimeError(f"Ошибка импорта зависимости Telethon: {type(exc).__name__}: {exc}") from exc
    except Exception as exc:
        raise RuntimeError(f"Ошибка инициализации Telethon: {type(exc).__name__}: {exc}") from exc

    try:
        from proxy_support import candidate_telethon_client_kwargs
        candidates = candidate_telethon_client_kwargs(base_kwargs, proxy_settings)
    except ImportError:
        candidates = [("direct/default", dict(base_kwargs or {}))]
    except Exception as exc:
        raise RuntimeError(f"Ошибка конфигурации прокси: {type(exc).__name__}: {exc}") from exc

    errors: list[str] = []
    retry_delay = 0
    try:
        from proxy_support import normalize_proxy_cfg
        retry_delay = int(normalize_proxy_cfg(proxy_settings or {}).get("retry_delay_sec") or 0) if proxy_settings is not None else 0
    except Exception:
        retry_delay = 0

    for index, (label, kwargs) in enumerate(candidates, start=1):
        client = TelegramClient(str(session_base), int(api_id), str(api_hash), **kwargs)
        try:
            _safe_log(log, f"Telegram connect attempt {index}/{len(candidates)} via {label}")
            await client.connect()
            _safe_log(log, f"Telegram connected via {label}")
            try:
                setattr(client, "_tgexport_proxy_label", label)
            except Exception:
                pass
            return client
        except Exception as exc:
            hint = _error_hint(exc)
            item = f"{label}: {type(exc).__name__}: {exc}"
            if hint:
                item += f" | {hint}"
            errors.append(item)
            _safe_log(log, "Telegram connect failed: " + item)
            try:
                await client.disconnect()
            except Exception:
                pass
            if retry_delay and index < len(candidates):
                await asyncio.sleep(max(0, retry_delay))

    joined = "\n".join(errors[-8:])
    raise RuntimeError("Не удалось подключиться к Telegram ни одним вариантом транспорта/прокси:\n" + joined)
