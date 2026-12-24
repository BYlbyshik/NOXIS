from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional

from .config import load_config, validate_telegram_credentials
from .sessions import normalize_session_name, session_path

MAX_TDATA_ARCHIVE_BYTES = 512 * 1024 * 1024


@dataclass
class TDataImportResult:
    ok: bool
    status: str
    message: str = ""
    session: str = ""
    session_path: str = ""
    tdata_path: str = ""
    mode: str = ""
    user: dict[str, Any] | None = None
    error: str = ""
    dependency_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_tdata_path() -> str:
    appdata = os.environ.get("APPDATA") or ""
    if appdata:
        return str(Path(appdata) / "Telegram Desktop" / "tdata")
    home = Path.home()
    candidates = [
        home / ".local" / "share" / "TelegramDesktop" / "tdata",
        home / ".var" / "app" / "org.telegram.desktop" / "data" / "TelegramDesktop" / "tdata",
        home / "Library" / "Application Support" / "Telegram Desktop" / "tdata",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return str(candidates[0])


def _sanitize_session_name(name: str) -> str:
    clean = normalize_session_name(name)
    clean = re.sub(r"[^0-9A-Za-z_.-]+", "_", clean).strip("._")
    if not clean:
        raise ValueError("Имя session обязательно.")
    if clean.startswith("_"):
        clean = "tg" + clean
    return clean[:96]


def _looks_like_tdata(path: Path) -> bool:
    if not path.is_dir():
        return False
    known = {"key_datas", "key_data", "settingss", "usertag"}
    try:
        names = {p.name for p in path.iterdir()}
    except OSError:
        return False
    if names.intersection(known):
        return True
    # Telegram Desktop also stores account data in short hash-like subfolders.
    return any(p.is_dir() and re.fullmatch(r"[A-Fa-f0-9]{16}", p.name) for p in path.iterdir())


def find_tdata_dir(root: str | os.PathLike[str]) -> Path:
    base = Path(root).expanduser().resolve()
    if not base.exists():
        raise FileNotFoundError(f"Путь не найден: {base}")
    if _looks_like_tdata(base):
        return base
    if base.is_dir() and base.name.lower() != "tdata":
        direct = base / "tdata"
        if _looks_like_tdata(direct):
            return direct
    if base.is_dir():
        for child in base.rglob("tdata"):
            if _looks_like_tdata(child):
                return child.resolve()
    raise FileNotFoundError("В выбранном пути не найдена папка tdata Telegram Desktop.")


def _import_opentele() -> tuple[Any, Any, Any, str]:
    errors: list[str] = []
    try:
        from opentele2.td import TDesktop  # type: ignore
        from opentele2.api import API, CreateNewSession, UseCurrentSession  # type: ignore
        return TDesktop, (API, CreateNewSession, UseCurrentSession), None, "opentele2"
    except Exception as exc:
        errors.append(f"opentele2: {type(exc).__name__}: {exc}")
    try:
        from opentele.td import TDesktop  # type: ignore
        from opentele.api import API, CreateNewSession, UseCurrentSession  # type: ignore
        return TDesktop, (API, CreateNewSession, UseCurrentSession), None, "opentele"
    except Exception as exc:
        errors.append(f"opentele: {type(exc).__name__}: {exc}")
    raise RuntimeError(
        "Не установлен модуль импорта tdata. Установите зависимость: pip install --upgrade opentele2 tgcrypto. "
        + " | ".join(errors)
    )


def _user_dict(user: Any) -> dict[str, Any]:
    if not user:
        return {}
    return {
        "id": getattr(user, "id", ""),
        "username": getattr(user, "username", "") or "",
        "first_name": getattr(user, "first_name", "") or "",
        "last_name": getattr(user, "last_name", "") or "",
        "phone": getattr(user, "phone", "") or "",
    }


def _decode_archive_payload(data_url: str) -> bytes:
    raw = str(data_url or "").strip()
    if not raw:
        raise ValueError("Архив tdata не передан.")
    if "," in raw and raw[:64].lower().startswith("data:"):
        raw = raw.split(",", 1)[1]
    data = base64.b64decode(raw, validate=False)
    if len(data) > MAX_TDATA_ARCHIVE_BYTES:
        raise ValueError(f"Архив слишком большой: {len(data)} байт. Лимит: {MAX_TDATA_ARCHIVE_BYTES} байт.")
    return data


def _safe_target(root: Path, name: str) -> Path:
    # Normalize archive paths to prevent Zip Slip / Tar Slip.
    dest = (root / name).resolve()
    root_resolved = root.resolve()
    if dest != root_resolved and root_resolved not in dest.parents:
        raise ValueError(f"Небезопасный путь внутри архива: {name}")
    return dest


def _extract_zip(data: bytes, dst: Path) -> None:
    with zipfile.ZipFile(__import__("io").BytesIO(data)) as zf:
        total = 0
        for info in zf.infolist():
            total += int(info.file_size or 0)
            if total > MAX_TDATA_ARCHIVE_BYTES:
                raise ValueError("Распакованный архив превышает допустимый размер.")
            target = _safe_target(dst, info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)


def _extract_tar(data: bytes, dst: Path) -> None:
    with tarfile.open(fileobj=__import__("io").BytesIO(data), mode="r:*") as tf:
        total = 0
        for member in tf.getmembers():
            if member.isdir():
                _safe_target(dst, member.name).mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue
            total += int(member.size or 0)
            if total > MAX_TDATA_ARCHIVE_BYTES:
                raise ValueError("Распакованный архив превышает допустимый размер.")
            target = _safe_target(dst, member.name)
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, target.open("wb") as out:
                shutil.copyfileobj(src, out)


def extract_tdata_archive_to_temp(filename: str, data_url: str) -> tempfile.TemporaryDirectory[str]:
    data = _decode_archive_payload(data_url)
    tmp = tempfile.TemporaryDirectory(prefix="tgexport_tdata_")
    dst = Path(tmp.name)
    lower = str(filename or "").lower()
    try:
        if lower.endswith(".zip") or zipfile.is_zipfile(__import__("io").BytesIO(data)):
            _extract_zip(data, dst)
        elif lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
            _extract_tar(data, dst)
        else:
            tmp.cleanup()
            raise ValueError("Поддерживаются архивы .zip, .tar, .tar.gz, .tgz, .tar.xz.")
    except Exception:
        tmp.cleanup()
        raise
    return tmp


async def import_tdata_async(
    *,
    session_name: str,
    tdata_path: str,
    mode: str = "new",
    password: str = "",
) -> TDataImportResult:
    cfg = load_config()
    validate_telegram_credentials(cfg)
    clean = _sanitize_session_name(session_name)
    tdata_dir = find_tdata_dir(tdata_path)
    dst = session_path(clean)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        return TDataImportResult(False, "exists", f"Session уже существует: {dst.name}", session=clean, session_path=str(dst), tdata_path=str(tdata_dir))

    TDesktop, api_items, _unused, lib_name = _import_opentele()
    API, CreateNewSession, UseCurrentSession = api_items
    selected_mode = (mode or "new").strip().lower()
    flag = UseCurrentSession if selected_mode in {"current", "use-current", "use_current"} else CreateNewSession

    try:
        tdesk = TDesktop(str(tdata_dir))
        if not bool(tdesk.isLoaded()):
            return TDataImportResult(False, "not_loaded", "tdata найдена, но OpenTele не смог загрузить аккаунт.", session=clean, tdata_path=str(tdata_dir), mode=selected_mode)

        api_obj = None
        try:
            api_obj = API.TelegramDesktop.Generate()
        except Exception:
            api_obj = None

        kwargs: dict[str, Any] = {"session": str(dst), "flag": flag}
        if api_obj is not None:
            kwargs["api"] = api_obj
        if password:
            kwargs["password"] = password

        client = await tdesk.ToTelethon(**kwargs)
        try:
            await client.connect()
            if not await client.is_user_authorized():
                await client.disconnect()
                with contextlib_suppress_unlink(dst):
                    pass
                return TDataImportResult(False, "unauthorized", "Конвертация завершилась, но session не авторизована.", session=clean, session_path=str(dst), tdata_path=str(tdata_dir), mode=selected_mode)
            user = await client.get_me()
        finally:
            try:
                await client.disconnect()
            except Exception:
                pass

        # Some Telethon wrappers may decide the final filename themselves. Keep the canonical path.
        if not dst.exists():
            for cand in (Path(str(dst) + ".session"), dst.with_suffix(".session"), Path(str(dst.with_suffix("")) + ".session")):
                if cand.exists() and cand != dst:
                    cand.replace(dst)
                    break
        return TDataImportResult(
            True,
            "imported",
            f"tdata импортирована через {lib_name}. Session готова.",
            session=clean,
            session_path=str(dst),
            tdata_path=str(tdata_dir),
            mode="current" if flag is UseCurrentSession else "new",
            user=_user_dict(user),
        )
    except Exception as exc:
        try:
            if dst.exists() and dst.stat().st_size < 4096:
                dst.unlink()
        except Exception:
            pass
        hint = "Установите/обновите: pip install --upgrade opentele2 tgcrypto" if "opentele" in str(exc).lower() or "tgcrypto" in str(exc).lower() else ""
        return TDataImportResult(False, "error", "Ошибка импорта tdata", session=clean, session_path=str(dst), tdata_path=str(tdata_dir), mode=selected_mode, error=f"{type(exc).__name__}: {exc}", dependency_hint=hint)


class contextlib_suppress_unlink:
    def __init__(self, path: Path) -> None:
        self.path = path
    def __enter__(self) -> None:
        return None
    def __exit__(self, exc_type, exc, tb) -> bool:
        try:
            self.path.unlink(missing_ok=True)
        except Exception:
            pass
        return False


def import_tdata_sync(*, session_name: str, tdata_path: str, mode: str = "new", password: str = "") -> TDataImportResult:
    return asyncio.run(import_tdata_async(session_name=session_name, tdata_path=tdata_path, mode=mode, password=password))
