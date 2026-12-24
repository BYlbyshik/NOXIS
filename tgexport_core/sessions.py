from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Iterable, List

from .errors import SessionError
from .models import SessionInfo
from .paths import get_paths


def normalize_session_name(name: str) -> str:
    raw = str(name or "").strip()
    if not raw:
        return ""
    # Be tolerant of older configs that accidentally persisted an absolute
    # session path instead of the session name.  Backslashes must be handled
    # explicitly because Path() on Linux/Android does not treat them as
    # separators.
    raw = raw.replace("\\", "/")
    raw = raw.rsplit("/", 1)[-1]
    if raw.endswith(".session"):
        raw = raw[:-8]
    return raw.strip()


def _unique_paths(items: Iterable[Path]) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for item in items:
        try:
            path = Path(item).expanduser().resolve()
        except Exception:
            continue
        key = os.path.normcase(str(path))
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def candidate_session_roots() -> list[Path]:
    """Return known NØXIS/TgExport session directories, newest layout first.

    NØXIS has had several desktop/Android storage layouts.  Do not recursively
    scan the user's home directory; only inspect exact historical application
    locations so session discovery stays deterministic and cheap.
    """
    paths = get_paths()
    roots: list[Path] = [paths.sessions_dir, paths.data_root / "sessions"]

    for env_name in ("TGEXPORT_DATA_ROOT", "NOXIS_DATA_ROOT"):
        raw = str(os.environ.get(env_name) or "").strip()
        if raw:
            roots.append(Path(raw) / "sessions")

    # Android activity/service builds used slightly different bootstrap roots
    # in older releases.  All of these remain inside this application's private
    # storage and are safe to inspect.
    android_files = str(os.environ.get("NOXIS_ANDROID_FILES_DIR") or "").strip()
    android_private = str(os.environ.get("ANDROID_PRIVATE") or "").strip()
    android_argument = str(os.environ.get("ANDROID_ARGUMENT") or "").strip()
    if android_files:
        base = Path(android_files)
        roots.extend((base / "Noxis" / "sessions", base / "sessions", base / "app" / "Noxis" / "sessions"))
    if android_private:
        base = Path(android_private)
        roots.extend((base / "Noxis" / "sessions", base / "sessions", base / "app" / "Noxis" / "sessions"))
    if android_argument:
        base = Path(android_argument)
        roots.extend((base / "Noxis" / "sessions", base / "sessions", base.parent / "Noxis" / "sessions"))

    if os.name == "nt":
        for env_name in ("APPDATA", "LOCALAPPDATA"):
            raw = str(os.environ.get(env_name) or "").strip()
            if raw:
                base = Path(raw)
                roots.extend((base / "Noxis" / "sessions", base / "NOXIS" / "sessions", base / "TgExportGUI" / "sessions"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
        roots.extend((base / "Noxis" / "sessions", base / "TgExportGUI" / "sessions"))
    else:
        data_home = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
        roots.extend((data_home / "Noxis" / "sessions", data_home / "TgExportGUI" / "sessions"))

    # Portable/source builds from early versions kept sessions beside the
    # application.  These are exact locations, not recursive searches.
    roots.extend((paths.bundle_root / "sessions", Path.cwd() / "sessions"))
    return _unique_paths(roots)


def session_paths(name: str) -> list[Path]:
    clean = normalize_session_name(name)
    if not clean:
        raise SessionError("Не указано имя Telegram-сессии.")
    filename = f"{clean}.session"
    existing: list[Path] = []
    for root in candidate_session_roots():
        candidate = root / filename
        try:
            if candidate.is_file():
                existing.append(candidate)
        except OSError:
            continue
    return existing


def session_path(name: str) -> Path:
    """Resolve an existing session across supported layouts.

    New sessions are always created in the current canonical directory.  An
    existing historical session is used in place so an application upgrade
    cannot make a valid Telegram login appear to have vanished.
    """
    clean = normalize_session_name(name)
    if not clean:
        raise SessionError("Не указано имя Telegram-сессии.")
    existing = session_paths(clean)
    if existing:
        canonical = (get_paths().sessions_dir / f"{clean}.session").resolve()
        for item in existing:
            if item.resolve() == canonical:
                return item
        # Prefer the most recently touched legacy copy if no canonical copy is
        # present. Telethon updates its SQLite session during active use.
        def _mtime(path: Path) -> float:
            try:
                return float(path.stat().st_mtime)
            except OSError:
                return 0.0
        return max(existing, key=_mtime)
    return get_paths().sessions_dir / f"{clean}.session"


def list_sessions() -> List[SessionInfo]:
    # De-duplicate by logical session name.  Prefer canonical storage, then the
    # newest legacy copy.  This keeps old installs visible without showing the
    # same account several times in the UI.
    paths = get_paths()
    canonical_root = paths.sessions_dir.resolve()
    selected: dict[str, tuple[int, float, SessionInfo]] = {}
    for root_index, root in enumerate(candidate_session_roots()):
        if not root.exists():
            continue
        try:
            entries = list(root.glob("*.session"))
        except OSError:
            continue
        for p in entries:
            if p.name.startswith("_temp_") or not p.is_file():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            name = p.stem
            try:
                is_canonical = int(p.parent.resolve() == canonical_root)
            except OSError:
                is_canonical = 0
            info = SessionInfo(name=name, path=p, size=int(st.st_size), mtime=float(st.st_mtime))
            rank = 0 if is_canonical else 1 + root_index
            old = selected.get(name)
            if old is None or rank < old[0] or (rank == old[0] and info.mtime > old[1]):
                selected[name] = (rank, info.mtime, info)
    out = [item[2] for item in selected.values()]
    out.sort(key=lambda item: item.mtime, reverse=True)
    return out


def require_session(name: str) -> str:
    clean = normalize_session_name(name)
    if not clean:
        raise SessionError("Сессия обязательна. Выполните вход в Telegram.")
    path = session_path(clean)
    if not path.exists():
        roots = candidate_session_roots()
        primary = roots[0] if roots else get_paths().sessions_dir
        raise SessionError(f"Сессия '{clean}' не найдена в хранилище NØXIS: {primary}")
    return clean
