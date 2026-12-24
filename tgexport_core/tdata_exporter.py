from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .config import load_config, validate_telegram_credentials
from .paths import get_paths
from .sessions import normalize_session_name, require_session, session_path
from .tdata_importer import default_tdata_path


@dataclass
class TDataExportResult:
    ok: bool
    status: str
    message: str = ""
    session: str = ""
    session_path: str = ""
    output_path: str = ""
    tdata_path: str = ""
    desktop_tdata_path: str = ""
    backup_path: str = ""
    mode: str = ""
    installed: bool = False
    desktop_stopped: bool = False
    desktop_started: bool = False
    warnings: list[str] | None = None
    error: str = ""
    dependency_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _sanitize_session_name(name: str) -> str:
    clean = normalize_session_name(name)
    clean = ''.join(ch if (ch.isalnum() or ch in '._-') else '_' for ch in clean).strip('._')
    if not clean:
        raise ValueError('Имя session обязательно.')
    return clean[:96]


def default_tdata_export_dir(session_name: str) -> str:
    clean = _sanitize_session_name(session_name or 'session')
    stamp = time.strftime('%Y%m%d_%H%M%S')
    return str(get_paths().downloads_dir / f'{clean}_tdata_{stamp}')


def _import_opentele() -> tuple[Any, Any, Any, Any, Any, str]:
    errors: list[str] = []
    try:
        from opentele2.td import TDesktop  # type: ignore
        from opentele2.tl import TelegramClient  # type: ignore
        from opentele2.api import API, CreateNewSession, UseCurrentSession  # type: ignore
        return TDesktop, TelegramClient, API, CreateNewSession, UseCurrentSession, 'opentele2'
    except Exception as exc:
        errors.append(f'opentele2: {type(exc).__name__}: {exc}')
    try:
        from opentele.td import TDesktop  # type: ignore
        from opentele.tl import TelegramClient  # type: ignore
        from opentele.api import API, CreateNewSession, UseCurrentSession  # type: ignore
        return TDesktop, TelegramClient, API, CreateNewSession, UseCurrentSession, 'opentele'
    except Exception as exc:
        errors.append(f'opentele: {type(exc).__name__}: {exc}')
    raise RuntimeError(
        'Не установлен модуль экспорта session -> tdata. Установите зависимость: '
        'pip install --upgrade opentele2 tgcrypto. ' + ' | '.join(errors)
    )


def _session_arg(path: Path) -> str:
    # OpenTele/Telethon accepts both with and without .session, but the documented
    # form includes .session.  Keep the exact file path to avoid cwd surprises.
    return str(path)


def _make_client(TelegramClient: Any, api_obj: Any, src: Path, cfg: Any) -> Any:
    # Prefer OpenTele's own constructor with official API metadata.  Keep fallbacks
    # for older forks where the signature differs.
    session = _session_arg(src)
    attempts = [
        lambda: TelegramClient(session, api=api_obj),
        lambda: TelegramClient(session),
        lambda: TelegramClient(session, cfg.api_id, cfg.api_hash),
    ]
    last: BaseException | None = None
    for maker in attempts:
        try:
            return maker()
        except TypeError as exc:
            last = exc
            continue
    if last is not None:
        raise last
    raise RuntimeError('Не удалось создать OpenTele TelegramClient.')


async def _convert_client_to_tdesktop(client: Any, TDesktop: Any, flag: Any, api_obj: Any, password: str) -> Any:
    # Most documented path: client.ToTDesktop(flag=...).  TDesktop.FromTelethon is
    # kept as fallback because it is listed in the TDesktop API docs.
    try:
        kwargs: dict[str, Any] = {'flag': flag}
        if api_obj is not None:
            kwargs['api'] = api_obj
        if password:
            kwargs['password'] = password
        return await client.ToTDesktop(**kwargs)
    except AttributeError:
        kwargs = {'flag': flag}
        if api_obj is not None:
            kwargs['api'] = api_obj
        if password:
            kwargs['password'] = password
        return await TDesktop.FromTelethon(client, **kwargs)


def _copytree_replace(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _desktop_root_from_tdata_path(tdata_path: str | os.PathLike[str] | None = None) -> Path:
    raw = str(tdata_path or '').strip() or default_tdata_path()
    p = Path(raw).expanduser().resolve()
    if p.name.lower() == 'tdata':
        return p.parent
    return p


def _default_telegram_executable(desktop_tdata_path: Path) -> Path | None:
    root = desktop_tdata_path.parent if desktop_tdata_path.name.lower() == 'tdata' else desktop_tdata_path
    candidates: list[Path] = []
    if os.name == 'nt':
        candidates.extend([
            root / 'Telegram.exe',
            Path(os.environ.get('APPDATA') or '') / 'Telegram Desktop' / 'Telegram.exe',
            Path(os.environ.get('LOCALAPPDATA') or '') / 'Telegram Desktop' / 'Telegram.exe',
        ])
    else:
        candidates.extend([
            root / 'Telegram',
            Path('/usr/bin/telegram-desktop'),
            Path('/usr/local/bin/telegram-desktop'),
        ])
    for candidate in candidates:
        try:
            if str(candidate) and candidate.exists() and candidate.is_file():
                return candidate
        except Exception:
            continue
    return None


def _stop_telegram_desktop(timeout_sec: float = 8.0) -> tuple[bool, list[str]]:
    warnings: list[str] = []
    try:
        import psutil  # type: ignore
    except Exception as exc:
        warnings.append(f'psutil недоступен, Telegram Desktop не закрывался автоматически: {type(exc).__name__}: {exc}')
        return False, warnings

    matches = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
        try:
            name = (proc.info.get('name') or '').lower()
            exe = str(proc.info.get('exe') or '').lower()
            cmd = ' '.join(str(x) for x in (proc.info.get('cmdline') or [])).lower()
            blob = ' '.join([name, exe, cmd])
            if name in {'telegram.exe', 'telegram', 'telegram-desktop'} or 'telegram desktop' in blob or 'telegram-desktop' in blob:
                matches.append(proc)
        except Exception:
            continue
    if not matches:
        return True, warnings

    for proc in matches:
        try:
            proc.terminate()
        except Exception as exc:
            warnings.append(f'Не удалось попросить Telegram закрыться pid={getattr(proc, "pid", "?")}: {exc}')
    gone, alive = psutil.wait_procs(matches, timeout=max(1.0, float(timeout_sec)))
    if alive:
        for proc in alive:
            try:
                proc.kill()
            except Exception as exc:
                warnings.append(f'Не удалось принудительно закрыть Telegram pid={getattr(proc, "pid", "?")}: {exc}')
        _, alive2 = psutil.wait_procs(alive, timeout=3)
        if alive2:
            warnings.append('Telegram Desktop всё ещё запущен; установка tdata может не примениться.')
            return False, warnings
    return True, warnings


def _start_telegram_desktop(desktop_tdata_path: Path) -> tuple[bool, str]:
    exe = _default_telegram_executable(desktop_tdata_path)
    if exe is None:
        return False, 'Не найден исполняемый файл Telegram Desktop для автозапуска.'
    try:
        if os.name == 'nt':
            subprocess.Popen([str(exe)], cwd=str(exe.parent), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0))
        else:
            subprocess.Popen([str(exe)], cwd=str(exe.parent), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, ''
    except Exception as exc:
        return False, f'Не удалось запустить Telegram Desktop: {type(exc).__name__}: {exc}'


def _install_tdata(generated_tdata: Path, desktop_tdata_path: str, restart_desktop: bool) -> tuple[Path | None, bool, bool, list[str]]:
    warnings: list[str] = []
    dest = Path(desktop_tdata_path or default_tdata_path()).expanduser().resolve()
    if dest.name.lower() != 'tdata':
        dest = dest / 'tdata'
    dest.parent.mkdir(parents=True, exist_ok=True)

    stopped, stop_warnings = _stop_telegram_desktop()
    warnings.extend(stop_warnings)

    backup: Path | None = None
    if dest.exists():
        backup = dest.parent / f'tdata_backup_{time.strftime("%Y%m%d_%H%M%S")}'
        idx = 2
        while backup.exists():
            backup = dest.parent / f'{backup.name}_{idx}'
            idx += 1
        shutil.move(str(dest), str(backup))

    try:
        shutil.copytree(generated_tdata, dest)
    except Exception:
        # Roll back if replacement failed after moving original tdata.
        if backup is not None and backup.exists() and not dest.exists():
            shutil.move(str(backup), str(dest))
        raise

    started = False
    if restart_desktop:
        started, start_warning = _start_telegram_desktop(dest)
        if start_warning:
            warnings.append(start_warning)
    return backup, stopped, started, warnings


async def export_session_to_tdata_async(
    *,
    session_name: str,
    output_dir: str = '',
    mode: str = 'current',
    password: str = '',
    install_desktop: bool = False,
    desktop_tdata_path: str = '',
    restart_desktop: bool = False,
) -> TDataExportResult:
    cfg = load_config()
    validate_telegram_credentials(cfg)
    clean = _sanitize_session_name(require_session(session_name))
    src = session_path(clean)
    if not src.exists():
        raise FileNotFoundError(f'Session не найдена: {src}')

    TDesktop, TelegramClient, API, CreateNewSession, UseCurrentSession, lib_name = _import_opentele()
    selected_mode = (mode or 'current').strip().lower()
    flag = CreateNewSession if selected_mode in {'new', 'create-new', 'create_new'} else UseCurrentSession

    api_obj = None
    try:
        api_obj = API.TelegramDesktop.Generate()
    except Exception:
        api_obj = None

    temp_holder: tempfile.TemporaryDirectory[str] | None = None
    session_guard = None
    try:
        # OpenTele reads/uses the real user auth_key. Coordinate it with the
        # unified live client exactly like exporter/scanner/login: live yields
        # the session, this conversion owns the cross-process lock, and live
        # reconnects only after the exact lease is released.
        from session_guard import exclusive_session
        session_guard = exclusive_session(src, owner="session -> tdata export", wait=True, timeout=12.0)
        await asyncio.to_thread(session_guard.__enter__)
        if install_desktop:
            temp_holder = tempfile.TemporaryDirectory(prefix='tgexport_session_to_tdata_')
            base_out = Path(temp_holder.name)
        else:
            raw_out = str(output_dir or '').strip()
            base_out = Path(raw_out).expanduser() if raw_out else Path(default_tdata_export_dir(clean))
            if not base_out.is_absolute():
                base_out = (get_paths().downloads_dir / base_out).resolve()
        base_out.mkdir(parents=True, exist_ok=True)
        tdata_out = base_out if base_out.name.lower() == 'tdata' else base_out / 'tdata'
        if tdata_out.exists():
            raise FileExistsError(f'Папка tdata уже существует: {tdata_out}')

        client = _make_client(TelegramClient, api_obj, src, cfg)
        user_info: dict[str, Any] = {}
        try:
            try:
                await client.connect()
                if hasattr(client, 'is_user_authorized') and not await client.is_user_authorized():
                    return TDataExportResult(False, 'unauthorized', 'Выбранная session не авторизована.', session=clean, session_path=str(src), mode=selected_mode)
                if hasattr(client, 'get_me'):
                    me = await client.get_me()
                    user_info = {
                        'id': getattr(me, 'id', ''),
                        'username': getattr(me, 'username', '') or '',
                        'first_name': getattr(me, 'first_name', '') or '',
                        'last_name': getattr(me, 'last_name', '') or '',
                        'phone': getattr(me, 'phone', '') or '',
                    } if me else {}
            except Exception:
                # Some OpenTele conversions can work from saved auth_key without an explicit connect.
                pass

            tdesk = await _convert_client_to_tdesktop(client, TDesktop, flag, api_obj, password)
            tdata_out.parent.mkdir(parents=True, exist_ok=True)
            tdesk.SaveTData(str(tdata_out))
        finally:
            try:
                await client.disconnect()
            except Exception:
                pass

        if not tdata_out.exists():
            return TDataExportResult(False, 'not_created', 'OpenTele завершился, но папка tdata не появилась.', session=clean, session_path=str(src), output_path=str(base_out), tdata_path=str(tdata_out), mode=selected_mode)

        backup = None
        stopped = False
        started = False
        warnings: list[str] = []
        desktop_path = str(Path(desktop_tdata_path or default_tdata_path()).expanduser())
        if install_desktop:
            backup, stopped, started, warnings = _install_tdata(tdata_out, desktop_path, bool(restart_desktop))

        return TDataExportResult(
            True,
            'installed' if install_desktop else 'exported',
            f'Session экспортирована в tdata через {lib_name}.' + (' tdata установлена в Telegram Desktop.' if install_desktop else ''),
            session=clean,
            session_path=str(src),
            output_path=str(base_out),
            tdata_path=str(Path(desktop_path).expanduser().resolve() if install_desktop else tdata_out),
            desktop_tdata_path=str(Path(desktop_path).expanduser().resolve()) if install_desktop else '',
            backup_path=str(backup) if backup else '',
            mode='new' if flag is CreateNewSession else 'current',
            installed=bool(install_desktop),
            desktop_stopped=bool(stopped),
            desktop_started=bool(started),
            warnings=warnings,
        )
    except Exception as exc:
        hint = 'Установите/обновите: pip install --upgrade opentele2 tgcrypto' if 'opentele' in str(exc).lower() or 'tgcrypto' in str(exc).lower() else ''
        return TDataExportResult(False, 'error', 'Ошибка экспорта session в tdata', session=str(session_name or ''), session_path=str(src) if 'src' in locals() else '', mode=selected_mode, error=f'{type(exc).__name__}: {exc}', dependency_hint=hint)
    finally:
        if session_guard is not None:
            try:
                await asyncio.to_thread(session_guard.__exit__, None, None, None)
            except Exception:
                pass
        if temp_holder is not None:
            try:
                temp_holder.cleanup()
            except Exception:
                pass


def export_session_to_tdata_sync(
    *,
    session_name: str,
    output_dir: str = '',
    mode: str = 'current',
    password: str = '',
    install_desktop: bool = False,
    desktop_tdata_path: str = '',
    restart_desktop: bool = False,
) -> TDataExportResult:
    return asyncio.run(export_session_to_tdata_async(
        session_name=session_name,
        output_dir=output_dir,
        mode=mode,
        password=password,
        install_desktop=install_desktop,
        desktop_tdata_path=desktop_tdata_path,
        restart_desktop=restart_desktop,
    ))


def restore_tdata_backup_sync(*, backup_path: str, desktop_tdata_path: str = '', restart_desktop: bool = True) -> TDataExportResult:
    backup = Path(backup_path or '').expanduser().resolve()
    if not backup.exists() or not backup.is_dir():
        return TDataExportResult(False, 'backup_not_found', 'Backup tdata не найден.', backup_path=str(backup), error=f'not found: {backup}')
    dest = Path(desktop_tdata_path or default_tdata_path()).expanduser().resolve()
    if dest.name.lower() != 'tdata':
        dest = dest / 'tdata'
    warnings: list[str] = []
    try:
        stopped, stop_warnings = _stop_telegram_desktop()
        warnings.extend(stop_warnings)
        moved_current = ''
        if dest.exists():
            moved = dest.parent / f'tdata_before_restore_{time.strftime("%Y%m%d_%H%M%S")}'
            idx = 2
            while moved.exists():
                moved = dest.parent / f'{moved.name}_{idx}'
                idx += 1
            shutil.move(str(dest), str(moved))
            moved_current = str(moved)
        shutil.move(str(backup), str(dest))
        started = False
        if restart_desktop:
            started, start_warning = _start_telegram_desktop(dest)
            if start_warning:
                warnings.append(start_warning)
        if moved_current:
            warnings.append('Предыдущая текущая tdata сохранена: ' + moved_current)
        return TDataExportResult(True, 'restored', 'Backup tdata восстановлен.', tdata_path=str(dest), desktop_tdata_path=str(dest), backup_path=str(backup), desktop_stopped=bool(stopped), desktop_started=bool(started), warnings=warnings)
    except Exception as exc:
        return TDataExportResult(False, 'restore_error', 'Ошибка восстановления backup tdata', desktop_tdata_path=str(dest), backup_path=str(backup), error=f'{type(exc).__name__}: {exc}', warnings=warnings)
