"""Offline installer operations. Requests and staged profiles never enter logs/argv."""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

import yaml


class SetupError(ValueError):
    pass


def digest(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def regular(path: Path) -> Path:
    path = path.absolute()
    for item in (path, *path.parents):
        if item.is_symlink() or (item.exists() and getattr(item.stat(), 'st_file_attributes', 0) & 0x400):
            raise SetupError('В пути обнаружена ссылка или перенаправление. Выберите обычную папку.')
    return path


def private_dir(path: Path) -> Path:
    regular(path)
    path.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        # Protected DACL: owner + SYSTEM. Inno writes secret request only after this succeeds.
        import ctypes.wintypes as wt
        adv = ctypes.WinDLL('advapi32', use_last_error=True)
        descriptor = wt.LPVOID()
        convert = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(wt.LPVOID), ctypes.POINTER(wt.DWORD)]
        convert.restype = wt.BOOL
        set_security = adv.SetFileSecurityW
        set_security.argtypes = [wt.LPCWSTR, wt.DWORD, wt.LPVOID]
        set_security.restype = wt.BOOL
        if not convert('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)', 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not set_security(str(path), 0x80000004, descriptor):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            ctypes.windll.kernel32.LocalFree(descriptor)
    else:
        path.chmod(0o700)
    return path


def read_config(path: Path) -> dict:
    regular(path)
    if not path.is_file() or path.stat().st_size > 2 * 1024**2:
        raise SetupError('Выберите файл настроек YAML/JSON размером до 2 МиБ.')
    text = path.read_text('utf-8-sig')
    try:
        if any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(text)):
            raise SetupError('Настройки с YAML-ссылками не поддерживаются.')
        raw = yaml.safe_load(text)
        if not isinstance(raw, dict) or not raw or not all(isinstance(key, str) for key in raw):
            raise SetupError('Файл должен содержать параметры NOXIS в формате YAML или JSON.')
        json.dumps(raw, ensure_ascii=False, allow_nan=False)
    except SetupError:
        raise
    except Exception:
        raise SetupError('Файл настроек повреждён или имеет неподдерживаемый формат.') from None
    if not set(raw) & {'api_id','api_hash','lan_pin','pin','encryption_key','zerotrace_message_key','noxis_setup_complete','traffic_profile'}:
        raise SetupError('В файле не найдены настройки NOXIS.')
    return raw


def validate_config(raw: dict) -> dict:
    raw = dict(raw)
    # Removed providers must not be brought back by an older configuration.
    raw = {k:v for k,v in raw.items() if not k.startswith(('vk_', 'noxis_vk_')) and k != 'noxis_update_server_url'}
    for field in ('encryption_key', 'zerotrace_message_key'):
        key = str(raw.get(field) or '').strip().lower()
        if key and not re.fullmatch(r'[0-9a-f]{64}', key):
            raise SetupError('Ключ шифрования в настройках должен содержать 64 hex-символа.')
        raw[field] = key
    key = raw['encryption_key'] or raw['zerotrace_message_key'] or secrets.token_hex(32)
    raw['encryption_key'] = key
    raw['zerotrace_message_key'] = key
    pin = str(raw.get('lan_pin') or raw.get('pin') or '').strip()
    if len(pin) < 4:
        raise SetupError('Укажите PIN для входа: минимум 4 символа. В выбранном файле он отсутствует.')
    raw['lan_pin'] = pin
    try:
        api_id = int(raw.get('api_id') or 0)
    except (TypeError, ValueError):
        raise SetupError('Telegram API ID должен быть положительным числом.') from None
    api_hash = str(raw.get('api_hash') or '').strip()
    if api_id or api_hash:
        if api_id <= 0 or not re.fullmatch(r'[0-9a-fA-F]{32}', api_hash):
            raise SetupError('Заполните Telegram API ID и API hash вместе. API hash: 32 hex-символа.')
    raw['api_id'],raw['api_hash'] = api_id,api_hash
    bot = str(raw.get('noxis_bridge_bot_username') or raw.get('noxis_messenger_bot_username') or '@noxismainserver_bot').strip()
    bot = '@' + bot.lstrip('@')
    if not re.fullmatch(r'@[A-Za-z0-9_]{5,64}', bot):
        raise SetupError('Проверьте имя Telegram-бота NOXIS.')
    raw.update(noxis_bridge_bot_username=bot,noxis_messenger_bot_username=bot,
               noxis_setup_complete=True,noxis_setup_version='0.10.1',noxis_device_class='desktop',
               noxis_biometric_enabled=False,noxis_biometric_requested=False,noxis_biometric_secret_hash='')
    profile = str(raw.get('traffic_profile') or 'balanced')
    raw['traffic_profile'] = profile if profile in {'safe','balanced','fast','max'} else 'balanced'
    for field,default,low,high in [('concurrency',5,1,32),('crypto_workers',max(1,min(32,(os.cpu_count() or 2)-1)),1,32),('crypto_chunk_kb',1024,128,262144)]:
        try:
            raw[field] = max(low,min(high,int(raw.get(field) or default)))
        except (ValueError,TypeError):
            raise SetupError('Некорректное числовое значение параметров производительности.') from None
    return raw


def atomic_config(path: Path, raw: dict) -> None:
    regular(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    temp = path.with_name(path.name+'.'+secrets.token_hex(8)+'.tmp')
    try:
        with temp.open('x',encoding='utf-8') as stream:
            stream.write(yaml.safe_dump(raw,allow_unicode=True,sort_keys=False))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)


def prepare(request: dict, workspace: Path) -> dict:
    root = regular(Path(request['data_root']))
    mode = request['mode']
    stage = workspace/'profile'
    if stage.exists():
        shutil.rmtree(stage)
    private_dir(stage)
    raw = {}
    if mode == 'new':
        if (root/'config.yaml').exists():
            raise SetupError('Уже есть настройки NOXIS. Выберите их сохранение или импорт; повторная настройка доступна внутри приложения.')
        raw = validate_config(request['settings'])
    elif mode == 'config':
        source = Path(request['source'])
        raw = read_config(source)
        if request.get('pin'):
            raw['lan_pin'] = request['pin']
        # Config-only import does not carry sessions, databases or Cloud vaults.
        for field in ('storage_root','export_root','big_storage_root','exports_root'):
            value=str(raw.get(field) or '').strip()
            if value and (value.startswith(('\\\\','//')) or not Path(value).is_dir()):
                raw[field]=''
        raw = validate_config(raw)
    elif mode == 'full':
        from noxis_data_transfer import stage_restore, _prepare_config
        staged = stage_restore(Path(request['source']),str(request.get('pin') or ''),stage)
        payload = stage/'.noxis_transfer_pending/payload'
        _prepare_config(payload,root,str(stage))
        raw = validate_config(read_config(payload/'config.yaml'))
        for db in payload.rglob('*'):
            if db.is_file() and db.suffix.lower() in {'.db','.sqlite','.sqlite3','.session'}:
                with db.open('rb') as stream:
                    signature=stream.read(16)
                if signature == b'SQLite format 3\x00':
                    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as con:
                        if con.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                            raise SetupError('В архиве повреждена база SQLite; действующие данные не изменены.')
        raw['noxis_quick_background']=bool(request['background'])
        atomic_config(payload/'config.yaml',raw)
        payload_path = payload
    elif mode != 'keep':
        raise SetupError('Неизвестный вариант настройки.')
    if mode in {'new','config'}:
        raw['noxis_quick_background']=bool(request['background'])
        atomic_config(stage/'config.yaml',raw)
        if mode=='config' and (root/'config.yaml').is_file():
            old=read_config(root/'config.yaml')
            old_key=str(old.get('encryption_key') or old.get('zerotrace_message_key') or '')
            new_key=raw['encryption_key']
            if old_key and old_key!=new_key:
                from noxis_cloud_crypto import seal,open_envelope
                history=root/'noxis_cloud/key-history.json'
                previous=[]
                if history.is_file():
                    wrapped=json.loads(history.read_text('utf-8'))
                    for envelope in wrapped.get('envelopes',[wrapped]):
                        try:
                            previous=open_envelope(old_key,envelope,'NOXIS Cloud key history')['keys']
                            break
                        except ValueError:
                            continue
                    else:
                        raise SetupError('История ключей Cloud не открывается. Сначала восстановите доступ в приложении.')
                keys=[key for key in dict.fromkeys([old_key,*previous]) if key!=new_key]
                target=stage/'noxis_cloud/key-history.json'
                target.parent.mkdir(exist_ok=True)
                target.write_text(json.dumps({'v':2,'envelopes':[seal(new_key,{'keys':keys},'NOXIS Cloud key history'),seal(old_key,{'keys':previous},'NOXIS Cloud key history')]}),'utf-8')
        payload_path=stage
    elif mode == 'keep':
        payload_path=None
    files = []
    if payload_path:
        for path in sorted(payload_path.rglob('*')):
            if path.is_file():
                regular(path)
                files.append({'path':path.relative_to(payload_path).as_posix(),'sha256':digest(path)})
    plan={'mode':mode,'data_root':str(root),'background':bool(request['background']),
          'payload':str(payload_path) if payload_path else '', 'files':files,
          'existing_config_sha256':digest(root/'config.yaml') if (root/'config.yaml').is_file() else ''}
    (workspace/'plan.json').write_text(json.dumps(plan,ensure_ascii=False),'utf-8')
    return {'ok':True,'files':len(files),'mode':mode}


def _close_analyzer_windows(pids) -> None:
    if os.name!='nt' or not pids:return
    from ctypes import wintypes
    user=ctypes.windll.user32
    callback_type=ctypes.WINFUNCTYPE(wintypes.BOOL,wintypes.HWND,wintypes.LPARAM)
    user.GetWindowThreadProcessId.argtypes=[wintypes.HWND,ctypes.POINTER(wintypes.DWORD)]
    user.PostMessageW.argtypes=[wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM]
    user.EnumWindows.argtypes=[callback_type,wintypes.LPARAM]
    def close(hwnd,unused):
        pid=wintypes.DWORD();user.GetWindowThreadProcessId(hwnd,ctypes.byref(pid))
        if pid.value in pids:user.PostMessageW(hwnd,0x0010,0,0)
        return True
    user.EnumWindows(callback_type(close),0)


def stop_owned(install: Path) -> None:
    import psutil
    wanted={str((install/name).resolve()).casefold() for name in ['NOXIS.exe','NOXIS.Quick.exe','NOXIS.Analyzer.exe']}
    analyzer=str((install/'NOXIS.Analyzer.exe').resolve()).casefold()
    stopped=[]
    for process in psutil.process_iter(['pid','exe']):
        if (process.info.get('exe') or '').casefold() in wanted:
            try:
                if (process.info.get('exe') or '').casefold()==analyzer:
                    children=process.children(recursive=True)
                    _close_analyzer_windows({child.pid for child in children if child.name().casefold()=='analyzer.host.exe'})
                else:process.terminate()
                stopped.append(process)
            except psutil.NoSuchProcess:
                pass
    _,alive=psutil.wait_procs(stopped,timeout=20)
    if alive:
        raise SetupError('Не удалось завершить работающий NOXIS. Закройте его и повторите установку.')


def commit(workspace: Path, install: Path, isolated: bool=False) -> dict:
    plan=json.loads((workspace/'plan.json').read_text('utf-8'))
    root=regular(Path(plan['data_root']))
    stage=Path(plan['payload']) if plan['payload'] else None
    current=digest(root/'config.yaml') if (root/'config.yaml').is_file() else ''
    if current!=plan['existing_config_sha256']:
        raise SetupError('Настройки NOXIS изменились во время установки. Повторите проверку импорта.')
    for item in plan['files']:
        path=regular(stage/item['path'])
        if not path.is_relative_to(workspace) or digest(path)!=item['sha256']:
            raise SetupError('Подготовленные настройки изменились. Повторите импорт.')
    root.mkdir(parents=True,exist_ok=True)
    if (root/'.noxis_transfer_pending/ready.json').exists() or (root/'.noxis_transfer_rollback').exists():
        raise SetupError('В NOXIS уже есть незавершённый перенос. Завершите его до установки.')
    backups=Path(os.environ.get('LOCALAPPDATA') or root.parent)/'Noxis/InstallerBackups/profiles'
    backup=private_dir(backups/(time.strftime('%Y%m%d_%H%M%S')+'_'+secrets.token_hex(4)))
    # Durable backup of every replaced file (including SQLite sidecars).
    for item in plan['files'] or [{'path':'config.yaml'}]:
        rel=Path(item['path'])
        for candidate in [root/rel,*[Path(str(root/rel)+suffix) for suffix in ('-wal','-shm','-journal')]]:
            regular(candidate)
            if candidate.is_file():
                target=backup/candidate.relative_to(root)
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(candidate,target)
    if stage:
        from noxis_data_transfer import apply_pending_restore
        pending=root/'.noxis_transfer_pending'
        try:
            shutil.copytree(stage,pending/'payload')
            (pending/'ready.json').write_text('{"version":1}','utf-8')
            apply_pending_restore(root)
        except Exception:
            if not (root/'.noxis_transfer_rollback').exists():
                shutil.rmtree(pending,ignore_errors=True)
            raise
    cfg=root/'config.yaml'
    if cfg.is_file():
        raw=read_config(cfg)
        raw['noxis_quick_background']=bool(plan['background'])
        atomic_config(cfg,raw)
    runtime=root/'runtime'
    runtime.mkdir(exist_ok=True)
    (runtime/'quick_preferences.json').write_text(json.dumps({'background':plan['background']}),'utf-8')
    if os.name=='nt' and not isolated:
        import winreg
        helper=install/'NOXIS.Quick.exe'
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Run') as key:
            if plan['background']:
                winreg.SetValueEx(key,'NOXIS Quick',0,winreg.REG_SZ,f'"{helper}" --resident --warmup')
            else:
                with contextlib.suppress(FileNotFoundError):winreg.DeleteValue(key,'NOXIS Quick')
        old=r'Software\Microsoft\Windows\CurrentVersion\Uninstall\NOXIS'
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,old) as key:
                owned=Path(winreg.QueryValueEx(key,'InstallLocation')[0]).resolve()==install.resolve()
            if owned:winreg.DeleteKey(winreg.HKEY_CURRENT_USER,old)
        except FileNotFoundError:
            pass
    return {'ok':True,'backup':str(backup),'mode':plan['mode']}


def unregister(install: Path, isolated: bool) -> None:
    stop_owned(install)
    if isolated or os.name!='nt':
        return
    exe=install/'NOXIS.exe'
    rc=subprocess.run([str(exe),'--integration','uninstall'],creationflags=0x08000000,timeout=60).returncode
    if rc:
        raise SetupError('Не удалось снять регистрацию файлов NOXIS.')
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Run') as key:
        try:
            if str(install/'NOXIS.Quick.exe').casefold() in str(winreg.QueryValueEx(key,'NOXIS Quick')[0]).casefold():
                winreg.DeleteValue(key,'NOXIS Quick')
        except FileNotFoundError:
            pass


def main() -> int:
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['init','status','prepare','commit','stop','unregister'])
    parser.add_argument('--workspace',type=Path,required=True)
    parser.add_argument('--data-root',type=Path)
    parser.add_argument('--install-root',type=Path)
    parser.add_argument('--isolated',action='store_true')
    args=parser.parse_args()
    workspace=args.workspace.absolute()
    result={'ok':False}
    try:
        private_dir(workspace)
        if args.action=='init':result={'ok':True}
        elif args.action=='status':
            cfg=regular(args.data_root/'config.yaml')
            raw=read_config(cfg) if cfg.is_file() else {}
            result={'ok':True,'configured':cfg.is_file(),'background':str(raw.get('noxis_quick_background',True)).lower() not in {'false','0','off','no'}}
        elif args.action=='prepare':
            request_path=workspace/'request.json'
            try:request=json.loads(request_path.read_text('utf-8-sig'))
            finally:request_path.unlink(missing_ok=True)
            result=prepare(request,workspace)
        elif args.action=='commit':result=commit(workspace,args.install_root,args.isolated)
        elif args.action=='stop':stop_owned(args.install_root);result={'ok':True}
        elif args.action=='unregister':unregister(args.install_root,args.isolated);result={'ok':True}
    except Exception as exc:
        # Parser errors can contain scalar values. Only deliberate, value-free messages may leave this process.
        result={'ok':False,'error':str(exc) if isinstance(exc,SetupError) else 'Операция не выполнена. Проверьте файл, PIN и доступ к папкам; текущие настройки сохранены.','kind':type(exc).__name__}
    try:(workspace/'result.json').write_text(json.dumps(result,ensure_ascii=False),'utf-8')
    except OSError:return 2
    return 0 if result['ok'] else 1


if __name__=='__main__':
    raise SystemExit(main())
