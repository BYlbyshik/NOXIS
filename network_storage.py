from __future__ import annotations

import ftplib
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def _text(value: Any) -> str:
    return str(value or '').strip()


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or '').strip().lower() in {'1', 'true', 'yes', 'y', 'on', 'да'}


def _is_windows() -> bool:
    return os.name == 'nt'


def unc_share_root(path: str) -> str:
    r"""Return the UNC share root, for example \\server\share, or empty string."""
    p = _text(path).replace('/', '\\')
    if not p.startswith('\\\\'):
        return ''
    parts = [x for x in p.strip('\\').split('\\') if x]
    if len(parts) < 2:
        return ''
    return '\\\\' + parts[0] + '\\' + parts[1]


def _drive_target(raw: str) -> str:
    d = _text(raw).rstrip('\\/')
    if not d:
        return ''
    if len(d) == 1 and d.isalpha():
        return d.upper() + ':'
    if re.fullmatch(r'[A-Za-z]:', d):
        return d.upper()
    return d


def _cfg_smb_unc(cfg: Dict[str, Any], storage_root: str = '') -> str:
    explicit = _text(cfg.get('storage_smb_unc') or cfg.get('storage_smb_path') or cfg.get('smb_unc'))
    if explicit:
        return explicit.replace('/', '\\')
    return unc_share_root(storage_root or _text(cfg.get('storage_root')))


def _cfg_storage_mode(cfg: Dict[str, Any]) -> str:
    mode = _text(cfg.get('storage_mode') or cfg.get('storage_backend') or 'auto').lower()
    if mode not in {'auto', 'local', 'smb', 'ftp'}:
        mode = 'auto'
    return mode


def _run(cmd: List[str], timeout: int = 30) -> Dict[str, Any]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False)
        return {
            'ok': p.returncode == 0,
            'returncode': int(p.returncode),
            'stdout': (p.stdout or '').strip(),
            'stderr': (p.stderr or '').strip(),
            'cmd': cmd,
        }
    except Exception as exc:
        return {'ok': False, 'returncode': -1, 'stdout': '', 'stderr': f'{type(exc).__name__}: {exc}', 'cmd': cmd}


def smb1_status() -> Dict[str, Any]:
    """Best-effort SMB1 feature status on Windows. Does not enable anything."""
    if not _is_windows():
        return {
            'ok': False,
            'supported': False,
            'platform': platform.system(),
            'message': 'SMB1 status check is Windows-only. On Linux/Android mount SMB externally and use the mounted path.',
        }
    ps = shutil_which('powershell') or shutil_which('pwsh')
    if not ps:
        return {'ok': False, 'supported': True, 'message': 'PowerShell not found; cannot query SMB1 feature.'}
    cmd = [ps, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State"]
    res = _run(cmd, timeout=20)
    state = (res.get('stdout') or res.get('stderr') or '').strip()
    enabled = 'Enabled' in state
    return {
        'ok': bool(res.get('ok')),
        'supported': True,
        'enabled': enabled,
        'state': state,
        'message': 'SMB1 enabled.' if enabled else 'SMB1 is not enabled or cannot be queried. Old NAS may require enabling SMB1 manually as Administrator.',
        'enable_commands': [
            'Open PowerShell as Administrator',
            'Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -All',
            'Restart Windows',
        ],
    }


def shutil_which(name: str) -> Optional[str]:
    from shutil import which
    return which(name)


def ensure_smb_connected(cfg: Dict[str, Any], storage_root: str = '') -> Dict[str, Any]:
    """Connect a Windows SMB share using net use. Safe no-op on non-Windows."""
    mode = _cfg_storage_mode(cfg)
    raw_root = storage_root or _text(cfg.get('storage_root'))
    unc = _cfg_smb_unc(cfg, raw_root)
    drive = _drive_target(cfg.get('storage_smb_drive') or cfg.get('smb_drive'))
    username = _text(cfg.get('storage_smb_username') or cfg.get('smb_username'))
    password = str(cfg.get('storage_smb_password') or cfg.get('smb_password') or '')
    domain = _text(cfg.get('storage_smb_domain') or cfg.get('smb_domain'))
    persistent = _bool(cfg.get('storage_smb_persistent'))
    force_reconnect = _bool(cfg.get('storage_smb_force_reconnect'))

    should = mode == 'smb' or bool(unc and (username or password or drive or raw_root.startswith('\\\\')))
    if not should:
        return {'ok': True, 'used': False, 'message': 'SMB not configured.'}
    if not unc:
        return {'ok': False, 'used': True, 'message': 'SMB mode selected, but storage_smb_unc / UNC storage_root is empty.'}
    if not _is_windows():
        return {
            'ok': False,
            'used': True,
            'message': 'Direct SMB credentials are supported on Windows via net use. On Android/Linux mount SMB externally, or use FTP upload/fallback.',
            'unc': unc,
        }

    target = drive or unc
    net = shutil_which('net') or 'net'
    deleted = None
    if force_reconnect:
        deleted = _run([net, 'use', target, '/delete', '/y'], timeout=20)

    user_arg = ''
    if username:
        user_value = f'{domain}\\{username}' if domain and '\\' not in username and '@' not in username else username
        user_arg = f'/user:{user_value}'
    cmd = [net, 'use', target, unc]
    if password:
        cmd.append(password)
    elif username:
        cmd.append('')
    if user_arg:
        cmd.append(user_arg)
    cmd.append('/persistent:yes' if persistent else '/persistent:no')

    res = _run(cmd, timeout=40)
    # Windows error 1219: multiple connections to same server with different creds.
    combined = (res.get('stdout','') + '\n' + res.get('stderr','')).lower()
    if not res.get('ok') and ('1219' in combined or 'multiple connections' in combined or 'несколько подключений' in combined):
        del_res = _run([net, 'use', unc, '/delete', '/y'], timeout=20)
        res = _run(cmd, timeout=40)
        deleted = del_res
    safe_cmd = [x if x != password else '***' for x in cmd]
    return {
        'ok': bool(res.get('ok')),
        'used': True,
        'target': target,
        'unc': unc,
        'drive': drive,
        'persistent': persistent,
        'stdout': res.get('stdout',''),
        'stderr': res.get('stderr',''),
        'returncode': res.get('returncode'),
        'cmd': safe_cmd,
        'deleted_existing': deleted,
        'message': 'SMB connected.' if res.get('ok') else 'SMB connection failed.',
        'smb1': smb1_status() if _bool(cfg.get('storage_smb1_required')) else None,
    }


def ftp_status(cfg: Dict[str, Any], timeout: int = 15) -> Dict[str, Any]:
    host = _text(cfg.get('storage_ftp_host') or cfg.get('ftp_host'))
    if not host:
        return {'ok': False, 'used': False, 'message': 'FTP host is empty.'}
    port = int(cfg.get('storage_ftp_port') or cfg.get('ftp_port') or 21)
    username = _text(cfg.get('storage_ftp_username') or cfg.get('ftp_username') or 'anonymous')
    password = str(cfg.get('storage_ftp_password') or cfg.get('ftp_password') or '')
    remote_dir = _text(cfg.get('storage_ftp_dir') or cfg.get('ftp_dir') or '/') or '/'
    passive = not (str(cfg.get('storage_ftp_passive')).lower() in {'0','false','no','off'})
    tls = _bool(cfg.get('storage_ftp_tls') or cfg.get('ftp_tls'))
    cls = ftplib.FTP_TLS if tls else ftplib.FTP
    try:
        with cls() as ftp:
            ftp.connect(host, port, timeout=timeout)
            ftp.login(username, password)
            if tls:
                with contextlib_suppress():
                    ftp.prot_p()
            ftp.set_pasv(passive)
            _ftp_makedirs(ftp, remote_dir)
            ftp.cwd(remote_dir)
            names = ftp.nlst()
        return {'ok': True, 'used': True, 'host': host, 'port': port, 'remote_dir': remote_dir, 'passive': passive, 'tls': tls, 'sample_count': len(names), 'message': 'FTP connection ok.'}
    except Exception as exc:
        return {'ok': False, 'used': True, 'host': host, 'port': port, 'remote_dir': remote_dir, 'passive': passive, 'tls': tls, 'message': f'{type(exc).__name__}: {exc}'}


class contextlib_suppress:
    def __enter__(self):
        return None
    def __exit__(self, *args):
        return True


def _ftp_makedirs(ftp: ftplib.FTP, remote_dir: str) -> None:
    remote_dir = remote_dir.replace('\\', '/').strip()
    if not remote_dir or remote_dir == '/':
        return
    cur = ftp.pwd()
    try:
        if remote_dir.startswith('/'):
            ftp.cwd('/')
        for part in [x for x in remote_dir.strip('/').split('/') if x]:
            try:
                ftp.cwd(part)
            except Exception:
                ftp.mkd(part)
                ftp.cwd(part)
    finally:
        with contextlib_suppress():
            ftp.cwd(cur)


def storage_connection_status(cfg: Dict[str, Any], storage_root: str = '') -> Dict[str, Any]:
    mode = _cfg_storage_mode(cfg)
    out: Dict[str, Any] = {'mode': mode}
    out['smb'] = ensure_smb_connected(cfg, storage_root) if mode in {'auto', 'smb'} else {'ok': True, 'used': False}
    out['ftp'] = ftp_status(cfg) if mode == 'ftp' or _text(cfg.get('storage_ftp_host')) else {'ok': True, 'used': False}
    if mode == 'ftp':
        out['ok'] = bool(out['ftp'].get('ok'))
        out['message'] = 'FTP is configured as remote mirror/fallback. Direct filesystem storage still needs local/SMB path.'
    else:
        out['ok'] = bool(out['smb'].get('ok'))
        out['message'] = out['smb'].get('message') or 'Storage connection ok.'
    return out
