"""Shared quick-start preference; registry changes run in the real user core."""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import sys


def enabled(raw=None):
    if raw is None:
        from tgexport_core.config import load_config
        raw=load_config().raw or {}
    return str(raw.get('noxis_quick_background',True)).lower() not in {'false','0','no','off'}


def helper_path():
    return Path(sys.executable).resolve().with_name('NOXIS.Quick.exe')


def apply_preference(raw=None):
    from noxis_integration import root, _write_json
    value=enabled(raw)
    runtime=root()/'runtime';runtime.mkdir(parents=True,exist_ok=True)
    _write_json(runtime/'quick_preferences.json',{'background':value})
    if os.name=='nt' and getattr(sys,'frozen',False):
        import winreg
        helper=helper_path()
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Run') as key:
            if value and helper.is_file():
                winreg.SetValueEx(key,'NOXIS Quick',0,winreg.REG_SZ,f'"{helper}" --resident --warmup')
            else:
                try: winreg.DeleteValue(key,'NOXIS Quick')
                except FileNotFoundError: pass
        if value and helper.is_file():
            subprocess.Popen([str(helper),'--resident'],creationflags=0x08000000,close_fds=True)
    return value


def return_url(value):
    """Auth may return only to known local file and attachment workflows."""
    import re
    text=str(value or '')
    return text if re.fullmatch(r'(?:/quick(?:\?ticket=[0-9a-f]{32})?|/#integration\?ticket=[0-9a-f]{32}(?:&send=1)?)',text) else '/'
