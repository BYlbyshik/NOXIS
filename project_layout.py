from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "Noxis"
BUNDLE_ROOT = Path(__file__).resolve().parent


def _is_android() -> bool:
    return bool(os.environ.get('ANDROID_ARGUMENT') or os.environ.get('ANDROID_PRIVATE')) or hasattr(sys, 'getandroidapilevel')


def _default_data_root() -> Path:
    env_root = (os.environ.get('TGEXPORT_DATA_ROOT') or '').strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    if _is_android():
        # The foreground service exports NOXIS_ANDROID_FILES_DIR from
        # Context.getFilesDir(). Prefer it over bootstrap-specific variables so
        # activity/service restarts always resolve the same persistent storage.
        base = Path(
            os.environ.get('NOXIS_ANDROID_FILES_DIR')
            or os.environ.get('ANDROID_PRIVATE')
            or os.environ.get('ANDROID_ARGUMENT')
            or Path.home()
        )
        # ANDROID_ARGUMENT points at <files>/app, while ANDROID_PRIVATE and
        # NOXIS_ANDROID_FILES_DIR point at <files>. Avoid storing state in the
        # extracted application directory because p4a may refresh it.
        if base.name == 'app' and os.environ.get('ANDROID_PRIVATE') is None and os.environ.get('NOXIS_ANDROID_FILES_DIR') is None:
            base = base.parent
        return (base / APP_NAME).resolve()
    if os.name == 'nt':
        base = Path(os.environ.get('APPDATA') or (Path.home() / 'AppData' / 'Roaming'))
    else:
        base = Path(os.environ.get('XDG_DATA_HOME') or (Path.home() / '.local' / 'share'))
    return (base / APP_NAME).resolve()


PROJECT_ROOT = _default_data_root()
SERVICES_DIR = BUNDLE_ROOT / 'services'
LOGS_DIR = PROJECT_ROOT / 'logs'
EXPORTS_DIR = PROJECT_ROOT / 'exports'
SESSIONS_DIR = PROJECT_ROOT / 'sessions'
DOWNLOADS_DIR = PROJECT_ROOT / 'downloads'
RUNTIME_DIR = PROJECT_ROOT / 'runtime'
CACHE_DIR = PROJECT_ROOT / 'cache'
TOOLS_STATE_DIR = PROJECT_ROOT / 'tools'
_env_config = (os.environ.get('TGEXPORT_CONFIG') or '').strip()
CONFIG_PATH = Path(_env_config).expanduser().resolve() if _env_config else (PROJECT_ROOT / 'config.yaml')
DB_PATH = PROJECT_ROOT / 'tg_manager.db'

for p in (PROJECT_ROOT, LOGS_DIR, EXPORTS_DIR, SESSIONS_DIR, DOWNLOADS_DIR, RUNTIME_DIR, CACHE_DIR, TOOLS_STATE_DIR):
    p.mkdir(parents=True, exist_ok=True)

os.environ.setdefault('TGEXPORT_CONFIG', str(CONFIG_PATH))
