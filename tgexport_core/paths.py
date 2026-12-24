from __future__ import annotations

import os
import sys
from pathlib import Path

from .models import TgExportPaths


def apply_early_path_env(argv: list[str]) -> None:
    """Apply --config/--data-root before importing project_layout."""
    for opt, env_name in (("--config", "TGEXPORT_CONFIG"), ("--data-root", "TGEXPORT_DATA_ROOT")):
        if opt not in argv:
            continue
        i = argv.index(opt)
        if i + 1 < len(argv):
            os.environ[env_name] = str(Path(argv[i + 1]).expanduser().resolve())


def bundle_root() -> Path:
    return Path(__file__).resolve().parent.parent


def prepare_runtime_paths() -> None:
    root = bundle_root()
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        from bootstrap_paths import prepare_paths
        prepare_paths()
    except Exception:
        # CLI doctor should still work enough to show broken environments.
        pass


def get_paths() -> TgExportPaths:
    prepare_runtime_paths()
    try:
        from project_layout import CONFIG_PATH, DB_PATH, DOWNLOADS_DIR, EXPORTS_DIR, PROJECT_ROOT, SESSIONS_DIR
    except Exception:
        root = bundle_root()
        data = Path(os.environ.get("TGEXPORT_DATA_ROOT") or root).expanduser().resolve()
        return TgExportPaths(
            bundle_root=root,
            data_root=data,
            config_path=Path(os.environ.get("TGEXPORT_CONFIG") or data / "config.yaml").expanduser().resolve(),
            sessions_dir=data / "sessions",
            exports_dir=data / "exports",
            downloads_dir=data / "downloads",
            db_path=data / "tg_export_index.db",
        )
    return TgExportPaths(
        bundle_root=bundle_root(),
        data_root=Path(PROJECT_ROOT),
        config_path=Path(CONFIG_PATH),
        sessions_dir=Path(SESSIONS_DIR),
        exports_dir=Path(EXPORTS_DIR),
        downloads_dir=Path(DOWNLOADS_DIR),
        db_path=Path(DB_PATH),
    )
