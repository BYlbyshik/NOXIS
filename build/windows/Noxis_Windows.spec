# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file profile for NØXIS (Windows x64 / Python 3.12)."""

from pathlib import Path

from PyInstaller.utils.hooks import (
    collect_all,
    collect_data_files,
    collect_dynamic_libs,
    collect_submodules,
    copy_metadata,
)

PROJECT_ROOT = Path(SPECPATH).resolve().parents[1]
ENTRY = PROJECT_ROOT / "main.py"
ICON = PROJECT_ROOT / "build" / "windows" / "noxis.ico"

if not ENTRY.is_file():
    raise SystemExit(f"NØXIS entry point not found: {ENTRY}")
if not ICON.is_file():
    raise SystemExit(f"NØXIS Windows icon not found: {ICON}")


def _dedupe(items):
    out = []
    seen = set()
    for item in items:
        key = repr(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _add_tree(datas, relative_dir):
    src_root = PROJECT_ROOT / relative_dir
    if not src_root.exists():
        return
    for path in src_root.rglob("*"):
        if not path.is_file():
            continue
        if "__pycache__" in path.parts or path.suffix.lower() in {".pyc", ".pyo"}:
            continue
        destination = path.parent.relative_to(PROJECT_ROOT)
        datas.append((str(path), str(destination)))


def _collect_package(package, datas, binaries, hiddenimports):
    """Collect dynamic packages without making the spec fragile if a hook changes."""
    try:
        pkg_datas, pkg_bins, pkg_hidden = collect_all(package)
        datas.extend(pkg_datas)
        binaries.extend(pkg_bins)
        hiddenimports.extend(pkg_hidden)
    except Exception:
        # Analysis can still process ordinary imports. Explicit hidden imports below
        # cover the modules that are actually loaded dynamically by NØXIS.
        try:
            hiddenimports.extend(collect_submodules(package))
        except Exception:
            pass


datas = []
binaries = []
for name in ("ffmpeg.exe", "ffprobe.exe"):
    binary = PROJECT_ROOT / "tools" / name
    if not binary.is_file():
        raise SystemExit(f"Required bundled media tool missing: {binary}")
    binaries.append((str(binary), "tools"))
hiddenimports = [
    # Optional/dynamic application features used by the frozen self-test.
    # IMPORTANT: production Windows builds intentionally do NOT bundle pywebview,
    # pythonnet, clr or WinForms.  The desktop shell is Edge/Chrome --app mode.
    "opentele2",
    "opentele2.api",
    "opentele2.td",
    "opentele2.tl",
    "selectolax",
    "tgcrypto",
    "cryptg",
    "qrcode.image.pil",
    "googleapiclient.discovery",
    "googleapiclient.http",
    "google_auth_oauthlib.flow",
    "google.oauth2.credentials",
    "google.auth.transport.requests",
    "pypdf",
    "plyer",
    "plyer.notification",
    "plyer.platforms.win.notification",
    "noxis_transport",
    "noxis_telegram_transport",
    "noxis_transport_types",
    "noxis_auth_crypto",
]

# Physical frontend and application resources. Several legacy/export components
# intentionally locate helper source files next to BUNDLE_ROOT at runtime, so the
# Python sources are kept as data in addition to their compiled PYZ modules.
for rel in (
    "noxis_frontend",
    "assets",
    "templates",
    "legacy_backend",
    "services",
    "tgexport_core",
):
    _add_tree(datas, rel)

# These helpers are located by filename at runtime by the legacy/export layer.
for rel in ("TgExport_session_aware.py", "tool_uploader.py", "tgexport.py"):
    path = PROJECT_ROOT / rel
    if not path.is_file():
        raise SystemExit(f"Required frozen helper source not found: {path}")
    datas.append((str(path), "."))

# Keep the remaining root-level Python helpers available to path-based legacy code.
for path in PROJECT_ROOT.glob("*.py"):
    if path.is_file():
        datas.append((str(path), "."))

for rel in (
    "icon.png",
    "icon.ico",
    "config.yaml.example",
    "noxis_build_manifest.json",
    "noxis_requirements.txt",
    "zerotrace_requirements.txt",
):
    path = PROJECT_ROOT / rel
    if path.is_file():
        datas.append((str(path), str(path.parent.relative_to(PROJECT_ROOT)) or "."))

# Dynamic Telegram Desktop import support.  Do not collect pywebview/pythonnet:
# keeping them out of Analysis prevents managed WinForms runtime hooks from ever
# entering the normal frozen process.
for package in ("opentele2", "yt_dlp", "yt_dlp_ejs"):
    _collect_package(package, datas, binaries, hiddenimports)

for distribution in (
    "opentele2",
    "TgCrypto-pyrofork",
    "selectolax",
    "cryptography",
    "telethon",
    "cryptg",
    "google-api-python-client",
    "google-auth",
    "google-auth-oauthlib",
    "plyer",
):
    try:
        datas.extend(copy_metadata(distribution, recursive=True))
    except Exception:
        pass

hiddenimports = _dedupe(hiddenimports)
datas = _dedupe(datas)
binaries = _dedupe(binaries)

# Android-only modules can occur in guarded source branches but must never become
# Windows build requirements.
excludes = [
    "android",
    "jnius",
    "kivy",
    # Hard exclusion matters when reusing an old .build-venv which may still
    # contain these packages from previous releases. PyInstaller sees imports
    # inside diagnostic code even when that code is never executed.
    "webview",
    "clr",
    "clr_loader",
    "pythonnet",
    "PySide6",
    "PyQt6",
]

a = Analysis(
    [str(ENTRY)],
    pathex=[str(PROJECT_ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="NOXIS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON),
)
