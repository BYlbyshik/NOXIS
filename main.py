from __future__ import annotations

import os
import sys


def _is_android() -> bool:
    return bool(os.environ.get("ANDROID_ARGUMENT") or os.environ.get("ANDROID_PRIVATE")) or hasattr(sys, "getandroidapilevel")



def _build_self_test() -> int:
    """Validate the frozen desktop bundle without creating user state."""
    import importlib
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory(prefix="noxis_build_selftest_") as td:
        os.environ["TGEXPORT_DATA_ROOT"] = td
        os.environ["TGEXPORT_CONFIG"] = str(Path(td) / "config.yaml")
        modules = (
            "noxis_core.server",
            "noxis_cloud",
            "noxis_cloud_crypto",
            "noxis_container",
            "noxis_carrier",
            "noxis_integration",
            "noxis_lan",
            "noxis_transport",
            "noxis_telegram_transport",
            "noxis_auth_crypto",
            "tgexport_core.server_dashboard",
            "crypto4_core",
            "telethon",
            "cryptography",
            "PIL",
            "qrcode",
            "yaml",
            "socks",
            "python_socks",
            "opentele2",
            "selectolax",
            "tgcrypto",
            "zstandard",
            "psutil",
            "googleapiclient.discovery",
            "google_auth_oauthlib.flow",
            "pypdf",
        )
        for name in modules:
            importlib.import_module(name)
        from crypto4_core import self_test
        from project_layout import BUNDLE_ROOT

        self_test()
        for rel in (
            "noxis_frontend/index.html",
            "noxis_frontend/cloud.js",
            "noxis_frontend/settings.js",
            "noxis_frontend/workspace_090.css",
            "noxis_frontend/assets/noxis_icon.png",
            "assets/noxis_icon_512.png",
            "TgExport_session_aware.py",
            "tool_uploader.py",
            "icon.png",
        ):
            if not (BUNDLE_ROOT / rel).exists():
                raise RuntimeError(f"Bundled resource missing: {rel}")
    print("NOXIS BUILD SELF-TEST OK", flush=True)
    return 0







def _dispatch_frozen_helper() -> int | None:
    """Dispatch helper modes when the same executable is reused."""
    if "--build-self-test" in sys.argv:
        sys.argv.remove("--build-self-test")
        try:
            return _build_self_test()
        except Exception:
            import traceback
            from pathlib import Path
            target = Path(sys.executable).parent / "noxis_build_selftest_error.log"
            target.write_text(traceback.format_exc(), encoding="utf-8")
            return 1
    if "--uploader" in sys.argv:
        sys.argv.remove("--uploader")
        from tool_uploader import main as uploader_main
        return int(uploader_main())
    return None


def main() -> int:
    helper_rc = _dispatch_frozen_helper()
    if helper_rc is not None:
        return helper_rc
    from noxis_integration import handle_cli
    integration_rc = handle_cli(sys.argv)
    if integration_rc is not None:
        return integration_rc
    # Apply a verified data-transfer snapshot while SQLite/Telegram are still
    # closed. Never replace active databases from an HTTP request.
    if not _is_android():
        from project_layout import PROJECT_ROOT
        from noxis_data_transfer import apply_pending_restore
        applied = apply_pending_restore(PROJECT_ROOT)
        if applied.get("applied"):
            print(f"[NOXIS] Imported transfer: {applied['files']} files; native biometric access may require setup", flush=True)
        # Merge Android data only while all desktop databases are still closed.
        # Verification/staging occurs online; this commit is intentionally offline.
        try:
            from noxis_direct_merge import apply_pending_merge
            merged = apply_pending_merge(PROJECT_ROOT)
            if merged.get('applied'):
                print(f"[NOXIS] Direct merge applied: {len(merged['jobs'])} jobs", flush=True)
        except Exception as exc:
            print(f"[NOXIS] Direct merge requires attention: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            try:
                from pathlib import Path
                (PROJECT_ROOT / 'direct_merge_error.log').write_text(f'{type(exc).__name__}: {exc}\n', encoding='utf-8')
            except OSError:
                pass
    try:
        from noxis_runtime_diagnostics import start_runtime_diagnostics, log_exception
        start_runtime_diagnostics()
    except Exception as exc:
        try:
            log_exception("main diagnostics bootstrap", exc)  # type: ignore[name-defined]
        except Exception:
            pass
    if _is_android():
        from android_entry import main as platform_main
    else:
        from noxis_webview_entry import main as platform_main
    return int(platform_main())


if __name__ == "__main__":
    # Keep freeze_support for legacy/third-party multiprocessing users. The VK
    # WebEngine worker itself is now an explicit standalone helper subprocess.
    import multiprocessing
    multiprocessing.freeze_support()
    raise SystemExit(main())
