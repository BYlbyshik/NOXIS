from __future__ import annotations

import contextlib
import os
import threading
from pathlib import Path


WAKE_LOCK = None
WIFI_LOCK = None


def _service_object():
    from jnius import autoclass  # type: ignore
    return autoclass("org.kivy.android.PythonService").mService


def _configure_persistent_paths() -> tuple[Path, Path]:
    """Pin all mutable NØXIS state to Android's persistent app-private files dir.

    python-for-android runs the activity and the foreground service in separate
    processes. Relying on whichever bootstrap environment variable happens to
    be present can make the two processes disagree about config.yaml. Resolve
    the directory from the Android Service context and export it before any
    NØXIS modules import project_layout.
    """
    service = _service_object()
    if service is None:
        raise RuntimeError("Android PythonService context is unavailable")
    files_dir = Path(str(service.getFilesDir().getAbsolutePath())).resolve()
    data_root = (files_dir / "Noxis").resolve()
    config_path = data_root / "config.yaml"
    data_root.mkdir(parents=True, exist_ok=True)
    os.environ["NOXIS_ANDROID_FILES_DIR"] = str(files_dir)
    os.environ["TGEXPORT_DATA_ROOT"] = str(data_root)
    os.environ["TGEXPORT_CONFIG"] = str(config_path)
    return data_root, config_path


def _configure_android_activity_bridge() -> None:
    """Keep PyJNIus/android.activity bound to p4a's stock PythonActivity.

    The visible launcher is ``com.kgstudio.noxis.NoxisActivity``, but the
    foreground PythonService runs in a separate Android process.  p4a's
    ``android.activity`` module resolves ``ACTIVITY_CLASS_NAME`` through
    PyJNIus, and app-defined launcher classes are not reliably visible from
    that service class loader.  The base PythonActivity *is* part of p4a and its
    static ``mActivity`` contains our NoxisActivity instance because the latter
    subclasses it.

    Apply the override before importing the dashboard/Telegram stack.  This is
    also a migration guard for APKs rebuilt over an older p4a android recipe
    that still baked the custom activity name into android/config.py.
    """
    try:
        import android.config as android_config  # type: ignore

        android_config.ACTIVITY_CLASS_NAME = "org.kivy.android.PythonActivity"
        android_config.ACTIVITY_CLASS_NAMESPACE = "org/kivy/android/PythonActivity"
        print("[NOXIS] p4a activity bridge: org.kivy.android.PythonActivity", flush=True)
    except Exception as exc:
        # Some desktop/unit-test environments do not provide the p4a android
        # package.  On a real APK this module is part of the android recipe.
        print(f"[NOXIS] activity bridge compatibility warning: {type(exc).__name__}: {exc}", flush=True)


def _repair_persistent_config(config_path: Path) -> None:
    """Repair cross-version key state without touching valid user secrets.

    Older Android builds could finish onboarding with Telegram credentials and
    PIN persisted while the encryption key write failed.  If setup is already
    marked complete and both key fields are empty, create the promised local
    256-bit key.  If one valid key exists, mirror it into the other field so all
    NØXIS/ZeroTrace views observe the same value.
    """
    from noxis_key_utils import gen_key, validate_key
    from tgexport_core.config import load_config, write_config_values

    raw = dict(load_config(config_path).raw or {})
    enc = str(raw.get("encryption_key") or "").strip().lower()
    msg = str(raw.get("zerotrace_message_key") or "").strip().lower()

    shared = ""
    for candidate in (enc, msg):
        if candidate and validate_key(candidate)[0]:
            shared = candidate
            break

    updates = {}
    if shared:
        if enc != shared:
            updates["encryption_key"] = shared
        if msg != shared:
            updates["zerotrace_message_key"] = shared
    elif bool(raw.get("noxis_setup_complete")) and not enc and not msg:
        shared = gen_key()
        updates["encryption_key"] = shared
        updates["zerotrace_message_key"] = shared
        print("[NOXIS] repaired missing post-onboarding encryption key", flush=True)

    if updates:
        write_config_values(updates, config_path)
        verified = dict(load_config(config_path).raw or {})
        verify_key = str(verified.get("encryption_key") or verified.get("zerotrace_message_key") or "").strip()
        if not validate_key(verify_key)[0]:
            raise RuntimeError("persistent encryption-key repair verification failed")


def acquire_locks() -> None:
    global WAKE_LOCK, WIFI_LOCK
    from jnius import autoclass  # type: ignore

    service = _service_object()
    # The generated p4a service is declared :sticky. Reinforce it at runtime
    # on p4a versions exposing the setter; older versions simply ignore this.
    with contextlib.suppress(Exception):
        service.setTypeStartSticky()
    Context = autoclass("android.content.Context")
    PowerManager = autoclass("android.os.PowerManager")
    WifiManager = autoclass("android.net.wifi.WifiManager")

    pm = service.getSystemService(Context.POWER_SERVICE)
    if WAKE_LOCK is None:
        WAKE_LOCK = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Noxis:CoreRuntime")
        WAKE_LOCK.setReferenceCounted(False)
    if not WAKE_LOCK.isHeld():
        WAKE_LOCK.acquire()

    wm = service.getApplicationContext().getSystemService(Context.WIFI_SERVICE)
    if wm is not None:
        mode = getattr(WifiManager, "WIFI_MODE_FULL_HIGH_PERF", getattr(WifiManager, "WIFI_MODE_FULL", 1))
        if WIFI_LOCK is None:
            WIFI_LOCK = wm.createWifiLock(mode, "Noxis:NetworkRuntime")
            WIFI_LOCK.setReferenceCounted(False)
        if not WIFI_LOCK.isHeld():
            WIFI_LOCK.acquire()


def release_locks() -> None:
    global WAKE_LOCK, WIFI_LOCK
    for lock in (WIFI_LOCK, WAKE_LOCK):
        if lock is not None:
            with contextlib.suppress(Exception):
                if lock.isHeld():
                    lock.release()
    WAKE_LOCK = None
    WIFI_LOCK = None


def main() -> None:
    os.environ.setdefault("TGEXPORT_ANDROID_PORT", "8090")
    os.environ.setdefault("NOXIS_ANDROID_SERVICE", "1")
    data_root, config_path = _configure_persistent_paths()
    print(f"[NOXIS] Android data root: {data_root}", flush=True)
    print(f"[NOXIS] Android config: {config_path}", flush=True)
    _configure_android_activity_bridge()
    # The core runs in its own process: restore before it imports storage/DBs.
    from noxis_data_transfer import apply_pending_restore
    applied = apply_pending_restore(data_root)
    if applied.get("applied"):
        print(f"[NOXIS] Data transfer applied ({applied['files']} files)", flush=True)
    _repair_persistent_config(config_path)
    # The Activity already resets latest.log for this launch.  The service is a
    # second Android process and only appends to the same current-run log.
    try:
        from noxis_runtime_diagnostics import start_runtime_diagnostics
        start_runtime_diagnostics(reset_latest=False)
    except Exception as exc:
        print(f"[WARN] runtime diagnostics unavailable: {type(exc).__name__}: {exc}", flush=True)
    from noxis_quick import apply_preference, enabled
    apply_preference()
    if enabled(): acquire_locks()
    # Disabling quick retention releases CPU/Wi-Fi locks without interrupting
    # messages or user-started downloads. The foreground service remains shared.
    def update_retention():
        import time
        while True:
            try:
                if enabled(): acquire_locks()
                else: release_locks()
            except Exception: pass
            time.sleep(10)
    threading.Thread(target=update_retention,name="noxis-quick-retention",daemon=True).start()

    from noxis_core.server import NoxisHandler, NoxisHTTPServer, _ensure_ai_discovery_responder
    import noxis_lan
    from tgexport_core.server_dashboard import DashboardState, resolve_pin
    import tgexport_core.server_dashboard as dashboard

    host = "127.0.0.1"
    port = int(os.environ.get("TGEXPORT_ANDROID_PORT") or "8090")
    pin = resolve_pin(os.environ.get("TGEXPORT_PIN") or None)
    dashboard._STATE = DashboardState(host=host, port=port, pin=pin)
    dashboard._STATE.repo.service_set(
        "noxis-core",
        enabled=True,
        status="running",
        pid=os.getpid(),
        config={"host": host, "port": port, "runtime": "android-service"},
    )
    _ensure_ai_discovery_responder()
    try:
        noxis_lan.ensure_started()
    except Exception as exc:
        print(f"[WARN] NØXIS LAN unavailable: {type(exc).__name__}: {exc}", flush=True)
    retry_delay = 0.25
    try:
        while True:
            httpd = None
            try:
                httpd = NoxisHTTPServer((host, port), NoxisHandler)
                dashboard._STATE.repo.service_set(
                    "noxis-core", enabled=True, status="running", pid=os.getpid(),
                    config={"host": host, "port": port, "runtime": "android-service"},
                )
                httpd.serve_forever(poll_interval=0.35)
                if bool(getattr(httpd, "_noxis_intentional_shutdown", False)):
                    break
                dashboard._STATE.repo.service_log(
                    "noxis-core", "Android localhost listener returned unexpectedly; restarting", level="error"
                )
            except BaseException as exc:
                dashboard._STATE.repo.service_log(
                    "noxis-core", f"Android localhost listener crash: {type(exc).__name__}: {exc}; restarting", level="error"
                )
                try:
                    from noxis_runtime_diagnostics import log_exception
                    log_exception("android core HTTP listener", exc)
                except Exception:
                    pass
            finally:
                if httpd is not None:
                    with contextlib.suppress(Exception):
                        httpd.server_close()
            import time
            time.sleep(retry_delay)
            retry_delay = min(2.0, retry_delay * 1.5)
    finally:
        with contextlib.suppress(Exception):
            dashboard._STATE.repo.service_set("noxis-core", enabled=False, status="stopped", pid=os.getpid())
        with contextlib.suppress(Exception):
            noxis_lan.stop()
        release_locks()


if __name__ == "__main__":
    main()
