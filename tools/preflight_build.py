from __future__ import annotations

import argparse
import compileall
import configparser
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_COMMON = [
    "noxis_frontend/assets/filetypes/noxis-file.png",
    "noxis_frontend/assets/filetypes/noxis-container.png",
    "noxis_parallel.py",
    "noxis_frontend/crypto_progress.js",
    "noxis_frontend/crypto_progress.css",
    "noxis_frontend/native_files.js",
    "noxis_frontend/quick_mobile.html",
    "noxis_frontend/mobile_actions.js",
    "noxis_frontend/mobile_actions.css",
    "main.py",
    "noxis_core/server.py",
    "noxis_ai.py",
    "noxis_bridge_protocol.py",
    "noxis_bridge_crypto.py",
    "noxis_bridge_client.py",
    
    "noxis_updater.py",
    "noxis_lan.py",
    "noxis_frontend/ai_chat.js",
    "noxis_frontend/noxis_bridge.js",
    "noxis_frontend/noxis_bridge.css",
    "noxis_frontend/noxis_lan.js",
    "noxis_frontend/noxis_lan.css",
    "noxis_frontend/index.html",
    "noxis_frontend/direct_merge.js",
    "noxis_frontend/direct_merge.css",
    "noxis_frontend/app.js",
    "noxis_frontend/setup.js",
    "noxis_frontend/styles.css",
    "crypto4_core.py",
    "noxis_crypto_aead.py",
    "noxis_key_utils.py",
    "TgExport_session_aware.py",
    "tool_uploader.py",
    "icon.png",
    "assets/noxis_icon_master.png",
    "assets/noxis_icon_512.png",
    "noxis_frontend/assets/noxis_icon.png",
    "server_linux/noxis_bridge_server.py",
    "server_linux/run_server_linux.sh",
]

REQUIRED_ANDROID = [
    "android/java/com/kgstudio/noxis/NoxisFileActions.java",
    "android_entry.py",
    "noxis_webview_entry.py",
    "tools/apply_v052_build_config.py",
    "buildozer.spec",
    "android/p4a_hook.py",
    "android/java/com/kgstudio/noxis/NoxisActivity.java",
    "android/res/xml/noxis_network_security_config.xml",
    "services/noxis_core_service.py",
    "setup_android_wsl.sh",
    "build_android_wsl.sh",
    "build_android.sh",
    "assets/noxis_icon_adaptive_foreground.png",
    "assets/noxis_icon_adaptive_background.png",
]

REQUIRED_WINDOWS = [
    "assets/filetypes/noxis-file.ico",
    "assets/filetypes/noxis-container.ico",
    "native/windows/NoxisFileExports.cs",
    "build/windows/Noxis_Windows.spec",
    "build/windows/requirements-build.txt",
    "build/windows/noxis.ico",
    "build_windows.ps1",
    "build_windows.bat",
    "icon.ico",
]


FORBIDDEN_RUNTIME = [
    "config.yaml",
    "token.json",
    "credentials.json",
    "tg_manager.db",
]

# SHA-256 locks prevent a later build/cache merge from silently restoring the old
# application artwork.  The master/frontend image is the exact user-supplied PNG;
# the other files are deterministic platform derivatives generated from it.
ICON_SHA256 = {
    "icon.png": "3fc9231193f662f0b1989a9df3de3dde44370e6a59c4676797272ff70fc06a57",
    "icon.ico": "4ed0d2da8739ba776c91e2991240f2592c5ecb269fcc102c71772437fb48337d",
    "build/windows/noxis.ico": "4ed0d2da8739ba776c91e2991240f2592c5ecb269fcc102c71772437fb48337d",
    "assets/noxis_icon_master.png": "b28b13a222879357e63297526220a1b1ee3c253220b47c5900a8c73526569120",
    "assets/noxis_icon_512.png": "f93c2a71706840118f7f67ccc0f6ccb51c5b7417c83bec0c961416eb94eaf0df",
    "assets/noxis_icon_adaptive_foreground.png": "a52e6d647212b34849704ade980e65d4c26c9af7bf21b6a47a3cbfeb81a902f8",
    "assets/noxis_icon_adaptive_background.png": "28db6d01e161386bd916fb909c8e473f99bcdccc1371322d8f7029152201a772",
    "noxis_frontend/assets/noxis_icon.png": "b28b13a222879357e63297526220a1b1ee3c253220b47c5900a8c73526569120",
}

# Generated dependency/build trees are not application source.  In particular,
# Python packages installed into .build-venv may legitimately contain filenames
# with ".session" in them.  Scanning those trees made the Windows preflight fail
# *after* dependency installation even though the NØXIS source contained no
# Telegram session or runtime secret.
GENERATED_DIR_NAMES = {
    ".git",
    ".buildozer",
    ".build-venv",
    ".android-build-venv",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "dist_android",
    "release-build",
    "bin",
    "__pycache__",
}


def _is_generated_path(path: Path) -> bool:
    try:
        rel = path.resolve().relative_to(ROOT.resolve())
    except Exception:
        return False
    parts = rel.parts
    if any(part in GENERATED_DIR_NAMES for part in parts):
        return True
    # Keep build/windows as checked source, but ignore PyInstaller work output.
    return len(parts) >= 2 and parts[0] == "build" and parts[1] == "pyinstaller"


def fail(message: str) -> None:
    raise SystemExit("PRECHECK FAILED: " + message)


def check_files(mode: str = "generic") -> None:
    required = list(REQUIRED_COMMON)
    if mode in {"generic", "android"}:
        required.extend(REQUIRED_ANDROID)
    if mode in {"generic", "windows"}:
        required.extend(REQUIRED_WINDOWS)
    missing = [name for name in required if not (ROOT / name).exists()]
    if missing:
        fail("missing required files: " + ", ".join(missing))

    bad = [name for name in FORBIDDEN_RUNTIME if (ROOT / name).exists()]
    session_files = [
        path
        for path in ROOT.rglob("*")
        if path.is_file() and ".session" in path.name.lower() and not _is_generated_path(path)
    ]
    if bad or session_files:
        details = bad + [str(p.relative_to(ROOT)) for p in session_files[:20]]
        fail("runtime secrets/state must not be included in build source: " + ", ".join(details))

    for rel, expected in ICON_SHA256.items():
        icon_path = ROOT / rel
        if not icon_path.exists():
            # Platform-specific assets are checked only for the selected build mode.
            if rel in required:
                fail(f"missing required icon asset: {rel}")
            continue
        actual = hashlib.sha256(icon_path.read_bytes()).hexdigest()
        if actual != expected:
            fail(f"application icon asset changed unexpectedly: {rel}")


def check_python() -> None:
    for path in ROOT.rglob("*.py"):
        if _is_generated_path(path):
            continue
        try:
            compile(path.read_text(encoding="utf-8"), str(path), "exec")
        except Exception as exc:
            fail(f"Python syntax error in {path.relative_to(ROOT)}: {exc}")


def check_frontend() -> None:
    for relative in ("noxis_cloud.py","noxis_cloud_crypto.py","server_linux/noxis_cloud_server.py","noxis_frontend/cloud.js","noxis_frontend/settings.js","noxis_frontend/workspace_090.css"):
        if not (ROOT/relative).is_file():fail("Cloud resource missing: "+relative)

    app_js = (ROOT / "noxis_frontend/app.js").read_text(encoding="utf-8")
    for token in (
        "async function sessionApi",
        "SESSION_FLOW_STATUSES",
        "showPhone2FAModal",
        "loginPasswordModal",
        "sessionPost('/api/session/confirm-code'",
        "sessionApi('/api/session/login/status",
    ):
        if token not in app_js:
            fail(f"Telegram 2FA frontend transition guard is missing: {token}")

    # v0.5.6 UX contract: Messenger and Updates are ordinary application pages,
    # while bot selection belongs to the common first-run/settings configuration.
    for token in ("'noxis-messenger'", "'noxis-updates'", "noxis_bridge_bot_username", "rememberActiveSession"):
        if token not in app_js:
            fail(f"NØXIS v0.5.6 navigation/config integration is missing: {token}")

    setup_html = (ROOT / "noxis_frontend/setup.html").read_text(encoding="utf-8")
    setup_js = (ROOT / "noxis_frontend/setup.js").read_text(encoding="utf-8")
    if 'name="noxis_bridge_bot_username"' not in setup_html or "setupBridgeBot" not in setup_js:
        fail("NØXIS bot must be configured in the first-run setup")

    styles_css = (ROOT / "noxis_frontend/styles.css").read_text(encoding="utf-8")
    ai_js = (ROOT / "noxis_frontend/ai_chat.js").read_text(encoding="utf-8")
    webview_entry = (ROOT / "noxis_webview_entry.py").read_text(encoding="utf-8")
    dashboard_py = (ROOT / "tgexport_core/server_dashboard.py").read_text(encoding="utf-8")
    for token in ("noxis-select-trigger", "toggleNoxisSelect", "chooseNoxisSelect"):
        if token not in app_js:
            fail(f"NØXIS v0.5.6 custom select UI is missing: {token}")
    for token in ("::-webkit-scrollbar-thumb", "::-webkit-scrollbar-button", "input[type=number]", "@media(max-width:900px)", ".ai-workbench", ".ai-fold", ".qr-box"):
        if token not in styles_css:
            fail(f"NØXIS v0.5.6 UI refresh CSS is missing: {token}")
    for token in ("aiFold", "ai-workbench", "Производительность", "Подключение и запуск"):
        if token not in ai_js:
            fail(f"NØXIS v0.5.6 AI layout is missing: {token}")
    for token in ("renderExternalModels", "/api/noxis/ai/external-model/switch", "startAiExternalPolling"):
        if token not in app_js:
            fail(f"NØXIS v0.6.0 external AI model manager UI is missing: {token}")
    for token in ("LM Studio / Ollama", "aiLmStudioToken", "ai_lmstudio_api_token"):
        if token not in ai_js:
            fail(f"NØXIS v0.6.0 external AI configuration UI is missing: {token}")
    if "min_size=(420, 460)" not in webview_entry:
        fail("Desktop NØXIS window must support compact responsive sizing")
    for token in ("def _noxis_qr_png", "ERROR_CORRECT_H", "#F0E4FF", "#000000", "noxis_icon.png"):
        if token not in dashboard_py:
            fail(f"NØXIS v0.5.6 branded QR generator is missing: {token}")

    bridge_js = (ROOT / "noxis_frontend/noxis_bridge.js").read_text(encoding="utf-8")
    for token in (
        "messengerView", "updatesView", "/api/noxis/account/login",
        "/api/noxis/account/register", "/api/noxis/account/claim-legacy",
        "/api/noxis/bridge/chat/refresh", "/api/noxis/bridge/full-sync",
        "/api/noxis/bridge/account/delete",  "Telegram",
    ):
        if token not in bridge_js:
            fail(f"NØXIS v0.8 transport-bound Messenger auth flow is missing: {token}")
    for forbidden in ('id="nx-account-login"', 'id="nx-m-use-tg"',  '<input id="nx-vk-login"'):
        if forbidden in bridge_js:
            fail(f"NØXIS Messenger must not contain legacy login/transport controls: {forbidden}")
    for forbidden in ("nx-bridge-dock", "nx-bridge-modal"):
        if forbidden in bridge_js:
            fail(f"Legacy floating Messenger/Updates UI must not be present: {forbidden}")

    for forbidden in ('class="nx-btn green"', "nx-btn.green"):
        if forbidden in bridge_js:
            fail(f"Messenger/Updater buttons must use the common NØXIS violet style: {forbidden}")

    ai_backend = (ROOT / "noxis_ai.py").read_text(encoding="utf-8")
    core_server = (ROOT / "noxis_core/server.py").read_text(encoding="utf-8")
    dashboard_source = (ROOT / "tgexport_core/server_dashboard.py").read_text(encoding="utf-8")
    for token in ("external_model_catalog", "switch_external_model", "_lmstudio_external_catalog", "_ollama_external_catalog", "_endpoint_auth_headers"):
        if token not in ai_backend:
            fail(f"NØXIS v0.6.0 external AI model manager backend is missing: {token}")
    for token in ("/api/noxis/ai/external-models", "/api/noxis/ai/external-model/switch", "ai_api_token", "remote_only", "NOXIS/0.11.5", "/api/noxis/diagnostics/full/start"):
        if token not in core_server:
            fail(f"NØXIS v0.6.7 remote-AI/diagnostics integration is missing: {token}")
    for token in ("X-Noxis-CSRF", "Content-Security-Policy", "_webview_request_allowed", "noxis_guide_complete", "/api/noxis/guide/complete"):
        if token not in core_server:
            fail(f"NØXIS v0.7.0 WebView security/onboarding integration is missing: {token}")
    for token in ("windows-double-alt", "noxis_privacy_locked", "NoxisHome.view", "restartInitialization"):
        if token not in app_js:
            fail(f"NØXIS v0.7.0 privacy/guide frontend is missing: {token}")
    android_activity_source = (ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java").read_text(encoding="utf-8")
    for token in ("SensorEventListener", "android-flip", "FLAG_SECURE", "setAllowFileAccess(false)", "MIXED_CONTENT_NEVER_ALLOW"):
        if token not in android_activity_source:
            fail(f"NØXIS v0.7.0 Android privacy/WebView hardening is missing: {token}")
    if "def _secure_text_equal" not in dashboard_source:
        fail("NØXIS v0.6.0 Unicode-safe local login comparison is missing")
    lan_js = (ROOT / "noxis_frontend/noxis_lan.js").read_text(encoding="utf-8")
    lan_css = (ROOT / "noxis_frontend/noxis_lan.css").read_text(encoding="utf-8")
    lan_py = (ROOT / "noxis_lan.py").read_text(encoding="utf-8")
    for token in ("NØXIS LAN ID", "/api/noxis/lan/send-file", "confirmRemovePeer", "saveName", "NoxisLanUI"):
        if token not in lan_js:
            fail(f"NØXIS LAN Chat frontend is missing: {token}")
    for token in ("lan-workbench", "lan-chat-panel", "lan-file-card", "@media"):
        if token not in lan_css:
            fail(f"NØXIS LAN Chat styling is missing: {token}")
    for token in ("LAN_PROTOCOL", "public_from_private", "ChaCha20Poly1305", "contact_request", "send_file", "NX-"):
        if token not in lan_py:
            fail(f"NØXIS LAN Chat core is missing: {token}")
    for token in ("message_policy", "allow_contact_requests", "contact_status", "block_peer", "unblock_peer", "_sync_pending_requests"):
        if token not in lan_py:
            fail(f"NØXIS v0.6.0 LAN privacy/contact recovery is missing: {token}")
    for token in ("КОНФИДЕНЦИАЛЬНОСТЬ", "setPolicy", "toggleRequests", "askBlock", "unblock"):
        if token not in lan_js:
            fail(f"NØXIS v0.6.0 LAN privacy UI is missing: {token}")
    for token in ("lan-policy-grid", "lan-toggle", "lan-blocked-row"):
        if token not in lan_css:
            fail(f"NØXIS v0.6.0 LAN privacy styling is missing: {token}")
    for token in ("_AI_NODE_CACHE", "advertised_host", "noxis-ai-lan-generation", "heartbeat"):
        if token not in core_server:
            fail(f"NØXIS v0.6.0 LAN AI hardening is missing: {token}")
    for token in ("_remote_ai_preflight", "seen_from", "timeout=45.0"):
        if token not in ai_backend:
            fail(f"NØXIS v0.6.0 remote AI client hardening is missing: {token}")
    for token in ("proxy_secret", "MTProto Secret"):
        if token not in app_js:
            fail(f"MTProto secret setting is missing: {token}")

    bridge_client = (ROOT / "noxis_bridge_client.py").read_text(encoding="utf-8")
    for token in ("noxis_route_account_info", "noxis_route_account_register", "noxis_route_account_login", "noxis_route_account_setup_legacy", "bind_current_transport", "presence_heartbeat", "transport_status", "_rpc_exchange", "BRIDGE_VERSION = \"2.0.0\""):
        if token not in bridge_client:
            fail(f"NØXIS v0.8.0 multi-transport client integration is missing: {token}")
    for rel, tokens in {
        "noxis_transport.py": ("class Transport", "TransportCapabilities"),
        "noxis_telegram_transport.py": ("class TelegramTransport", "session_state"),
        "noxis_auth_crypto.py": ("x25519-hkdf-sha256-chacha20poly1305", "seal_credentials", "seal_session_for_device"),
        "noxis_bridge_crypto.py": ("def x25519", "_hkdf_sha256", "ChaCha20Poly1305"),
    }.items():
        source = (ROOT / rel).read_text(encoding="utf-8")
        for token in tokens:
            if token not in source:
                fail(f"NØXIS v0.8.0 transport/auth contract is missing in {rel}: {token}")
    for token in ("resolve_session_account", "select_messenger_session", "_telegram_client_exact", "client-", "BRIDGE_VERSION = \"2.0.0\""):
        if token not in bridge_client:
            fail(f"NØXIS Messenger account switching is missing: {token}")
    for token in ("server_cursor", "_update_message_server_cursor", "_chat_order_ready", "FAST_RESPONSE_POLL_SEC", "order_repaired"):
        if token not in bridge_client:
            fail(f"NØXIS v0.6.6 Messenger chronological/fast-sync backend is missing: {token}")
    for token in ("device_keys_request", "rekey_message", "_repair_own_key_packets", "backfill_own_key_packets_on_client", "self_public_keys", "encrypt_attachment_payload", "MAX_MESSAGE_ATTACHMENTS"):
        if token not in bridge_client:
            fail(f"NØXIS v0.7.0 multi-device/attachment Messenger backend is missing: {token}")
    for token in ("merge_message_key_packets", "device_keys_request", "rekey_message", "device_keys_changed", 'SERVER_VERSION = "2.1.0"'):
        if token not in (ROOT / "server_linux/noxis_bridge_server.py").read_text(encoding="utf-8"):
            fail(f"NØXIS Server v2.0.1 multi-device synchronization is missing: {token}")
    messenger_live = (ROOT / "noxis_messenger_live.py").read_text(encoding="utf-8")
    telegram_live = (ROOT / "tgexport_core/telegram_live.py").read_text(encoding="utf-8")
    for rel, source, tokens in (
        ("noxis_messenger_live.py", messenger_live, ("noxis_messenger_device_change", "backfill_own_key_packets_on_client", "own_outgoing")),
        ("tgexport_core/telegram_live.py", telegram_live, ("device_keys_changed", "noxis_messenger_device_change", "own_outgoing")),
    ):
        for token in tokens:
            if token not in source:
                fail(f"NØXIS v0.7.0 multi-device live synchronization is missing in {rel}: {token}")
    for token in ("bridge_attachment", "pendingAttachments", "nx-m-file", "nx-m-image"):
        if token not in bridge_js:
            fail(f"NØXIS v0.7.0 Messenger attachment UI is missing: {token}")
    for token in ("BiometricPrompt", "BiometricManager", "AndroidKeyStore", "biometric-unlock", "biometric-enroll", "BIOMETRIC_ERROR_CANCELED", "isExpectedBiometricDismissal", "biometricCapability", "BIOMETRIC_STRONG", "weak_only"):
        if token not in android_activity_source:
            fail(f"NØXIS v0.7.0 Android biometric login is missing: {token}")
    buildozer_text = (ROOT / "buildozer.spec").read_text(encoding="utf-8")
    for permission in ("USE_BIOMETRIC", "USE_FINGERPRINT"):
        if permission not in buildozer_text:
            fail(f"NØXIS Android biometric manifest permission is missing: {permission}")
    build_patcher = (ROOT / "tools/apply_v052_build_config.py").read_text(encoding="utf-8")
    for permission in ("USE_BIOMETRIC", "USE_FINGERPRINT"):
        if permission not in build_patcher:
            fail(f"NØXIS Android build patcher does not preserve biometric permission: {permission}")
    if "BIOMETRIC_ERROR_NEGATIVE_BUTTON" in android_activity_source:
        fail("NØXIS Android biometric code uses the unsupported framework BIOMETRIC_ERROR_NEGATIVE_BUTTON constant")
    for token in ("configureAndroidBiometric", "disableAndroidBiometric", "window.uploadFile=uploadFile"):
        if token not in app_js:
            fail(f"NØXIS v0.7.0 biometric/attachment frontend integration is missing: {token}")
    for token in ("/api/noxis/biometric/native/unlock", "/api/noxis/biometric/enroll-ticket", "noxis_biometric_enabled"):
        if token not in core_server:
            fail(f"NØXIS v0.7.0 biometric backend is missing: {token}")
    for token in ("noxis-live-event", "manualDecrypt", "/api/noxis/ztmsg/decrypt", "ZTMSG5", "15 * 60 * 1000", "120000"):
        if token not in bridge_js:
            fail(f"NØXIS v0.6.6 Messenger live/ZTMSG5 frontend is missing: {token}")
    for forbidden in ("chatPollDelay", "restartChatTimer", "setInterval(() => syncCurrentChat"):
        if forbidden in bridge_js:
            fail(f"NØXIS v0.6.6 Messenger must not restore the old fast polling loop: {forbidden}")

    for rel, tokens in {
        "ztmsg.py": ('PREFIX = "ZTMSG5:"', "process_ztmsg_text", "key_fingerprint", "clear_decrypt_cache"),
        "noxis_notifications.py": ("class NotificationManager", "source or", "noxis_messenger", "TaskNotificationManager", "on_lifecycle_changed"),
        "tgexport_core/telegram_live.py": ("events.NewMessage", "add_event_handler", "telegram_live_fallback_sync", "listener_count"),
        "tgexport_core/entity_resolver.py": ("_local_input_entity", "direct ID", "telegram_username_network_fallback", "FloodWait respected"),
        "noxis_messenger_live.py": ("messenger_changed", "refresh_chat_on_client", "fallback sync", "NOTIFICATIONS.notify_message"),
    }.items():
        source = (ROOT / rel).read_text(encoding="utf-8")
        for token in tokens:
            if token not in source:
                fail(f"NØXIS v0.6.6 live/notification/ZTMSG5 integration is missing in {rel}: {token}")

    # v0.6.6 unified live/session-safety contract. These tokens ensure the
    # build cannot silently fall back to parallel Telethon clients or the old
    # process-wide pause counter.
    for rel, tokens in {
        "noxis_live_supervisor.py": ("single_telethon_client", "telegram_chat", "noxis_messenger_bot", "switch_session", "force_reconnect"),
        "tgexport_core/telegram_live.py": ("def acquire_pause", "def release_pause", "_generation", "_connect_task", "_schedule_cancel_connect", "except BaseException", "is_internal_bot_source", "telegram_live_fallback_sync", "events.NewMessage(incoming=True)"),
        "session_guard.py": ("pause_token", "NØXIS unified Telegram live", "coordinate_live: bool = True", "handoff_deadline", "_HELD_COND", "auth_key нельзя безопасно использовать одновременно"),
        "tgexport_core/live_reuse.py": ("try_active_live_client", "live.run_with_client", "activate_if_idle"),
        "tgexport_core/incremental_export.py": ("client_override", "единый live-клиент Telegram", "encrypt_export"),
        "noxis_runtime_diagnostics.py": ("latest.log", "reset_latest", "threading.excepthook"),
        "noxis_webview_entry.py": ("DesktopServerSupervisor", "backend returned unexpectedly", "_create_http_server"),
    }.items():
        source = (ROOT / rel).read_text(encoding="utf-8")
        for token in tokens:
            if token not in source:
                fail(f"NØXIS v0.6.6 unified-live/session hardening is missing in {rel}: {token}")
    tdata_source = (ROOT / "tgexport_core/tdata_exporter.py").read_text(encoding="utf-8")
    for token in ("exclusive_session", "session -> tdata export", "session_guard.__exit__"):
        if token not in tdata_source:
            fail(f"NØXIS v0.6.6 tdata session coordination is missing: {token}")
    for token in ("/api/noxis/live/reconnect", "noxis_live_supervisor.switch_session", "noxis_live_supervisor.ensure_started"):
        if token not in core_server:
            fail(f"NØXIS v0.6.6 live-supervisor server integration is missing: {token}")
    if "/api/noxis/live/reconnect" not in app_js:
        fail("NØXIS v0.6.6 frontend network-recovery hook is missing")

    bridge_crypto = (ROOT / "noxis_bridge_crypto.py").read_text(encoding="utf-8")
    for token in ("identity_profile_path", "stash_identity_profile", "activate_identity_profile", "account_identities"):
        if token not in bridge_crypto:
            fail(f"NØXIS v0.6.0 per-account Messenger identity storage is missing: {token}")

    sessions_source = (ROOT / "tgexport_core/sessions.py").read_text(encoding="utf-8")
    for token in ("candidate_session_roots", "session_paths", "NOXIS_ANDROID_FILES_DIR", "TgExportGUI"):
        if token not in sessions_source:
            fail(f"Telegram legacy/current session discovery is missing: {token}")

    bridge_protocol = (ROOT / "noxis_bridge_protocol.py").read_text(encoding="utf-8")
    server_protocol = (ROOT / "server_linux/noxis_bridge_protocol.py").read_text(encoding="utf-8")
    for token in ("FILE_CAPTION", "encode_file_packet", "decode_file_packet"):
        if token not in bridge_protocol or token not in server_protocol:
            fail(f"NØXIS binary Messenger protocol is missing: {token}")

    core_server = (ROOT / "noxis_core/server.py").read_text(encoding="utf-8")
    for token in (
        "/api/noxis/account/route-info", "/api/noxis/account/register",
        "/api/noxis/account/login", "/api/noxis/account/claim-legacy",
        "/api/noxis/account/bind-transport", "/api/noxis/account/logout",
        "/api/noxis/transport/select",   
        "/api/noxis/bridge/chat/refresh", "/api/noxis/bridge/full-sync",
        "/api/noxis/bridge/account/delete", "noxis_bridge_bot_username",
        "/api/noxis/lan/status", "/api/noxis/lan/send-file", "/api/noxis/lan/ai",
    ):
        if token not in core_server:
            fail(f"NØXIS Messenger backend access/config integration is missing: {token}")
    for token in ("/api/noxis/bridge/session/info", "/api/noxis/bridge/session/select", "_tailscale_peer_ips", "_neighbor_ipv4s", "_subnet_scan_hosts", "_ai_scan_ports", "/api/noxis/ai/discovery", "_http_probe_ai_endpoint", "NOXIS/0.11.5"):
        if token not in core_server:
            fail(f"NØXIS v0.6.0 Messenger/VPN AI integration is missing: {token}")
    # v0.8 deliberately removed Telegram/VK account selectors from Messenger.
    # Transport authentication belongs to “Сессии и вход”, while the primary
    # delivery route is selected only in Settings.
    for token in ("state.transports", "transport_primary", "pollSelectedTransport", "sendPresenceHeartbeat", "/api/noxis/account/login", "/api/noxis/transport/select"):
        if token not in bridge_js:
            fail(f"NØXIS v0.8.0 account/transport frontend integration is missing: {token}")
    for token in ("Сессии и вход", "bindTelegramToNoxis", "NoxisSettings.view"):
        if token not in app_js:
            fail(f"NØXIS v0.8.0 Sessions/Settings transport UI is missing: {token}")
    ai_frontend = (ROOT / "noxis_frontend/ai_chat.js").read_text(encoding="utf-8")
    for token in ("aiManualTarget", "connectAiManual", "Другие NØXIS AI узлы"):
        if token not in ai_frontend:
            fail(f"NØXIS v0.6.7 LAN AI relay UI is missing: {token}")

    linux_server = (ROOT / "server_linux/noxis_bridge_server.py").read_text(encoding="utf-8")
    for token in ("def init_config(", "def serve(", "chat_sync_request", "delete_account", "send_file_packet"):
        if token not in linux_server:
            fail(f"NØXIS Server console setup is missing: {token}")
    for token in ('SERVER_VERSION = "2.1.0"', "account_for_telegram", "account_lookup", "account_info", "messenger_changed", "telegram_id_for_user"):
        if token not in linux_server:
            fail(f"NØXIS Server 2.0.1 live/account integration is missing: {token}")
    node = shutil.which("node")
    if not node:
        print("WARN: node not found; JavaScript syntax check skipped")
        return
    for rel in ("noxis_frontend/app.js", "noxis_frontend/ai_chat.js", "noxis_frontend/noxis_bridge.js", "noxis_frontend/noxis_lan.js", "noxis_frontend/setup.js"):
        proc = subprocess.run([node, "--check", str(ROOT / rel)], capture_output=True, text=True)
        if proc.returncode:
            fail(f"JavaScript syntax error in {rel}: {proc.stderr.strip()}")


def check_buildozer() -> None:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(ROOT / "buildozer.spec", encoding="utf-8")
    if not parser.has_section("app"):
        fail("buildozer.spec has no [app] section")
    app = parser["app"]
    expected = {
        "package.domain": "com.kgstudio",
        "p4a.bootstrap": "webview",
        "p4a.branch": "v2026.05.09",
        "android.api": "36",
        "android.ndk": "28c",
        "android.activity_class_name": "org.kivy.android.PythonActivity",
        "android.minapi": "26",
        "android.ndk_api": "26",
        "android.archs": "arm64-v8a",
        "icon.filename": "icon.png",
        "icon.adaptive_foreground.filename": "assets/noxis_icon_adaptive_foreground.png",
        "icon.adaptive_background.filename": "assets/noxis_icon_adaptive_background.png",
        "presplash.filename": "icon.png",
    }
    for key, value in expected.items():
        if app.get(key, "").strip() != value:
            fail(f"buildozer.spec {key} must be {value!r}")
    if app.get("version", "").strip() != "0.11.5":
        fail("buildozer.spec version must be '0.11.5'")
    android_requirements = [item.strip().lower() for item in app.get("requirements", "").split(",") if item.strip()]
    if any(item.startswith("cryptography") for item in android_requirements):
        fail("Android requirements must not package cryptography; use noxis_crypto_aead OpenSSL/RFC8439 backend")
    if "cryptg" not in android_requirements:
        fail("Android requirements must include cryptg via the local Rust/PyO3 recipe")
    for dependency in ("requests", "urllib3", "certifi", "charset-normalizer", "idna"):
        if dependency not in android_requirements:
            fail(f"Android HTTP runtime dependency is missing: {dependency}")
    if app.get("p4a.local_recipes", "").strip() != "p4a-recipes":
        fail("buildozer.spec p4a.local_recipes must point to 'p4a-recipes'")
    cryptg_recipe = ROOT / "p4a-recipes/cryptg/__init__.py"
    if not cryptg_recipe.is_file():
        fail("Android cryptg p4a recipe is missing")
    cryptg_source = cryptg_recipe.read_text(encoding="utf-8")
    for token in ('version = "0.6.0"', "aarch64-linux-android", "PYO3_CROSS", "PYO3_CROSS_LIB_DIR", "cargo", "cryptg.so"):
        if token not in cryptg_source:
            fail(f"Android cryptg recipe is missing required token: {token}")
    service = app.get("services", "")
    for token in ("foreground", "sticky", "foregroundServiceType=specialUse"):
        if token not in service:
            fail(f"Android service declaration is missing {token}")
    perms = app.get("android.permissions", "")
    for token in ("WAKE_LOCK", "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_SPECIAL_USE", "RECORD_AUDIO", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"):
        if token not in perms:
            fail(f"Android permissions are missing {token}")
    if app.get("android.wakelock", "").strip().lower() != "false":
        fail("android.wakelock must be False; the dedicated foreground service owns WakeLock")


def check_android_sources() -> None:
    java = (ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java").read_text(encoding="utf-8")
    for token in ("onShowFileChooser", "ACTION_OPEN_DOCUMENT", "ACTION_CREATE_DOCUMENT", "EXTRA_ALLOW_MULTIPLE", "RESOURCE_AUDIO_CAPTURE", "finishAndRemoveTask", "noxis", "activity_foreground.flag", "writeForegroundState", "onResume", "onPause"):
        if token not in java:
            fail(f"Android activity bridge is missing {token}")

    # p4a's WebView manifest template in the pinned v2026.05.09 branch hard-codes
    # org.kivy.android.PythonActivity. The hook must replace that launcher with
    # our compiled NoxisActivity after manifest generation and before Gradle.
    hook = (ROOT / "android/p4a_hook.py").read_text(encoding="utf-8")
    for token in (
        "org.kivy.android.PythonActivity",
        "com.kgstudio.noxis.NoxisActivity",
        
        
        "android.intent.action.MAIN",
        "android.intent.category.LAUNCHER",
        "stock p4a runtime bridge",
        "org.gradle.jvmargs",
        "org.gradle.workers.max",
    ):
        if token not in hook:
            fail(f"Android p4a hook is missing required token: {token}")

    service = (ROOT / "services/noxis_core_service.py").read_text(encoding="utf-8")
    for token in (
        "PARTIAL_WAKE_LOCK",
        "WIFI_MODE_FULL_HIGH_PERF",
        "serve_forever",
        "_configure_android_activity_bridge",
        "org.kivy.android.PythonActivity",
        "_repair_persistent_config",
        "NoxisHTTPServer",
    ):
        if token not in service:
            fail(f"Android core service is missing {token}")

    entry = (ROOT / "android_entry.py").read_text(encoding="utf-8")
    if "com.kgstudio.noxis.ServiceNoxiscore" not in entry:
        fail("Android entrypoint must start com.kgstudio.noxis.ServiceNoxiscore")

    crypto = (ROOT / "noxis_crypto_aead.py").read_text(encoding="utf-8")
    for token in ("OpenSSLChaCha20Poly1305", "EVP_chacha20_poly1305", "PurePythonChaCha20Poly1305", "_is_android_runtime"):
        if token not in crypto:
            fail(f"Android crypto compatibility layer is missing {token}")

    setup_server = (ROOT / "noxis_core/server.py").read_text(encoding="utf-8")
    for token in ("from noxis_key_utils import validate_key", "from noxis_key_utils import gen_key"):
        if token not in setup_server:
            fail(f"First-run setup is missing dependency-free key helper: {token}")
    for token in (
        "import noxis_bridge_client",
        "import noxis_updater",
        "/api/noxis/bridge/register",
        "/api/noxis/releases/check",
        "/api/noxis/ai/activate",
        "noxis_bridge.js",
    ):
        if token not in setup_server:
            fail(f"NØXIS v0.5.6 integration is missing: {token}")

    android_activity = (ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java").read_text(encoding="utf-8")
    if "public void onDestroy()" not in android_activity or "protected void onDestroy()" in android_activity:
        fail("NoxisActivity.onDestroy() must remain public to match current python-for-android PythonActivity")
    ai_backend = (ROOT / "noxis_ai.py").read_text(encoding="utf-8")
    for token in ("remote_only", "configured-endpoint", "ai_lmstudio_url", "ai_ollama_url", "ai_api_token", "NØXIS больше не запускает"):
        if token not in ai_backend:
            fail(f"NØXIS v0.6.7 remote-only AI backend is missing: {token}")

    ai_frontend = (ROOT / "noxis_frontend/ai_chat.js").read_text(encoding="utf-8")
    for token in ("REMOTE AI", "OpenAI-compatible URL", "aiApiToken", "LM Studio URL", "Ollama URL", "AI relay", "/api/noxis/ai/chat/start", "EventSource", "aiCancelGeneration"):
        if token not in ai_frontend:
            fail(f"NØXIS v0.6.7 remote-only AI UI is missing: {token}")

    server_source = (ROOT / "noxis_core/server.py").read_text(encoding="utf-8")
    for token in ("/api/noxis/ai/chat/start", "/api/noxis/ai/chat/job", "/api/noxis/ai/chat/job/stream", "/api/noxis/system/control", "serve_chat_stream", "NoxisHTTPServer", "request_queue_size = 256", "Локальная загрузка AI-моделей удалена", "Встроенный AI runtime удалён"):
        if token not in server_source:
            fail(f"NØXIS v0.6.7 AI relay/runtime policy is missing: {token}")

    buildozer_source = (ROOT / "buildozer.spec").read_text(encoding="utf-8")
    android_build = (ROOT / "build_android.sh").read_text(encoding="utf-8")
    for forbidden in ("prebuilt_llama", "prepare_android_llama.py"):
        if forbidden in buildozer_source or forbidden in android_build:
            fail(f"NØXIS v0.6.7 must not package embedded llama.cpp: {forbidden}")
    for token in ("gradle-package-failure.log", "--stacktrace", "packaging-memory-v6", "remote-ai-only", "cryptg-rust-arm64-v1", "rustup target add aarch64-linux-android"):
        if token not in android_build:
            fail(f"Android packaging diagnostic/remote-AI/cryptg profile is missing: {token}")
    android_setup = (ROOT / "setup_android_wsl.sh").read_text(encoding="utf-8")
    for token in ("sh.rustup.rs", "rustup target add aarch64-linux-android", "$HOME/.cargo/bin"):
        if token not in android_setup:
            fail(f"Android setup is missing cryptg Rust bootstrap token: {token}")

    session_manager = (ROOT / "tgexport_core/session_manager.py").read_text(encoding="utf-8")
    for token in (
        "_UI_RESPONSE_STATUSES",
        "public[\"auth_ok\"]",
        "password_required",
        "password_invalid",
    ):
        if token not in session_manager:
            fail(f"Telegram interactive login API-state compatibility is missing: {token}")



def check_windows_sources() -> None:
    spec = (ROOT / "build/windows/Noxis_Windows.spec").read_text(encoding="utf-8")
    for token in (
        'ENTRY = PROJECT_ROOT / "main.py"',
        'name="NOXIS"',
        'console=False',
        '# IMPORTANT: production Windows builds intentionally do NOT bundle pywebview',
        'TgExport_session_aware.py',
        '"noxis_frontend"',
        'copy_metadata',
    ):
        if token not in spec:
            fail(f"Windows PyInstaller profile is missing: {token}")

    req_text = (ROOT / "build/windows/requirements-build.txt").read_text(encoding="utf-8").lower()
    for token in (
        "pyinstaller",
        "opentele2",
        "tgcrypto-pyrofork",
        "selectolax",
        "google-api-python-client",
        "google-auth-oauthlib",
        "pypdf",
        "cryptography",
        "telethon",
    ):
        if token not in req_text:
            fail(f"Windows build requirements are missing: {token}")
    active_req_lines = [line.strip().lower() for line in req_text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    for forbidden in ("pywebview", "pythonnet"):
        if any(line == forbidden or line.startswith(forbidden + "=") or line.startswith(forbidden + ">") or line.startswith(forbidden + "<") for line in active_req_lines):
            fail(f"Windows production build must not include managed embedded shell dependency: {forbidden}")
    for required_exclude in ('"webview"', '"clr"', '"clr_loader"', '"pythonnet"'):
        if required_exclude not in spec:
            fail(f"Windows production spec must hard-exclude managed embedded shell module: {required_exclude}")
    for forbidden_hidden in ('"webview.platforms.winforms"', '"webview.platforms.edgechromium"'):
        if forbidden_hidden in spec:
            fail(f"Windows production spec must not hidden-import embedded shell: {forbidden_hidden}")

    main_source = (ROOT / "main.py").read_text(encoding="utf-8")
    for token in ("--build-self-test", "--uploader", '"pypdf"'):
        if token not in main_source:
            fail(f"Frozen Windows helper/self-test support is missing: {token}")

    ps1 = (ROOT / "build_windows.ps1").read_text(encoding="utf-8")
    for token in (
        "Python 3.12 x64",
        "requirements-build.txt",
        "pip check",
        "PyInstaller",
        "--build-self-test",
        "NOXIS.exe.sha256",
    ):
        if token not in ps1:
            fail(f"Windows build script is missing: {token}")

def environment(mode: str) -> None:
    if mode == "windows":
        if os.name != "nt":
            print("WARN: Windows environment checks skipped on non-Windows host")
            return
        if sys.version_info[:2] != (3, 12) or platform.architecture()[0] != "64bit":
            fail("Windows build requires Python 3.12 x64")
    elif mode == "android":
        if platform.system() != "Linux":
            fail("Android build must run on Linux/WSL2")
        if str(ROOT).startswith("/mnt/"):
            print("INFO: project is on Windows filesystem; build_android_wsl.sh will copy it to WSL ext4")
        if not shutil.which("javac"):
            print("WARN: javac not found; setup_android_wsl.sh will install OpenJDK 17")
        if not shutil.which("buildozer"):
            print("WARN: buildozer not found; setup_android_wsl.sh will install pinned Buildozer 1.6.0")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["generic", "windows", "android"], default="generic")
    args = ap.parse_args()
    check_files(args.mode)
    check_python()
    check_frontend()
    if args.mode in {"generic", "android"}:
        check_buildozer()
        check_android_sources()
    if args.mode in {"generic", "windows"}:
        check_windows_sources()
    environment(args.mode)
    print("PRECHECK OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
