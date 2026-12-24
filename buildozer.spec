[app]
title = NØXIS
package.name = noxis
package.domain = com.kgstudio
source.dir = .
source.include_exts = py,png,jpg,jpeg,html,css,js,json,txt,yaml,yml,xml,md,sql
source.exclude_dirs = .git,.github,.buildozer,.build-cache,release-build,dist_android,bin,build,dist,__pycache__,tests,test,tmp,.build-venv,.android-build-venv,installer,releases,server_linux
version = 0.11.5

# Keep Android requirements intentionally smaller than desktop requirements.
# cryptography is deliberately NOT packaged on Android: the current p4a 2026.05.09
# Rust extension can dlopen-fail on Python 3.14 with _Py_FalseStruct. NØXIS uses
# its OpenSSL EVP ChaCha20-Poly1305 backend on Android instead, with a
# dependency-free RFC 8439 fallback. Desktop builds continue using cryptography.
requirements = yt-dlp==2026.10.26,yt-dlp-ejs==0.8.0,python3,android,pyjnius,pyyaml,telethon,cryptg,pillow,qrcode,pysocks,python-socks,tqdm,colorama,pyaes,rsa,pyasn1,requests,urllib3,certifi,charset-normalizer,idna

orientation = all
fullscreen = 0
icon.filename = icon.png
# Adaptive launcher icon keeps the supplied NØXIS mark readable under round,
# squircle and vendor-specific Android masks.
icon.adaptive_foreground.filename = assets/noxis_icon_adaptive_foreground.png
icon.adaptive_background.filename = assets/noxis_icon_adaptive_background.png
presplash.filename = icon.png
android.presplash_color = #020414

# One WebView UI, with the long-lived Python core running in a separate service process.
p4a.bootstrap = webview
p4a.port = 8090
p4a.branch = v2026.05.09
p4a.hook = android/p4a_hook.py
# cryptg 0.6.x is cross-compiled by our Rust/PyO3 Android recipe.
p4a.local_recipes = p4a-recipes

# Current p4a 2026.05.09 supports API 36 and recommends NDK r28c.
android.api = 36
android.minapi = 26
android.ndk_api = 26
android.ndk = 28c
android.archs = arm64-v8a
android.accept_sdk_license = True
android.debug_artifact = apk
android.release_artifact = apk
android.enable_androidx = True
android.allow_backup = False
android.manifest.launch_mode = singleTask

# Keep python-for-android's runtime activity bridge on the stock base class.
# The manifest hook exposes NoxisActivity as the launcher, while android.activity
# and PythonService keep resolving org.kivy.android.PythonActivity safely from
# the service process. NoxisActivity still supplies SAF/file/microphone features.
android.activity_class_name = org.kivy.android.PythonActivity
android.add_src = android/java
android.add_libs_arm64_v8a = native/android/arm64-v8a/*.so
android.add_resources = android/res

# No global p4a wakelock: the dedicated sticky foreground service owns the CPU/Wi-Fi locks.
android.wakelock = False
android.permissions = INTERNET, ACCESS_NETWORK_STATE, ACCESS_WIFI_STATE, CHANGE_WIFI_STATE, WAKE_LOCK, POST_NOTIFICATIONS, RECORD_AUDIO, REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, FOREGROUND_SERVICE, FOREGROUND_SERVICE_SPECIAL_USE, USE_BIOMETRIC, USE_FINGERPRINT
services = Noxiscore:services/noxis_core_service.py:foreground:sticky:foregroundServiceType=specialUse

[buildozer]
log_level = 2
warn_on_root = 0
