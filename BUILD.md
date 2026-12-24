# Build from source

Use Python 3.12. Run the preflight before packaging.

## Windows client (x64)

1. Place x64 `ffmpeg.exe` and `ffprobe.exe` in `tools/`.
2. From the Microsoft WebView2 SDK, put `Microsoft.Web.WebView2.Core.dll`, `Microsoft.Web.WebView2.WinForms.dll`, the x64 `WebView2Loader.dll`, and the SDK license renamed to `WebView2.LICENSE.txt` in `build/windows/quick_vendor/`.
3. Run `powershell -ExecutionPolicy Bypass -File build_windows.ps1`. The distributable files appear in `dist/`.
4. To create the installer, run `.build-venv/Scripts/python -m pip install Pillow`, then use `installer/windows/build_installer.py --help`. The builder takes the `dist/` payload, Inno Setup's `ISCC.exe`, and Microsoft's Evergreen WebView2 bootstrapper.

## Android client (ARM64)

Run `bash setup_android_wsl.sh` and `bash build_android_wsl.sh debug` in Linux or WSL2. The signed debug APK is written to `dist_android/`. Release signing can use a separate Android signing key.

## Server (Windows and Linux)

Use the appropriate launcher in `server_linux/`, or build a standalone executable:

```sh
python -m pip install -r server_linux/requirements.txt pyinstaller
python -m PyInstaller --onefile --name NOXIS-Server server_linux/noxis_bridge_server.py
```

Build the executable on its target platform. Run `NOXIS-Server --help` to check the packaged entry point.

## Checks

```sh
python tools/preflight_build.py --mode windows
python -m pytest -q
```
