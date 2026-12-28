<p align="center">
  <img src="assets/noxis_icon_512.png" alt="NOXIS logo" width="104">
</p>

<h1 align="center">NOXIS</h1>

<p align="center">A Windows and Android workspace for files, messaging, and device transfers.</p>

<p align="center">
  <a href="https://github.com/BYlbyshik/NOXIS/releases">Download a release</a>
  · <a href="server_linux/README_SERVER.md">Run the server</a>
  · <a href="BUILD.md">Build from source</a>
</p>

## Downloads

| Platform | Package |
| --- | --- |
| Windows x64 | NOXIS desktop installer |
| Android ARM64 | NOXIS APK |
| Windows x64 server | NOXIS Server ZIP |
| Linux x86_64 server | NOXIS Server tar.gz |

Packages and SHA-256 checksums are listed under [Releases](https://github.com/BYlbyshik/NOXIS/releases).

## What you can do

- Manage files and encrypted containers.
- Use NOXIS Messenger and Cloud through a self-hosted Telegram bridge.
- Transfer files and supported application data from Android to Windows over Wi-Fi or USB.
- Check **Updates** in the client and open the corresponding GitHub release to install it.

For a walkthrough of the Windows and Android file tools, see the [quick start guide](QUICK_START.md). The [integration guide](INTEGRATION.md) covers File Explorer, Android sharing, and containers embedded in images and videos.

## Repository layout

| Directory | Contents |
| --- | --- |
| `noxis_frontend/` | Client interface |
| `noxis_core/` | Local client backend |
| `android/` | Android platform integration |
| `native/windows/` | Windows desktop integration |
| `server_linux/` | Console server for Windows and Linux |
| `installer/windows/` | Windows installer source |

On first launch, the server prompts for a Telegram bot token, a data directory, and an optional Cloud channel. See the [server guide](server_linux/README_SERVER.md) for the ZIP, tarball, and source launch instructions.

---

## 🥔 [Bulba Launcher](https://github.com/BYlbyshik/Bulba-Launcher)

**[Download for Windows](https://github.com/BYlbyshik/Bulba-Launcher/releases/latest/download/Bulba-Launcher.exe) · [Download for Android](https://github.com/BYlbyshik/Bulba-Launcher/releases/latest/download/Bulba-Launcher.apk)**

Bulba Launcher offers the official NOXIS installer on Windows and the ARM64 test APK on Android. For the Windows and Linux server packages, use [GitHub Releases](https://github.com/BYlbyshik/NOXIS/releases). Direct client downloads are also available there.
