# NOXIS file tools

Version 0.8.8 · Build 20261101.5

## Create your first container on Windows

1. In File Explorer, right-click and choose **New → NOXIS Container** (`Создать → Контейнер NOXIS`). A separate file window opens.
2. Choose a name and use your default key or another 256-bit key. Add an extra password if needed. NOXIS checks the settings before writing the file and keeps any existing file with the same name.
3. Drag files or folders into the window, or use the file picker. NOXIS preserves the folder structure, including empty directories.
4. Save the container. To copy files out again, select them, choose **Extract** (`Извлечь`), and pick a destination folder. NOXIS preserves the directory structure and leaves existing files untouched.

You can also open the protection section in the main window. Choose **Text** (`Текст`) for text or **Files** (`Файлы`) for the file browser. The empty browser lets you create a container, embed one in an image or video, open an archive, or encrypt files and folders. See the [integration guide](INTEGRATION.md) for supported formats and additional passwords.

### Navigate the file browser

The sidebar groups actions for the current container at the top and actions for other files below. The center pane lists names, types, sizes, and protection settings. You can search, sort, switch between icons and a table, and select multiple items. Key and compression settings open in separate dialogs.

- Double-click a protected file in the list to open or extract it. Open an image or video carrier to browse the hidden container.
- Create folders inside a container, including empty ones.
- Right-click a row or use the selection bar at the bottom to extract, delete, add passwords, or remove passwords for several items at once. The bar appears without shifting the rows under your pointer.
- Open a legacy archive to read it or convert it while keeping the original.

### Move files between NOXIS and File Explorer

Windows sends files and folders selected in native dialogs directly to the local engine, avoiding an extra HTTP copy. You can also drag a selection into an open container.

To drag files out, NOXIS first decrypts and verifies them in the application's temporary directory. It then gives File Explorer a standard OLE file list with a copy action. If preparation needs a password or takes longer than you hold the mouse button, wait for the ready message and drag again. The next drag reuses the prepared files. Changing the container clears that result. For large files, you can extract directly to a folder instead.

## Work with files on Android

The compact file screen offers encryption, opening files, creating containers, and embedding a container in a carrier. Once a container is open, you can browse, search, select, add, verify, assign extra passwords, save, and extract items. The version and build number appear at the bottom.

Use Android's system picker to select files and choose where to save or extract them. NOXIS uses the Storage Access Framework (SAF) without requesting broad storage access. Sharing a file with NOXIS shows progress while it copies the source. If the process stops, the import reports the interruption.

## Understand startup and background activity

The engine takes longer to start the first time. Repeat requests reuse the running engine. On Windows, starting it at sign-in also reduces the wait when you first open a file. The NOXIS6 format and support for older containers are unchanged.

### Windows

**Quick start in the background** (`Быстрый запуск в фоне`) is on by default during initial setup and is available in general settings. It registers a single per-user startup entry, `Run/NOXIS Quick`. This starts the handler and engine without opening a window. Turning the option off removes the entry and leaves running tasks alone. The main app reuses the engine on subsequent launches.

The main app and file window run in the application's own executable with the WebView2 Evergreen runtime. If the runtime is missing, NOXIS displays installation instructions and keeps internal pages out of external browsers.

### Android

Android routes `SEND` and `VIEW` to `NoxisQuickActivity`, which works independently of `PythonActivity`. It reuses the running service and shared cookies. If the engine is idle, the activity checks the version of the unpacked python-for-Android (p4a) resources before starting the service.

Turning off background retention releases the CPU and Wi-Fi locks. The shared messaging service and tasks already in progress continue to run. Android requires a persistent notification for the foreground service.

## Packaging and implementation

Windows context menus, the `.noxis` and `.noxisc` file associations, and `ShellNew` call `NOXIS.Quick.exe` next to the main executable. This lightweight .NET Framework 4.8 handler starts without unpacking Python, Qt, or FFmpeg. The local engine handles cryptography. The existing PIN and CSRF checks still apply. The handler passes paths through local requests in the application's private folder. Only the current user can access the channel for subsequent requests.

The `/quick` file view loads its own small stylesheets and either `explorer.js` on Windows or `mobile_actions.js` on Android. Messenger and the other pages load when the user opens the full application.

The Windows build uses WebView2 SDK 1.0.4314.35. Place its files and license in `build/windows/quick_vendor` as described in the [build guide](BUILD.md). The .NET and Python wrappers are independent. The `build/windows/build_quick.ps1` script builds the handler and copies its libraries alongside `NOXIS.exe`. Distribute the entire `dist` directory.

## Changes by version

### 0.8.6 · File browser and sign-in

This release introduced the sidebar and file list on Windows and the compact file tools on Android. The Android package was checked by building and inspecting the APK. Installation and testing on a physical phone were deferred because a device was unavailable for this release.

The Windows WebView2 window now handles HTTP 400 and 403 responses from the PIN form as sign-in errors. It keeps the form visible for another attempt and preserves the return path to the browser if the CSRF token expires. A regression test enters an incorrect PIN and then signs in successfully in the same native window class.

Switching to Messenger preserves the selected file across a PIN prompt. Android accepts only the known `integration` return route with a request ID and optional `send=1` flag. External return URLs are blocked.

### 0.8.7 · File transfers and progress

- Dragging files and folders into an open Windows container now passes actual `File` objects to WebView2. NOXIS encrypts and adds them without a second file picker. Tests cover the native WebView2 window as well as the browser view.
- The number of input files, container entries, additional passwords, and files in an export now depends on device resources. An available-memory check replaces the fixed 32 MiB index limit. The interface pages large collections. Name validation, integrity checks, and free-space checks still apply.
- A shared worker pool compresses and encrypts independent blocks on available CPU cores. The queue stays within its memory budget and writes blocks in order. Verification and extraction of large files also run in parallel. The NOXIS6 format stays the same, and each key and nonce pair is unique. Corruption or worker errors leave the original container in place.
- Android now handles native buffers directly without converting them through a Python list. Setting additional passwords reuses derived keys within a single operation.
- The progress panel reports the current stage, data volume, file count, speed, estimated time remaining, and available threads. During a long operation, you can play **Crypto Stream** (`Криптопоток`) with a mouse, arrow keys, or touch. Minimizing the game leaves processing running.
- The file browser, main pages, and mobile actions use larger text and higher-contrast labels.

### 0.8.8 · File icons

The main application icon stays the same. The `.noxis` icon adds a document to the NOXIS mark. The `.noxisc` icon adds a zipped archive. Both appear in File Explorer and the NOXIS file browser.

The Windows package includes `NOXIS.File.ico` and `NOXIS.Container.ico`. Setup updates the `DefaultIcon` entries for the associated file classes. PNG assets and multi-resolution ICO files stay separate from the main application icon.
