from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Tuple

APP_PROG_ID = "ZeroTrace.Container"
APP_EXT = ".zerotrace"
MENU_KEY = "ZeroTrace"


def is_windows() -> bool:
    return os.name == "nt"


def _require_windows() -> None:
    if not is_windows():
        raise RuntimeError("Системная интеграция доступна только на Windows.")


def _quote(value: str) -> str:
    return '"' + str(value).replace('"', '\\"') + '"'


def app_command_prefix() -> str:
    """Return a shell command prefix for either frozen EXE or source launch."""
    if getattr(sys, "frozen", False):
        return _quote(sys.executable)
    script = Path(__file__).resolve().with_name("main.py")
    return f"{_quote(sys.executable)} {_quote(str(script))}"


def command_line(*args: str) -> str:
    return app_command_prefix() + " " + " ".join(args)


def icon_reference() -> str:
    if getattr(sys, "frozen", False):
        return sys.executable
    icon = Path(__file__).resolve().with_name("icon.ico")
    return str(icon if icon.exists() else Path(__file__).resolve().with_name("icon.png"))


def _open_key(root, path: str):
    import winreg
    return winreg.CreateKeyEx(root, path, 0, winreg.KEY_WRITE)


def _set_value(key, name: str, value: str, kind=None) -> None:
    import winreg
    winreg.SetValueEx(key, name, 0, kind or winreg.REG_SZ, value)


def _delete_tree(root, subkey: str) -> None:
    import winreg
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_tree(root, subkey + "\\" + child)
        winreg.DeleteKey(root, subkey)
    except FileNotFoundError:
        return


def _write_command(root, path: str, label: str, command: str, icon: str = "", extra: dict | None = None) -> None:
    with _open_key(root, path) as key:
        _set_value(key, "MUIVerb", label)
        if icon:
            _set_value(key, "Icon", icon)
        for k, v in (extra or {}).items():
            _set_value(key, str(k), str(v))
    with _open_key(root, path + r"\command") as cmd_key:
        _set_value(cmd_key, "", command)


def _write_cascade(root, path: str, label: str, actions: Iterable[Tuple[str, str, str]]) -> None:
    icon = icon_reference()
    with _open_key(root, path) as key:
        _set_value(key, "MUIVerb", label)
        _set_value(key, "Icon", icon)
        _set_value(key, "SubCommands", "")
    order = []
    for item in actions:
        action_id, action_label, action_cmd = item[:3]
        extra = item[3] if len(item) > 3 else None
        order.append(action_id)
        action_path = path + rf"\shell\{action_id}"
        _write_command(root, action_path, action_label, action_cmd, icon, extra=extra)
    with _open_key(root, path + r"\shell") as shell_key:
        _set_value(shell_key, "", ";".join(order))


def notify_shell_changed() -> None:
    if not is_windows():
        return
    try:
        import ctypes
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
    except Exception:
        pass


def install_context_menu() -> None:
    _require_windows()
    import winreg
    root = winreg.HKEY_CURRENT_USER
    classes = r"Software\Classes"
    icon = icon_reference()

    # File association: .zerotrace -> ZeroTrace.Container
    with _open_key(root, classes + rf"\{APP_EXT}") as key:
        _set_value(key, "", APP_PROG_ID)
        _set_value(key, "Content Type", "application/x-zerotrace")
        _set_value(key, "PerceivedType", "compressed")

    with _open_key(root, classes + rf"\{APP_PROG_ID}") as key:
        _set_value(key, "", "Контейнер ZeroTrace")
        _set_value(key, "FriendlyTypeName", "Контейнер ZeroTrace")

    with _open_key(root, classes + rf"\{APP_PROG_ID}\DefaultIcon") as key:
        _set_value(key, "", icon)

    # Windows Explorer: New -> Контейнер ZeroTrace. Explorer creates a
    # zero-byte placeholder; ZeroTrace initializes it as an encrypted empty
    # container on first open, after the user provides a key.
    with _open_key(root, classes + rf"\{APP_EXT}\ShellNew") as key:
        _set_value(key, "NullFile", "")

    _write_command(
        root,
        classes + rf"\{APP_PROG_ID}\shell\open",
        "Открыть в ZeroTrace",
        command_line("--open-container", '"%1"'),
        icon,
    )

    multiselect = {"MultiSelectModel": "Player"}
    file_actions = [
        ("encrypt", "Зашифровать копию", command_line("--shell-encrypt", '"%1"')),
        ("encrypt_many", "Зашифровать выбранное одним контейнером", command_line("--shell-encrypt-many", "%*"), multiselect),
        ("encrypt_delete", "Зашифровать и удалить оригинал", command_line("--shell-encrypt-delete", '"%1"')),
        ("encrypt_many_delete", "Зашифровать выбранное одним контейнером и удалить", command_line("--shell-encrypt-many-delete", "%*"), multiselect),
        ("hidden_blocks", "Открыть скрытые блоки", command_line("--open-hidden-file", '"%1"')),
    ]
    dir_actions = [
        ("encrypt", "Зашифровать папку", command_line("--shell-encrypt", '"%1"')),
        ("encrypt_many", "Зашифровать выбранные папки/файлы одним контейнером", command_line("--shell-encrypt-many", "%*"), multiselect),
        ("encrypt_delete", "Зашифровать папку и удалить оригинал", command_line("--shell-encrypt-delete", '"%1"')),
        ("encrypt_many_delete", "Зашифровать выбранное одним контейнером и удалить", command_line("--shell-encrypt-many-delete", "%*"), multiselect),
    ]
    ztm_actions = [
        ("send", "Отправить через ZT Messenger", command_line("--ztm-send", "%*"), multiselect),
    ]
    container_actions = [
        ("open", "Открыть контейнер", command_line("--open-container", '"%1"')),
        ("extract_here", "Извлечь сюда", command_line("--shell-extract-here", '"%1"')),
        ("extract_to", "Извлечь в выбранную папку", command_line("--shell-extract-to", '"%1"')),
        ("hidden_blocks", "Открыть скрытые блоки файла", command_line("--open-hidden-file", '"%1"')),
    ]

    _write_cascade(root, classes + rf"\*\shell\{MENU_KEY}", "ZeroTrace", file_actions)
    _write_cascade(root, classes + rf"\Directory\shell\{MENU_KEY}", "ZeroTrace", dir_actions)
    _write_cascade(root, classes + rf"\{APP_PROG_ID}\shell\{MENU_KEY}", "ZeroTrace", container_actions)
    _write_cascade(root, classes + rf"\*\shell\ZTMessenger", "ZT Messenger", ztm_actions)
    _write_cascade(root, classes + rf"\Directory\shell\ZTMessenger", "ZT Messenger", ztm_actions)

    # Keep explicit open command as default for double click.
    with _open_key(root, classes + rf"\{APP_PROG_ID}\shell") as key:
        _set_value(key, "", "open")

    notify_shell_changed()


def uninstall_context_menu() -> None:
    _require_windows()
    import winreg
    root = winreg.HKEY_CURRENT_USER
    classes = r"Software\Classes"
    for path in (
        classes + rf"\*\shell\{MENU_KEY}",
        classes + rf"\Directory\shell\{MENU_KEY}",
        classes + rf"\*\shell\ZTMessenger",
        classes + rf"\Directory\shell\ZTMessenger",
        classes + rf"\{APP_PROG_ID}",
        classes + rf"\{APP_EXT}",
    ):
        _delete_tree(root, path)
    notify_shell_changed()


def is_installed() -> bool:
    if not is_windows():
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{APP_EXT}") as key:
            value, _ = winreg.QueryValueEx(key, "")
        return value == APP_PROG_ID
    except Exception:
        return False


def integration_status_text() -> str:
    if not is_windows():
        return "Системная интеграция доступна только на Windows."
    return "Установлено" if is_installed() else "Не установлено"


def open_settings_location() -> None:
    from zerotrace_settings import app_data_dir
    path = str(app_data_dir())
    if sys.platform.startswith("win"):
        os.startfile(path)  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])
