"""Windows integration: Explorer right-click menu, start with Windows, launcher pre-launch command.

Everything is per-user (HKCU) - no admin rights needed, and everything can be removed again from the app.
"""
from __future__ import annotations

import os
import subprocess
import sys

PKG = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(PKG)
PYW = os.path.join(ROOT, "MCJarGuard.pyw")
ICON = os.path.join(PKG, "assets", "mcjarguard.ico")
APP_KEY = "MCJarGuard"


def pythonw() -> str:
    exe = sys.executable
    d, b = os.path.split(exe)
    if b.lower() == "python.exe" and os.path.exists(os.path.join(d, "pythonw.exe")):
        return os.path.join(d, "pythonw.exe")
    return exe


def command(*args: str, console: bool = False) -> list[str]:
    """Command line that starts MCJarGuard with the same Python that is running now."""
    py = sys.executable if console else pythonw()
    if os.path.exists(PYW):
        return [py, PYW, *args]
    return [py, "-m", "mcjarguard", *args]


def cmdline(*args: str, console: bool = False) -> str:
    return subprocess.list2cmdline(command(*args, console=console))


# --------------------------------------------------------------------------- registry helpers
def _reg():
    import winreg  # noqa: windows only
    return winreg


def _set(path: str, values: dict) -> None:
    w = _reg()
    with w.CreateKey(w.HKEY_CURRENT_USER, path) as k:
        for name, v in values.items():
            w.SetValueEx(k, name, 0, w.REG_SZ, v)


def _delete_tree(path: str) -> None:
    w = _reg()
    try:
        with w.OpenKey(w.HKEY_CURRENT_USER, path, 0, w.KEY_ALL_ACCESS) as k:
            while True:
                try:
                    sub = w.EnumKey(k, 0)
                except OSError:
                    break
                _delete_tree(path + "\\" + sub)
        w.DeleteKey(w.HKEY_CURRENT_USER, path)
    except FileNotFoundError:
        pass


# --------------------------------------------------------------------------- Explorer menu
_MENU_KEYS = [
    (r"Software\Classes\SystemFileAssociations\.jar\shell\MCJarGuard", "%1"),
    (r"Software\Classes\SystemFileAssociations\.mrpack\shell\MCJarGuard", "%1"),
    (r"Software\Classes\SystemFileAssociations\.zip\shell\MCJarGuard", "%1"),
    (r"Software\Classes\Directory\shell\MCJarGuard", "%1"),
    (r"Software\Classes\Directory\Background\shell\MCJarGuard", "%V"),
]


def context_menu_installed() -> bool:
    if sys.platform != "win32":
        return False
    w = _reg()
    try:
        with w.OpenKey(w.HKEY_CURRENT_USER, _MENU_KEYS[0][0] + r"\command") as k:
            return bool(w.QueryValueEx(k, "")[0])
    except OSError:
        return False


def install_context_menu() -> None:
    for key, arg in _MENU_KEYS:
        _set(key, {"": "Scan with MCJarGuard", "Icon": ICON})
        _set(key + r"\command", {"": cmdline() + f' "{arg}"'})


def remove_context_menu() -> None:
    for key, _ in _MENU_KEYS:
        _delete_tree(key)


# --------------------------------------------------------------------------- start with Windows
_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_enabled() -> bool:
    if sys.platform != "win32":
        return False
    w = _reg()
    try:
        with w.OpenKey(w.HKEY_CURRENT_USER, _RUN) as k:
            return bool(w.QueryValueEx(k, APP_KEY)[0])
    except OSError:
        return False


def set_autostart(on: bool) -> None:
    w = _reg()
    with w.CreateKey(w.HKEY_CURRENT_USER, _RUN) as k:
        if on:
            w.SetValueEx(k, APP_KEY, 0, w.REG_SZ, cmdline("watch"))
        else:
            try:
                w.DeleteValue(k, APP_KEY)
            except FileNotFoundError:
                pass


def start_watcher() -> None:
    flags = 0x00000008 | 0x00000200 if sys.platform == "win32" else 0  # DETACHED_PROCESS | NEW_PROCESS_GROUP
    subprocess.Popen(command("watch"), creationflags=flags, close_fds=True, cwd=ROOT)


# --------------------------------------------------------------------------- launchers
LAUNCHERS = [
    ("Prism Launcher / MultiMC / PolyMC",
     "Settings > Custom commands > Pre-launch command (or per instance: Edit > Settings > Custom commands)."),
    ("Modrinth App", "Settings > Default instance options > Hooks > Pre launch (or per instance: Options > Hooks)."),
    ("ATLauncher", "Settings > Commands > tick 'Enable commands' > Pre launch command."),
]


def prelaunch_command() -> str:
    return cmdline("prelaunch")
