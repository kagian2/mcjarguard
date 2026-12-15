"""Desktop integration: right-click / "Open With" menu, start at login, app shortcut, launcher pre-launch command.

Windows: per-user registry keys (HKCU). Linux: XDG .desktop files plus Nautilus / Nemo / Dolphin actions.
macOS: an app bundle in ~/Applications (Finder "Open With" and Dock drag-and-drop) and a LaunchAgent.
Everything is per-user, needs no admin rights and can be removed again from the app.
"""
from __future__ import annotations

import os
import plistlib
import shlex
import stat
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
    if sys.platform == "darwin":
        return os.path.exists(_MAC_APP)
    if sys.platform != "win32":
        return any(os.path.exists(p) for p in _linux_menu_files())
    w = _reg()
    try:
        with w.OpenKey(w.HKEY_CURRENT_USER, _MENU_KEYS[0][0] + r"\command") as k:
            return bool(w.QueryValueEx(k, "")[0])
    except OSError:
        return False


def install_context_menu() -> None:
    if sys.platform == "darwin":
        install_shortcut()
        return
    if sys.platform != "win32":
        _linux_install_menu()
        return
    for key, arg in _MENU_KEYS:
        _set(key, {"": "Scan with MCJarGuard", "Icon": ICON})
        _set(key + r"\command", {"": cmdline() + f' "{arg}"'})


def remove_context_menu() -> None:
    if sys.platform == "darwin":
        remove_shortcut()
        return
    if sys.platform != "win32":
        for p in _linux_menu_files():
            try:
                os.remove(p)
            except OSError:
                pass
        _refresh_linux()
        return
    for key, _ in _MENU_KEYS:
        _delete_tree(key)


# --------------------------------------------------------------------------- start with Windows
_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_enabled() -> bool:
    if sys.platform == "darwin":
        return os.path.exists(_MAC_AGENT)
    if sys.platform != "win32":
        return os.path.exists(_XDG_AUTOSTART)
    w = _reg()
    try:
        with w.OpenKey(w.HKEY_CURRENT_USER, _RUN) as k:
            return bool(w.QueryValueEx(k, APP_KEY)[0])
    except OSError:
        return False


def set_autostart(on: bool) -> None:
    if sys.platform == "darwin":
        if on:
            os.makedirs(os.path.dirname(_MAC_AGENT), exist_ok=True)
            with open(_MAC_AGENT, "wb") as f:
                plistlib.dump({"Label": "app.mcjarguard.watch", "ProgramArguments": command("watch", console=True),
                               "RunAtLoad": True, "KeepAlive": False, "ProcessType": "Interactive"}, f)
        else:
            _rm(_MAC_AGENT)
        return
    if sys.platform != "win32":
        if on:
            _write(_XDG_AUTOSTART, _desktop_entry("MCJarGuard protection", "watch",
                                                  extra="X-GNOME-Autostart-enabled=true\nNoDisplay=true\n"))
        else:
            _rm(_XDG_AUTOSTART)
        return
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
    if sys.platform == "win32":
        subprocess.Popen(command("watch"), creationflags=0x00000008 | 0x00000200,  # DETACHED | NEW_PROCESS_GROUP
                         close_fds=True, cwd=ROOT)
    else:
        subprocess.Popen(command("watch", console=True), start_new_session=True, close_fds=True, cwd=ROOT,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# --------------------------------------------------------------------------- Linux / macOS helpers
_HOME = os.path.expanduser("~")
_XDG_DATA = os.environ.get("XDG_DATA_HOME") or os.path.join(_HOME, ".local", "share")
_XDG_CONFIG = os.environ.get("XDG_CONFIG_HOME") or os.path.join(_HOME, ".config")
_XDG_AUTOSTART = os.path.join(_XDG_CONFIG, "autostart", "mcjarguard-protection.desktop")
_XDG_APP = os.path.join(_XDG_DATA, "applications", "mcjarguard.desktop")
_MAC_APP = os.path.join(_HOME, "Applications", "MCJarGuard.app")
_MAC_AGENT = os.path.join(_HOME, "Library", "LaunchAgents", "app.mcjarguard.watch.plist")
_MIME = "application/java-archive;application/x-java-archive;application/x-modrinth-modpack+zip;application/zip;"
PNG = os.path.join(PKG, "assets", "icon-256.png")


def _write(path: str, text: str, executable: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if executable:
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _rm(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _sh(*args: str) -> str:
    return " ".join(shlex.quote(a) for a in command(*args, console=True))


def _exec(*args: str) -> str:
    """Exec= value per the Desktop Entry spec: double quotes only, with `"` `$` `\\` and backtick escaped inside,
    then the string-value escape for backslashes, and % doubled (field codes)."""
    out = []
    for a in command(*args, console=True):
        if a and not any(c in a for c in ' \t\n"\'\\><~|&;$*?#()`='):
            out.append(a.replace("%", "%%"))
            continue
        q = "".join("\\" + c if c in '"`$\\' else c for c in a)
        out.append('"' + q.replace("\\", "\\\\").replace("%", "%%") + '"')
    return " ".join(out)


def _desktop_entry(name: str, *args: str, extra: str = "", files: bool = False) -> str:
    return ("[Desktop Entry]\nType=Application\nVersion=1.0\n"
            f"Name={name}\nComment=Check Minecraft mods, plugins and modpacks for malware\n"
            f"Exec={_exec(*args)}{' %F' if files else ''}\nIcon={PNG}\nTerminal=false\n"
            "Categories=Utility;Security;Game;\n" + extra)


def _linux_menu_files() -> list[str]:
    return [_XDG_APP,
            os.path.join(_XDG_DATA, "nautilus", "scripts", "Scan with MCJarGuard"),
            os.path.join(_XDG_DATA, "nemo", "actions", "mcjarguard.nemo_action"),
            os.path.join(_XDG_DATA, "kio", "servicemenus", "mcjarguard.desktop"),
            os.path.join(_XDG_DATA, "kservices5", "ServiceMenus", "mcjarguard.desktop")]


def _linux_install_menu() -> None:
    app, nautilus, nemo, kio6, kio5 = _linux_menu_files()
    # app menu entry + "Open With" for jars and modpacks
    _write(app, _desktop_entry("MCJarGuard", files=True, extra=f"MimeType={_MIME}\nStartupWMClass=MCJarGuard\n"))
    # GNOME Files (Nautilus): Scripts > Scan with MCJarGuard
    _write(nautilus, "#!/bin/sh\n# MCJarGuard: scan the selected files\n"
                     "IFS='\n'\nexec " + _sh() + " $NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\n", executable=True)
    # Cinnamon (Nemo)
    _write(nemo, "[Nemo Action]\nName=Scan with MCJarGuard\nComment=Check for Minecraft malware\n"
                 f"Exec={_exec()} %F\nIcon-Name={PNG}\nSelection=Any\nExtensions=jar;mrpack;zip;dir;\n")
    # KDE (Dolphin), Plasma 6 and 5
    menu = ("[Desktop Entry]\nType=Service\nMimeType=application/java-archive;application/zip;"
            "application/x-modrinth-modpack+zip;inode/directory;\nActions=scan\n"
            "X-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\n[Desktop Action scan]\nName=Scan with MCJarGuard\n"
            f"Icon={PNG}\nExec={_exec()} %F\n")
    _write(kio6, menu, executable=True)
    _write(kio5, menu, executable=True)
    _refresh_linux()


def _refresh_linux() -> None:
    for cmd in (["update-desktop-database", os.path.dirname(_XDG_APP)],):
        try:
            subprocess.run(cmd, timeout=15, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            pass


def shortcut_installed() -> bool:
    if sys.platform == "darwin":
        return os.path.exists(_MAC_APP)
    if sys.platform != "win32":
        return os.path.exists(_XDG_APP)
    return True


def install_shortcut() -> None:
    """Linux: app-menu entry. macOS: ~/Applications/MCJarGuard.app (Launchpad, Dock, Finder 'Open With')."""
    if sys.platform != "darwin":
        if sys.platform != "win32":
            _write(_XDG_APP, _desktop_entry("MCJarGuard", files=True,
                                            extra=f"MimeType={_MIME}\nStartupWMClass=MCJarGuard\n"))
            _refresh_linux()
        return
    contents = os.path.join(_MAC_APP, "Contents")
    os.makedirs(os.path.join(contents, "MacOS"), exist_ok=True)
    os.makedirs(os.path.join(contents, "Resources"), exist_ok=True)
    icon = "mcjarguard.icns"
    try:
        from PIL import Image
        Image.open(os.path.join(PKG, "assets", "icon-256.png")).save(os.path.join(contents, "Resources", icon))
    except Exception:  # noqa: BLE001 - Pillow missing or no ICNS support: the app just has the default icon
        icon = ""
    info = {
        "CFBundleName": "MCJarGuard", "CFBundleDisplayName": "MCJarGuard", "CFBundleIdentifier": "app.mcjarguard",
        "CFBundleExecutable": "MCJarGuard", "CFBundlePackageType": "APPL", "CFBundleShortVersionString": _version(),
        "LSMinimumSystemVersion": "10.13", "NSHighResolutionCapable": True,
        "CFBundleDocumentTypes": [{
            "CFBundleTypeName": "Minecraft mod or modpack", "CFBundleTypeRole": "Viewer", "LSHandlerRank": "Alternate",
            "CFBundleTypeExtensions": ["jar", "mrpack", "zip", "litemod"],
            "LSItemContentTypes": ["com.sun.java-archive", "public.zip-archive", "public.data"]},
            {"CFBundleTypeName": "Folder", "CFBundleTypeRole": "Viewer", "LSHandlerRank": "Alternate",
             "LSItemContentTypes": ["public.folder"]}],
    }
    if icon:
        info["CFBundleIconFile"] = icon
    with open(os.path.join(contents, "Info.plist"), "wb") as f:
        plistlib.dump(info, f)
    # exec keeps the same process, so Finder's "open document" events reach Tk (::tk::mac::OpenDocument)
    _write(os.path.join(contents, "MacOS", "MCJarGuard"),
           "#!/bin/sh\ncd " + shlex.quote(ROOT) + "\nexec " + _sh() + ' "$@"\n', executable=True)
    try:
        subprocess.run(["/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/"
                        "Support/lsregister", "-f", _MAC_APP], timeout=20, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        pass


def remove_shortcut() -> None:
    if sys.platform == "darwin":
        import shutil
        shutil.rmtree(_MAC_APP, ignore_errors=True)
    elif sys.platform != "win32":
        _rm(_XDG_APP)
        _refresh_linux()


def _version() -> str:
    from . import VERSION
    return VERSION


def menu_label() -> str:
    """What the right-click integration is called on this system (for the settings window)."""
    if sys.platform == "darwin":
        return 'Add MCJarGuard to Applications and Finder\'s "Open With" menu'
    if sys.platform != "win32":
        return 'Add "Scan with MCJarGuard" to the file manager and the app menu'
    return 'Add "Scan with MCJarGuard" to the right-click menu'


def menu_note() -> str:
    if sys.platform == "darwin":
        return "Right-click a .jar, modpack or folder > Open With > MCJarGuard, or drop files on its Dock icon."
    if sys.platform != "win32":
        return ("Works in GNOME Files (Scripts menu), Nemo, Dolphin, and every file manager's \"Open With\". "
                "You may need to restart the file manager once.")
    return "For .jar, .mrpack and .zip files and folders. On Windows 11 it is under 'Show more options'."


def autostart_label() -> str:
    return {"win32": "starts with Windows", "darwin": "starts when you log in"}.get(sys.platform,
                                                                                    "starts when you log in")


# --------------------------------------------------------------------------- launchers
LAUNCHERS = [
    ("Prism Launcher / MultiMC / PolyMC",
     "Settings > Custom commands > Pre-launch command (or per instance: Edit > Settings > Custom commands)."),
    ("Modrinth App", "Settings > Default instance options > Hooks > Pre launch (or per instance: Options > Hooks)."),
    ("ATLauncher", "Settings > Commands > tick 'Enable commands' > Pre launch command."),
]


def prelaunch_command() -> str:
    return cmdline("prelaunch")
