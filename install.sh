#!/bin/sh
# MCJarGuard setup for Linux and macOS: installs the optional libraries and adds MCJarGuard to your desktop
# (app menu / Applications, "Open With", file-manager right-click). Nothing needs root.
#   sh install.sh            install
#   sh install.sh --remove   remove the desktop integration again
set -e
cd "$(dirname "$0")"

PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    PY="$c"; break
  fi
done
if [ -z "$PY" ]; then
  echo "MCJarGuard needs Python 3.10 or newer."
  echo "  Debian/Ubuntu: sudo apt install python3 python3-tk python3-venv"
  echo "  Fedora:        sudo dnf install python3 python3-tkinter"
  echo "  Arch:          sudo pacman -S python tk"
  echo "  macOS:         install Python from https://www.python.org/downloads/ (includes Tk)"
  exit 1
fi

if [ "$1" = "--remove" ]; then
  "$PY" -c 'from mcjarguard import integrate as I; I.remove_context_menu(); I.remove_shortcut(); I.set_autostart(False)'
  echo "Removed MCJarGuard from your desktop. Delete this folder to remove it completely."
  exit 0
fi

if ! "$PY" -c 'import tkinter' 2>/dev/null; then
  echo "Python's Tk module is missing (needed for the window):"
  echo "  Debian/Ubuntu: sudo apt install python3-tk     Fedora: sudo dnf install python3-tkinter     Arch: sudo pacman -S tk"
  exit 1
fi

# A private virtual environment avoids "externally-managed-environment" errors on modern distros.
VENV=".venv"
if [ ! -x "$VENV/bin/python" ]; then
  "$PY" -m venv "$VENV" 2>/dev/null || { echo "Could not create a virtual environment (Debian/Ubuntu: sudo apt install python3-venv)."; exit 1; }
fi
VPY="$VENV/bin/python"
"$VPY" -m pip install --quiet --upgrade --disable-pip-version-check pip
"$VPY" -m pip install --quiet --disable-pip-version-check -r requirements.txt || \
  echo "Some optional libraries failed to install; MCJarGuard still works without them."

"$VPY" - <<'PYEOF'
for mod, what in (("yara", "YARA rules"), ("tkinterdnd2", "drag and drop"), ("pystray", "tray protection"),
                  ("PIL", "tray icon")):
    try:
        __import__(mod)
        print(f"  [ok] {what}")
    except Exception:
        print(f"  [--] {what} not available")
from mcjarguard import integrate as I
I.install_shortcut()
I.install_context_menu()
import sys
print()
print("MCJarGuard is in your " + ("Applications folder (and Finder's Open With menu)." if sys.platform == "darwin"
                                  else "app menu and your file manager's right-click menu."))
PYEOF

cat > mcjarguard.sh <<SHEOF
#!/bin/sh
# Starts MCJarGuard with its private Python environment. Pass files or folders to scan them.
exec "$(pwd)/$VENV/bin/python" "$(pwd)/MCJarGuard.pyw" "\$@"
SHEOF
chmod +x mcjarguard.sh
echo "Start it from the menu, or run ./mcjarguard.sh (command line: $VPY -m mcjarguard --help)."
