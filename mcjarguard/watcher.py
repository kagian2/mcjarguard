"""Background protection: a tray icon that scans every new jar that lands in a mods / plugins / Downloads folder.

    pythonw MCJarGuard.pyw watch

Polls the folders every few seconds (no driver, no admin rights). A file is scanned once it has stopped growing, so
half-finished downloads are skipped. Threats raise a Windows notification and can be quarantined automatically.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time

from . import VERSION
from . import engine as E
from . import settings as S

POLL = 3.0
PARTIAL = (".part", ".crdownload", ".tmp", ".download", ".partial")
log = logging.getLogger("mcjarguard.watch")


# --------------------------------------------------------------------------- single instance
_lock_fh = None


def _lock_path() -> str:
    return os.path.join(E.data_dir(), "watcher.lock")


def _try_lock():
    fh = open(_lock_path(), "a+")
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


def is_running() -> bool:
    fh = _try_lock()
    if fh is None:
        return True
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    finally:
        fh.close()
    return False


def stop_running() -> None:
    """Ask a running watcher to quit (it polls for this file)."""
    try:
        open(os.path.join(E.data_dir(), "watcher.stop"), "w").close()
    except OSError:
        pass


# --------------------------------------------------------------------------- folders
def watch_roots(cfg: dict) -> list[tuple[str, str, bool]]:
    """(label, folder, recursive)."""
    from .locations import detect_locations
    out = []
    for label, p in detect_locations():
        if label == "Downloads":
            if cfg.get("watch_downloads", True):
                out.append((label, p, False))
        elif "versions" not in label:
            out.append((label, p, True))
            plugins = os.path.join(os.path.dirname(p), "plugins")
            if os.path.isdir(plugins):
                out.append((label + " plugins", plugins, True))
    for p in cfg.get("watch_folders") or []:
        if os.path.isdir(p):
            out.append(("Custom", p, True))
    return out


def _list(root: str, recursive: bool, cfg: dict | None = None) -> dict[str, tuple[int, float]]:
    from . import exclusions as X
    cfg = cfg or {}
    out = {}
    if X.is_excluded(root, cfg):
        return out
    if recursive:
        it = (os.path.join(r, f) for r, _d, fs in os.walk(root) for f in fs)
    else:
        try:
            it = (e.path for e in os.scandir(root) if e.is_file())
        except OSError:
            return out
    for p in it:
        if E.is_scannable(p) and not p.lower().endswith(PARTIAL) and not X.is_excluded(p, cfg):
            try:
                st = os.stat(p)
                out[p] = (st.st_size, st.st_mtime)
            except OSError:
                pass
    return out


# --------------------------------------------------------------------------- watcher
class Watcher:
    def __init__(self, notify=None):
        self.notify = notify or (lambda title, msg: None)
        self.cfg = S.load()
        self.paused = False
        self.stop = threading.Event()
        self.known: dict[str, tuple[int, float]] = {}
        self.pending: dict[str, tuple[tuple[int, float], int]] = {}
        self.roots: list[tuple[str, str, bool]] = []
        self.cache = E.ScanCache()
        self.last_roots = 0.0
        self.threats_seen: set[str] = set()
        self.status = "Starting..."

    def _refresh_roots(self):
        self.cfg = S.load()
        self.roots = watch_roots(self.cfg)
        self.last_roots = time.time()

    def snapshot(self) -> dict[str, tuple[int, float]]:
        cur = {}
        for _label, p, rec in self.roots:
            cur.update(_list(p, rec, self.cfg))
        return cur

    def scan_paths(self, paths: list[str], origin: str = "watcher", announce_clean: bool = False, full: bool = False):
        reps = []
        for p in paths:
            r = self.cache.get(p)
            if r is None:
                r = E.scan_file(p)
                if not r.errors:
                    self.cache.put(p, r)
            reps.append(r)
        self.cache.save()
        if reps:
            try:
                from . import online
                online.enrich(reps, self.cfg)
            except Exception as ex:
                log.warning("online checks failed: %s", ex)
        bad = [r for r in reps if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"]]
        if reps and (full or bad):   # keep the history for full checks and threats, not every new download
            try:
                from . import history
                history.save(reps, [p for _l, p, _r in self.roots] if full else [os.path.dirname(p) for p in paths],
                             0.0, origin)
            except OSError:
                pass
        for r in bad:
            key = r.sha256 + r.path
            if key in self.threats_seen:
                continue
            self.threats_seen.add(key)
            what = ", ".join(r.threats) or r.verdict.title()
            log.warning("THREAT %s: %s (%s)", r.verdict, r.path, what)
            moved = False
            if self.cfg.get("watch_auto_quarantine") and os.path.exists(r.path):
                try:
                    from . import quarantine as Q
                    Q.quarantine(r.path, r.sha256, r.verdict, list(r.threats))
                    moved = True
                except OSError as ex:
                    log.error("quarantine failed: %s", ex)
            self.notify(f"Malware blocked: {r.name}" if moved else f"Dangerous file: {r.name}",
                        f"{what}. " + ("Moved to quarantine." if moved else
                                       "Open MCJarGuard to quarantine it. Don't start Minecraft with it."))
        for r in reps:
            log.info("%s %s", r.verdict, r.path)
        if announce_clean and not bad:
            self.notify("MCJarGuard", f"Checked {len(reps)} files: no malware found.")
        return reps

    def tick(self):
        if time.time() - self.last_roots > 60:
            self._refresh_roots()
        cur = self.snapshot()
        ready = []
        for p, sig in cur.items():
            if self.known.get(p) == sig:
                continue
            prev = self.pending.get(p)
            if prev and prev[0] == sig:
                if prev[1] >= 1:           # unchanged for one full poll: the download / copy has finished
                    ready.append(p)
                    self.pending.pop(p, None)
                    self.known[p] = sig
                else:
                    self.pending[p] = (sig, prev[1] + 1)
            else:
                self.pending[p] = (sig, 0)
        for p in list(self.known):
            if p not in cur:
                self.known.pop(p, None)
        if ready and not self.paused:
            self.status = f"Checking {len(ready)} new file(s)..."
            self.scan_paths(ready)
        self.status = "Paused" if self.paused else f"Watching {len(self.roots)} folders"

    def daily(self):
        if not self.cfg.get("auto_update_signatures", True):
            return
        from . import updates
        if updates.due(self.cfg, "signatures_checked"):
            try:
                msg = updates.update_signatures()
                log.info(msg)
                E.init_engine()
                self.cache = E.ScanCache()
            except Exception as ex:
                log.warning("signature update failed: %s", ex)
        if self.cfg.get("check_app_updates", True) and updates.due(self.cfg, "last_update_check"):
            try:
                S.update(last_update_check=time.time())
                new = updates.check_app_update()
                if new and S.load().get("notified_version") != new[0]:
                    S.update(notified_version=new[0])
                    self.notify("MCJarGuard update", f"Version {new[0]} is available. Open MCJarGuard to get it.")
            except Exception as ex:
                log.debug("update check failed: %s", ex)

    def run(self):
        stopfile = os.path.join(E.data_dir(), "watcher.stop")
        self._refresh_roots()
        self.daily()
        first = self.snapshot()
        # first run: check what is already there (cached results make this instant after the first time)
        self.scan_paths(sorted(first), origin="watcher", full=True)
        self.known = dict(first)
        last_daily = time.time()
        while not self.stop.wait(POLL):
            if os.path.exists(stopfile):
                try:
                    os.remove(stopfile)
                except OSError:
                    pass
                break
            try:
                self.tick()
            except Exception as ex:   # never die silently in the background
                log.exception("watch tick failed: %s", ex)
            if time.time() - last_daily > 3600:
                last_daily = time.time()
                self.daily()


def _setup_log():
    d = os.path.join(E.data_dir(), "logs")
    os.makedirs(d, exist_ok=True)
    from logging.handlers import RotatingFileHandler
    h = RotatingFileHandler(os.path.join(d, "watcher.log"), maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)


def run() -> int:
    global _lock_fh
    _lock_fh = _try_lock()
    if _lock_fh is None:
        return 0      # already running
    _setup_log()
    try:
        os.remove(os.path.join(E.data_dir(), "watcher.stop"))
    except OSError:
        pass
    E.init_engine()
    try:
        import pystray
        from PIL import Image
    except ImportError:
        try:
            import tkinter as tk
            from tkinter import messagebox
            tk.Tk().withdraw()
            messagebox.showwarning("MCJarGuard", "Background protection needs two small libraries (pystray, Pillow).\n\n"
                                                 "Run install.bat in the MCJarGuard folder, then try again.")
        except Exception:
            pass
        return 1
    from .integrate import command

    icon_ref = {}

    def notify(title, msg):
        ic = icon_ref.get("icon")
        if ic is not None:
            try:
                ic.notify(msg[:250], title[:60])
            except Exception:
                pass

    w = Watcher(notify)
    log.info("MCJarGuard %s background protection started", VERSION)

    def open_app(_icon=None, _item=None):
        subprocess.Popen(command())

    def scan_now(_icon=None, _item=None):
        def job():
            w.scan_paths(sorted(w.snapshot()), origin="watcher", announce_clean=True, full=True)
        threading.Thread(target=job, daemon=True).start()

    def toggle_pause(_icon, _item):
        w.paused = not w.paused

    def quit_(icon, _item):
        w.stop.set()
        icon.stop()

    img = Image.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "icon-64.png"))
    menu = pystray.Menu(
        pystray.MenuItem("Open MCJarGuard", open_app, default=True),
        pystray.MenuItem("Check all my mods now", scan_now),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda _i: w.status, None, enabled=False),
        pystray.MenuItem("Pause protection", toggle_pause, checked=lambda _i: w.paused),
        pystray.MenuItem("Turn off protection", quit_),
    )
    icon = pystray.Icon("MCJarGuard", img, "MCJarGuard - protecting your mods", menu)
    icon_ref["icon"] = icon

    def worker():
        try:
            w.run()
        finally:
            icon.stop()
    icon.run(setup=lambda ic: (setattr(ic, "visible", True), threading.Thread(target=worker, daemon=True).start()))
    log.info("background protection stopped")
    return 0
