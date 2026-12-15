"""Launcher pre-launch hook: check an instance's mods before Minecraft starts.

    pythonw MCJarGuard.pyw prelaunch [instance folder]

Prism Launcher / MultiMC / PolyMC set INST_MC_DIR; other launchers run the hook inside the instance folder. Exit
code 0 lets the game start, 1 makes the launcher cancel the launch. Anything unexpected exits 0: a broken hook must
never stop people from playing.
"""
from __future__ import annotations

import logging
import os

import threading
import time

from . import engine as E

log = logging.getLogger("mcjarguard.prelaunch")


def _instance_dir(argv: list[str]) -> str | None:
    cands = [a for a in argv if a and not a.startswith("-")]
    cands += [os.environ.get("INST_MC_DIR", ""), os.environ.get("INST_DIR", ""), os.getcwd()]
    for c in cands:
        c = os.path.expandvars(c.strip('"'))
        if not c or not os.path.isdir(c):
            continue
        for sub in ("", ".minecraft", "minecraft"):
            d = os.path.join(c, sub) if sub else c
            if os.path.isdir(os.path.join(d, "mods")) or os.path.isdir(os.path.join(d, "plugins")):
                return d
    return None


def _targets(inst: str) -> list[str]:
    folders = [os.path.join(inst, f) for f in ("mods", "plugins", "coremods") if os.path.isdir(os.path.join(inst, f))]
    return E.collect_targets(folders)


def _setup_log():
    d = os.path.join(E.data_dir(), "logs")
    os.makedirs(d, exist_ok=True)
    h = logging.FileHandler(os.path.join(d, "prelaunch.log"), encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)


def run(argv: list[str]) -> int:
    try:
        _setup_log()
        inst = _instance_dir(argv)
        if not inst:
            log.info("no instance folder found (args %s, cwd %s) - letting the game start", argv, os.getcwd())
            return 0
        targets = _targets(inst)
        if not targets:
            return 0
        return _check(inst, targets)
    except Exception as ex:   # never block a launch because of our own bug
        log.exception("prelaunch failed: %s", ex)
        return 0


def _check(inst: str, targets: list[str]) -> int:
    import tkinter as tk
    from tkinter import ttk
    from . import settings as S

    E.init_engine()
    cfg = S.load()
    res: dict = {"reports": [], "done": False}

    def work():
        try:
            reps = list(E.scan_many(targets, use_cache=True))
            if cfg.get("malwarebazaar_key"):
                from . import online
                online.enrich(reps, {"online_modrinth": False, "malwarebazaar_key": cfg["malwarebazaar_key"]})
            res["reports"] = reps
        except Exception as ex:
            log.exception("scan failed: %s", ex)
        res["done"] = True

    th = threading.Thread(target=work, daemon=True)
    t0 = time.time()
    th.start()
    th.join(0.8)          # cached results: done before any window is needed
    root = None
    if not res["done"]:
        root = tk.Tk()
        root.title("MCJarGuard")
        root.resizable(False, False)
        root.attributes("-topmost", True)
        f = ttk.Frame(root, padding=18)
        f.pack()
        ttk.Label(f, text=f"Checking {len(targets)} mods before Minecraft starts...").pack(anchor="w")
        bar = ttk.Progressbar(f, mode="indeterminate", length=320)
        bar.pack(pady=(10, 0))
        bar.start(12)

        def poll():
            if res["done"]:
                root.quit()
            else:
                root.after(100, poll)
        root.after(100, poll)
        root.mainloop()
        root.destroy()
    th.join()
    reps = res["reports"]
    bad = [r for r in reps if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"]]
    log.info("%s: %d files in %.1fs, %d threat(s)", inst, len(reps), time.time() - t0, len(bad))
    if not bad:
        return 0
    return _ask(bad)


def _ask(bad) -> int:
    import tkinter as tk
    from tkinter import ttk
    from . import quarantine as Q

    choice = {"code": 1}
    root = tk.Tk()
    root.title("MCJarGuard stopped the launch")
    root.attributes("-topmost", True)
    root.resizable(False, False)
    f = ttk.Frame(root, padding=20)
    f.pack(fill="both")
    ttk.Label(f, text=f"{len(bad)} dangerous {'file was' if len(bad) == 1 else 'files were'} found in this instance",
              font=("Segoe UI Semibold", 12)).pack(anchor="w")
    ttk.Label(f, text="Starting Minecraft would run it. It can steal your accounts or take over your PC.",
              wraplength=460).pack(anchor="w", pady=(4, 10))
    for r in bad[:8]:
        ttk.Label(f, text=f"•  {r.name}  -  {', '.join(r.threats) or r.verdict.title()}", wraplength=460).pack(anchor="w")
    if len(bad) > 8:
        ttk.Label(f, text=f"...and {len(bad) - 8} more").pack(anchor="w")
    bf = ttk.Frame(f)
    bf.pack(fill="x", pady=(16, 0))

    def quarantine_and_play():
        for r in bad:
            try:
                if os.path.exists(r.path):
                    Q.quarantine(r.path, r.sha256, r.verdict, list(r.threats))
                    log.warning("quarantined %s", r.path)
            except OSError as ex:
                log.error("quarantine failed for %s: %s", r.path, ex)
                choice["code"] = 1
                root.destroy()
                return
        choice["code"] = 0
        root.destroy()

    def cancel():
        choice["code"] = 1
        root.destroy()

    def play_anyway():
        log.warning("user chose to launch anyway with %d threat(s)", len(bad))
        choice["code"] = 0
        root.destroy()

    ttk.Button(bf, text="Quarantine and play", command=quarantine_and_play).pack(side="left")
    ttk.Button(bf, text="Don't play", command=cancel).pack(side="left", padx=8)
    ttk.Button(bf, text="Play anyway", command=play_anyway).pack(side="right")
    root.protocol("WM_DELETE_WINDOW", cancel)
    root.mainloop()
    return choice["code"]
