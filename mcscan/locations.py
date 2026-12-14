"""Auto-detect Minecraft mod / plugin folders for every common launcher."""
from __future__ import annotations

import glob
import os
import sys


def _home(*p):
    return os.path.join(os.path.expanduser("~"), *p)


def detect_locations() -> list[tuple[str, str]]:
    appdata = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    cands: list[tuple[str, str]] = []

    def add(label, pattern):
        for p in sorted(glob.glob(pattern)):
            if os.path.isdir(p):
                inst = os.path.basename(os.path.dirname(p)) if "*" in pattern else ""
                if inst in (".minecraft", "minecraft"):
                    inst = os.path.basename(os.path.dirname(os.path.dirname(p)))
                cands.append((f"{label}{' - ' + inst if inst else ''}", p))

    if sys.platform == "win32":
        mc = os.path.join(appdata, ".minecraft")
    elif sys.platform == "darwin":
        mc = _home("Library", "Application Support", "minecraft")
    else:
        mc = _home(".minecraft")
    add("Minecraft", os.path.join(mc, "mods"))
    add("Minecraft (versions)", os.path.join(mc, "versions"))
    roots = [appdata, local, _home(".local", "share"), _home("Library", "Application Support")]
    for root in filter(None, roots):
        add("Prism", os.path.join(root, "PrismLauncher", "instances", "*", ".minecraft", "mods"))
        add("Prism", os.path.join(root, "PrismLauncher", "instances", "*", "minecraft", "mods"))
        add("PolyMC", os.path.join(root, "PolyMC", "instances", "*", ".minecraft", "mods"))
        add("MultiMC", os.path.join(root, "MultiMC", "instances", "*", ".minecraft", "mods"))
        add("Modrinth App", os.path.join(root, "ModrinthApp", "profiles", "*", "mods"))
        add("Modrinth App", os.path.join(root, "com.modrinth.theseus", "profiles", "*", "mods"))
        add("GDLauncher", os.path.join(root, "gdlauncher_next", "instances", "*", "mods"))
        add("GDLauncher", os.path.join(root, "gdlauncher_carbon", "data", "instances", "*", "instance", "mods"))
        add("ATLauncher", os.path.join(root, "ATLauncher", "instances", "*", "mods"))
        add("Feather", os.path.join(root, ".feather", "user-mods", "*"))
    add("CurseForge", _home("curseforge", "minecraft", "Instances", "*", "mods"))
    add("CurseForge", _home("Documents", "Curse", "Minecraft", "Instances", "*", "mods"))
    add("Lunar Client", _home(".lunarclient", "profiles", "*", "mods", "*"))
    add("Downloads", _home("Downloads"))
    # dedupe by path
    seen = set()
    out = []
    for label, p in cands:
        ap = os.path.abspath(p)
        if ap not in seen:
            seen.add(ap)
            out.append((label, ap))
    return out
