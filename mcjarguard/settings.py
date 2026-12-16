"""Settings shared by the app, the background watcher, the CLI and the launcher hook (%APPDATA%/MCJarGuard/gui.json)."""
from __future__ import annotations

import json
import os

from .engine import data_dir

DEFAULTS = {
    "theme": None,
    "technical": False,
    # online checks
    "online_modrinth": True,        # look up file hashes on Modrinth (only the SHA-1 is sent)
    "curseforge_key": "",           # CurseForge API key (console.curseforge.com) - enables CurseForge verification
    "malwarebazaar_key": "",        # abuse.ch Auth-Key - enables MalwareBazaar lookups
    "virustotal_key": "",           # VirusTotal API key - enables VirusTotal lookups for flagged files
    "github_token": "",         # optional GitHub token: only raises the rate limit for "Scan a GitHub project"
    "language": "",             # "" = follow the system; otherwise a code from i18n.LANGUAGES
    # updates
    "auto_update_signatures": True,
    "check_app_updates": True,
    "last_update_check": 0,
    # background protection
    "watch_auto_quarantine": False,
    "watch_downloads": True,
    "watch_folders": [],            # extra folders background protection watches
    "exclude_paths": [],            # folders / files that scans and protection skip
    "exclude_patterns": [],         # file-name patterns (e.g. *-dev.jar) that scans and protection skip
}


def path() -> str:
    return os.path.join(data_dir(), "gui.json")


def load() -> dict:
    try:
        with open(path(), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    out = dict(DEFAULTS)
    out.update({k: v for k, v in d.items()})
    return out


def save(d: dict) -> None:
    try:
        tmp = path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2)
        os.replace(tmp, path())
    except OSError:
        pass


def update(**kw) -> dict:
    d = load()
    d.update(kw)
    save(d)
    return d
