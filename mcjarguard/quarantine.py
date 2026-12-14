"""Quarantine: move files out of mod/plugin folders into a safe store (and restore them)."""
from __future__ import annotations

import json
import os
import shutil
import time

from .engine import data_dir


def qdir() -> str:
    d = os.path.join(data_dir(), "quarantine")
    os.makedirs(d, exist_ok=True)
    return d


def _index_path() -> str:
    return os.path.join(qdir(), "index.json")


def load_index() -> list[dict]:
    try:
        with open(_index_path(), encoding="utf-8") as f:
            idx = json.load(f)
    except (OSError, ValueError):
        return []
    # entries written before the data folder moved: re-point them at the current quarantine folder
    for e in idx:
        if not os.path.exists(e.get("stored", "")):
            moved = os.path.join(qdir(), os.path.basename(e.get("stored", "")))
            if os.path.exists(moved):
                e["stored"] = moved
    return idx


def _save(idx: list[dict]) -> None:
    with open(_index_path(), "w", encoding="utf-8") as f:
        json.dump(idx, f, indent=2)


def quarantine(path: str, sha256: str, verdict: str, threats: list[str]) -> str:
    """Move a file into quarantine. The stored copy gets a harmless extension so no loader picks it up."""
    stored = os.path.join(qdir(), f"{sha256[:16]}_{int(time.time())}_{os.path.basename(path)}.quarantined")
    shutil.move(path, stored)
    idx = load_index()
    idx.append({"original": os.path.abspath(path), "stored": stored, "sha256": sha256, "verdict": verdict,
                "threats": threats, "time": time.strftime("%Y-%m-%d %H:%M:%S")})
    _save(idx)
    return stored


def restore(entry: dict) -> str:
    dest = entry["original"]
    if os.path.exists(dest):
        base, ext = os.path.splitext(dest)
        dest = f"{base}.restored{ext}"
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.move(entry["stored"], dest)
    _save([e for e in load_index() if e["stored"] != entry["stored"]])
    return dest


def delete(entry: dict) -> None:
    try:
        os.remove(entry["stored"])
    except OSError:
        pass
    _save([e for e in load_index() if e["stored"] != entry["stored"]])
