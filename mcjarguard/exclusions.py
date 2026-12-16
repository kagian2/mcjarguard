"""Exclusions: folders, files and name patterns that scans and background protection skip, plus trusted files.

* Excluded folders / files / patterns are stored in settings.json (exclude_paths, exclude_patterns) and are
  skipped when a folder is scanned and by background protection. A file you pick explicitly is still scanned.
* Trusted files are SHA-256 hashes in signatures.json (allow_sha256): they are still opened, but always reported
  as Clean. Tied to the exact bytes, so an updated or tampered copy is checked normally again.

Downloaded signature feeds can never add exclusions or trusted files.
"""
from __future__ import annotations

import fnmatch
import json
import os

from . import settings as S

def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(p))).rstrip("\\/")


def _rules(cfg: dict | None = None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    cfg = cfg if cfg is not None else S.load()
    paths = tuple(_norm(p) for p in cfg.get("exclude_paths") or [] if p)
    pats = tuple(p.lower() for p in cfg.get("exclude_patterns") or [] if p)
    return paths, pats


def reason(path: str, cfg: dict | None = None) -> str | None:
    """Why `path` is excluded, or None."""
    paths, pats = _rules(cfg)
    if not paths and not pats:
        return None
    n = _norm(path)
    for p in paths:
        if n == p or n.startswith(p + os.sep):
            return f"excluded {'folder' if n != p else 'file'}: {p}"
    name = os.path.basename(n).lower()
    for pat in pats:
        if fnmatch.fnmatch(name, pat) or ("/" in pat or "\\" in pat) and fnmatch.fnmatch(n.replace("\\", "/"),
                                                                                         pat.replace("\\", "/")):
            return f"matches excluded pattern {pat}"
    return None


def is_excluded(path: str, cfg: dict | None = None) -> bool:
    return reason(path, cfg) is not None


def filter_paths(paths: list[str], cfg: dict | None = None) -> tuple[list[str], list[str]]:
    """(kept, excluded)."""
    cfg = cfg if cfg is not None else S.load()
    if not (cfg.get("exclude_paths") or cfg.get("exclude_patterns")):
        return list(paths), []
    kept, skipped = [], []
    for p in paths:
        (skipped if is_excluded(p, cfg) else kept).append(p)
    return kept, skipped


def check_path(p: str) -> str | None:
    """A problem with excluding this path, or None. Whole drives and the home folder are refused."""
    n = _norm(p)
    if not os.path.exists(n):
        return "That file or folder doesn't exist."
    if os.path.dirname(n) == n or len(n) <= 3:
        return "Excluding a whole drive would switch off protection everywhere."
    if n == _norm(os.path.expanduser("~")):
        return "Excluding your whole user folder would switch off protection everywhere."
    return None


def add_path(p: str) -> None:
    err = check_path(p)
    if err:
        raise ValueError(err)
    cur = S.load().get("exclude_paths") or []
    n = os.path.abspath(os.path.expanduser(p))
    if _norm(n) not in {_norm(x) for x in cur}:
        S.update(exclude_paths=cur + [n])


def add_pattern(pat: str) -> None:
    pat = pat.strip()
    if not pat or pat in ("*", "*.*", "*.jar", "*.zip"):
        raise ValueError("That pattern would exclude every mod. Use something more specific, like *-dev.jar.")
    cur = S.load().get("exclude_patterns") or []
    if pat.lower() not in {x.lower() for x in cur}:
        S.update(exclude_patterns=cur + [pat])


def remove(item: str) -> bool:
    cfg = S.load()
    paths = [p for p in cfg.get("exclude_paths") or [] if _norm(p) != _norm(item) and p != item]
    pats = [p for p in cfg.get("exclude_patterns") or [] if p.lower() != item.lower()]
    changed = len(paths) != len(cfg.get("exclude_paths") or []) or len(pats) != len(cfg.get("exclude_patterns") or [])
    if changed:
        S.update(exclude_paths=paths, exclude_patterns=pats)
    return changed or untrust(item)


# --------------------------------------------------------------------------- trusted files (hash allowlist)
def _sig_path() -> str:
    from .engine import data_dir
    return os.path.join(data_dir(), "signatures.json")


def _load_sigs() -> dict:
    try:
        with open(_sig_path(), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault("strings", {})
    d.setdefault("sha256", {})
    d.setdefault("allow_sha256", [])
    d.setdefault("allow_names", {})
    return d


def _save_sigs(d: dict) -> None:
    with open(_sig_path(), "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)
    from . import engine as E
    E.load_user_signatures()


def trusted() -> list[tuple[str, str]]:
    """[(sha256, file name)]"""
    d = _load_sigs()
    return [(h.lower(), d["allow_names"].get(h.lower(), "")) for h in d["allow_sha256"]]


def trust(sha256: str, name: str = "") -> None:
    d = _load_sigs()
    h = sha256.lower()
    if h not in [x.lower() for x in d["allow_sha256"]]:
        d["allow_sha256"].append(h)
    if name:
        d["allow_names"][h] = name
    _save_sigs(d)


def untrust(sha256: str) -> bool:
    d = _load_sigs()
    h = sha256.lower()
    before = len(d["allow_sha256"])
    d["allow_sha256"] = [x for x in d["allow_sha256"] if x.lower() != h]
    d["allow_names"].pop(h, None)
    if len(d["allow_sha256"]) != before:
        _save_sigs(d)
        return True
    return False


def summary(cfg: dict | None = None) -> list[tuple[str, str, str]]:
    """Everything excluded, for display: [(kind, item, note)]."""
    cfg = cfg if cfg is not None else S.load()
    out = []
    for p in cfg.get("exclude_paths") or []:
        out.append(("Folder" if os.path.isdir(p) else "File", p, "" if os.path.exists(p) else "not found"))
    for pat in cfg.get("exclude_patterns") or []:
        out.append(("Pattern", pat, ""))
    for h, name in trusted():
        out.append(("Trusted file", h, name))
    return out
