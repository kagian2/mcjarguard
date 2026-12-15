"""Signature auto-update and new-version check.

Signatures come from the project's GitHub repository (signatures/feed.json and signatures/rules.yar). They only ever
*add* detections: the feed format has no allowlist, and YARA rules are compiled before they replace the old copy.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.request

from . import VERSION
from .engine import data_dir

REPO = "kagian2/mcjarguard"
RAW = f"https://raw.githubusercontent.com/{REPO}/main/signatures/"
UA = f"MCJarGuard/{VERSION} (+https://github.com/{REPO})"
DAY = 86400


def _get(url: str, limit: int = 8 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read(limit)


def _ver(v: str) -> tuple:
    out = []
    for p in v.lstrip("vV").split("."):
        num = "".join(ch for ch in p if ch.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out)


def check_app_update() -> tuple[str, str] | None:
    """(new version, release page) when GitHub has a newer release, else None."""
    d = json.loads(_get(f"https://api.github.com/repos/{REPO}/releases/latest").decode("utf-8"))
    tag = d.get("tag_name") or ""
    if tag and _ver(tag) > _ver(VERSION):
        return tag.lstrip("vV"), d.get("html_url") or f"https://github.com/{REPO}/releases/latest"
    return None


def _write_atomic(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def update_signatures() -> str:
    """Download the latest community signatures. Returns a one-line status."""
    changed = []
    meta = json.loads(_get(RAW + "manifest.json").decode("utf-8"))
    # 1. IOC feed (strings + hashes)
    feed = _get(RAW + "feed.json")
    if hashlib.sha256(feed).hexdigest() != meta.get("feed_sha256"):
        raise ValueError("feed.json does not match manifest.json (download corrupted or mid-update)")
    d = json.loads(feed.decode("utf-8"))
    if not isinstance(d, dict):
        raise ValueError("feed.json is not a JSON object")
    clean = {"version": meta.get("version"),
             "strings": {k: str(v)[:80] for k, v in (d.get("strings") or {}).items() if isinstance(k, str) and len(k) >= 6},
             "sha256": {k.lower(): str(v)[:80] for k, v in (d.get("sha256") or {}).items()
                        if isinstance(k, str) and len(k) == 64}}
    dest = os.path.join(data_dir(), "official", "feed.json")
    old = None
    try:
        with open(dest, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        pass
    if old != clean:
        _write_atomic(dest, json.dumps(clean, indent=1).encode("utf-8"))
        changed.append(f"{len(clean['strings'])} strings, {len(clean['sha256'])} hashes")
    # 2. YARA rules - compile first, never replace good rules with broken ones
    rules = _get(RAW + "rules.yar")
    if hashlib.sha256(rules).hexdigest() != meta.get("rules_sha256"):
        raise ValueError("rules.yar does not match manifest.json")
    ydest = os.path.join(data_dir(), "yara", "mcjarguard-community.yar")
    try:
        with open(ydest, "rb") as f:
            same = f.read() == rules
    except OSError:
        same = False
    if not same:
        try:
            import yara  # type: ignore
            yara.compile(source=rules.decode("utf-8"))
        except ImportError:
            pass
        _write_atomic(ydest, rules)
        changed.append("YARA rules")
    from . import settings
    settings.update(signatures_version=meta.get("version"), signatures_checked=time.time())
    return (f"Signatures updated to version {meta.get('version')} ({', '.join(changed)})" if changed
            else f"Signatures are up to date (version {meta.get('version')})")


def due(cfg: dict, key: str, every: float = DAY) -> bool:
    return time.time() - float(cfg.get(key) or 0) >= every
