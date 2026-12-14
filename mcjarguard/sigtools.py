"""Signature database management: hash-list imports and signature feeds."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import time
import urllib.request

from . import VERSION
from .engine import data_dir

RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")


def sig_path() -> str:
    return os.path.join(data_dir(), "signatures.json")


def load() -> dict:
    try:
        with open(sig_path(), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    for k, v in (("strings", {}), ("sha256", {}), ("allow_sha256", []), ("feeds", [])):
        d.setdefault(k, v)
    return d


def save(d: dict) -> None:
    tmp = sig_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, sig_path())


def parse_hash_text(text: str, default_family: str = "Imported malware hash") -> dict[str, str]:
    """Accepts MalwareBazaar CSV exports, generic CSV/TSV with a sha256 column, or plain lists (one hash per line,
    optionally followed by a family name)."""
    out: dict[str, str] = {}
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    head = lines[0].lower() if lines else ""
    if "sha256" in head and ("," in head or "\t" in head):
        delim = "\t" if "\t" in head else ","
        rdr = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delim, skipinitialspace=True)
        cols = [c for c in (rdr.fieldnames or [])]
        hcol = next((c for c in cols if "sha256" in c.lower().strip('" ')), None)
        fcol = next((c for c in cols if c.lower().strip('" ') in ("signature", "family", "malware", "name", "tags")),
                    None)
        for row in rdr:
            h = (row.get(hcol) or "").strip().strip('"').lower()
            if RE_SHA256.fullmatch(h):
                fam = (row.get(fcol) or "").strip().strip('"') if fcol else ""
                out[h] = fam if fam and fam.lower() not in ("n/a", "none", "") else default_family
        return out
    for l in lines:
        m = RE_SHA256.search(l)
        if m:
            rest = l[m.end():].strip(" ,;\t|")
            out[m.group(0).lower()] = rest[:80] or default_family
    return out


def import_hashes(path: str, default_family: str = "Imported malware hash") -> int:
    with open(path, encoding="utf-8", errors="replace") as f:
        hashes = parse_hash_text(f.read(), default_family)
    d = load()
    before = len(d["sha256"])
    d["sha256"].update(hashes)
    save(d)
    return len(d["sha256"]) - before


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": f"MCJarGuard/{VERSION}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read(64 * 1024 * 1024).decode("utf-8", errors="replace")


def merge_feed_text(d: dict, text: str, source: str) -> tuple[int, int]:
    """Feeds may be MCJarGuard JSON ({"strings":{}, "sha256":{}}) or a plain/CSV hash list.
    Allowlists are never taken from feeds (a feed must not be able to whitelist malware)."""
    added_s = added_h = 0
    try:
        j = json.loads(text)
    except ValueError:
        j = None
    if isinstance(j, dict):
        for k, v in (j.get("strings") or {}).items():
            if isinstance(k, str) and len(k) >= 6 and k.lower() not in d["strings"]:
                d["strings"][k.lower()] = str(v)[:80]
                added_s += 1
        for k, v in (j.get("sha256") or {}).items():
            if RE_SHA256.fullmatch(k) and k.lower() not in d["sha256"]:
                d["sha256"][k.lower()] = str(v)[:80]
                added_h += 1
    else:
        for h, fam in parse_hash_text(text, f"Feed: {source}").items():
            if h not in d["sha256"]:
                d["sha256"][h] = fam
                added_h += 1
    return added_s, added_h


def add_feed(url: str) -> tuple[int, int]:
    if not url.lower().startswith("https://"):
        raise ValueError("feed URLs must use https://")
    d = load()
    res = merge_feed_text(d, _fetch(url), url)
    if url not in [f["url"] for f in d["feeds"]]:
        d["feeds"].append({"url": url, "updated": time.strftime("%Y-%m-%d %H:%M")})
    save(d)
    return res


def refresh_feeds() -> list[str]:
    d = load()
    report = []
    for feed in d["feeds"]:
        try:
            s, h = merge_feed_text(d, _fetch(feed["url"]), feed["url"])
            feed["updated"] = time.strftime("%Y-%m-%d %H:%M")
            report.append(f"{feed['url']}: +{s} strings, +{h} hashes")
        except Exception as e:
            report.append(f"{feed['url']}: failed ({e})")
    save(d)
    return report


def info() -> dict:
    from . import rules as R
    from .families import GENERIC_FAMILIES, NAMED_FAMILIES
    from .engine import _YARA
    d = load()
    return {"named_families": len(NAMED_FAMILIES), "generic_families": len(GENERIC_FAMILIES),
            "builtin_ioc_strings": len(R.IOC_STRINGS), "string_rules": len(R.STRING_RULES),
            "api_rules": len(R.API_RULES), "user_strings": len(d["strings"]), "user_hashes": len(d["sha256"]),
            "allowlisted": len(d["allow_sha256"]), "feeds": len(d["feeds"]), "yara_rules": _YARA["count"],
            "yara_status": _YARA["error"] or "ok"}
