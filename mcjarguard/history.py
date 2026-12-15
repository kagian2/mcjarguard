"""Scan history: a compact record of every finished scan, and what changed since the previous one."""
from __future__ import annotations

import json
import os
import time

from .engine import VERDICT_RANK, data_dir

KEEP = 60


def hdir() -> str:
    d = os.path.join(data_dir(), "history")
    os.makedirs(d, exist_ok=True)
    return d


def _entry(r) -> dict:
    return {"path": os.path.abspath(r.path), "name": r.name, "sha256": r.sha256, "verdict": r.verdict,
            "threats": list(r.threats), "score": r.score,
            "source": (r.online or {}).get("source", {}).get("site", "")}


def save(reports, roots, duration: float, origin: str = "app") -> str | None:
    """Store a finished scan. Returns the record id."""
    reports = [r for r in reports if r.sha256]
    if not reports:
        return None
    sid = time.strftime("%Y%m%d-%H%M%S")
    rec = {"id": sid, "time": time.strftime("%Y-%m-%d %H:%M"), "origin": origin, "duration": round(duration, 1),
           "roots": sorted({os.path.abspath(p) for p in roots}), "files": [_entry(r) for r in reports]}
    path = os.path.join(hdir(), sid + ".json")
    n = 1
    while os.path.exists(path):
        n += 1
        path = os.path.join(hdir(), f"{sid}-{n}.json")
        rec["id"] = f"{sid}-{n}"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rec, f)
    for old in list_ids()[KEEP:]:
        try:
            os.remove(os.path.join(hdir(), old + ".json"))
        except OSError:
            pass
    return rec["id"]


def list_ids() -> list[str]:
    """Newest first."""
    return sorted((f[:-5] for f in os.listdir(hdir()) if f.endswith(".json")), reverse=True)


def load(sid: str) -> dict:
    with open(os.path.join(hdir(), sid + ".json"), encoding="utf-8") as f:
        return json.load(f)


def scans() -> list[dict]:
    out = []
    for sid in list_ids():
        try:
            rec = load(sid)
        except (OSError, ValueError):
            continue
        fl = rec.get("files", [])
        out.append({"id": sid, "time": rec.get("time", ""), "origin": rec.get("origin", "app"),
                    "roots": rec.get("roots", []), "files": len(fl),
                    "threats": sum(1 for e in fl if VERDICT_RANK.get(e["verdict"], 0) >= VERDICT_RANK["LIKELY MALICIOUS"]),
                    "flagged": sum(1 for e in fl if VERDICT_RANK.get(e["verdict"], 0) >= VERDICT_RANK["SUSPICIOUS"])})
    return out


def _under(path: str, roots: list[str]) -> bool:
    p = os.path.normcase(path)
    return any(p == os.path.normcase(r) or p.startswith(os.path.normcase(r).rstrip("\\/") + os.sep) for r in roots)


def diff(rec: dict, before: str | None = None) -> dict:
    """Changes in scan `rec` compared with what earlier scans saw at the same paths.

    new      - files never seen before
    updated  - same path, different contents (an update - or a tampered file)
    worse / better - same file, verdict went up / down (new signatures, online results)
    removed  - files the previous scan of the same folders had, that are gone now
    """
    sid = rec.get("id")
    ids = [i for i in list_ids() if i < (before or sid or "~")]
    known: dict[str, dict] = {}
    prev_same_roots = None
    for i in ids:  # newest first: first sighting of a path wins
        try:
            old = load(i)
        except (OSError, ValueError):
            continue
        for e in old.get("files", []):
            known.setdefault(os.path.normcase(e["path"]), e)
        if prev_same_roots is None and rec.get("roots") and old.get("roots") and \
                all(_under(r, rec["roots"]) for r in old["roots"]):
            prev_same_roots = old
    out = {"new": [], "updated": [], "worse": [], "better": [], "removed": [], "first": not ids}
    cur_paths = set()
    for e in rec.get("files", []):
        k = os.path.normcase(e["path"])
        cur_paths.add(k)
        o = known.get(k)
        if o is None:
            out["new"].append(e)
            continue
        if o.get("sha256") != e.get("sha256"):
            out["updated"].append(e)
        rv, ro = VERDICT_RANK.get(e["verdict"], 0), VERDICT_RANK.get(o["verdict"], 0)
        if rv > ro and rv >= VERDICT_RANK["SUSPICIOUS"]:
            out["worse"].append(dict(e, before=o["verdict"]))
        elif rv < ro and ro >= VERDICT_RANK["SUSPICIOUS"]:
            out["better"].append(dict(e, before=o["verdict"]))
    if prev_same_roots:
        out["removed"] = [e for e in prev_same_roots.get("files", [])
                          if os.path.normcase(e["path"]) not in cur_paths and _under(e["path"], rec["roots"])
                          and not os.path.exists(e["path"])]
    return out


def summary_line(d: dict) -> str:
    if d.get("first"):
        return ""
    parts = []
    for k, label in (("new", "new"), ("updated", "updated"), ("removed", "removed"), ("worse", "newly flagged")):
        if d[k]:
            parts.append(f"{len(d[k])} {label}")
    return ("Since your last scan: " + ", ".join(parts)) if parts else "No changes since your last scan"
