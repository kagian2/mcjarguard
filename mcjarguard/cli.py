"""Command-line interface.

    python -m mcjarguard scan <paths...> [--json out.json] [--html out.html] [--csv out.csv]
    python -m mcjarguard gui
Exit code: 0 clean, 1 suspicious, 2 malicious / likely malicious.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

from . import VERSION
from .engine import collect_targets, scan_many, init_engine, VERDICT_RANK
from . import sigtools
from .locations import detect_locations
from . import report as rep

COL = {"CLEAN": "\033[32m", "LOW RISK": "\033[36m", "SUSPICIOUS": "\033[33m", "LIKELY MALICIOUS": "\033[91m",
       "MALICIOUS": "\033[31;1m"}
RST = "\033[0m"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mcjarguard", description="Minecraft mod / plugin malware scanner")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan files or folders")
    s.add_argument("paths", nargs="*")
    s.add_argument("--auto", action="store_true", help="scan all auto-detected Minecraft folders")
    s.add_argument("--json")
    s.add_argument("--html")
    s.add_argument("--csv")
    s.add_argument("--no-cache", action="store_true")
    s.add_argument("--workers", type=int)
    s.add_argument("-v", "--verbose", action="store_true", help="show findings for every file")
    s.add_argument("--min", default="LOW RISK", choices=list(VERDICT_RANK), help="minimum verdict to print")
    s.add_argument("--fast", action="store_true", help="skip deep analysis (decryptor emulation, data flow, ...)")
    s.add_argument("--no-yara", action="store_true")
    g = sub.add_parser("sigs", help="manage the signature database")
    g.add_argument("action", choices=["info", "import", "feed", "refresh"])
    g.add_argument("arg", nargs="?", help="file for import, https URL for feed")
    sub.add_parser("gui", help="open the graphical interface")
    sub.add_parser("locations", help="list detected Minecraft folders")
    a = ap.parse_args(argv)
    if a.cmd in (None, "gui"):
        from .gui import run
        run()
        return 0
    if a.cmd == "locations":
        for label, p in detect_locations():
            print(f"{label:30} {p}")
        return 0

    if a.cmd == "sigs":
        init_engine()
        if a.action == "info":
            for k, v in sigtools.info().items():
                print(f"{k:20} {v}")
        elif a.action == "import":
            print(f"imported {sigtools.import_hashes(a.arg)} new hashes")
        elif a.action == "feed":
            s_, h_ = sigtools.add_feed(a.arg)
            print(f"feed added: +{s_} strings, +{h_} hashes")
        else:
            print("\n".join(sigtools.refresh_feeds()) or "no feeds configured")
        return 0

    if os.name == "nt":
        os.system("")  # enable ANSI colours
    init_engine(options={"deep": not a.fast, "yara": not a.no_yara})
    paths = list(a.paths)
    if a.auto:
        paths += [p for _, p in detect_locations()]
    targets = collect_targets(paths)
    if not targets:
        print("Nothing to scan.")
        return 0
    t0 = time.perf_counter()
    reports = []
    for r in scan_many(targets, workers=a.workers, use_cache=not a.no_cache):
        reports.append(r)
        if VERDICT_RANK[r.verdict] >= VERDICT_RANK[a.min] or a.verbose:
            c = COL.get(r.verdict, "")
            thr = f" [{', '.join(r.threats)}]" if r.threats else ""
            print(f"{c}{r.verdict:17}{RST} {r.score:3}  {r.name}{thr}")
            print(f"      {r.summary}")
            fams = [f for f in r.families]
            if fams:
                print(f"      families: {', '.join(fams)}")
            for ch in r.children:
                if VERDICT_RANK[ch["verdict"]] >= VERDICT_RANK["SUSPICIOUS"]:
                    print(f"      nested: {ch['entry']} -> {ch['verdict']} {', '.join(ch['threats'])}")
            if a.verbose or VERDICT_RANK[r.verdict] >= VERDICT_RANK["SUSPICIOUS"]:
                for f in r.findings[:12]:
                    ev = f" :: {f.evidence[0]}" if f.evidence else ""
                    print(f"      - [{f.severity}] {f.description}{ev}")
    dt = time.perf_counter() - t0
    counts = {}
    for r in reports:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    print(f"\nScanned {len(reports)} files in {dt:.2f}s  " +
          "  ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: -VERDICT_RANK[kv[0]])))
    if a.json:
        rep.to_json(reports, a.json)
    if a.html:
        rep.to_html(reports, a.html)
    if a.csv:
        rep.to_csv(reports, a.csv)
    worst = max((VERDICT_RANK[r.verdict] for r in reports), default=0)
    return 2 if worst >= VERDICT_RANK["LIKELY MALICIOUS"] else 1 if worst >= VERDICT_RANK["SUSPICIOUS"] else 0


if __name__ == "__main__":
    sys.exit(main())
