"""Command-line interface.

    python -m mcjarguard scan <paths...> [--json out.json] [--html out.html] [--csv out.csv]
    python -m mcjarguard gui [paths...]
    python -m mcjarguard watch                 background protection (tray icon)
    python -m mcjarguard prelaunch [folder]    launcher pre-launch check
    python -m mcjarguard sigs update           download the latest community signatures
    python -m mcjarguard history               list past scans and what changed
Exit code: 0 clean, 1 suspicious, 2 malicious / likely malicious.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

from . import VERSION
from .engine import collect_targets, scan_many, scan_file, init_engine, FileReport, VERDICT_RANK
from . import sigtools
from .locations import detect_locations
from . import report as rep

COL = {"CLEAN": "\033[32m", "LOW RISK": "\033[36m", "SUSPICIOUS": "\033[33m", "LIKELY MALICIOUS": "\033[91m",
       "MALICIOUS": "\033[31;1m"}
RST = "\033[0m"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mcjarguard", description="Minecraft mod / plugin malware scanner")
    ap.add_argument("--version", action="version", version=f"MCJarGuard {VERSION}")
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
    s.add_argument("--offline", action="store_true", help="skip online checks (Modrinth / CurseForge / MalwareBazaar"
                                                           " / VirusTotal hash lookups)")
    g = sub.add_parser("sigs", help="manage the signature database")
    g.add_argument("action", choices=["info", "import", "feed", "refresh", "update"])
    g.add_argument("arg", nargs="?", help="file for import, https URL for feed")
    gp = sub.add_parser("gui", help="open the graphical interface")
    gp.add_argument("paths", nargs="*")
    sub.add_parser("locations", help="list detected Minecraft folders")
    sub.add_parser("watch", help="background protection: scan new mods as they arrive (tray icon)")
    pl = sub.add_parser("prelaunch", help="launcher pre-launch hook: exit 1 when an instance contains malware")
    pl.add_argument("folder", nargs="?")
    ex = sub.add_parser("exclude", help="folders, files and patterns that scans and protection skip; trusted files")
    ex.add_argument("action", choices=["list", "add", "add-pattern", "trust", "remove"])
    ex.add_argument("item", nargs="?", help="folder/file (add), pattern like *-dev.jar (add-pattern), "
                                            "file to trust (trust), or the item to remove")
    gh = sub.add_parser("github", help="check a GitHub project: its source code and its latest release jars")
    gh.add_argument("project", help="https://github.com/owner/project or owner/project")
    gh.add_argument("--no-releases", action="store_true", help="only check the source code")
    gh.add_argument("--token", default="", help="GitHub token (optional; raises the rate limit)")
    gh.add_argument("--json", metavar="FILE", help="write a JSON report")
    cp_ = sub.add_parser("code", help="show the code behind a file's findings (rebuilt from bytecode, never run)")
    cp_.add_argument("file")
    cp_.add_argument("--all", action="store_true", help="show whole classes instead of only the flagged parts")
    cp_.add_argument("--class", dest="cls", default="", help="only this class (substring match)")
    hp = sub.add_parser("history", help="list past scans and what changed")
    hp.add_argument("-n", type=int, default=10)
    a = ap.parse_args(argv)
    if a.cmd in (None, "gui"):
        from .gui import run
        run(getattr(a, "paths", None) or [])
        return 0
    if a.cmd == "watch":
        from .watcher import run as watch
        return watch()
    if a.cmd == "prelaunch":
        from .prelaunch import run as pre
        return pre([a.folder] if a.folder else [])
    if a.cmd == "exclude":
        return _exclude(a)
    if a.cmd == "github":
        from . import github, settings
        init_engine()
        try:
            res = github.scan_repo(a.project, token=a.token or settings.load().get("github_token", ""),
                                   releases=not a.no_releases, progress=lambda m: print("  " + m, file=sys.stderr))
        except github.GitHubError as ex:
            print(f"error: {ex}", file=sys.stderr)
            return 3
        info = res["repo"]
        print(f"\n{info['full_name']}  ({info.get('stars', 0)} stars, created {str(info.get('created', ''))[:10]}"
              + (f", release {info['release']}" if info.get("release") else "") + ")")
        worst = "CLEAN"
        for r in res["reports"]:
            if VERDICT_RANK[r.verdict] > VERDICT_RANK[worst]:
                worst = r.verdict
            print(f"\n  {r.verdict:<17} {r.name}" + (f"  [{', '.join(r.threats)}]" if r.threats else ""))
            print(f"      {r.summary}")
            for f in r.findings[:6]:
                if f.weight >= 8 or f.category == "ioc":
                    print(f"      - {f.description}" + (f" :: {f.locations[0]}" if f.locations else ""))
        if res["notes"]:
            print("\nNotes:")
            for n in res["notes"]:
                print("  - " + n)
        print(f"\nOverall: {worst}.")
        if worst != "CLEAN":
            print("To see the flagged code:  mcjarguard code \"" + next(
                r.path for r in res["reports"] if r.verdict == worst) + "\"")
        if a.json:
            rep.to_json(res["reports"], a.json)
        return 2 if VERDICT_RANK[worst] >= VERDICT_RANK["LIKELY MALICIOUS"] else 0
    if a.cmd == "code":
        from . import codeview
        init_engine(options={"yara": False})
        r = scan_file(a.file)
        sub_r = FileReport.from_dict(r.to_dict())
        sub_r.findings = [f for f in r.findings if f.weight >= 8 or f.category == "ioc"]
        locs = [l for l in codeview.class_locations(sub_r) if a.cls.lower() in l.lower()]
        print(f"{r.name}: {r.verdict}" + (f" [{', '.join(r.threats)}]" if r.threats else ""))
        if not locs:
            print("No flagged code to show.")
            return 0
        color = sys.stdout.isatty()
        for loc in locs:
            print(f"\n===== {loc} =====")
            data = codeview.load_class(r.path, loc)
            if a.all:
                print(codeview.text(data, r.findings, loc, color=color))
            else:
                for t, kind, note in codeview.snippets(data, r.findings, loc, limit=200):
                    if kind == "hot":
                        t = f"{t}    // <- {note}"
                        t = f"\x1b[31;1m{t}\x1b[0m" if color else t
                    print(t)
        return 0
    if a.cmd == "history":
        from . import history as H
        for sc in H.scans()[:a.n]:
            d = H.diff(H.load(sc["id"]))
            print(f"{sc['time']}  {sc['files']:5} files  {sc['threats']} threats  [{sc['origin']}]  "
                  f"{H.summary_line(d) or 'first scan'}")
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
        elif a.action == "update":
            from . import updates
            print(updates.update_signatures())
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
    from .engine import EXCLUDED
    if EXCLUDED:
        print(f"Skipping {len(EXCLUDED)} excluded item(s) (see: mcjarguard exclude list)", file=sys.stderr)
    if not targets:
        print("Nothing to scan.")
        return 0
    if a.json == "-":           # machine-readable output only: the human summary goes to stderr
        sys.stdout, out = sys.stderr, sys.stdout
    else:
        out = sys.stdout
    t0 = time.perf_counter()
    reports = list(scan_many(targets, workers=a.workers, use_cache=not a.no_cache))
    online_note = ""
    if not a.offline:
        from . import online, settings
        try:
            st = online.enrich(reports, settings.load())
            online_note = f"  ({st['verified']} verified on Modrinth/CurseForge" + (
                f", {st['known_malware']} known malware" if st["known_malware"] else "") + ")"
        except Exception as e:
            online_note = f"  (online checks failed: {e})"
    for r in reports:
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
          "  ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: -VERDICT_RANK[kv[0]])) + online_note)
    try:
        from . import history
        history.save(reports, paths, dt, "cli")
    except OSError:
        pass
    sys.stdout = out
    if a.json:
        rep.to_json(reports, a.json)
    if a.html:
        rep.to_html(reports, a.html)
    if a.csv:
        rep.to_csv(reports, a.csv)
    worst = max((VERDICT_RANK[r.verdict] for r in reports), default=0)
    return 2 if worst >= VERDICT_RANK["LIKELY MALICIOUS"] else 1 if worst >= VERDICT_RANK["SUSPICIOUS"] else 0


def _exclude(a) -> int:
    from . import exclusions as X
    try:
        if a.action == "list":
            items = X.summary()
            if not items:
                print("Nothing is excluded.")
            for kind, item, note in items:
                print(f"{kind:13} {item}" + (f"   ({note})" if note else ""))
            return 0
        if not a.item:
            print("error: give the folder, file, pattern or hash", file=sys.stderr)
            return 3
        if a.action == "add":
            X.add_path(a.item)
            print(f"Excluded {os.path.abspath(a.item)}. Scans of its folder and background protection skip it.")
        elif a.action == "add-pattern":
            X.add_pattern(a.item)
            print(f"Excluded files named like {a.item}.")
        elif a.action == "trust":
            init_engine()
            r = scan_file(a.item)
            X.trust(r.sha256, r.name)
            print(f"Trusted {r.name} (SHA-256 {r.sha256}). It is reported as Clean while its contents stay the same."
                  + (f" Note: MCJarGuard rated it {r.verdict}." if r.verdict != "CLEAN" else ""))
        else:
            if X.remove(a.item):
                print(f"Removed {a.item}.")
            else:
                print(f"{a.item} isn't excluded.", file=sys.stderr)
                return 1
    except ValueError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
