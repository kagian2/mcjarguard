"""Report exporters (JSON / CSV / HTML)."""
from __future__ import annotations

import csv
import html
import json
import time

from . import VERSION
from .rules import CAT_LABELS

VERDICT_COLORS = {"CLEAN": "#3fb950", "LOW RISK": "#58a6ff", "SUSPICIOUS": "#d29922",
                  "LIKELY MALICIOUS": "#f0883e", "MALICIOUS": "#f85149"}
SEV_COLORS = {"critical": "#f85149", "high": "#f0883e", "medium": "#d29922", "low": "#58a6ff", "info": "#8b949e"}


def to_json(reports, path: str) -> None:
    """Write the JSON report to `path`, or to standard output when path is "-"."""
    doc = {"tool": "MCJarGuard", "version": VERSION, "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
           "results": [r.to_dict() for r in reports]}
    if path == "-":
        import sys
        json.dump(doc, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)


def to_csv(reports, path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["verdict", "score", "name", "platforms", "threats", "families", "sha256", "path", "summary"])
        for r in reports:
            w.writerow([r.verdict, r.score, r.name, "/".join(r.platforms), "/".join(r.threats), "/".join(r.families),
                        r.sha256, r.path, r.summary])


def _logo_tag() -> str:
    import base64
    import os
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "logo-128.png")
    try:
        with open(p, "rb") as f:
            return "<img alt='MCJarGuard' src='data:image/png;base64," + base64.b64encode(f.read()).decode() + "'>"
    except OSError:
        return ""


def to_html(reports, path: str) -> None:
    e = html.escape
    order = {"MALICIOUS": 0, "LIKELY MALICIOUS": 1, "SUSPICIOUS": 2, "LOW RISK": 3, "CLEAN": 4}
    reports = sorted(reports, key=lambda r: (order.get(r.verdict, 9), -r.score, r.name.lower()))
    counts = {}
    for r in reports:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    rows = []
    for r in reports:
        col = VERDICT_COLORS.get(r.verdict, "#888")
        fnd = "".join(
            f"<tr><td><span class='sev' style='background:{SEV_COLORS[f.severity]}'>{f.severity}</span></td>"
            f"<td>{e(CAT_LABELS.get(f.category, f.category))}</td><td>{e(f.description)}"
            + (f"<div class='ev'>{'<br>'.join(e(x) for x in f.evidence[:4])}</div>" if f.evidence else "")
            + (f"<div class='loc'>{'<br>'.join(e(x) for x in f.locations[:4])}</div>" if f.locations else "")
            + f"</td><td class='num'>{f.weight:g}</td></tr>" for f in r.findings)
        meta = " · ".join(e(f"{k}: {v}") for k, v in r.metadata.items() if v and not isinstance(v, (list, dict)))
        rows.append(f"""
<details class='file' {'open' if order.get(r.verdict, 9) <= 1 else ''}>
<summary><span class='badge' style='background:{col}'>{e(r.verdict)}</span>
<b>{e(r.name)}</b> <span class='score'>{r.score}/100</span>
<span class='plat'>{e(', '.join(r.platforms))}</span>
{('<span class="thr">' + e(', '.join(r.threats)) + '</span>') if r.threats else ''}</summary>
<p class='sum'>{e(r.summary)}</p>
<p class='meta'>{meta}</p>
<p class='hash'>SHA-256 {e(r.sha256)}<br>{e(r.path)}</p>
{('<table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Weight</th></tr>' + fnd + '</table>') if fnd else ''}
{('<p class="ioc"><b>Network indicators:</b> ' + e(', '.join(r.indicators.get('domains', [])[:30] + r.indicators.get('ips', []))) + '</p>') if r.indicators.get('domains') or r.indicators.get('ips') else ''}
</details>""")
    summary = " ".join(
        f"<span class='badge' style='background:{VERDICT_COLORS[v]}'>{v}: {counts[v]}</span>"
        for v in VERDICT_COLORS if v in counts)
    doc = f"""<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>MCJarGuard report</title>
<style>
body{{font:14px/1.5 system-ui,Segoe UI,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:32px;max-width:1200px;margin:auto}}
h1{{font-size:22px;margin:0 0 4px}} .brand{{display:flex;gap:14px;align-items:center;margin-bottom:8px}}
.brand img{{width:56px;height:56px}} .sub{{color:#8b949e;margin-bottom:16px}}
.badge{{color:#0d1117;font-weight:700;border-radius:4px;padding:2px 8px;font-size:12px;margin-right:6px}}
.file{{background:#161b22;border:1px solid #30363d;border-radius:8px;margin:10px 0;padding:10px 14px}}
summary{{cursor:pointer}} .score{{color:#8b949e;margin-left:8px}} .plat{{color:#8b949e;margin-left:8px;font-size:12px}}
.thr{{color:#f85149;margin-left:8px;font-weight:600}} .sum{{margin:8px 0 4px}} .meta,.hash{{color:#8b949e;font-size:12px;margin:2px 0;word-break:break-all}}
table{{border-collapse:collapse;width:100%;margin-top:8px;font-size:13px}} td,th{{border-top:1px solid #30363d;padding:6px;text-align:left;vertical-align:top}}
.sev{{color:#0d1117;border-radius:3px;padding:1px 6px;font-size:11px;font-weight:700}} .num{{text-align:right;color:#8b949e}}
.ev{{font-family:Consolas,monospace;font-size:12px;color:#e3b341;word-break:break-all;margin-top:3px}}
.loc{{font-family:Consolas,monospace;font-size:11px;color:#8b949e;word-break:break-all}}
.ioc{{font-size:12px;color:#8b949e;word-break:break-all}}
</style></head><body>
<div class='brand'>{_logo_tag()}<div><h1>MC<span style='color:#34d399'>JarGuard</span> report</h1><div class='sub'>{len(reports)} files · generated {time.strftime('%Y-%m-%d %H:%M')} · MCJarGuard {VERSION}</div></div></div>
<div>{summary}</div>{''.join(rows)}</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
