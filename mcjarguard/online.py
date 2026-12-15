"""Online checks: is this the official file, and do threat-intel services already know it?

Only hashes are ever sent - never the file itself.
  * Modrinth       - SHA-1 lookup, no key needed. A match proves the file is byte-identical to the author's upload.
  * CurseForge     - murmur2 fingerprint lookup, needs a free API key (console.curseforge.com).
  * MalwareBazaar  - SHA-256 lookup in abuse.ch's malware database, needs a free Auth-Key (auth.abuse.ch).
  * VirusTotal     - SHA-256 lookup, needs a free API key; only used for files MCJarGuard already flagged
                     (the free tier allows 4 lookups a minute).

Results are cached in %APPDATA%/MCJarGuard/online.json so rescans stay instant and offline-friendly.
"""
from __future__ import annotations

import array
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import VERSION
from .engine import Finding, VERDICT_RANK, data_dir

UA = f"MCJarGuard/{VERSION} (+https://github.com/kagian2/mcjarguard)"
POS_TTL = 30 * 86400      # positive answers (found / verified) are cached for 30 days
NEG_TTL = 2 * 86400       # "unknown" answers are re-asked after 2 days (new uploads, new malware reports)
_lock = threading.Lock()


# --------------------------------------------------------------------------- cache
def _cache_path() -> str:
    return os.path.join(data_dir(), "online.json")


def _load_cache() -> dict:
    try:
        with open(_cache_path(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_cache(c: dict) -> None:
    if len(c) > 50000:
        c = dict(sorted(c.items(), key=lambda kv: kv[1].get("_t", 0))[-50000:])
    try:
        tmp = _cache_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(c, f)
        os.replace(tmp, _cache_path())
    except OSError:
        pass


def _fresh(entry: dict | None, key: str) -> bool:
    if not entry or key not in entry:
        return False
    v = entry[key]
    ttl = POS_TTL if v else NEG_TTL
    return time.time() - entry.get(f"_{key}_t", 0) < ttl


# --------------------------------------------------------------------------- http
def _req(url: str, data: bytes | None = None, headers: dict | None = None, timeout: int = 20):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(16 * 1024 * 1024).decode("utf-8", errors="replace"))


# --------------------------------------------------------------------------- CurseForge fingerprint
def curseforge_fingerprint(data: bytes) -> int:
    """CurseForge's file fingerprint: 32-bit MurmurHash2 (seed 1) of the file without whitespace bytes."""
    data = data.translate(None, b"\t\n\r ")
    m, M = 0x5BD1E995, 0xFFFFFFFF
    n = len(data)
    h = (1 ^ n) & M
    words = array.array("I")
    whole = n - n % 4
    words.frombytes(data[:whole])
    if sys.byteorder == "big":
        words.byteswap()
    for k in words:
        k = (k * m) & M
        k ^= k >> 24
        h = ((h * m) & M) ^ ((k * m) & M)
    rest = data[whole:]
    if len(rest) == 3:
        h ^= rest[2] << 16
    if len(rest) >= 2:
        h ^= rest[1] << 8
    if rest:
        h ^= rest[0]
        h = (h * m) & M
    h ^= h >> 13
    h = (h * m) & M
    h ^= h >> 15
    return h


# --------------------------------------------------------------------------- lookups
def _modrinth(sha1s: list[str], algorithm: str = "sha1") -> dict[str, dict]:
    """hash -> {"site", "project", "title", "version", "url"} for every file published on Modrinth.
    `algorithm` is sha1 (default) or sha512."""
    out: dict[str, dict] = {}
    for i in range(0, len(sha1s), 500):
        chunk = sha1s[i:i + 500]
        vers = _req("https://api.modrinth.com/v2/version_files",
                    json.dumps({"hashes": chunk, "algorithm": algorithm}).encode(),
                    {"Content-Type": "application/json"})
        if not isinstance(vers, dict):
            continue
        pids = sorted({v.get("project_id") for v in vers.values() if isinstance(v, dict) and v.get("project_id")})
        titles = {}
        for j in range(0, len(pids), 200):
            q = urllib.parse.quote(json.dumps(pids[j:j + 200]))
            for p in _req(f"https://api.modrinth.com/v2/projects?ids={q}") or []:
                titles[p.get("id")] = (p.get("title") or "", p.get("slug") or p.get("id"),
                                       p.get("project_type") or "mod")
        for h, v in vers.items():
            if not isinstance(v, dict):
                continue
            title, slug, ptype = titles.get(v.get("project_id"), ("", v.get("project_id"), "mod"))
            out[h.lower()] = {"site": "Modrinth", "title": title or slug, "version": v.get("version_number", ""),
                              "url": f"https://modrinth.com/{ptype}/{slug}"}
    return out


def _curseforge(fps: dict[int, str], key: str) -> dict[str, dict]:
    """fingerprint -> sha256 in; sha256 -> source info out."""
    out: dict[str, dict] = {}
    if not fps:
        return out
    hdr = {"x-api-key": key, "Content-Type": "application/json"}
    res = _req("https://api.curseforge.com/v1/fingerprints/432", json.dumps({"fingerprints": list(fps)}).encode(), hdr)
    matches = (res.get("data") or {}).get("exactMatches") or []
    mods = {}
    ids = sorted({m.get("id") for m in matches if m.get("id")})
    if ids:
        for m in (_req("https://api.curseforge.com/v1/mods", json.dumps({"modIds": ids}).encode(), hdr)
                  .get("data") or []):
            mods[m.get("id")] = (m.get("name") or "", (m.get("links") or {}).get("websiteUrl") or "")
    for mt in matches:
        f = mt.get("file") or {}
        sha = fps.get(f.get("fileFingerprint"))
        if sha:
            name, url = mods.get(mt.get("id"), ("", ""))
            out[sha] = {"site": "CurseForge", "title": name or f.get("displayName", ""),
                        "version": f.get("displayName", ""), "url": url}
    return out


def _malwarebazaar(sha256: str, key: str) -> dict | None:
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode()
    res = _req("https://mb-api.abuse.ch/api/v1/", body, {"Auth-Key": key,
                                                        "Content-Type": "application/x-www-form-urlencoded"})
    if res.get("query_status") == "ok" and res.get("data"):
        d = res["data"][0]
        return {"signature": d.get("signature") or "", "tags": (d.get("tags") or [])[:8],
                "url": f"https://bazaar.abuse.ch/sample/{sha256}/"}
    if res.get("query_status") in ("hash_not_found", "no_results"):
        return {}
    raise RuntimeError(f"MalwareBazaar: {res.get('query_status')}")


def _virustotal(sha256: str, key: str) -> dict:
    try:
        res = _req(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": key})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {}
        raise
    a = (res.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    label = ((a.get("popular_threat_classification") or {}).get("suggested_threat_label") or "")
    return {"malicious": int(st.get("malicious", 0)), "total": sum(int(v) for v in st.values() if isinstance(v, int)),
            "label": label, "url": f"https://www.virustotal.com/gui/file/{sha256}"}


# --------------------------------------------------------------------------- verdict changes
def _raise(r, verdict: str, score: int, threat: str) -> None:
    if VERDICT_RANK[verdict] > VERDICT_RANK[r.verdict]:
        r.verdict = verdict
    r.score = max(r.score, score)
    if threat and threat not in r.threats:
        r.threats.insert(0, threat)


def apply(r, info: dict) -> None:
    """Fold online results into a report (idempotent)."""
    r.online = info
    r.findings = [f for f in r.findings if not f.rule.startswith("online_")]
    src = info.get("source")
    mb = info.get("malwarebazaar")
    vt = info.get("virustotal")
    if mb:
        sig = mb.get("signature") or "malware"
        r.findings.insert(0, Finding("online_malwarebazaar", "ioc", 100,
                                     f"Known malware: listed on MalwareBazaar as {sig}", [mb.get("url", "")],
                                     mb.get("tags", []), 1))
        if sig and sig not in r.families:
            r.families.append(sig)
        _raise(r, "MALICIOUS", 100, "Known malware")
        if not r.summary.startswith("This exact file is a known malware sample"):
            r.summary = f"This exact file is a known malware sample (MalwareBazaar: {sig}). " + r.summary
    if vt and vt.get("malicious"):
        n, tot = vt["malicious"], vt.get("total") or 0
        desc = f"{n} of {tot} antivirus engines on VirusTotal detect it" + (f" ({vt['label']})" if vt.get("label") else "")
        r.findings.insert(0, Finding("online_virustotal", "ioc" if n >= 10 else "reputation",
                                     40 if n >= 10 else 15 if n >= 3 else 4, desc, [vt.get("url", "")], [], 1))
        if not src:
            if n >= 10:
                _raise(r, "LIKELY MALICIOUS", 75, "Detected by antivirus")
            elif n >= 3:
                _raise(r, "SUSPICIOUS", 40, "")
    if src:
        r.findings.append(Finding("online_verified", "info", 0,
                                  f"Official file: byte-identical to {src['title']} {src.get('version', '')} on "
                                  f"{src['site']}".replace("  ", " "), [src.get("url", "")], [], 1))
        severe = r.families or any(f.category == "ioc" for f in r.findings) or \
            any(f.weight >= 40 for f in r.findings if not f.rule.startswith("online_"))
        if r.verdict == "SUSPICIOUS" and not severe and not mb:
            # the published original: unusual code is the author's choice, not a tampered re-upload
            r.verdict = "LOW RISK"
        note = f"Verified: this is the official file from {src['site']} ({src['title']}). "
        if VERDICT_RANK[r.verdict] >= VERDICT_RANK["LIKELY MALICIOUS"]:
            note = (f"Published on {src['site']} as {src['title']} - but the code itself is malicious. Uploader "
                    "accounts do get hacked (fractureiser, 2023). ")
        if not r.summary.startswith(("Verified", "Published")):
            r.summary = note + r.summary
    elif info.get("lookalike"):
        lk = info["lookalike"]
        r.findings.append(Finding("online_not_official", "info", 0,
                                  f"A project called {lk['title']} exists on Modrinth, but this file is not one of "
                                  "its published versions (modified copy, dev build or another site)",
                                  [lk.get("url", "")], [], 1))


def enrich(reports, cfg: dict, log=None, cancel=None, defer: bool = False) -> dict:
    """Look the reports up online and fold the answers in. Returns counts for the status line.

    defer=True only collects the answers (stats["infos"]: path -> info) so a GUI can apply them on its own thread.
    """
    log = log or (lambda lvl, msg: None)
    stats = {"verified": 0, "known_malware": 0, "vt_flagged": 0, "errors": 0, "infos": {}}
    reps = [r for r in reports if r.sha256 and r.size]
    if not reps:
        return stats
    with _lock:
        cache = _load_cache()
    now = time.time()

    def ent(r):
        return cache.setdefault(r.sha256, {"_t": now})

    # 1. Modrinth (by SHA-1)
    if cfg.get("online_modrinth", True):
        need = [r for r in reps if not _fresh(cache.get(r.sha256), "modrinth")]
        if need:
            try:
                found = _modrinth(sorted({r.sha1 for r in need if r.sha1}))
                for r in need:
                    e = ent(r)
                    e["modrinth"] = found.get(r.sha1.lower(), {})
                    e["_modrinth_t"] = now
                log("DEBUG", f"Modrinth: {sum(1 for r in need if found.get(r.sha1.lower()))} of {len(need)} files "
                             "are published there")
            except Exception as ex:
                stats["errors"] += 1
                log("WARN", f"Modrinth lookup failed: {ex}")
    # 2. CurseForge (by murmur2 fingerprint) for files Modrinth doesn't know
    key = (cfg.get("curseforge_key") or "").strip()
    if key and not (cancel and cancel()):
        need = [r for r in reps if not (cache.get(r.sha256) or {}).get("modrinth")
                and not _fresh(cache.get(r.sha256), "curseforge") and os.path.isfile(r.path)]
        fps: dict[int, str] = {}
        for r in need:
            e = ent(r)
            if "_fp" not in e:
                try:
                    with open(r.path, "rb") as f:
                        e["_fp"] = curseforge_fingerprint(f.read())
                except OSError:
                    continue
            fps[e["_fp"]] = r.sha256
        if fps:
            try:
                found = _curseforge(fps, key)
                for r in need:
                    e = ent(r)
                    e["curseforge"] = found.get(r.sha256, {})
                    e["_curseforge_t"] = now
            except Exception as ex:
                stats["errors"] += 1
                log("WARN", f"CurseForge lookup failed: {ex}")
    # 3. MalwareBazaar for files that are not verified originals
    key = (cfg.get("malwarebazaar_key") or "").strip()
    if key and not (cancel and cancel()):
        need = [r for r in reps if not ((cache.get(r.sha256) or {}).get("modrinth")
                                        or (cache.get(r.sha256) or {}).get("curseforge"))
                and not _fresh(cache.get(r.sha256), "malwarebazaar")][:400]

        def mb(r):
            try:
                return r, _malwarebazaar(r.sha256, key), None
            except Exception as ex:
                return r, None, ex
        with ThreadPoolExecutor(4) as ex:
            for r, res, err in ex.map(mb, need):
                if err is not None:
                    stats["errors"] += 1
                    log("WARN", f"MalwareBazaar lookup failed for {r.name}: {err}")
                    if "auth" in str(err).lower() or "key" in str(err).lower():
                        break
                    continue
                e = ent(r)
                e["malwarebazaar"] = res
                e["_malwarebazaar_t"] = now
    # 4. VirusTotal: only flagged, unverified files (free tier: 4 requests / minute)
    key = (cfg.get("virustotal_key") or "").strip()
    if key and not (cancel and cancel()):
        need = [r for r in reps if VERDICT_RANK[r.verdict] >= VERDICT_RANK["SUSPICIOUS"]
                and not _fresh(cache.get(r.sha256), "virustotal")][:4]
        for r in need:
            try:
                res = _virustotal(r.sha256, key)
            except Exception as ex:
                stats["errors"] += 1
                log("WARN", f"VirusTotal lookup failed for {r.name}: {ex}")
                break
            e = ent(r)
            e["virustotal"] = res
            e["_virustotal_t"] = now
    # 5. look-alikes: unverified jars that claim the id of a real Modrinth project
    if cfg.get("online_modrinth", True) and not (cancel and cancel()):
        ids = {}
        for r in reps:
            e = cache.get(r.sha256) or {}
            mid = str(r.metadata.get("id") or "").strip().lower()
            if mid and not e.get("modrinth") and not e.get("curseforge") and len(mid) >= 3 \
                    and not _fresh(e, "lookalike"):
                ids.setdefault(mid, []).append(r)
        if ids:
            try:
                q = urllib.parse.quote(json.dumps(sorted(ids)[:300]))
                projects = {p.get("slug", "").lower(): p for p in _req(f"https://api.modrinth.com/v2/projects?ids={q}")
                            or []}
                for mid, rs in ids.items():
                    p = projects.get(mid)
                    for r in rs:
                        e = ent(r)
                        e["lookalike"] = ({"title": p.get("title"), "url": f"https://modrinth.com/"
                                           f"{p.get('project_type', 'mod')}/{p.get('slug')}"} if p else {})
                        e["_lookalike_t"] = now
            except Exception as ex:
                log("DEBUG", f"Modrinth project lookup failed: {ex}")
    with _lock:
        _save_cache(cache)
    for r in reps:
        e = cache.get(r.sha256) or {}
        info = {"source": e.get("modrinth") or e.get("curseforge") or {},
                "malwarebazaar": e.get("malwarebazaar") or {}, "virustotal": e.get("virustotal") or {},
                "lookalike": e.get("lookalike") or {}}
        info = {k: v for k, v in info.items() if v}
        if info:
            stats["infos"][r.path] = info
            if not defer:
                apply(r, info)
        stats["verified"] += bool(info.get("source"))
        stats["known_malware"] += bool(info.get("malwarebazaar"))
        stats["vt_flagged"] += bool((info.get("virustotal") or {}).get("malicious"))
    return stats


def check_virustotal_now(r, key: str) -> dict:
    """Manual 'Check on VirusTotal' from the app (bypasses the flagged-only rule, still cached)."""
    res = _virustotal(r.sha256, key)
    with _lock:
        cache = _load_cache()
        e = cache.setdefault(r.sha256, {"_t": time.time()})
        e["virustotal"] = res
        e["_virustotal_t"] = time.time()
        _save_cache(cache)
    info = dict(r.online or {})
    if res:
        info["virustotal"] = res
    apply(r, info)
    return res
