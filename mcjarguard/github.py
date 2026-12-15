"""Scan a GitHub project: its source code, its latest release jars, and whether the release matches the source.

Only public data is fetched (the repository archive, release assets and repository metadata); nothing about the
user is sent. A GitHub token is optional and only raises the API rate limit.
"""
from __future__ import annotations

import datetime as _dt
import io
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from . import VERSION
from . import engine as E
from . import rules as R

API = "https://api.github.com"
MAX_SOURCE_ZIP = 300 * 1024 * 1024
MAX_ASSET = 150 * 1024 * 1024
MAX_ASSETS = 6
_ASSET_EXT = (".jar", ".mrpack", ".zip", ".litemod")


class GitHubError(Exception):
    pass


def parse_repo(spec: str) -> tuple[str, str, str]:
    """'owner/repo', 'https://github.com/owner/repo[.git][/tree/<ref>]' -> (owner, repo, ref or '')."""
    s = spec.strip()
    s = re.sub(r"^git@github\.com:", "https://github.com/", s)
    m = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/(?:tree|blob|releases/tag)/([^?#]+))?/?(?:[?#].*)?$", s)
    if not m:
        m = re.match(r"^([\w.-]+)/([\w.-]+?)(?:\.git)?(?:@([\w./-]+))?$", s)
    if not m:
        raise GitHubError("Enter a GitHub project, for example https://github.com/owner/project or owner/project.")
    owner, repo, ref = m.group(1), m.group(2), (m.group(3) or "")
    if ref and "/" in ref and "blob" in s:
        ref = ref.split("/")[0]
    return owner, repo, ref.rstrip("/")


def _req(url: str, token: str = "", accept: str = "application/vnd.github+json", limit: int = 0) -> bytes:
    headers = {"User-Agent": f"MCJarGuard/{VERSION}", "Accept": accept}
    if token and url.startswith(API):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            if limit:
                data = resp.read(limit + 1)
                if len(data) > limit:
                    raise GitHubError(f"Download is larger than {limit // 1048576} MB")
                return data
            return resp.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise GitHubError("GitHub says this project doesn't exist or is private.") from e
        if e.code in (403, 429):
            raise GitHubError("GitHub's rate limit was reached. Try again in an hour, or add a GitHub token in "
                              "Settings > Online checks.") from e
        raise GitHubError(f"GitHub returned an error ({e.code}).") from e
    except urllib.error.URLError as e:
        raise GitHubError(f"Could not reach GitHub: {e.reason}") from e


def _json(path: str, token: str = ""):
    return json.loads(_req(API + path, token))


def _cache_dir() -> str:
    d = os.path.join(E.data_dir(), "github")
    os.makedirs(d, exist_ok=True)
    return d


def _age_days(iso: str) -> int:
    try:
        t = _dt.datetime.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
        return (_dt.datetime.now(_dt.timezone.utc) - t).days
    except (ValueError, TypeError):
        return -1


def _source_packages(zip_bytes: bytes) -> set[str]:
    pk: set[str] = set()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for n in zf.namelist():
            if n.endswith((".java", ".kt", ".scala", ".groovy")):
                try:
                    head = zf.read(n)[:4000].decode("utf-8", errors="replace")
                except (zipfile.BadZipFile, OSError, NotImplementedError, RuntimeError):
                    continue
                m = re.search(r"^\s*package\s+([\w.]+)", head, re.M)
                if m:
                    pk.add(m.group(1).replace(".", "/"))
    return pk


def _jar_packages(path: str) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        with zipfile.ZipFile(path) as zf:
            for n in zf.namelist():
                if n.endswith(".class") and not n.startswith(("META-INF/", "BOOT-INF/lib/")) and "/" in n:
                    pkg = n.rsplit("/", 1)[0]
                    if R.is_library(pkg + "/X"):
                        continue
                    out[pkg] = out.get(pkg, 0) + 1
    except (zipfile.BadZipFile, OSError):
        pass
    return out


def _compare_release(rep: E.FileReport, src_pk: set[str]) -> None:
    """Flag release jars that contain code which isn't anywhere in the repository's source."""
    if not src_pk:
        return
    roots = {"/".join(p.split("/")[:2]) for p in src_pk}          # e.g. me/author

    def covered(pkg: str) -> bool:
        return (pkg in src_pk or any(pkg.startswith(p + "/") or p.startswith(pkg + "/") for p in src_pk)
                or any(pkg.startswith(r + "/") or pkg == r for r in roots))     # relocated/shaded under own root
    extra = {p: n for p, n in _jar_packages(rep.path).items() if not covered(p)}
    total = sum(extra.values())
    if total < 3:
        return
    names = ", ".join(p.replace("/", ".") for p, _n in sorted(extra.items(), key=lambda kv: -kv[1])[:4])
    f = E.Finding("release_extra_code", "evasion", 20,
                  "The release contains code that is not in the project's GitHub source", [], [names], total)
    rep.findings.insert(0, f)
    rep.score = max(rep.score, 45)
    if E.VERDICT_RANK[rep.verdict] < E.VERDICT_RANK["SUSPICIOUS"]:
        rep.verdict = "SUSPICIOUS"
    if "Release differs from source" not in rep.threats:
        rep.threats.append("Release differs from source")
    rep.summary = (f"This release has {total} classes in packages that don't exist in the GitHub source ({names}). "
                   "Trojanised releases look like this; legitimate builds usually only add bundled libraries. "
                   + rep.summary)


def scan_repo(spec: str, token: str = "", releases: bool = True, progress=None, cancel=None) -> dict:
    """Returns {"repo": {...}, "reports": [FileReport], "notes": [str]}."""
    say = progress or (lambda m: None)
    stop = cancel or (lambda: False)
    owner, repo, ref = parse_repo(spec)
    say(f"Looking up {owner}/{repo} on GitHub...")
    meta = _json(f"/repos/{owner}/{repo}", token)
    owner, repo = meta["owner"]["login"], meta["name"]
    ref = ref or meta.get("default_branch") or "main"
    info = {"full_name": meta.get("full_name"), "url": meta.get("html_url"), "stars": meta.get("stargazers_count", 0),
            "forks": meta.get("forks_count", 0), "created": meta.get("created_at", ""), "pushed": meta.get("pushed_at", ""),
            "fork": meta.get("fork", False), "archived": meta.get("archived", False), "ref": ref,
            "description": meta.get("description") or "", "license": (meta.get("license") or {}).get("spdx_id", "")}
    notes: list[str] = []
    age = _age_days(info["created"])
    if 0 <= age < 30:
        notes.append(f"The repository is new (created {age} day{'s' if age != 1 else ''} ago). Many fake mods use "
                     "brand-new accounts and repositories.")
    if info["stars"] < 3 and info["forks"] < 2:
        notes.append("Very few people have starred or forked this project, so few others have looked at it.")
    if info["fork"]:
        parent = (meta.get("parent") or {}).get("full_name")
        notes.append(f"This is a fork{' of ' + parent if parent else ''}. Compare it with the original before trusting "
                     "its releases.")
    if info["archived"]:
        notes.append("The repository is archived (no longer maintained).")

    reports: list[E.FileReport] = []
    cache = _cache_dir()
    safe = re.sub(r"[^\w.-]+", "_", f"{owner}_{repo}_{ref}")
    say(f"Downloading the source code of {owner}/{repo} ({ref})...")
    src = _req(f"https://codeload.github.com/{owner}/{repo}/zip/{urllib.parse.quote(ref, safe='')}",
               accept="application/zip", limit=MAX_SOURCE_ZIP)
    src_path = os.path.join(cache, safe + "-source.zip")
    with open(src_path, "wb") as f:
        f.write(src)
    if stop():
        return {"repo": info, "reports": reports, "notes": notes}
    say("Reading the source code...")
    srep = E.scan_bytes(src, f"{owner}/{repo} source ({ref})", src_path)
    srep.kind = "source"
    srep.metadata["github"] = info
    if not srep.platforms:
        srep.platforms.append("GitHub source")
    if not any(n.endswith((".java", ".kt")) for n in zipfile.ZipFile(io.BytesIO(src)).namelist()):
        srep.errors.append("No Java or Kotlin source files were found in this repository.")
    reports.append(srep)
    src_pk = _source_packages(src)

    if releases and not stop():
        say("Checking the latest release...")
        try:
            rels = _json(f"/repos/{owner}/{repo}/releases?per_page=5", token)
        except GitHubError as e:
            rels = []
            notes.append(f"Releases could not be checked: {e}")
        rel = next((r for r in rels if not r.get("draft")), None)
        if rel is None:
            notes.append("The project has no GitHub releases, so only the source was checked.")
        else:
            info["release"] = rel.get("tag_name") or rel.get("name") or ""
            assets = [a for a in rel.get("assets", []) if a.get("name", "").lower().endswith(_ASSET_EXT)
                      and not a["name"].lower().endswith(("-sources.jar", "-javadoc.jar"))]
            if not assets:
                notes.append(f"Release {info['release']} has no jar files to check.")
            for a in assets[:MAX_ASSETS]:
                if stop():
                    break
                if a.get("size", 0) > MAX_ASSET:
                    notes.append(f"Skipped {a['name']}: larger than {MAX_ASSET // 1048576} MB.")
                    continue
                up = (a.get("uploader") or {}).get("login", "")
                say(f"Downloading {a['name']} from release {info['release']}...")
                try:
                    data = _req(a["browser_download_url"], accept="application/octet-stream", limit=MAX_ASSET)
                except GitHubError as e:
                    notes.append(f"Could not download {a['name']}: {e}")
                    continue
                p = os.path.join(cache, safe + "-" + re.sub(r"[^\w.-]+", "_", a["name"]))
                with open(p, "wb") as f:
                    f.write(data)
                say(f"Scanning {a['name']}...")
                rep = E.scan_file(p)
                rep.metadata["github"] = {**info, "asset": a["name"], "uploader": up}
                rep.name = a["name"]
                if (up and up.lower() != owner.lower() and not up.endswith("[bot]")
                        and (meta.get("owner") or {}).get("type") == "User"):
                    rep.errors.append(f"Uploaded by {up}, not by the repository owner {owner}.")
                if p.endswith(".jar"):
                    _compare_release(rep, src_pk)
                reports.append(rep)
            if len(assets) > MAX_ASSETS:
                notes.append(f"Only the first {MAX_ASSETS} of {len(assets)} release files were checked.")
    for n in notes:
        srep.errors.append("GitHub: " + n)
    return {"repo": info, "reports": reports, "notes": notes}
