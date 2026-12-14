"""Build the MCJarGuard website into website/_site, with sitemap.xml and robots.txt for Google Search Console.

    python tools/build_site.py --url https://YOURNAME.github.io/mcjarguard
    python tools/build_site.py --url https://mcjarguard.example --gsc <google-site-verification token>
    python tools/build_site.py --serve          # build for http://localhost:8000 and serve it

The site URL must be the exact public address (Search Console treats http/https, www and paths as different sites).
"""
import argparse
import datetime as dt
import functools
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import urlparse
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "website", "src")
ASSETS = os.path.join(ROOT, "website", "assets")
OUT = os.path.join(ROOT, "website", "_site")
sys.path.insert(0, ROOT)
from mcjarguard import VERSION  # noqa: E402

# Authored icon set: 24px grid, 2px round strokes, one family.
_S = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
SITE_DESC = ("MCJarGuard is a free, open-source malware scanner for Minecraft Java Edition mods, plugins and modpacks. "
             "It finds account stealers, RATs, backdoors and loaders in .jar files without running them.")

ICONS = {
    "download": '<path d="M12 4v11"/><path d="m7 10 5 5 5-5"/><path d="M5 20h14"/>',
    "github": '<path d="M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21"/>',
    "check": '<path d="M20 6 9 17l-5-5"/>',
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "alert": '<path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4"/><path d="M12 17.5v.01"/>',
    "shield": '<path d="M12 3 4 6v6c0 4.6 3.4 8 8 9 4.6-1 8-4.4 8-9V6l-8-3Z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9"/><path d="m17 6 3 3"/><path d="m14 9 2 2"/>',
    "message": '<path d="M5 18 3 21V6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5Z"/><path d="M8 10h.01M12 10h.01M16 10h.01"/>',
    "radio": '<circle cx="12" cy="10" r="2"/><path d="M8.5 6.5a5 5 0 0 0 0 7"/><path d="M15.5 6.5a5 5 0 0 1 0 7"/><path d="M5.6 3.6a9 9 0 0 0 0 12.8"/><path d="M18.4 3.6a9 9 0 0 1 0 12.8"/><path d="m12 12-3 9h6l-3-9Z"/>',
    "door": '<path d="M5 21V4a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v17"/><path d="M3 21h18"/><path d="M15 12v.5"/>',
    "package": '<path d="M21 8 12 3 3 8v8l9 5 9-5V8Z"/><path d="m3 8 9 5 9-5"/><path d="M12 13v8"/>',
    "spread": '<circle cx="12" cy="12" r="2.5"/><circle cx="5" cy="5" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="m6.5 6.5 3.7 3.7M17.5 6.5l-3.7 3.7M6.5 17.5l3.7-3.7M17.5 17.5l-3.7-3.7"/>',
    "wallet": '<path d="M19 7V5a1 1 0 0 0-1-1H5a2 2 0 0 0 0 4h15a1 1 0 0 1 1 1v4"/><path d="M3 6v12a2 2 0 0 0 2 2h15a1 1 0 0 0 1-1v-3"/><path d="M21 12h-4a2 2 0 0 0 0 4h4v-4Z"/>',
    "keyboard": '<rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/><path d="M12 11v5M9.5 13.5 12 16l2.5-2.5"/>',
    "layers": '<path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 13 9 5 9-5"/>',
    "unlock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.7-1.5"/><path d="M12 15v2"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
}


def icon(name):
    return _S + ICONS[name] + "</svg>"


def jsonld(kind, site, repo, page):
    org = {"@type": "Organization", "@id": site + "/#org", "name": "MCJarGuard", "url": site + "/",
           "logo": {"@type": "ImageObject", "url": site + "/assets/img/logo-512.png", "width": 512, "height": 512},
           "description": SITE_DESC, "sameAs": [repo]}
    if kind == "home":
        data = {"@context": "https://schema.org", "@graph": [
            {"@type": "WebSite", "@id": site + "/#website", "name": "MCJarGuard",
             "alternateName": ["MC JarGuard", "MCJarGuard Minecraft malware scanner"], "url": site + "/",
             "description": SITE_DESC, "publisher": {"@id": site + "/#org"}, "inLanguage": "en"},
            org,
            {"@type": "SoftwareApplication", "name": "MCJarGuard", "applicationCategory": "SecurityApplication",
             "operatingSystem": "Windows, macOS, Linux", "softwareVersion": VERSION, "url": site + "/",
             "downloadUrl": repo + "/releases/latest", "license": "https://opensource.org/licenses/MIT",
             "isAccessibleForFree": True, "image": site + "/assets/img/og.png", "description": page["desc"],
             "publisher": {"@id": site + "/#org"}, "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}}]}
    elif kind == "app":
        data = {"@context": "https://schema.org", "@type": "SoftwareApplication", "name": "MCJarGuard",
                "applicationCategory": "SecurityApplication", "operatingSystem": "Windows, macOS, Linux",
                "softwareVersion": VERSION, "url": site + "/", "downloadUrl": repo + "/releases/latest",
                "license": "https://opensource.org/licenses/MIT", "isAccessibleForFree": True,
                "image": site + "/assets/img/og.png", "description": page["desc"],
                "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}}
    elif kind == "article":
        data = {"@context": "https://schema.org", "@type": "TechArticle", "headline": page["og"],
                "description": page["desc"], "url": site + page["path"], "image": site + "/assets/img/og.png",
                "author": {"@type": "Organization", "name": "MCJarGuard contributors", "url": repo}}
    elif kind == "faq":
        qa = re.findall(r"<summary>(.*?)</summary><div class=\"ans\">(.*?)</div></details>", page["body"], re.S)
        strip = lambda s: re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", s)).strip()
        data = {"@context": "https://schema.org", "@type": "FAQPage", "mainEntity": [
            {"@type": "Question", "name": strip(q), "acceptedAnswer": {"@type": "Answer", "text": strip(a)}}
            for q, a in qa]}
    else:
        return ""
    return '<script type="application/ld+json">' + json.dumps(data, ensure_ascii=False) + "</script>"


def last_modified(path):
    try:
        out = subprocess.run(["git", "log", "-1", "--format=%cs", "--", path], cwd=ROOT,
                             capture_output=True, text=True, timeout=10).stdout.strip()
        if out:
            return out
    except Exception:
        pass
    return dt.date.fromtimestamp(os.path.getmtime(path)).isoformat()


def build(site, repo, gsc=None):
    site = site.rstrip("/")
    base_path = (urlparse(site).path.rstrip("/") or "") + "/"
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.copytree(ASSETS, os.path.join(OUT, "assets"))
    layout = open(os.path.join(SRC, "_layout.html"), encoding="utf-8").read()
    entries = []
    for fn in sorted(os.listdir(os.path.join(SRC, "pages"))):
        src = os.path.join(SRC, "pages", fn)
        raw = open(src, encoding="utf-8").read()
        m = re.match(r"<!--meta\s*(\{.*?\})\s*-->\s*", raw, re.S)
        page = json.loads(m.group(1))
        page["body"] = raw[m.end():]
        depth = page["out"].count("/")
        root = base_path if page.get("absolute") else ("../" * depth or "./")
        html = layout.replace("{{CONTENT}}", page["body"])
        cur = {"how": "/how-it-works/", "faq": "/faq/"}
        for k, p in cur.items():
            html = html.replace("{{CUR_%s}}" % k, ' aria-current="page"' if page["path"] == p else "")
        html = (html.replace("{{JSONLD}}", jsonld(page.get("jsonld"), site, repo, page))
                .replace("{{GSC}}", f'<meta name="google-site-verification" content="{escape(gsc)}">\n' if gsc else "")
                .replace("{{ROBOTS}}", "noindex" if page.get("noindex") else "index, follow, max-image-preview:large")
                .replace("{{TITLE}}", escape(page["title"])).replace("{{OGTITLE}}", escape(page["og"]))
                .replace("{{DESC}}", escape(page["desc"], {'"': "&quot;"}))
                .replace("{{PATH}}", page["path"]).replace("{{SITE}}", site).replace("{{REPO}}", repo)
                .replace("{{ROOT}}", root).replace("{{VERSION}}", VERSION))
        html = re.sub(r"\{\{icon:(\w+)\}\}", lambda mm: icon(mm.group(1)), html)
        left = re.findall(r"\{\{[^}]+\}\}", html)
        if left:
            raise SystemExit(f"{fn}: unreplaced placeholders {left}")
        dst = os.path.join(OUT, page["out"])
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "w", encoding="utf-8", newline="\n").write(html)
        if page.get("sitemap", True):
            entries.append((site + page["path"], last_modified(src), page["changefreq"], page["priority"]))

    sm = ['<?xml version="1.0" encoding="UTF-8"?>',
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for loc, mod, freq, pri in sorted(entries, key=lambda e: -float(e[3])):
        sm.append(f"  <url><loc>{escape(loc)}</loc><lastmod>{mod}</lastmod>"
                  f"<changefreq>{freq}</changefreq><priority>{pri}</priority></url>")
    sm.append("</urlset>")
    open(os.path.join(OUT, "sitemap.xml"), "w", encoding="utf-8", newline="\n").write("\n".join(sm) + "\n")
    open(os.path.join(OUT, "robots.txt"), "w", encoding="utf-8", newline="\n").write(
        f"User-agent: *\nAllow: /\n\nSitemap: {site}/sitemap.xml\n")
    open(os.path.join(OUT, ".nojekyll"), "w").close()
    shutil.copy(os.path.join(ASSETS, "favicon.ico"), os.path.join(OUT, "favicon.ico"))
    manifest = {"name": "MCJarGuard", "short_name": "MCJarGuard", "description": SITE_DESC,
                "start_url": base_path, "scope": base_path, "display": "standalone",
                "background_color": "#0a0f1f", "theme_color": "#0a0f1f",
                "icons": [{"src": base_path + f"assets/img/icon-{n}.png", "sizes": f"{n}x{n}", "type": "image/png"}
                          for n in (48, 96, 192, 512)]}
    open(os.path.join(OUT, "site.webmanifest"), "w", encoding="utf-8").write(json.dumps(manifest, indent=2))
    print(f"built {len(entries)} indexed pages -> {OUT}\nsitemap: {site}/sitemap.xml")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    vercel = os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")  # set automatically during Vercel builds
    default_url = os.environ.get("SITE_URL") or (f"https://{vercel}" if vercel else "https://mcjarguard.vercel.app")
    ap.add_argument("--url", default=default_url,
                    help="public site URL, e.g. https://name.github.io/mcjarguard")
    ap.add_argument("--repo", default=os.environ.get("REPO_URL"),
                    help="GitHub repository URL (default: derived from GITHUB_REPOSITORY or kagian2/mcjarguard)")
    ap.add_argument("--gsc", default=os.environ.get("GSC_TOKEN"), help="Google Search Console HTML-tag verification token")
    ap.add_argument("--serve", action="store_true", help="build for localhost and serve on port 8000")
    a = ap.parse_args()
    repo = a.repo or "https://github.com/" + os.environ.get("GITHUB_REPOSITORY", "kagian2/mcjarguard")
    if a.serve:
        build("http://localhost:8000", repo, a.gsc)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=OUT)
        print("serving http://localhost:8000  (Ctrl+C to stop)")
        http.server.ThreadingHTTPServer(("127.0.0.1", 8000), handler).serve_forever()
    else:
        build(a.url, repo, a.gsc)


if __name__ == "__main__":
    main()
