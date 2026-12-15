# Website and Google Search Console

The site is static HTML in `website/` (sources in `website/src`, assets in `website/assets`).
`tools/build_site.py` renders it into `website/_site` with absolute canonical URLs, Open Graph tags, JSON-LD
(SoftwareApplication, TechArticle, FAQPage), `sitemap.xml` and `robots.txt`.

## Preview locally
```bash
python tools/build_site.py --serve      # http://localhost:8000
```

## Live site: Vercel
The main site is **https://mcjarguard.vercel.app**, served by the Vercel project `mcjarguard` (team "kagian's projects"),
linked to this repo. Every push to `main` redeploys it, using `vercel.json` (`python3 tools/build_site.py` →
`website/_site`). The production URL is picked up automatically from `VERCEL_PROJECT_PRODUCTION_URL`.
Set a `GSC_TOKEN` environment variable in the Vercel project to add the Search Console tag.

The GitHub Pages copy below is a mirror. The repo variable `SITE_URL=https://mcjarguard.vercel.app` makes its canonical
URLs point at Vercel, so Google indexes only the Vercel address.

## Publish on GitHub Pages (mirror)
1. Push the repo to GitHub.
2. Settings → Pages → Source: **GitHub Actions**.
3. The `Website` workflow builds and deploys on every push to `main` that touches `website/`.
   It uses the Pages URL automatically (`https://<you>.github.io/mcjarguard`).
4. Custom domain? Set it in Settings → Pages, then add a repository **variable** `SITE_URL`
   (Settings → Secrets and variables → Actions → Variables), e.g. `https://mcjarguard.example`, so canonical URLs and the
   sitemap use it.

## Google Search Console
1. Open https://search.google.com/search-console and add a **URL-prefix** property with the exact site URL
   (for GitHub Pages: `https://<you>.github.io/mcjarguard/`).
2. Choose **HTML tag** verification and copy the `content="..."` token.
3. Add a repository variable `GSC_TOKEN` with that token (Settings → Secrets and variables → Actions → Variables).
   The Website workflow adds the verification tag automatically. Re-run it, then click **Verify**.
   A custom domain can use DNS verification instead and skip this.
4. In Search Console → **Sitemaps**, submit `sitemap.xml`.
5. Use **URL inspection** on the home page and click **Request indexing** to speed up the first crawl.

The sitemap lists `/`, `/download/`, `/how-it-works/` and `/faq/` with `lastmod` taken from the last git commit of
each page. The 404 page is `noindex` and left out. `robots.txt` allows everything and points to the sitemap.

Building by hand instead (any static host):
```bash
python tools/build_site.py --url https://your.site --repo https://github.com/you/mcjarguard --gsc TOKEN
# upload website/_site/
```

## Add a page
Create `website/src/pages/<name>.html` starting with a meta block:
```html
<!--meta
{"path": "/guide/", "out": "guide/index.html", "priority": "0.6", "changefreq": "monthly",
 "title": "Page title · MCJarGuard", "og": "Share title", "desc": "150-character description for Google."}
-->
```
Use `{{ROOT}}` for links to other pages and assets, `{{REPO}}` for the GitHub URL and `{{icon:name}}` for icons.
The sitemap picks it up automatically.

## Browser scanner and malware guide
- `/scan/` runs the real engine in the visitor's browser: `build_site.py` zips the pure-Python engine modules into
  `scan/engine.zip`, and `assets/js/scan-worker.js` loads it into Pyodide (from jsDelivr) inside a web worker.
  Files never leave the visitor's computer; only the SHA-1 goes to Modrinth for the official-file check.
- `/malware/` and one page per family are generated from `website/src/malware.json`. Add an entry there to publish a
  new page; it is added to the sitemap automatically. Only write what public, verifiable reports support.
