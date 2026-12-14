# Website and Google Search Console

The site is static HTML in `website/` (sources in `website/src`, assets in `website/assets`).
`tools/build_site.py` renders it into `website/_site` with absolute canonical URLs, Open Graph tags, JSON-LD
(SoftwareApplication, TechArticle, FAQPage), `sitemap.xml` and `robots.txt`.

## Preview locally
```bash
python tools/build_site.py --serve      # http://localhost:8000
```

## Publish on GitHub Pages
1. Push the repo to GitHub.
2. Settings → Pages → Source: **GitHub Actions**.
3. The `Website` workflow builds and deploys on every push to `main` that touches `website/`.
   It uses the Pages URL automatically (`https://<you>.github.io/mcscan`).
4. Custom domain? Set it in Settings → Pages, then add a repository **variable** `SITE_URL`
   (Settings → Secrets and variables → Actions → Variables), e.g. `https://mcscan.example`, so canonical URLs and the
   sitemap use it.

## Google Search Console
1. Open https://search.google.com/search-console and add a **URL-prefix** property with the exact site URL
   (for GitHub Pages: `https://<you>.github.io/mcscan/`).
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
python tools/build_site.py --url https://your.site --repo https://github.com/you/mcscan --gsc TOKEN
# upload website/_site/
```

## Add a page
Create `website/src/pages/<name>.html` starting with a meta block:
```html
<!--meta
{"path": "/guide/", "out": "guide/index.html", "priority": "0.6", "changefreq": "monthly",
 "title": "Page title · MCScan", "og": "Share title", "desc": "150-character description for Google."}
-->
```
Use `{{ROOT}}` for links to other pages and assets, `{{REPO}}` for the GitHub URL and `{{icon:name}}` for icons.
The sitemap picks it up automatically.
