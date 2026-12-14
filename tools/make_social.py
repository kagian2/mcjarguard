"""Render website/src/social.html into the Open Graph image and the GitHub social preview.

Needs a headless Chromium (Edge or Chrome) on PATH or in the default install location.
    python tools/make_social.py
Outputs website/assets/img/og.png (1200x630) and docs/images/social-preview.png (1280x640).
"""
import os
import shutil
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "website", "src", "social.html")
CANDIDATES = ["msedge", "chrome", "chromium", "google-chrome",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe"]


def browser():
    for c in CANDIDATES:
        p = shutil.which(c) or (c if os.path.isfile(c) else None)
        if p:
            return p
    raise SystemExit("No Chromium browser found (install Edge or Chrome).")


def render(w, h, out):
    tmp = tempfile.mkdtemp()
    html = os.path.join(ROOT, "website", "_social.html")
    shutil.copy(SRC, html)  # sits next to assets/ so relative paths resolve
    try:
        subprocess.run([browser(), "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={tmp}",
                        "--force-device-scale-factor=1", f"--window-size={w},{h}", "--virtual-time-budget=3000",
                        f"--screenshot={out}", "file:///" + html.replace(os.sep, "/")], check=True,
                       capture_output=True, timeout=120)
    finally:
        os.remove(html)
        shutil.rmtree(tmp, ignore_errors=True)
    print("wrote", out)


if __name__ == "__main__":
    os.makedirs(os.path.join(ROOT, "docs", "images"), exist_ok=True)
    render(1200, 630, os.path.join(ROOT, "website", "assets", "img", "og.png"))
    render(1280, 640, os.path.join(ROOT, "docs", "images", "social-preview.png"))
