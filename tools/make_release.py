"""Build the release files into dist/ and point the Scoop manifest at them.

    python tools/make_release.py
Creates dist/MCJarGuard.zip (ready to run on Windows), dist/mcjarguard-<version>-source.zip and dist/SHA256SUMS.txt,
then writes the new version and hash into bucket/mcjarguard.json.
"""
import hashlib
import json
import os
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from mcjarguard import VERSION  # noqa: E402

DIST = os.path.join(ROOT, "dist")
APP_FILES = ["CHANGELOG.md", "LICENSE", "README.md", "SECURITY.md", "MCJarGuard.bat", "MCJarGuard.pyw", "install.bat",
             "install.sh", "cli.bat", "scan.bat", "requirements.txt"]


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return out.split("\n")


def sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    os.makedirs(DIST, exist_ok=True)
    files = tracked()
    app = os.path.join(DIST, "MCJarGuard.zip")
    with zipfile.ZipFile(app, "w", zipfile.ZIP_DEFLATED) as z:
        for f in APP_FILES + [f for f in files if f.startswith("mcjarguard/")]:
            z.write(os.path.join(ROOT, f), "MCJarGuard/" + f)
    src = os.path.join(DIST, f"mcjarguard-{VERSION}-source.zip")
    subprocess.run(["git", "archive", "--format=zip", f"--prefix=mcjarguard-{VERSION}/", "-o", src, "HEAD"],
                   cwd=ROOT, check=True)
    with open(os.path.join(DIST, "SHA256SUMS.txt"), "w", newline="\n") as f:
        for p in (app, src):
            f.write(f"{sha(p)}  {os.path.basename(p)}\n")
    mp = os.path.join(ROOT, "bucket", "mcjarguard.json")
    m = json.load(open(mp, encoding="utf-8"))
    m["version"] = VERSION
    m["url"] = f"https://github.com/kagian2/mcjarguard/releases/download/v{VERSION}/MCJarGuard.zip"
    m["hash"] = sha(app)
    with open(mp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(m, f, indent=4)
        f.write("\n")
    print(open(os.path.join(DIST, "SHA256SUMS.txt")).read())


if __name__ == "__main__":
    main()
