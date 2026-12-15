"""Refresh signatures/manifest.json after editing signatures/feed.json or signatures/rules.yar.

The app only accepts files whose SHA-256 matches the manifest, so a half-pushed update is never loaded.
"""
import hashlib
import json
import os
import time

D = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "signatures")


def sha(name: str) -> str:
    with open(os.path.join(D, name), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


json.load(open(os.path.join(D, "feed.json"), encoding="utf-8"))  # must parse
try:
    import yara  # type: ignore
    yara.compile(filepath=os.path.join(D, "rules.yar"))
except ImportError:
    print("yara-python not installed: rules.yar was not compile-checked")
path = os.path.join(D, "manifest.json")
try:
    old = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError):
    old = {"version": 0}
new = {"version": old.get("version", 0), "feed_sha256": sha("feed.json"), "rules_sha256": sha("rules.yar")}
if new["feed_sha256"] != old.get("feed_sha256") or new["rules_sha256"] != old.get("rules_sha256"):
    new["version"] = int(time.strftime("%Y%m%d%H%M"))
with open(path, "w", encoding="utf-8") as f:
    json.dump(new, f, indent=2)
    f.write("\n")
print(f"manifest version {new['version']}")
