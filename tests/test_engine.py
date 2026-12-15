"""Regression tests: python tests/build_samples.py && python tests/test_engine.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mcjarguard.engine import scan_file  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
EXPECT = {
    "stealer.jar": ("MALICIOUS", "Stealer"),
    "b64stealer.jar": ("MALICIOUS", "Stealer"),
    "nested.jar": ("MALICIOUS", "Stealer"),
    "loader.jar": ("MALICIOUS", "Loader / dropper"),
    "hidden.jar": ("MALICIOUS", "Loader / dropper"),
    "backdoor.jar": ("MALICIOUS", "Backdoor"),
    "backdoor.sk": ("MALICIOUS", "Backdoor"),
    "infector.jar": ("MALICIOUS", "Infector"),
    "encstealer.jar": ("MALICIOUS", "Stealer"),
    "xbackdoor.jar": ("MALICIOUS", "Backdoor"),
    "clipper.jar": ("MALICIOUS", "Crypto clipper"),
    "bleed.jar": ("SUSPICIOUS", "Vulnerable (RCE)"),
    "sbstealer.jar": ("MALICIOUS", "Stealer"),
    "encpayload.jar": ("LIKELY MALICIOUS", "Loader"),
    "keylog.jar": ("LIKELY MALICIOUS", "Keylogger"),
    "dataflow.jar": ("MALICIOUS", "Stealer"),
    "ratlike.jar": ("MALICIOUS", "Remote access trojan"),
    "cmdmap.jar": ("MALICIOUS", "Backdoor"),
    "tgstealer.jar": ("MALICIOUS", "Stealer"),
    "indystealer.jar": ("MALICIOUS", "Stealer"),     # Java 9+ invokedynamic string concat
    "stackkey.jar": ("MALICIOUS", "Stealer"),        # Allatori-style stack-trace keyed strings
    "aesstealer.jar": ("MALICIOUS", "Stealer"),      # AES-encrypted strings
    "embedded.jar": ("MALICIOUS", "Loader / dropper"),
    "modpack.mrpack": ("MALICIOUS", "Stealer"),
    "clean_mod.jar": ("CLEAN", None),
    "clean_plugin.jar": ("CLEAN", None),
    "chatgame.jar": ("CLEAN", None),
    "clean.sk": ("CLEAN", None),
    # false-positive traps: legitimate code that looks scary in isolation
    "altmanager.jar": ("CLEAN|LOW RISK", None),
    "updater.jar": ("CLEAN|LOW RISK", None),
    "discordrpc.jar": ("CLEAN|LOW RISK", None),
    "cmdplugin.jar": ("CLEAN|LOW RISK", None),
}

fails = 0
for name, (verdict, threat) in EXPECT.items():
    r = scan_file(os.path.join(OUT, name))
    ok = r.verdict in verdict.split("|") and (threat is None or threat in r.threats)
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:18} {r.verdict:17} {r.score:3}  {', '.join(r.threats)}")
# --- source code (GitHub projects): the same samples, scanned as a source checkout ---------------------------
import io  # noqa: E402
import zipfile  # noqa: E402

from mcjarguard.engine import scan_bytes  # noqa: E402
from mcjarguard import codeview  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "java", "samples")
BAD_SRC = ("MALICIOUS|LIKELY MALICIOUS", None)
SRC_EXPECT = {d: BAD_SRC for d in ("stealer", "b64stealer", "backdoor", "xbackdoor", "cmdmap", "clipper", "infector",
                                    "loader", "sbstealer", "tgstealer", "dataflow", "ratlike", "keylog",
                                    "indystealer", "stackkey", "aesstealer")}
SRC_EXPECT.update({d: ("CLEAN|LOW RISK", None) for d in ("clean_mod", "clean_plugin", "chatgame", "altmanager",
                                                         "updater", "discordrpc", "cmdplugin")})
SRC_EXPECT["bleed"] = ("SUSPICIOUS", "Vulnerable (RCE)")


def source_zip(d: str) -> bytes:
    buf = io.BytesIO()
    root = os.path.join(SRC, d)
    with zipfile.ZipFile(buf, "w") as z:
        for dp, _dirs, files in os.walk(root):
            for f in files:
                full = os.path.join(dp, f)
                z.write(full, "project-main/" + os.path.relpath(full, root).replace(os.sep, "/"))
    return buf.getvalue()


src_fails = 0
for d, (verdict, threat) in SRC_EXPECT.items():
    r = scan_bytes(source_zip(d), d + "-source.zip")
    ok = r.verdict in verdict.split("|") and (threat is None or threat in r.threats) and not r.errors
    src_fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  src:{d:14} {r.verdict:17} {r.score:3}  {', '.join(r.threats)}  {r.errors[:1]}")

# --- code view: renders every flagged class without crashing, and highlights something -----------------------
cv_fails = 0
for name in ("stealer.jar", "aesstealer.jar", "backdoor.jar", "modpack.mrpack"):
    r = scan_file(os.path.join(OUT, name))
    locs = codeview.class_locations(r)
    hot = sum(k == "hot" for loc in locs for _t, k, _n in codeview.render_any(codeview.load_class(r.path, loc),
                                                                              r.findings, loc))
    ok = bool(locs) and hot > 0
    cv_fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  code view: {name:16} {len(locs)} classes, {hot} highlighted lines")

total = len(EXPECT) + len(SRC_EXPECT) + 4
bad = fails + src_fails + cv_fails
print(f"\n{total - bad}/{total} passed")
sys.exit(1 if bad else 0)
