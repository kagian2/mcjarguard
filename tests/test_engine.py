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
print(f"\n{len(EXPECT) - fails}/{len(EXPECT)} passed")
sys.exit(1 if fails else 0)
