# Contributing to MCJarGuard

Thanks for helping keep the Minecraft community safe.

## Quick start
```bash
git clone https://github.com/kagian2/mcjarguard && cd mcjarguard
python -m pip install -e ".[all]"
python tests/build_samples.py   # needs a JDK (javac) - builds the inert test jars
python tests/test_engine.py     # must stay 100% green
```

## Ground rules
- **Nothing is ever executed.** No `java`, no class loading, no `subprocess` on scanned content. The emulator in
  `mcjarguard/emulator.py` is an interpreter with no file, network or reflection access - keep it that way.
- **No live malware in the repo.** Test samples in `tests/java/samples` are tiny, inert Java programs that are
  compiled and scanned, never run. Mark new ones with the `INERT TEST SAMPLE` header.
- **Every detection change needs a sample.** A malicious sample that must be caught *and*, when the pattern has a
  legitimate twin, a "trap" sample that must stay CLEAN / LOW RISK.
- **Check false positives** on real jars before opening a PR (e.g. your Gradle cache or a modpack):
  `python -m mcjarguard scan --min "LOW RISK" ~/.gradle/caches`
- Signatures must be verifiable: cite a public write-up for named families and IOCs. Don't add hashes you
  can't source.

## Where things live
| Path | What |
|---|---|
| `mcjarguard/classfile.py` | Java class-file parser and bytecode walker |
| `mcjarguard/emulator.py` | Sandboxed bytecode emulator (string decryption) |
| `mcjarguard/rules.py` | String / API rules and weights |
| `mcjarguard/families.py` | Named and behaviour malware families |
| `mcjarguard/engine.py` | Archive walking, correlation and verdicts |
| `mcjarguard/yara_rules/` | Bundled YARA rules |
| `mcjarguard/gui.py`, `mcjarguard/themes.py` | Desktop app |
| `website/` | Project website (Vercel, mirrored on GitHub Pages) |
| `signatures/` | Community signatures every install downloads daily (run `tools/sign_feed.py` after editing) |
| `bucket/` | Scoop manifest (updated by `tools/make_release.py`) |

## Pull requests
Keep them focused, describe the behaviour you detect or fix, and paste the `tests/test_engine.py` summary.
