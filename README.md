<p align="center">
  <img src="mcscan/assets/logo-128.png" width="96" height="96" alt="MCScan logo">
</p>
<h1 align="center">MCScan</h1>
<p align="center"><b>Scan your mods before they scan you.</b><br>
Free, open-source malware scanner for Minecraft mods, plugins and modpacks.<br>
Finds account stealers, RATs, backdoors and loaders by reading the bytecode, without ever running it.</p>

<p align="center">
  <a href="https://github.com/kagian2/mcscan/actions/workflows/ci.yml"><img src="https://github.com/kagian2/mcscan/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/kagian2/mcscan/releases/latest"><img src="https://img.shields.io/github/v/release/kagian2/mcscan?color=3ee8b5&label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3fd0f7" alt="Python 3.10+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ffd36b" alt="MIT licence"></a>
</p>

<p align="center">
  <a href="https://kagian2.github.io/mcscan/"><b>Website</b></a> ·
  <a href="https://kagian2.github.io/mcscan/download/"><b>Download</b></a> ·
  <a href="https://kagian2.github.io/mcscan/how-it-works/">How it works</a> ·
  <a href="https://kagian2.github.io/mcscan/faq/">FAQ</a>
</p>

<p align="center"><img src="docs/images/app-results.png" width="820" alt="MCScan results: a Telegram session stealer flagged with a plain-language explanation"></p>

## Why MCScan
- **Behaviour, not keywords.** A verdict needs a harmful *combination*, like reading your session token **and**
  sending it to a bot. Legit look-alikes (alt managers, auto-updaters, Discord Rich Presence) stay clean.
- **Sees through obfuscation.** A sandboxed bytecode emulator decrypts hidden strings; nested jars, modpacks and
  classes disguised as images are all unpacked.
- **Plain answers.** One button scans your Minecraft, launcher and server folders. You get a short list of what
  needs attention, why, and what to do. Technical details are one click away.
- **Private and safe.** Nothing is executed and nothing is uploaded. Works offline.

| Catches | Examples |
|---|---|
| Account & session stealers | access-token grabbers, launcher account theft, Discord / browser token grabbers |
| Remote access trojans | blockchain dead-drop C2, trust-all TLS + raw HTTP, Python second stages |
| Plugin backdoors | secret chat triggers, hidden commands that give OP, hard-coded UUID ops, reverse shells |
| Loaders & droppers | fractureiser-style stage-0 loaders, download + `defineClass`, encrypted payloads |
| Infectors, clippers, keyloggers | jar rewriting, clipboard wallet swaps, global keyboard hooks |

Supports **Fabric, Forge, NeoForge, Quilt, Spigot, Paper, Folia, BungeeCord, Velocity, Skript**, `.mrpack` and
CurseForge modpacks.

## Install
```bash
# app + command line (Windows, macOS, Linux; Python 3.10+)
python -m pip install "mcscan[all] @ git+https://github.com/kagian2/mcscan"
mcscan-gui
```
**Windows, no terminal:** download `MCScan.zip` from the [latest release](https://github.com/kagian2/mcscan/releases/latest),
unzip it, double-click **`install.bat`** once, then **`MCScan.bat`**. See the [download page](https://kagian2.github.io/mcscan/download/).

## Command line
```bash
mcscan scan ~/.minecraft/mods                       # scan a folder
mcscan scan plugins/ --min SUSPICIOUS               # only show problems
mcscan scan mods/ --html report.html --json report.json
mcscan locations                                    # detected Minecraft folders
mcscan sigs info                                    # signature database
```
The exit code is non-zero when malware is found, so you can gate a server deploy or CI job on it.

## How it works
### Pipeline
1. **Own bytecode parser**: reads every class's constant pool and per-method call sites (no decompiler, fast).
2. **De-obfuscation**: rebuilds strings hidden as `new String(new byte[]{...})`, brute-forces single-byte XOR,
   decodes Base64/hex and reversed strings.
3. **Deep archive walk**: jar-in-jar (any depth), classes disguised as `.png` etc., disguised executables,
   duplicate zip entries, zip bombs, encrypted entries, Java agents and coremods in the manifest.
4. **Behaviour correlation**: the verdict depends on *combinations*, not single API calls:
   - Stealer = credential access (Minecraft session token via mojmap/yarn/intermediary/SRG names, launcher account
     files, Discord LevelDB, DPAPI, browsers, wallets, Telegram/Steam) **plus** exfiltration (webhook, Telegram bot,
     file hosts, raw-IP URLs, tunnels).
   - Backdoor = a chat/command/join handler (followed through helper methods and lambdas) that grants OP or
     permissions, runs OS commands, or runs hidden cancelled console commands; OP for hard-coded UUIDs;
     bind/reverse shells.
   - Loader = remote URLClassLoader with an obfuscated URL (fractureiser stage-0 style), download + defineClass,
     download + exec.
   - Infector = enumerates jars and rewrites them with ASM/Javassist.
5. **Known IOCs**: fractureiser/nekoclient, Skyrage, Thicc Industries, and more. Add your own in
   `%APPDATA%\MCScan\signatures.json` (`strings`, `sha256`, `allow_sha256`).
6. **False-positive control**: word-boundary matching, down-weighting of shaded libraries, special handling for
   vanilla game jars, and a score that can't exceed SUSPICIOUS without a concrete malicious combination.

### Deep analysis (on by default; `--fast` to disable)
- **Bytecode emulator** (`mcscan/emulator.py`): a sandboxed pure-Python JVM interpreter (ints/longs, arrays, String,
  StringBuilder, Base64, switch, field/static state) that runs a class's own inline string-decryption loops and
  `<clinit>` and recovers the plain strings (session-token JSON, C2 URLs, contract addresses, dropper paths). It never
  runs anything natively, never touches files/network/reflection, and every run has an instruction budget.
- **Modern MC RAT behaviours**: blockchain smart-contract C2 (EtherHiding), Python second stages, self-relaunch in a
  hidden JVM, reflective session lookup (`class_310`/`method_1551` + `getDeclaredFields`), trust-all TLS, hand-rolled
  HTTP over raw sockets, large opaque encrypted `.bin`/`.dat` resources.
- **Antivirus-blocked files**: if Windows refuses to read a file because Defender detected malware, it's reported as
  LIKELY MALICIOUS instead of being skipped.
- **String-decryptor emulation**: finds static `String decrypt(String)` methods, tries XOR / shift / key-string /
  Base64+XOR schemes, and accepts a key only if it decrypts most of the encrypted strings consistently.
- **StringBuilder char chains** and **multi-byte XOR** blobs, using the class's own strings as candidate keys.
- **Embedded payloads**: Base64 or byte-array class files, jars and executables are extracted and analysed recursively.
- **Encrypted resources**: high-entropy resources plus a Cipher/defineClass loader point to a hidden payload.
- **Cross-class graph**: chat handler → helper class → `setOp` backdoors, and credential reads that reach a webhook,
  IP or socket in another class.
- **Extra behaviours**: crypto clippers, global keyloggers, process injection, UAC bypass, Defender tampering,
  hosts-file writes, Discord client injection, self-copying, BleedingPipe deserialization RCE.
- **Parallel modpacks**: every nested jar is its own job across all CPU cores, and gets its own verdict, so one
  bad mod doesn't taint the rest.

### Malware database
- 7 named families (Fractureiser, Skyrage, Thicc Industries, Ratty, Adwind/jRAT, STRRAT, ...) plus 20 behaviour
  families (`Generic.MC.SessionStealer`, `Generic.Plugin.ForceOP`, `Generic.CryptoClipper`, `Vuln.BleedingPipe`, ...).
- `python -m mcscan sigs info|import <csv/txt>|feed <https-url>|refresh`. Import works with MalwareBazaar CSV
  exports and plain SHA-256 lists. Feeds are MCScan JSON or hash lists, and can never add allowlist entries.
- YARA: `pip install yara-python`. Bundled rules are in `mcscan/yara_rules/`; add your own to `%APPDATA%\MCScan\yara\`.
  Rules with `meta: family = "..."` count as known malware.

## Accuracy and tests
`tests/test_engine.py` builds 29 tiny, **inert** Java samples (never run) and checks every verdict: 21 malicious /
vulnerable patterns that must be caught and 8 clean ones, including four "looks scary but is legit" traps. New rules
are also checked against real-world jars; the current release raised **zero** alarms on 681 popular open-source
libraries.
```bash
python tests/build_samples.py   # needs a JDK
python tests/test_engine.py
```

## Contributing
Missed malware or a false alarm? Open an issue with the file's **SHA-256**, but never attach live malware.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Website
The project site lives in `website/` and deploys to GitHub Pages via `.github/workflows/pages.yml`.
`python tools/build_site.py --serve` previews it locally. See [docs/WEBSITE.md](docs/WEBSITE.md) for Google Search Console setup.

---
MCScan is not an official Minecraft product and is not approved by or associated with Mojang or Microsoft.
It complements, and does not replace, a full antivirus. [MIT licence](LICENSE).
