<p align="center">
  <img src="mcjarguard/assets/logo-128.png" width="96" height="96" alt="MCJarGuard logo">
</p>
<h1 align="center">MCJarGuard</h1>
<p align="center"><b>Scan your mods before they scan you.</b><br>
Free, open-source malware scanner for Minecraft mods, plugins and modpacks.<br>
Finds account stealers, RATs, backdoors and loaders by reading the bytecode, without ever running it.</p>

<p align="center">
  <a href="https://github.com/kagian2/mcjarguard/actions/workflows/ci.yml"><img src="https://github.com/kagian2/mcjarguard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/kagian2/mcjarguard/releases/latest"><img src="https://img.shields.io/github/v/release/kagian2/mcjarguard?color=3ee8b5&label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3fd0f7" alt="Python 3.10+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ffd36b" alt="MIT licence"></a>
</p>

<p align="center">
  <a href="https://mcjarguard.vercel.app/"><b>Website</b></a> ·
  <a href="https://mcjarguard.vercel.app/download/"><b>Download</b></a> ·
  <a href="https://mcjarguard.vercel.app/how-it-works/">How it works</a> ·
  <a href="https://mcjarguard.vercel.app/faq/">FAQ</a>
</p>

<p align="center"><img src="docs/images/app-results.png" width="820" alt="MCJarGuard results: a Telegram session stealer flagged with a plain-language explanation"></p>

## Why MCJarGuard
- **Behaviour, not keywords.** A verdict needs a harmful *combination*, like reading your session token **and**
  sending it to a bot. Legit look-alikes (alt managers, auto-updaters, Discord Rich Presence) stay clean.
- **Sees through obfuscation.** A sandboxed bytecode emulator decrypts hidden strings; nested jars, modpacks and
  classes disguised as images are all unpacked.
- **Plain answers.** One button scans your Minecraft, launcher and server folders. You get a short list of what
  needs attention, why, and what to do. Technical details are one click away.
- **Official-file check.** Hashes are looked up on Modrinth (and CurseForge, MalwareBazaar, VirusTotal with your own
  free keys), so a tampered re-upload or known malware sample stands out. Only hashes are sent.
- **Stays on.** Background protection in the tray, a pre-launch check for Prism / MultiMC / ATLauncher / Modrinth App,
  "Scan with MCJarGuard" in Explorer, scan history with what changed, and daily signature updates. Exclude folders,
  files or name patterns you build yourself.
- **Shows the code.** "Show code" rebuilds the flagged classes into readable Java-like code, highlights the lines that
  caused the verdict and prints decrypted strings next to them.
- **Checks GitHub projects.** Paste a GitHub link: the source code and the latest release jars are checked, and a
  release that contains code missing from the source is flagged.
- **Private and safe.** Nothing is executed and no file is uploaded. Scanning works offline.
- **No install needed for one file:** [scan it in your browser](https://mcjarguard.vercel.app/scan/). The same engine
  runs locally via WebAssembly. Only have a hash? Use the [hash lookup](https://mcjarguard.vercel.app/lookup/).
- **Speaks your language:** English, Español, Português, Deutsch, Français, Русский and Polski.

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
python -m pip install "mcjarguard[all] @ git+https://github.com/kagian2/mcjarguard"
mcjarguard-gui
```
**Windows, no terminal:** download `MCJarGuard.zip` from the [latest release](https://github.com/kagian2/mcjarguard/releases/latest),
unzip it, double-click **`install.bat`** once, then **`MCJarGuard.bat`**. See the [download page](https://mcjarguard.vercel.app/download/).

**Linux / macOS:** unzip `MCJarGuard.zip`, run `sh install.sh` once (adds MCJarGuard to your app menu / Applications
and the file manager's right-click or "Open With" menu), then start MCJarGuard from the menu or `./mcjarguard.sh`.

**Scoop:**
```powershell
scoop bucket add mcjarguard https://github.com/kagian2/mcjarguard
scoop install mcjarguard
```

## Command line
```bash
mcjarguard scan ~/.minecraft/mods                       # scan a folder
mcjarguard scan plugins/ --min SUSPICIOUS               # only show problems
mcjarguard scan mods/ --html report.html --json report.json
mcjarguard locations                                    # detected Minecraft folders
mcjarguard sigs info                                    # signature database
mcjarguard sigs update                                  # latest community signatures
mcjarguard history                                      # past scans and what changed
mcjarguard watch                                        # background protection (tray icon)
mcjarguard prelaunch                                    # launcher hook: exit 1 if the instance has malware
mcjarguard scan mods/ --offline                         # skip online hash lookups
mcjarguard code suspicious.jar                          # show the flagged code, decrypted strings included
mcjarguard github https://github.com/owner/project      # check a GitHub project's source and latest release
mcjarguard exclude add ~/dev/mymod/build                # skip a folder (also: add-pattern, trust, remove, list)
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
   `%APPDATA%\MCJarGuard\signatures.json` (`strings`, `sha256`, `allow_sha256`).
6. **False-positive control**: word-boundary matching, down-weighting of shaded libraries, special handling for
   vanilla game jars, and a score that can't exceed SUSPICIOUS without a concrete malicious combination.

### Deep analysis (on by default; `--fast` to disable)
- **Bytecode emulator** (`mcjarguard/emulator.py`): a sandboxed pure-Python JVM interpreter (ints/longs, arrays, String,
  StringBuilder, Base64, switch, field/static state, Java 9+ `invokedynamic` string concatenation, stack-trace keyed
  decryptors in the style of Allatori, and AES-ECB/CBC with `MessageDigest`-derived keys) that runs a class's own inline string-decryption loops and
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
- `python -m mcjarguard sigs info|import <csv/txt>|feed <https-url>|refresh`. Import works with MalwareBazaar CSV
  exports and plain SHA-256 lists. Feeds are MCJarGuard JSON or hash lists, and can never add allowlist entries.
- **Community signatures** (`signatures/` in this repo) are downloaded daily by every install and checked against
  `signatures/manifest.json`; they can only add detections. Run `python tools/sign_feed.py` after editing them.
- YARA: `pip install yara-python`. Bundled rules are in `mcjarguard/yara_rules/`; add your own to `%APPDATA%\MCJarGuard\yara\`.
  Rules with `meta: family = "..."` count as known malware.

## Accuracy and tests
`tests/test_engine.py` builds 32 tiny, **inert** Java samples (never run) and checks every verdict: 24 malicious /
vulnerable patterns (including AES-, stack-trace- and `invokedynamic`-obfuscated stealers) that must be caught and 8
clean ones, including four "looks scary but is legit" traps. The same samples are also checked as **source code**
(the GitHub check), plus the code view. New rules
are also checked against real-world jars; the current release raised **zero** alarms on 634 open-source libraries
and build tools (including Gradle, IntelliJ and Fabric Loom), and zero on 285 open-source projects checked as source code.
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
MCJarGuard is not an official Minecraft product and is not approved by or associated with Mojang or Microsoft.
It complements, and does not replace, a full antivirus. [MIT licence](LICENSE).
