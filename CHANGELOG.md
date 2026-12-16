# Changelog

## Unreleased
- **Exclusions:** skip folders, files or name patterns (like `*-dev.jar`) in scans and background protection, and
  manage trusted files, in Tools > Exclusions, from a result's More menu, or with `mcjarguard exclude`. Whole drives,
  your home folder and patterns that match every mod are refused, and excluding a file with malware shows a warning.
  A file you scan by name is always checked.
- Background protection can watch extra folders (Settings > Protection).
- **Main screen buttons:** real-time protection, quarantine, scan history, exclusions, signatures and settings are
  now buttons on the home screen, each showing its current state (protection on/off, files in quarantine, ...).
  The scan options (deep analysis, YARA, cache) are switches right under the scan button. Protection can be turned
  on or off with one click.
- **New detection: S0lar plugin infector.** A loader injected into popular Paper/Spigot plugins (LuckPerms,
  PlaceholderAPI, DiscordSRV, Vault, ...) that downloads an encrypted fake "DataFixerUpper" plugin. Caught by name
  and by two new generic rules: web addresses hidden as XOR-encrypted hex, and a single method that decrypts data
  and then loads code through reflection (an injected loader stub).
- Fewer false alarms on server plugins: WorldGuard (de-op on join is not granting OP), Skript (config comments about
  deleting backups are not ransomware text), CMI (aliases), DiscordSRV (debug report; relocated `dependencies/`
  libraries), Multiverse (`external/` libraries), and plugins that download translations from their own GitHub repo.

## 1.5.0
- **Show the code:** a "Show code" button (and `mcjarguard code <file>`) rebuilds flagged classes into readable,
  Java-like code. The lines behind the verdict are highlighted and encrypted strings are decrypted inline
  (`/* = "..." */`). The browser scanner shows the same view.
- **Check a GitHub project** (File > Scan a GitHub project, `mcjarguard github <link>`, or on the website): the source
  code is analysed with the same rules as compiled jars (Java, Kotlin, Groovy, Gradle and Maven build scripts), the
  latest release jars are scanned, and a release that ships code missing from the source is flagged. New, low-star
  or re-uploaded projects get a note.
- **Translations:** the app window in Español, Português (Brasil), Deutsch, Français, Русский and Polski, following
  the system language (Settings > Language).
- **Linux and macOS:** `install.sh` sets up a private environment and adds MCJarGuard to the app menu, the GNOME
  Files / Nemo / Dolphin right-click menu, Finder "Open With" and the Dock; background protection starts at login
  (XDG autostart / LaunchAgent).
- Website: hash lookup page (official Modrinth file or known malware, file hashed locally), an honest comparison with
  antivirus and VirusTotal, and live numbers counted from the code at build time.
- **Fewer false alarms** on build tooling: Gradle's API jar, IntelliJ's util library, Fabric Loom and Mercury were
  flagged; libraries relocated into another package (`.../shadow/`, `.../impldep/`) are now recognised. 0 alarms on
  634 library jars and 285 source projects.
- `--json -` writes the report to standard output; `mcjarguard --version`.

## 1.4.0
- **Deeper deobfuscation:** the emulator now handles Java 9+ `invokedynamic` string concatenation, Allatori-style
  stack-trace keyed string encryption, AES (ECB/CBC) strings with `MessageDigest`-derived keys, modified UTF-8
  constants, and more `String` / `Integer` / Base64 APIs. Session-token getters looked up by Mojang name through
  reflection are recognised. Three new obfuscated stealer samples (32 in total), still 0 alarms on 681 clean jars.
- **Official-file check:** hashes are looked up on Modrinth; with your own free keys also CurseForge (fingerprint),
  MalwareBazaar and VirusTotal. Verified originals soften borderline verdicts; known malware becomes Malicious.
- **Signature auto-update:** community signatures (`signatures/`) download daily, verified against a manifest.
- **Background protection:** tray icon that checks new jars in mods, plugins and Downloads folders (`watch`).
- **Launcher integration:** `prelaunch` hook for Prism, MultiMC, PolyMC, ATLauncher and the Modrinth App.
- **Explorer right-click menu**, **scan history with diffs**, **in-app update check**, **Report a wrong result**
  button that opens a prefilled GitHub issue, and a Settings window.
- **Scoop** package (`scoop bucket add mcjarguard https://github.com/kagian2/mcjarguard`).
- Website: scan a mod in the browser (engine on Pyodide, nothing uploaded) and a Minecraft malware guide.

## 1.3.0
- **Renamed from MCScan to MCJarGuard** (other projects already use the MCScan name). The Python package is now
  `mcjarguard`, the launcher is `MCJarGuard.bat`, and the `mcscan` command still works as an alias.
- Settings, cache and quarantine move automatically from `%APPDATA%\MCScan` to `%APPDATA%\MCJarGuard`.
- Website: new address https://mcjarguard.vercel.app, logo and site name for Google (Organization / WebSite data,
  favicon, web manifest).

## 1.2.0
- Detection: hidden-command backdoors (secret argument + setOp without a permission check), CommandMap injection,
  Telegram exfiltration, account-manager awareness (token sent only to Mojang/Microsoft is not a stealer).
- 6 new YARA rules: blockchain dead-drop C2, session-token JSON exfil, Telegram exfil, Python second stage,
  CommandMap injection, trust-all TLS + raw HTTP.
- Regression suite: 29 samples including 4 "looks scary but is legit" traps (alt manager, auto-updater,
  Discord Rich Presence, CommandMap command).
- `install.bat` installs optional libraries into the same Python that runs MCJarGuard (fixes "YARA not installed" when
  several Pythons are installed); `MCJarGuard.bat` launcher; clearer YARA error naming the Python in use.
- New calm, scan-first interface (home → scanning → results) with plain-language explanations.

## 1.1.0
- Sandboxed bytecode emulator that decrypts inline string encryption.
- Modern RAT behaviours: blockchain C2, Python droppers, self-relaunch, reflective session lookup.
- 8 themes, logo and app icon, report window, HTML/JSON reports.

## 1.0.0
- First release: class-file parser, behaviour correlation, nested jars, YARA, GUI and CLI.
