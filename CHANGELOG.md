# Changelog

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
