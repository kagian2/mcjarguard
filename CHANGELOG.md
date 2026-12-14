# Changelog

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
