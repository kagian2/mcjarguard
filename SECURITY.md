# Security policy

## Reporting a vulnerability in MCJarGuard
Please **do not open a public issue**. Use GitHub's *Report a vulnerability* button (Security tab → Advisories)
so it can be fixed before details are public.

MCJarGuard never executes scanned files. If you find a way to make it run code from a scanned file, crash it with a
crafted jar, or escape the bytecode emulator's sandbox, that is a security bug.

## Submitting malware samples
**Never attach live malware to an issue or pull request.** Instead:
1. Post the file's **SHA-256** and where you got it (link to the fake download page, Discord message, etc.).
2. If the sample is on MalwareBazaar / VirusTotal, link it there.
3. If you are asked for the file, it will be requested privately, as a password-protected zip (password `infected`).

## If MCJarGuard found malware on your PC
- Quarantine the file (button in the app) and do not start Minecraft/the server with it installed.
- Change your Microsoft and Discord passwords and sign out of all sessions.
- Scan the whole PC with a full antivirus. MCJarGuard only looks at Minecraft content.
