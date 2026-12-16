"""\"Am I infected?\" - looks for what Minecraft malware leaves behind after it ran.

Read-only checks (nothing found is ever run):
  * start-up entries: Startup folder, Run / RunOnce registry keys, scheduled tasks (Windows); XDG autostart,
    systemd user units and crontab (Linux); LaunchAgents (macOS)
  * running Java processes started from AppData / Temp instead of a launcher
  * known artefacts (fractureiser / Skyrage drop locations)
  * Discord desktop client injection (token stealers patch discord_desktop_core/index.js)
  * hosts-file redirects of Minecraft, Microsoft, Xbox and Discord login domains
  * jars hidden in AppData / Temp / .config, checked with the normal scanner

Fixes are separate (fix()) and always need the user's go-ahead. Files go to quarantine, registry values and
Discord files are backed up first, scheduled tasks are disabled rather than deleted.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field

from . import engine as E

HIGH, MEDIUM, INFO = "high", "medium", "info"
_NOWIN = 0x08000000 if sys.platform == "win32" else 0   # CREATE_NO_WINDOW

_HOME = os.path.expanduser("~")
_APPDATA = os.environ.get("APPDATA", "")
_LOCAL = os.environ.get("LOCALAPPDATA", "")
_TEMP = os.environ.get("TEMP") or os.environ.get("TMP") or "/tmp"

# folders a legitimate Minecraft / Java install runs from
_TRUSTED_RUN = (".minecraft", "prismlauncher", "polymc", "multimc", "modrinthapp", "com.modrinth.theseus",
                "atlauncher", "gdlauncher", "curseforge", "lunarclient", ".lunarclient", "feather", "badlion",
                "tlauncher", "sklauncher", "technic", "program files", "minecraft launcher", "jetbrains",
                "\\jdks\\", "/jdks/", "gradle", ".m2", "eclipse", "intellij")
_SUSPICIOUS_DIRS = ("\\appdata\\", "/appdata/", "\\temp\\", "/tmp/", "\\programdata\\", "\\users\\public\\",
                    "/.config/", "/.local/share/", "/library/application support/", "\\microsoft edge\\",
                    "/.data/", "\\.data\\")
_BAD_CMD = re.compile(r"(-enc(odedcommand)?\s|-w(indowstyle)?\s+hidden|downloadstring|invoke-webrequest|\biex\b|"
                      r"frombase64string|mshta|wscript|cscript|regsvr32|rundll32\s+\S+\.dll,|bitsadmin)", re.I)
_JAVA = re.compile(r"\bjavaw?(\.exe)?\b", re.I)
_JAR_ARG = re.compile(r"(?:-jar|-cp|-classpath)\s+\"?([^\"]+?\.jar)\b", re.I)
_LOGIN_DOMAINS = ("minecraft.net", "mojang.com", "minecraftservices.com", "login.live.com", "login.microsoftonline",
                  "xboxlive.com", "discord.com", "discordapp.com", "sessionserver")
DISCORD_CORE = "module.exports = require('./core.asar');"


@dataclass
class Issue:
    severity: str            # high | medium | info
    title: str
    detail: str
    where: str               # file, registry value, task or process
    fix: dict = field(default_factory=dict)   # {"kind": ..., ...}; empty = manual
    fix_label: str = ""


# --------------------------------------------------------------------------- helpers
def _run(cmd: list[str], timeout: int = 30) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=_NOWIN)
        return p.stdout.decode("utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def _ps_json(script: str) -> list:
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script], timeout=60)
    try:
        d = json.loads(out) if out.strip() else []
    except ValueError:
        return []
    return d if isinstance(d, list) else [d]


def _trusted(cmd: str) -> bool:
    low = cmd.lower()
    return any(t in low for t in _TRUSTED_RUN)


def _jar_in(cmd: str) -> str | None:
    m = _JAR_ARG.search(cmd)
    if m:
        return m.group(1).strip().strip('"')
    m = re.search(r"\"?([A-Za-z]:\\[^\"]+?\.jar|/[^\s\"]+?\.jar)\b", cmd)
    return m.group(1) if m else None


def _verdict(path: str):
    try:
        return E.scan_file(path)
    except Exception:  # noqa: BLE001 - unreadable file: just report it
        return None


def judge_command(cmd: str) -> tuple[str, str] | None:
    """(severity, why) for a start-up / process command line, or None when it looks normal."""
    if not cmd:
        return None
    low = cmd.lower().replace("/", "\\") if sys.platform == "win32" else cmd.lower()
    if _BAD_CMD.search(cmd):
        return HIGH, "runs a hidden or encoded script command"
    if _JAVA.search(cmd) or ".jar" in low:
        if _trusted(cmd):
            return None
        jar = _jar_in(cmd)
        if jar and any(d in jar.lower().replace("/", "\\" if sys.platform == "win32" else "/") for d in _SUSPICIOUS_DIRS):
            return HIGH, "starts a Java program from a hidden user folder (how Minecraft malware stays running)"
        if any(d in low for d in _SUSPICIOUS_DIRS):
            return HIGH, "starts Java from a hidden user folder"
        return MEDIUM, "starts a Java program at sign-in"
    if any(d in low for d in ("\\temp\\", "/tmp/")) and re.search(r"\.(exe|bat|cmd|vbs|js|ps1)\b", low):
        return MEDIUM, "starts a program from a temporary folder"
    return None


def _with_jar_verdict(sev: str, why: str, cmd: str) -> tuple[str, str]:
    jar = _jar_in(cmd)
    if jar and os.path.isfile(jar):
        r = _verdict(jar)
        if r is not None:
            if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"]:
                return HIGH, f"{why}; the jar it starts is {r.verdict.lower()} ({', '.join(r.threats) or 'malware'})"
            if r.verdict == "CLEAN" and sev == MEDIUM:
                return INFO, f"{why}; the jar it starts looks clean"
    return sev, why


# --------------------------------------------------------------------------- Windows checks
def _win_run_keys() -> list[Issue]:
    out = []
    try:
        import winreg as W
    except ImportError:
        return out
    for hive, hname in ((W.HKEY_CURRENT_USER, "HKCU"), (W.HKEY_LOCAL_MACHINE, "HKLM")):
        for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
            try:
                k = W.OpenKey(hive, sub)
            except OSError:
                continue
            with k:
                i = 0
                while True:
                    try:
                        name, val, _t = W.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    j = judge_command(str(val))
                    if j:
                        sev, why = _with_jar_verdict(*j, str(val))
                        if sev == INFO:
                            continue
                        out.append(Issue(sev, f"Start-up entry \"{name}\"", f"{why}: {val}", f"{hname}\\{sub}\\{name}",
                                         {"kind": "run_value", "hive": hname, "key": sub, "name": name, "value": str(val)}
                                         if hname == "HKCU" else {}, "Remove start-up entry" if hname == "HKCU" else ""))
    return out


def _win_startup_folder() -> list[Issue]:
    out = []
    dirs = [os.path.join(_APPDATA, r"Microsoft\Windows\Start Menu\Programs\Startup"),
            os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs\StartUp")]
    for d in dirs:
        for p in glob.glob(os.path.join(d, "*")):
            low = p.lower()
            if low.endswith("desktop.ini"):
                continue
            text = ""
            if low.endswith((".bat", ".cmd", ".vbs", ".js", ".ps1", ".url")):
                try:
                    text = open(p, encoding="utf-8", errors="replace").read(4000)
                except OSError:
                    pass
            elif low.endswith(".lnk"):
                text = _lnk_target(p)
            if low.endswith(".jar"):
                r = _verdict(p)
                bad = r is not None and E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["SUSPICIOUS"]
                out.append(Issue(HIGH, "Java program in the Startup folder",
                                 "A .jar that runs every time you sign in" + (f"; MCJarGuard rates it {r.verdict.lower()}"
                                                                             if bad else ""), p,
                                 {"kind": "quarantine", "path": p}, "Quarantine file"))
                continue
            j = judge_command(text)
            if j:
                sev, why = _with_jar_verdict(*j, text)
                if sev != INFO:
                    out.append(Issue(sev, f"Startup folder item \"{os.path.basename(p)}\"", f"{why}: {text[:300]}", p,
                                     {"kind": "quarantine", "path": p}, "Quarantine file"))
    return out


def _lnk_target(p: str) -> str:
    rows = _ps_json(f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{p.replace(chr(39), chr(39) * 2)}');"
                    "@{t=$s.TargetPath;a=$s.Arguments} | ConvertTo-Json -Compress")
    return " ".join(str(v) for r in rows for v in (r.get("t"), r.get("a")) if v) if rows else ""


def _win_tasks() -> list[Issue]:
    out = []
    rows = _ps_json("Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object { "
                    "[pscustomobject]@{n=$_.TaskName; p=$_.TaskPath; a=(($_.Actions | ForEach-Object "
                    "{ \"$($_.Execute) $($_.Arguments)\" }) -join ' ; ')} } | ConvertTo-Json -Compress")
    for r in rows:
        cmd = str(r.get("a") or "")
        if str(r.get("p", "")).startswith("\\Microsoft\\"):
            continue
        j = judge_command(cmd)
        if j:
            sev, why = _with_jar_verdict(*j, cmd)
            if sev == INFO:
                continue
            full = f"{r.get('p', '')}{r.get('n', '')}"
            out.append(Issue(sev, f"Scheduled task \"{r.get('n')}\"", f"{why}: {cmd[:300]}", full,
                             {"kind": "task", "name": full}, "Disable task"))
    return out


def _win_processes() -> list[Issue]:
    out = []
    rows = _ps_json("Get-CimInstance Win32_Process -Filter \"Name like 'java%'\" | "
                    "Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress")
    for r in rows:
        cmd = str(r.get("CommandLine") or "")
        if not cmd or _trusted(cmd) or "net.minecraft" in cmd or "--gameDir" in cmd:
            continue
        j = judge_command(cmd)
        if j and j[0] == HIGH:
            sev, why = _with_jar_verdict(*j, cmd)
            out.append(Issue(sev, f"Running Java program (PID {r.get('ProcessId')})", f"{why}: {cmd[:300]}",
                             f"process {r.get('ProcessId')}", {"kind": "kill", "pid": int(r.get("ProcessId") or 0)},
                             "Stop process"))
    return out


# --------------------------------------------------------------------------- Linux / macOS checks
def _unix_autostart() -> list[Issue]:
    out = []
    files = (glob.glob(os.path.join(_HOME, ".config", "autostart", "*.desktop")) +
             glob.glob(os.path.join(_HOME, ".config", "systemd", "user", "*.service")) +
             glob.glob("/etc/systemd/system/*.service") +
             glob.glob(os.path.join(_HOME, "Library", "LaunchAgents", "*.plist")))
    for p in files:
        if "mcjarguard" in os.path.basename(p).lower():
            continue
        try:
            text = open(p, encoding="utf-8", errors="replace").read(8000)
        except OSError:
            continue
        cmd = " ".join(re.findall(r"^(?:Exec|ExecStart)=(.*)$", text, re.M)) or " ".join(
            re.findall(r"<string>([^<]*)</string>", text))
        j = judge_command(cmd)
        if os.path.basename(p).startswith("systemd-utility"):
            j = (HIGH, "matches the fractureiser / Skyrage persistence service name")
        if j:
            sev, why = _with_jar_verdict(*j, cmd)
            if sev != INFO:
                out.append(Issue(sev, f"Start-up entry \"{os.path.basename(p)}\"", f"{why}: {cmd[:300]}", p,
                                 {"kind": "quarantine", "path": p} if p.startswith(_HOME) else {},
                                 "Quarantine file" if p.startswith(_HOME) else ""))
    cron = _run(["crontab", "-l"], timeout=10) if sys.platform != "win32" else ""
    for line in cron.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            j = judge_command(line)
            if j and j[0] == HIGH:
                out.append(Issue(HIGH, "Scheduled cron job", f"{j[1]}: {line[:300]}", "crontab"))
    return out


# --------------------------------------------------------------------------- shared checks
def _known_artifacts() -> list[Issue]:
    out = []
    pats = [os.path.join(_LOCAL, "Microsoft Edge", "*.jar"), os.path.join(_LOCAL, "Microsoft Edge", "lib.dll"),
            os.path.join(_APPDATA, ".data", "*.jar"), os.path.join(_HOME, ".config", ".data", "*.jar"),
            os.path.join(_HOME, ".config", ".data", "*")] if _LOCAL or _APPDATA else [
            os.path.join(_HOME, ".config", ".data", "*")]
    seen = set()
    for pat in pats:
        for p in glob.glob(pat):
            if p in seen or not os.path.isfile(p):
                continue
            seen.add(p)
            out.append(Issue(HIGH, "Known malware file (fractureiser / Skyrage drop location)",
                             "Minecraft malware drops its next stage here. Nothing legitimate puts this file there.",
                             p, {"kind": "quarantine", "path": p}, "Quarantine file"))
    return out


def _quick_id(p: str, size: int) -> str:
    """Cheap identity for de-duplicating copies (Temp often holds hundreds of identical extracted jars)."""
    import hashlib
    h = hashlib.sha1(str(size).encode())
    try:
        with open(p, "rb") as f:
            h.update(f.read(65536))
            if size > 131072:
                f.seek(-65536, 2)
                h.update(f.read(65536))
    except OSError:
        return p
    return h.hexdigest()


def _hidden_jars(limit: int = 150) -> list[Issue]:
    """Jars sitting loose in AppData / Temp / ~/.config: scanned with the normal engine, one copy per distinct file,
    newest first."""
    out = []
    roots = [r for r in (_APPDATA, _LOCAL, _TEMP, os.path.join(_HOME, ".config"), os.path.join(_HOME, ".local", "share"),
                         os.path.join(_HOME, "Library", "Application Support")) if r and os.path.isdir(r)]
    cands = {}
    for root in roots:
        for depth_glob in ("*.jar", os.path.join("*", "*.jar")):
            for p in glob.glob(os.path.join(root, depth_glob)):
                if _trusted(p):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_size < 50 * 1024 * 1024:
                    cands[os.path.abspath(p)] = st
    groups: dict[str, list[str]] = {}
    for p, st in sorted(cands.items(), key=lambda kv: -kv[1].st_mtime):
        groups.setdefault(_quick_id(p, st.st_size), []).append(p)
    cache = E.ScanCache()
    for paths in list(groups.values())[:limit]:
        r = cache.get(paths[0])
        if r is None:
            r = _verdict(paths[0])
            if r is not None and not r.errors:
                cache.put(paths[0], r)
        if r is None or E.VERDICT_RANK[r.verdict] < E.VERDICT_RANK["LIKELY MALICIOUS"]:
            continue
        for p in paths:
            out.append(Issue(HIGH, f"Malware hidden in a system folder: {os.path.basename(p)}",
                             f"MCJarGuard rates it {r.verdict.lower()} ({', '.join(r.threats) or 'malware'}). "
                             "It isn't in a Minecraft folder, which is typical for a second stage.", p,
                             {"kind": "quarantine", "path": p, "verdict": r.verdict, "threats": list(r.threats)},
                             "Quarantine file"))
    cache.save()
    return out


def _discord() -> list[Issue]:
    out = []
    bases = []
    for root in (_LOCAL, _APPDATA, os.path.join(_HOME, ".config"), os.path.join(_HOME, "Library", "Application Support")):
        if root:
            for name in ("Discord", "discord", "DiscordCanary", "discordcanary", "DiscordPTB", "discordptb"):
                bases.append(os.path.join(root, name))
    for b in bases:
        for f in glob.glob(os.path.join(b, "*", "modules", "discord_desktop_core*", "discord_desktop_core", "index.js")):
            try:
                text = open(f, encoding="utf-8", errors="replace").read(20000)
            except OSError:
                continue
            if text.strip() != DISCORD_CORE:
                web = "webhook" in text.lower() or "https://" in text.lower()
                out.append(Issue(HIGH, "Discord app has been modified (token stealer injection)",
                                 "Discord's start-up file contains extra code" + (" that sends data to a server"
                                                                                 if web else "") +
                                 ". This is how stealers keep grabbing your Discord login after the mod is gone.", f,
                                 {"kind": "discord", "path": f}, "Restore Discord file"))
    return out


def _hosts() -> list[Issue]:
    p = r"C:\Windows\System32\drivers\etc\hosts" if sys.platform == "win32" else "/etc/hosts"
    try:
        lines = open(p, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return []
    bad = [l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#")
           and any(d in l.lower() for d in _LOGIN_DOMAINS)]
    if not bad:
        return []
    return [Issue(MEDIUM, "Login sites are redirected in your hosts file",
                  "These lines send Minecraft / Microsoft / Discord sign-in somewhere else: " + "; ".join(bad[:5]) +
                  ". Remove them (editing the hosts file needs administrator rights).", p)]


CHECKS = [("Start-up entries", lambda: _win_run_keys() + _win_startup_folder() if sys.platform == "win32"
           else _unix_autostart()),
          ("Scheduled tasks", lambda: _win_tasks() if sys.platform == "win32" else []),
          ("Running Java programs", lambda: _win_processes() if sys.platform == "win32" else []),
          ("Known malware files", _known_artifacts),
          ("Discord app", _discord),
          ("Hosts file", _hosts),
          ("Hidden jars", _hidden_jars)]


def check(progress=None) -> list[Issue]:
    """Run every check. progress(name) is called before each one."""
    E.init_engine()
    issues: list[Issue] = []
    for name, fn in CHECKS:
        if progress:
            progress(name)
        try:
            issues += fn()
        except Exception as ex:  # noqa: BLE001 - one failing check must not hide the others
            issues.append(Issue(INFO, f"{name}: could not be checked", str(ex)[:200], ""))
    order = {HIGH: 0, MEDIUM: 1, INFO: 2}
    issues.sort(key=lambda i: order[i.severity])
    return issues


AFTER_STEPS = [
    "From another device (a phone is fine), change your Microsoft account password and choose \"Sign out "
    "everywhere\" in the security settings. This invalidates stolen Minecraft session tokens.",
    "Change your Discord password (this resets your Discord token) and turn on two-factor authentication.",
    "Change passwords saved in your browser, starting with email and banking, and sign out of other sessions.",
    "Run a full scan with your antivirus (Windows Security: Virus & threat protection > Scan options > Full scan).",
    "Rescan all your Minecraft folders with MCJarGuard and quarantine anything it finds.",
]


# --------------------------------------------------------------------------- fixes (only on request)
def _backup(kind: str, data: dict) -> None:
    p = os.path.join(E.data_dir(), "cleanup_backup.json")
    try:
        with open(p, encoding="utf-8") as f:
            items = json.load(f)
    except (OSError, ValueError):
        items = []
    items.append({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind, **data})
    with open(p, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)


def fix(issue: Issue) -> str:
    """Apply the issue's fix. Returns a short message; raises OSError on failure."""
    f = issue.fix
    k = f.get("kind")
    if k == "quarantine":
        from . import quarantine as Q
        p = f["path"]
        if not f.get("sha256"):
            import hashlib
            with open(p, "rb") as fh:
                f["sha256"] = hashlib.sha256(fh.read()).hexdigest()
        sha = f["sha256"]
        Q.quarantine(p, sha, f.get("verdict", "LIKELY MALICIOUS"), f.get("threats") or ["Persistence"])
        return f"Moved {os.path.basename(p)} to quarantine."
    if k == "run_value":
        import winreg as W
        _backup("run_value", f)
        with W.OpenKey(W.HKEY_CURRENT_USER, f["key"], 0, W.KEY_SET_VALUE) as key:
            W.DeleteValue(key, f["name"])
        return f"Removed start-up entry \"{f['name']}\" (backed up)."
    if k == "task":
        out = subprocess.run(["schtasks", "/change", "/tn", f["name"], "/disable"], capture_output=True,
                             creationflags=_NOWIN)
        if out.returncode:
            raise OSError(out.stderr.decode(errors="replace").strip() or "schtasks failed (administrator rights?)")
        return f"Disabled scheduled task {f['name']}."
    if k == "kill":
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/pid", str(f["pid"]), "/f"], capture_output=True, creationflags=_NOWIN)
        else:
            os.kill(f["pid"], 9)
        return f"Stopped process {f['pid']}."
    if k == "discord":
        p = f["path"]
        bak = p + f".mcjarguard-{int(time.time())}.bak"
        shutil.copy2(p, bak)
        _backup("discord", {"path": p, "backup": bak})
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(DISCORD_CORE + "\n")
        return "Restored Discord's start-up file (the old one was saved as a .bak). Restart Discord."
    raise OSError("This one has to be fixed by hand: see the details.")


def to_dicts(issues: list[Issue]) -> list[dict]:
    return [asdict(i) for i in issues]
