"""Scan engine: walks files/archives, analyses classes, correlates behaviour, produces verdicts."""
from __future__ import annotations

import base64
import binascii
import bisect
import hashlib
import io
import json
import os
import sys
import re
import time
import zipfile
from dataclasses import dataclass, field, asdict

from . import rules as R
from . import deep as D
from .emulator import deobfuscate_class
from .families import GENERIC_FAMILIES, NAMED_FAMILIES
from .classfile import parse_class, ClassFormatError, ClassInfo
from . import ENGINE_VERSION

# Global options (propagated to worker processes)
OPTIONS = {"deep": True, "yara": True}
_YARA = {"rules": None, "count": 0, "error": ""}
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ogg", ".mp3", ".wav", ".webp", ".zip", ".jar", ".gz", ".xz",
             ".bz2", ".7z", ".nbt", ".mca", ".schem", ".schematic", ".litematic", ".ttf", ".otf", ".woff",
             ".woff2", ".bin", ".dat", ".lz4", ".zst", ".pack", ".ico", ".icns", ".bmp", ".tga", ".dds",
             ".so", ".dll", ".dylib", ".jnilib", ".class", ".jks", ".p12", ".der", ".cer", ".mrpack", ".pdf",
             ".mp4", ".webm", ".flac", ".aac", ".exe"}

# generic containers: scanned for encryption only when large, unrecognised and ~8.0 bits/byte
OPAQUE_EXT = {".bin", ".dat", ".pack", ""}
_KNOWN_MAGIC = (b"\x1f\x8b", b"PK", b"\x28\xb5\x2f\xfd", b"\xfd7zXZ", b"\x04\x22\x4d\x18", b"BZh", b"7z\xbc\xaf",
                b"\x89PNG", b"OggS", b"RIFF", b"\xff\xd8", b"GIF8", b"ID3", b"fLaC", b"\x00\x00\x00", b"\x0a\x00",
                b"\xca\xfe\xba\xbe", b"MZ", b"\x7fELF", b"\x78\x9c", b"\x78\xda", b"\x78\x01")
MAX_ENTRY_SIZE = 128 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 2 * 1024 * 1024 * 1024
MAX_DEPTH = 5
MAX_SOURCE_SCAN = 1_500_000
_BUILD_FILES = {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "pom.xml",
                "init.gradle", "gradle.properties"}
MAX_TEXT_SCAN = 2 * 1024 * 1024
SCANNABLE_EXT = {".jar", ".zip", ".litemod", ".mrpack", ".class", ".sk", ".js", ".war", ".jpi", ".disabled"}

VERDICTS = ["CLEAN", "LOW RISK", "SUSPICIOUS", "LIKELY MALICIOUS", "MALICIOUS"]
VERDICT_RANK = {v: i for i, v in enumerate(VERDICTS)}

TEXT_EXT = (".json", ".yml", ".yaml", ".txt", ".properties", ".cfg", ".toml", ".conf", ".ini", ".mf", ".xml",
            ".bat", ".cmd", ".ps1", ".sh", ".vbs", ".py")
DISGUISE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ogg", ".wav", ".mp3", ".txt", ".json", ".yml", ".yaml",
                ".dat", ".class", ".properties", ".cfg", ".mcmeta", ".lang", ".nbt", ".ttf", ".otf", ".xml", ".toml",
                ".md", ".csv", ".html", ".css", ".js", ".sk", ".ico", ".svg", ".glsl", ".fsh", ".vsh", ".obj", ".log"}
NATIVE_EXT = (".dll", ".so", ".dylib", ".jnilib", ".sys")
DEP_REPO_HINTS = ("repo1.maven.org", "repo.maven.apache.org", "maven.", "jitpack.io", "repo.", "oss.sonatype.org",
                  "repo.papermc.io", "hub.spigotmc.org", "repo.codemc", "maven.fabricmc.net", "maven.neoforged.net")
NATIVE_LIB_DIRS = ("org/lwjgl", "lwjgl", "natives/", "com/sun/jna", "org/sqlite/native", "native/", "META-INF/native",
                   "linux-", "windows-", "darwin", "win32-", "win64", "osx", "macos", "x86", "x64", "aarch64", "amd64")
MRPACK_ALLOWED_HOSTS = ("cdn.modrinth.com", "github.com", "raw.githubusercontent.com", "gitlab.com",
                        "objects.githubusercontent.com", "edge.forgecdn.net", "mediafilez.forgecdn.net")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    rule: str
    category: str
    weight: float
    description: str
    locations: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    count: int = 0

    @property
    def severity(self) -> str:
        w = self.weight
        if self.category == "ioc" or w >= 40:
            return "critical"
        if w >= 20:
            return "high"
        if w >= 8:
            return "medium"
        if w > 0:
            return "low"
        return "info"


@dataclass
class FileReport:
    path: str
    name: str
    size: int = 0
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    kind: str = "unknown"
    platforms: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    category_scores: dict = field(default_factory=dict)
    score: int = 0
    verdict: str = "CLEAN"
    threats: list = field(default_factory=list)
    families: list = field(default_factory=list)
    summary: str = ""
    indicators: dict = field(default_factory=dict)
    stats: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)
    duration: float = 0.0
    engine: int = ENGINE_VERSION
    cached: bool = False
    children: list = field(default_factory=list)
    family_info: dict = field(default_factory=dict)
    online: dict = field(default_factory=dict)   # results of Modrinth / CurseForge / MalwareBazaar / VirusTotal

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "FileReport":
        known = FileReport.__dataclass_fields__
        d = {k: v for k, v in d.items() if k in known}   # tolerate reports written by other versions
        d["findings"] = [Finding(**f) for f in d.get("findings", [])]
        return FileReport(**d)


# ---------------------------------------------------------------------------
# User signatures (extra IOCs / hashes / allowlist)
# ---------------------------------------------------------------------------
def data_dir() -> str:
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    d = os.path.join(base, "MCJarGuard")
    old = os.path.join(base, "MCScan")  # name before the rename: carry settings, cache and quarantine over
    if not os.path.isdir(d) and os.path.isdir(old):
        try:
            os.rename(old, d)
        except OSError:
            pass
    os.makedirs(d, exist_ok=True)
    return d


_USER_SIGS = {"strings": {}, "sha256": {}, "allow_sha256": []}


def load_user_signatures(path: str | None = None) -> dict:
    path = path or os.path.join(data_dir(), "signatures.json")
    if not os.path.exists(path):
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"_comment": "Add your own IOCs. strings: {needle: family}, sha256: {hash: family}, "
                                       "allow_sha256: [hashes you trust]",
                           "strings": {}, "sha256": {}, "allow_sha256": []}, f, indent=2)
        except OSError:
            pass
        return _USER_SIGS
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        _USER_SIGS["strings"] = {k.lower(): v for k, v in d.get("strings", {}).items()}
        _USER_SIGS["sha256"] = {k.lower(): v for k, v in d.get("sha256", {}).items()}
        _USER_SIGS["allow_sha256"] = [h.lower() for h in d.get("allow_sha256", [])]
    except (OSError, ValueError):
        pass
    # signatures downloaded by the auto-updater (strings and hashes only - never an allowlist)
    try:
        with open(os.path.join(data_dir(), "official", "feed.json"), encoding="utf-8") as f:
            off = json.load(f)
        for k, v in (off.get("strings") or {}).items():
            if isinstance(k, str) and len(k) >= 6:
                _USER_SIGS["strings"].setdefault(k.lower(), str(v)[:80])
        for k, v in (off.get("sha256") or {}).items():
            if isinstance(k, str) and len(k) == 64:
                _USER_SIGS["sha256"].setdefault(k.lower(), str(v)[:80])
    except (OSError, ValueError, AttributeError):
        pass
    _build_matcher()
    return _USER_SIGS


def signature_fingerprint() -> str:
    hs = hashlib.sha1(json.dumps(_USER_SIGS, sort_keys=True).encode())
    for mod in ("rules.py", "engine.py", "classfile.py", "emulator.py", "families.py", "deep.py"):
        try:
            with open(os.path.join(os.path.dirname(__file__), mod), "rb") as f:
                hs.update(f.read())
        except OSError:
            pass
    ydir = os.path.join(data_dir(), "yara")   # user / auto-updated YARA rules change results too
    if OPTIONS.get("yara") and os.path.isdir(ydir):
        for fn in sorted(os.listdir(ydir)):
            if fn.lower().endswith((".yar", ".yara")):
                try:
                    with open(os.path.join(ydir, fn), "rb") as f:
                        hs.update(fn.encode() + f.read())
                except OSError:
                    pass
    h = hs.hexdigest()[:12]
    return f"{ENGINE_VERSION}-{h}"


# ---------------------------------------------------------------------------
# Combined string matcher
# ---------------------------------------------------------------------------
_MATCHER: re.Pattern | None = None
_NEEDLE_MAP: dict[str, tuple] = {}


def _trie_regex(words: list[str]) -> str:
    """Compile literals into a trie-shaped regex (much faster than a flat alternation in `re`).
    Longer matches are preferred because each branch tries its continuation before ending."""
    trie: dict = {}
    for w in words:
        node = trie
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node) -> str:
        end = "" in node
        alts = [re.escape(ch) + build(sub) for ch, sub in sorted(node.items()) if ch != ""]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        if end:
            return "(?:" + body + ")?"
        return body

    return build(trie)


def _build_matcher() -> None:
    global _MATCHER, _NEEDLE_MAP
    m: dict[str, tuple] = {}
    for rid, cat, w, needles, desc in R.STRING_RULES:
        for n in needles:
            m.setdefault(n.lower(), ("rule", rid, cat, w, desc))
    for needle, fam in {**R.IOC_STRINGS, **_USER_SIGS["strings"]}.items():
        m[needle.lower()] = ("ioc", "ioc_" + re.sub(r"\W+", "_", fam.lower()).strip("_"), "ioc", 100,
                             f"Known malware indicator: {fam}", fam)
    _MATCHER = re.compile(_trie_regex(list(m)))
    _NEEDLE_MAP = m


_build_matcher()


# ---------------------------------------------------------------------------
# Accumulator
# ---------------------------------------------------------------------------
class Ctx:
    def __init__(self, report: FileReport):
        self.r = report
        self.findings: dict[str, Finding] = {}
        self.class_names: list[str] = []
        self.classes_scanned = 0
        self.sources_scanned = 0
        self.source_types: set = set()
        self.class_errors = 0
        self.entries = 0
        self.nested = 0
        self.total_uncompressed = 0
        self.urls: set[str] = set()
        self.ips: set[str] = set()
        self.domains: set[str] = set()
        self.webhooks: set[str] = set()
        self.families: set[str] = set()
        self.plugin_main: list[str] = []
        self.obf_names = 0
        self.unicode_names = 0
        self.high_entropy_strings = 0
        self.total_strings = 0
        self.obfuscators: set[str] = set()
        self.indy_total = 0
        self.method_total = 0
        # per-class rule sets for correlation
        self.class_rules: dict[str, set[str]] = {}
        self.vanilla = False
        self.hidden_ext: dict[str, int] = {}
        self.children: list = []            # FileReports of nested jars
        self.deferred_nested: list[str] = []  # nested entries scanned by other processes (split mode)
        self.split_nested = False
        self.base_depth = 0
        self.embed_depth = 0
        self.decrypted = 0
        # jar-wide method graph (deep mode, application classes only)
        self.mgraph: dict[tuple[str, str], tuple[set, list]] = {}
        self.chat_handlers: list[tuple[str, str, str]] = []
        self.pending_decrypt: dict[tuple[str, str], list] = {}
        self.decryptor_info: dict[tuple[str, str], tuple[list, list]] = {}
        self.src_methods: set = set()
        self.src_jvm_methods: set = set()
        self.sink_methods: set = set()
        self.payload_entries: list[str] = []
        self.class_api: dict[str, set] = {}
        self.emu_budget = 8_000_000          # bytecode-emulator instruction budget for this jar
        self.emulated = 0

    def add(self, rule: str, cat: str, weight: float, desc: str, loc: str = "", ev: str = "") -> None:
        f = self.findings.get(rule)
        if f is None:
            f = self.findings[rule] = Finding(rule, cat, round(weight, 1), desc)
        elif weight > f.weight:
            f.weight = round(weight, 1)
        f.count += 1
        if loc and len(f.locations) < 8 and loc not in f.locations:
            f.locations.append(loc)
        if ev:
            ev = ev if len(ev) <= 220 else ev[:217] + "..."
            if len(f.evidence) < 8 and ev not in f.evidence:
                f.evidence.append(ev)
        if loc:
            self.class_rules.setdefault(loc.split("#")[0], set()).add(rule)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for c in s if 32 <= ord(c) < 127) / len(s)


def _entropy(s: str) -> float:
    import math
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in freq.values())


def _try_decode(s: str) -> list[tuple[str, str]]:
    """Return decoded variants of a string constant (base64 / hex)."""
    out = []
    if len(s) >= 16 and R.RE_B64.match(s):
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                pad = s + "=" * (-len(s) % 4)
                b = dec(pad)
                t = b.decode("utf-8")
                if len(t) >= 6 and _printable_ratio(t) > 0.95:
                    out.append((t, "base64"))
                    break
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
    elif len(s) >= 16 and R.RE_HEX.match(s):
        try:
            t = bytes.fromhex(s).decode("utf-8")
            if _printable_ratio(t) > 0.95:
                out.append((t, "hex"))
        except (ValueError, UnicodeDecodeError):
            pass
    return out


def _host(url: str) -> str:
    m = re.match(r"[a-z]+://([^/:?#]+)", url, re.I)
    return m.group(1).lower() if m else ""


def _is_lib(cname: str) -> float:
    if R.is_library(cname) or cname.startswith(("net/byteflux/libby/", "com/alessiodp/libby/", "net/optifine/",
                                                 "optifine/")):
        return 0.15
    if cname.startswith("net/minecraft/"):
        return 0.4
    return 1.0


# ---------------------------------------------------------------------------
# Class analysis
# ---------------------------------------------------------------------------
def analyse_class(ctx: Ctx, data: bytes, entry: str) -> None:
    try:
        ci = parse_class(data)
    except ClassFormatError:
        ctx.class_errors += 1
        ctx.add("bad_class", "evasion", 4, "Malformed class file (anti-decompiler trick or corruption)", entry)
        return ""
    return analyse_classinfo(ctx, ci, entry)


def analyse_source(ctx: Ctx, text: str, entry: str) -> str:
    """Java / Kotlin source file: converted to a ClassInfo so the same rules and correlations apply."""
    from .source import parse_source
    try:
        cis = parse_source(text, entry, ctx.source_types)
    except (RecursionError, ValueError, IndexError):
        cis = []
    if not cis:
        return ""
    ctx.sources_scanned += 1
    name = analyse_classinfo(ctx, cis[0], entry)
    for ci in cis[1:]:
        analyse_classinfo(ctx, ci, entry)
    for ci in cis:
        _source_hidden_calls(ctx, ci, entry)
    return name


_REFLECT_NAMES = {"forName", "getMethod", "getDeclaredMethod", "getDeclaredField", "getField", "loadClass"}
_NET_NAMES = {"openConnection", "openStream", "getOutputStream", "send", "sendAsync", "newCall", "connect"}


def _source_hidden_calls(ctx: Ctx, ci: ClassInfo, loc: str) -> None:
    """Source code that encrypts the names of the classes/methods it calls: open-source projects have no reason to.
    (Obfuscators do this to *compiled* code; seeing it in source means someone hid it by hand.)"""
    enc = []
    for m in ci.methods:
        for arg, _o, _n, _ai in m.decrypt_calls:
            if len(arg) >= 4 and sum(ord(c) > 0x7E or ord(c) < 0x20 for c in arg) >= max(2, len(arg) // 5):
                enc.append(arg)       # control / high characters: XOR-style ciphertext
            elif (len(arg) >= 12 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", arg) and len(arg) % 4 == 0
                  and re.search(r"[a-z]", arg) and re.search(r"[A-Z]", arg) and re.search(r"\d", arg)):
                try:
                    raw = base64.b64decode(arg + "=" * (-len(arg) % 4))
                except (binascii.Error, ValueError):
                    continue
                if raw and sum(32 <= b < 127 for b in raw) < 0.8 * len(raw):   # Base64 of ciphertext, not of text
                    enc.append(arg)
    if len(enc) < 2:
        return
    names = {n for (_o, n, _d) in ci.method_refs}
    if names & _REFLECT_NAMES:
        ctx.add("src_hidden_calls", "obfuscation", 15,
                "Source code looks up classes or methods by encrypted name (hand-hidden behaviour)", loc, enc[0][:80])
        if names & _NET_NAMES or any((o, n) == ("java/net/URL", "<init>") for (o, n, _d) in ci.method_refs):
            ctx.add("src_hidden_net", "evasion", 30,
                    "Hides which methods it calls with encrypted names and also sends data over the network",
                    loc, enc[0][:80])


def analyse_classinfo(ctx: Ctx, ci: ClassInfo, entry: str) -> str:
    ctx.classes_scanned += 1
    cname = ci.name or entry
    ctx.class_names.append(cname)
    libf = _is_lib(cname)
    simple_ = cname.split("/")[-1]
    loc = (f"{entry}" if entry.endswith((cname + ".class", simple_ + ".class", simple_ + ".java", simple_ + ".kt"))
           else f"{entry} ({cname})")

    # --- known malware class names
    for pfx, fam in R.IOC_CLASS_PREFIXES.items():
        if cname.startswith(pfx):
            ctx.families.add(fam)
            ctx.add("ioc_class_" + pfx.strip("/").replace("/", "_"), "ioc", 100, f"Known malware class: {fam}", loc, cname)

    # --- naming-based obfuscation stats
    simple = cname.rsplit("/", 1)[-1]
    if R.RE_OBF_NAME.match(simple) or any(R.RE_OBF_NAME.match(m.name) for m in ci.methods[:20]):
        ctx.obf_names += 1
    if any(ord(c) > 127 for c in cname) or any(any(ord(c) > 127 for c in m.name) for m in ci.methods[:20]):
        ctx.unicode_names += 1
    ctx.indy_total += ci.indy_count
    ctx.method_total += len(ci.methods)

    # --- API references
    api_hits: dict[str, tuple] = {}
    for owner, name, desc in ci.method_refs:
        info = R.API_EXACT.get((owner, name)) or R.API_OWNER_ANY.get(owner)
        if info is None:
            for pfx, nm, inf in R.API_PREFIX:
                if owner.startswith(pfx) and (nm == "*" or nm == name):
                    info = inf
                    break
        if info is None:
            if name in R.MC_TOKEN_METHODS:
                info = ("mc_token", "stealer", 22, "Reads the Minecraft session token: " + R.MC_TOKEN_METHODS[name])
            elif name in R.MC_SESSION_METHODS:
                info = ("mc_session", "recon", 1, "Accesses the Minecraft session: " + R.MC_SESSION_METHODS[name])
            elif name == "setOp" and desc == "(Z)V":
                info = ("bukkit_setop", "backdoor", 8, "Grants operator (setOp)")
        if info is not None:
            rid, cat, w, d = info
            if w <= 0 and not d:
                api_hits[rid] = info
                continue
            api_hits[rid] = info
            ctx.add(rid, cat, w * libf, d, loc, f"{owner.replace('/', '.')}.{name}")
    for owner, name, desc in ci.field_refs:
        if name in R.MC_TOKEN_FIELDS:
            api_hits["mc_token"] = ("mc_token", "stealer", 22, "")
            ctx.add("mc_token", "stealer", 22 * libf, "Reads the Minecraft session token field", loc, f"{owner}.{name}")

    # --- decide whether bytecode walking is worthwhile
    chat_methods = []
    for m in ci.methods:
        for ev_cls in R.CHAT_EVENTS:
            if ev_cls in m.desc:
                chat_methods.append((m, ev_cls))
                break
    if OPTIONS["deep"] or ci.string_ctor_bytes or api_hits or chat_methods:
        ci.walk_code()
    ctx.class_api[loc] = set(api_hits)

    # --- bytecode emulation: run the class's own inline string-decryption code in a sandboxed interpreter
    emu_strings: set[str] = set()
    if ci.walked and OPTIONS["deep"] and libf == 1.0 and ctx.emu_budget > 0:
        b = min(ctx.emu_budget, 600_000)
        rec = deobfuscate_class(ci, budget=b)
        for lst in rec.values():
            emu_strings.update(lst)
        ctx.emu_budget -= b if rec else b // 20
        if emu_strings:
            ctx.emulated += len(emu_strings)

    # --- strings
    strings: list[tuple[str, str]] = [(s, "") for s in ci.strings]
    for s in ci.built_strings:
        strings.append((s, "decrypted by bytecode emulation" if s in emu_strings else "constructed from byte/char array"))
    if ci.walked and OPTIONS["deep"]:
        strings.extend(_deep_class(ctx, ci, loc, libf))
    if ci.built_strings:
        sus_built = [s for s in ci.built_strings if R.RE_URL.search(s) or R.RE_IP_PORT.search(s)
                     or any(k in s.lower() for k in ("\\", ".com", ".net", ".org", ".jar", ".exe", ".dll",
                                                     "appdata", "token", "discord", "webhook", "http"))]
        if sus_built:
            ctx.add("array_string", "obfuscation", 10 * libf,
                    "Hides strings by building them from byte/char arrays", loc, sus_built[0])
    extra = []
    reverse = "str_reverse" in api_hits
    for s, _ in strings:
        for t, how in _try_decode(s):
            extra.append((t, f"decoded {how}"))
        if reverse and len(s) >= 8:
            extra.append((s[::-1], "reversed"))
    if extra:
        if any(R.RE_URL.search(t) for t, _ in extra):
            ctx.add("encoded_url", "obfuscation", 8 * libf, "Contains Base64/hex/reversed-encoded URLs", loc,
                    next(t for t, _ in extra if R.RE_URL.search(t)))
        strings.extend(extra)

    # hex literals hiding a URL behind a single-byte XOR (plugin infectors)
    for s0 in ci.strings:
        u = _xor_hex_url(s0)
        if u:
            ctx.add("xor_hex_url", "c2", 40 * libf, "Hides a web address as XOR-encrypted hex", loc, u)
            strings.append((u, "decoded hex + XOR"))
    if ci.walked and libf == 1.0:
        _crypto_load_stub(ctx, ci, loc)

    ctx.total_strings += len(ci.strings)
    for s in ci.strings:
        if len(s) >= 24 and " " not in s and _entropy(s) > 4.6 and not s.startswith(("L", "(", "[")):
            ctx.high_entropy_strings += 1

    _scan_strings(ctx, strings, loc, libf, class_ctx=True)

    # utf8 constants (catch obfuscator markers / class name IOCs inside descriptors)
    low_utf8 = " ".join(ci.utf8).lower() if len(ci.utf8) < 4000 else ""
    for needle, label, w in R.OBFUSCATORS:
        if needle in low_utf8 or needle in cname.lower():
            ctx.obfuscators.add(label)
            if w:
                ctx.add("obfuscator_" + re.sub(r"\W+", "_", label.lower()), "obfuscation", w,
                        f"Protected with {label}", loc, label)
    for needle, fam in {**R.IOC_STRINGS, **_USER_SIGS["strings"]}.items():
        if "/" in needle and needle in low_utf8:
            ctx.families.add(fam)
            ctx.add("ioc_ref_" + re.sub(r"\W+", "_", fam.lower()).strip("_"), "ioc", 100,
                    f"References known malware: {fam}", loc, needle)

    # --- behavioural correlation inside the class
    _correlate_class(ctx, ci, api_hits, strings, chat_methods, loc, libf)
    if ci.walked and OPTIONS["deep"] and libf == 1.0:
        _register_graph(ctx, ci, api_hits, strings, chat_methods, loc)
    return cname


_RE_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2}){10,256}$")


def _xor_hex_url(s: str) -> str | None:
    if not _RE_HEX.match(s):
        return None
    raw = bytes.fromhex(s)
    for k in range(1, 256):
        if (raw[0] ^ k) != 0x68:          # 'h'
            continue
        t = bytes(b ^ k for b in raw)
        if t.startswith((b"http://", b"https://")) and all(32 < c < 127 for c in t):
            return t.decode()
    return None


_CRYPTO_SPEC = {("javax/crypto/spec/SecretKeySpec", "<init>"), ("javax/crypto/Cipher", "getInstance")}
_LOADS = {("java/lang/ClassLoader", "loadClass"), ("java/lang/Class", "forName"),
          ("java/lang/invoke/MethodHandles$Lookup", "defineClass")}
_REFLECT = {("java/lang/Class", "getMethod"), ("java/lang/Class", "getDeclaredMethod"),
            ("java/lang/reflect/Method", "invoke"), ("java/lang/reflect/Method", "setAccessible")}


def _crypto_load_stub(ctx: Ctx, ci: ClassInfo, loc: str) -> None:
    """One method that decrypts data and then loads / calls code by reflection, with its own hidden
    strings: the shape of a stub injected into an otherwise normal plugin."""
    for m in ci.methods:
        if not m.invokes:
            continue
        refs = {(o, n) for o, n, _d in m.invokes}
        if not (refs & _CRYPTO_SPEC and refs & _LOADS and len(refs & _REFLECT) >= 2):
            continue
        hidden = [x for x in m.ldc_strings if _RE_HEX.match(x) and len(x) >= 16]
        if hidden or ("java/lang/Character", "digit") in refs:
            ctx.add("crypto_load_stub", "loader", 50,
                    "Decrypts hidden data, then loads and runs code through reflection (injected loader stub)",
                    f"{loc}#{m.name}", hidden[0][:80] if hidden else m.name + m.desc)
            return


def _deep_class(ctx: Ctx, ci: ClassInfo, loc: str, libf: float) -> list[tuple[str, str]]:
    """Decryptor emulation, embedded payloads, multi-byte XOR. Returns recovered strings."""
    out: list[tuple[str, str]] = []
    by_name: dict[str, list] = {}
    for m in ci.methods:
        by_name.setdefault(m.name, []).append(m)
        # remember potential decryptors for calls from other classes
        if m.desc in ("(Ljava/lang/String;)Ljava/lang/String;", "(Ljava/lang/String;I)Ljava/lang/String;") and m.code:
            ctx.decryptor_info[(ci.name, m.name)] = (m.int_consts, m.ldc_strings)
    calls: dict[tuple[str, str], list] = {}
    for m in ci.methods:
        for arg, owner, name, ai in m.decrypt_calls:
            calls.setdefault((owner, name), []).append((arg, ai))
        # embedded binaries rebuilt from byte arrays
        for blob in m.blobs:
            _analyse_embedded(ctx, blob, f"{loc}#{m.name} <byte array>")
    for (owner, name), args in calls.items():
        if owner == ci.name and name in by_name:
            tm = by_name[name][0]
            res = D.emulate_decryptor(args, tm.int_consts, tm.ldc_strings + ci.strings[:0])
            if res:
                ctx.decrypted += len(res)
                out.extend(res)
        elif not owner.startswith(("java/", "javax/", "kotlin/")):
            lst = ctx.pending_decrypt.setdefault((owner, name), [])
            if len(lst) < 400:
                lst.extend((a, ai, loc) for a, ai in args[:100])
    # Base64-embedded classes / jars, XOR-protected blobs
    for s in ci.strings:
        if len(s) >= 200 and s[:6] in ("yv66vg", "UEsDBB", "TVqQAA"):
            try:
                raw = base64.b64decode(s + "=" * (-len(s) % 4))
                _analyse_embedded(ctx, raw, f"{loc} <base64 string>")
            except (binascii.Error, ValueError):
                pass
        elif 24 <= len(s) <= 20000 and R.RE_B64.match(s) and not D.looks_plain(s[:40], 3):
            try:
                raw = base64.b64decode(s + "=" * (-len(s) % 4))
            except (binascii.Error, ValueError):
                continue
            t = D.xor_blob(raw, [x for x in ci.strings if x is not s])
            if t:
                out.append((t, "base64 + multi-byte XOR"))
    if out and any(R.RE_URL.search(t) or D.has_hint(t) for t, _ in out):
        ctx.add("string_encryption", "obfuscation", 8 * libf,
                "Encrypted strings recovered by decryptor emulation", loc, out[0][0][:200])
    return out


def _analyse_embedded(ctx: Ctx, raw: bytes, where: str) -> None:
    if ctx.embed_depth >= 3 or len(raw) < 32:
        return
    kind = _magic_kind(raw)
    if kind not in ("class", "zip", "pe", "elf", "macho"):
        return
    w = 25 if kind != "class" else 20
    if _is_lib(where.split("#", 1)[0].split(" ", 1)[0]) < 1.0:
        w *= 0.15           # e.g. Eclipse's compiler keeps a code-snippet class template as a byte array
    elif kind == "class":
        try:
            parse_class(raw)
        except Exception:  # noqa: BLE001 - a fragment the JVM couldn't load either
            w = 6
    ctx.add("embedded_payload", "loader", w,
            f"Contains an embedded {kind.upper()} payload hidden inside code", where, f"{len(raw)} bytes")
    ctx.embed_depth += 1
    try:
        if kind == "class":
            analyse_class(ctx, raw, where + " -> class")
        elif kind == "zip":
            scan_archive(ctx, raw, where + "!/", 1)
        else:
            ctx.add("embedded_native", "native", 35, "Native executable embedded inside Java code", where)
    finally:
        ctx.embed_depth -= 1


_RE_WALLET = re.compile(r"(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|"
                        r"[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}|T[A-Za-z1-9]{33}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})")
_PACKET_TYPES = ("io/netty/buffer/ByteBuf", "net/minecraft/network/PacketBuffer", "net/minecraft/network/FriendlyByteBuf",
                 "net/minecraft/network/PacketByteBuf", "net/minecraft/class_2540", "RegistryFriendlyByteBuf",
                 "fml/common/network/simpleimpl/IMessage", "net/minecraft/network/Packet",
                 "net/minecraft/network/protocol/Packet", "net/minecraft/network/packet/Packet",
                 "net/minecraft/network/INetHandler", "network/NetworkEvent", "CustomPacketPayload")
_SINK_RULES = {"discord_webhook", "telegram_bot", "paste_upload", "ip_url", "tunnel", "hardcoded_token"}
_SRC_RULES = {"discord_leveldb", "discord_enc_token", "token_regex", "browser_login_data", "browser_local_state",
              "mc_launcher_accounts", "mc_jvm_token", "crypto_wallets", "telegram_tdata", "mc_token_reflect",
              "mc_session_json"}
_TOKEN_APIS = {("net/minecraft/client/User", "getAccessToken"), ("net/minecraft/client/util/Session", "getAccessToken"),
               ("net/minecraft/client/session/Session", "getAccessToken"), ("net/minecraft/util/Session", "getToken"),
               ("net/minecraft/client/User", "getSessionId"), ("net/minecraft/util/Session", "getSessionID")}


_SERVER_PLATFORMS = {"Paper", "Bukkit/Spigot", "BungeeCord", "Velocity", "Folia", "Sponge"}


def _method_tags(names_strings: list[str]) -> set[str]:
    tags = set()
    if not names_strings:
        return tags
    low = "\n".join(names_strings).lower()
    for m in _MATCHER.finditer(low):
        info = _NEEDLE_MAP[m.group(0)]
        if info[0] == "rule":
            if info[1] in _SINK_RULES:
                tags.add("sink")
            elif info[1] == "mc_jvm_token":
                tags.add("src_jvm")       # only a credential source inside the game client
            elif info[1] in _SRC_RULES:
                tags.add("src")
    if "sink" not in tags and R.RE_IP_URL.search(low):
        tags.add("sink")
    return tags


def _register_graph(ctx: Ctx, ci: ClassInfo, api: dict, strings, chat_methods, loc: str) -> None:
    for m in ci.methods:
        key = (ci.name, m.name)
        callees = {(o, n) for (o, n, _d) in m.invokes}
        strs = m.ldc_strings + m.built_strings
        prev = ctx.mgraph.get(key)
        if prev:
            prev[0].update(callees)
            prev[1].extend(strs)
        else:
            ctx.mgraph[key] = (callees, list(strs))
        tags = _method_tags(strs)
        if any((o, n) in _TOKEN_APIS or n in R.MC_TOKEN_METHODS for (o, n) in callees):
            tags.add("src")
        if any(o == "com/sun/jna/platform/win32/Crypt32Util" for (o, _n) in callees):
            tags.add("src")
        if "src" in tags:
            ctx.src_methods.add(key)
        elif "src_jvm" in tags:
            ctx.src_jvm_methods.add(key)
        if "sink" in tags or any(o == "java/net/Socket" and n == "<init>" for (o, n) in callees):
            ctx.sink_methods.add(key)
    for m, ev_cls in chat_methods:
        ctx.chat_handlers.append((ci.name, m.name, ev_cls))


# Rules whose needle is an ordinary word: a hit inside a class/type name (com/x/AccessToken) is not evidence.
_NOT_IN_CLASS_NAMES = {"mc_access_token_str"}
_RE_CLASS_NAME = re.compile(r"\[*L?[\w$]+(?:/[\w$]+)+;?")


def _scan_strings(ctx: Ctx, strings: list[tuple[str, str]], loc: str, libf: float, class_ctx: bool,
                  weight_scale: float = 1.0) -> None:
    if not strings:
        return
    texts = [s for s, _ in strings]
    joined = "\n".join(texts)
    low = joined.lower()
    offsets = []
    o = 0
    for t in texts:
        offsets.append(o)
        o += len(t) + 1
    pending: dict[str, list] = {}
    ln = len(low)
    for m in _MATCHER.finditer(low):
        needle = m.group(0)
        a, b = m.start(), m.end()
        # word-boundary check: an alphanumeric needle edge must not touch another alphanumeric char
        if needle[0].isalnum() and a > 0 and low[a - 1].isalnum():
            continue
        if needle[-1].isalnum() and b < ln and low[b].isalnum() and "/" not in needle:
            continue
        info = _NEEDLE_MAP[needle]
        i = bisect.bisect_right(offsets, a) - 1
        src, how = strings[i]
        ev = src + (f"  [{how}]" if how else "")
        if info[0] == "ioc":
            _, rid, cat, w, desc, fam = info
            ctx.families.add(fam)
            ctx.add(rid, cat, w, desc, loc, ev)
        else:
            _, rid, cat, w, desc = info
            if rid in _NOT_IN_CLASS_NAMES and _RE_CLASS_NAME.fullmatch(src):
                continue
            # strong indicators keep full weight even inside "library" packages
            f = 1.0 if w >= 20 else libf
            if how:
                w += 4  # hidden strings are more suspicious
            if rid in R.MIN_DISTINCT:
                pending.setdefault(rid, []).append((needle, cat, w * f * weight_scale, desc, ev))
                continue
            ctx.add(rid, cat, w * f * weight_scale, desc, loc, ev)
    for rid, hits in pending.items():
        if len({h[0] for h in hits}) >= R.MIN_DISTINCT[rid]:
            for needle, cat, w, desc, ev in hits:
                ctx.add(rid, cat, w, desc, loc, ev)

    for s, how in strings:
        if len(s) > 2000 or ":" not in s:
            continue
        for u in (R.RE_URL.findall(s) if "://" in s else ()):
            u = u.rstrip(".,);")
            ctx.urls.add(u)
            h = _host(u)
            if h:
                ctx.domains.add(h)
            if "/api/webhooks/" in u:
                ctx.webhooks.add(u)
        m = R.RE_IP_URL.search(s)
        if m and not m.group(1).startswith(R.PRIVATE_IP_PREFIXES):
            ctx.ips.add(m.group(1))
            ctx.add("ip_url", "exfil", (14 + (6 if how else 0)) * libf * weight_scale,
                    "Hard-coded URL to a raw IP address (typical for C2 servers)", loc, s)
        else:
            m2 = R.RE_IP_PORT.search(s)
            if m2 and not m2.group(1).startswith(R.PRIVATE_IP_PREFIXES) and all(int(p) < 256 for p in m2.group(1).split(".")):
                ctx.ips.add(m2.group(1))
                ctx.add("ip_port", "network", 8 * libf * weight_scale, "Hard-coded IP:port endpoint", loc, s)
        if class_ctx:
            if R.RE_TOKEN_REGEX_SRC.search(s):
                ctx.add("token_regex", "stealer", 35, "Contains a Discord-token matching regex", loc, s)
            elif len(s) >= 59 and R.RE_DISCORD_TOKEN.fullmatch(s.strip()):
                ctx.add("hardcoded_token", "exfil", 15, "Hard-coded Discord bot/user token (C2 channel)", loc,
                        s[:12] + "...")


def _closure_invokes(ci: ClassInfo, m) -> tuple[set, list]:
    """Invocations and ldc strings reachable from method m within the same class (depth 4)."""
    by_name: dict[str, list] = {}
    for mm in ci.methods:
        by_name.setdefault(mm.name, []).append(mm)
    seen = {id(m)}
    stack = [(m, 0)]
    inv: set = set()
    lds: list = []
    while stack:
        cur, d = stack.pop()
        inv.update(cur.invokes)
        lds.extend(cur.ldc_strings)
        lds.extend(cur.built_strings)
        if d >= 4:
            continue
        for owner, name, _desc in cur.invokes:
            if owner == ci.name:
                for nxt in by_name.get(name, ()):
                    if id(nxt) not in seen:
                        seen.add(id(nxt))
                        stack.append((nxt, d + 1))
    # lambdas: invokedynamic targets are synthetic lambda$ methods -> include them
    for mm in ci.methods:
        if mm.name.startswith("lambda$" + m.name) and id(mm) not in seen:
            inv.update(mm.invokes)
            lds.extend(mm.ldc_strings)
    return inv, lds


_PRIV_APIS = {
    "setOp": "grants OP", "dispatchCommand": "runs console commands", "addAttachment": "attaches permissions",
    "setPermission": "sets permissions", "pardon": "unbans", "setWhitelisted": "whitelists", "exec": "executes OS commands",
    "start": None, "executeAsync": "runs proxy commands", "executeImmediatelyAsync": "runs proxy commands",
    "setGameMode": "changes gamemode", "loadPlugin": "loads a plugin", "setBanned": None,
}


_COMMAND_SUPERS = {"org/bukkit/command/Command", "org/bukkit/command/defaults/BukkitCommand",
                   "net/md_5/bungee/api/plugin/Command"}
_COMMAND_IFACES = {"org/bukkit/command/CommandExecutor", "org/bukkit/command/TabExecutor",
                   "com/velocitypowered/api/command/SimpleCommand", "com/velocitypowered/api/command/RawCommand"}


def _correlate_class(ctx: Ctx, ci: ClassInfo, api: dict, strings, chat_methods, loc: str, libf: float) -> None:
    if libf < 1.0 and libf < 0.3:
        return
    # ---------- backdoor: chat / join trigger -> privilege ----------
    for m, ev_cls in chat_methods:
        inv, lds = _closure_invokes(ci, m)
        names = {n for (_o, n, _d) in inv}
        owners = {(o, n) for (o, n, _d) in inv}
        priv = []
        if "setOp" in names:
            priv.append("grants OP")
        if any(n == "exec" and o == "java/lang/Runtime" for o, n in owners) or ("java/lang/ProcessBuilder", "start") in owners:
            priv.append("executes OS commands")
        if "addAttachment" in names or "setPermission" in names:
            priv.append("grants permissions")
        if "setGameMode" in names:
            priv.append("changes gamemode")
        if "pardon" in names:
            priv.append("unbans")
        if "loadPlugin" in names:
            priv.append("loads plugins")
        dispatch = "dispatchCommand" in names or "executeAsync" in names or "executeImmediatelyAsync" in names
        cancels = "setCancelled" in names
        compares = bool(names & {"equals", "equalsIgnoreCase", "startsWith", "contains", "matches", "hashCode"})
        low_l = [s.lower() for s in lds]
        hidden_prefix = any(s.startswith(("#", "!", ".", "$", "@", "*", "-")) and 1 < len(s) <= 24 for s in low_l)
        uuid_cmp = any(R.RE_UUID.search(s) for s in lds)
        kind = R.CHAT_EVENTS[ev_cls]
        where = f"{loc}#{m.name}"
        strong = [p for p in priv if p in ("grants OP", "executes OS commands", "grants permissions", "loads plugins")]
        if strong and (compares or uuid_cmp):
            ctx.add("bd_chat_priv", "backdoor", 70,
                    f"Backdoor: {kind} handler {', '.join(strong)} when a hidden trigger matches", where,
                    f"{m.name}{m.desc}")
        elif strong:
            ctx.add("bd_event_priv", "backdoor", 45, f"{kind} handler {', '.join(strong)}", where, f"{m.name}{m.desc}")
        elif dispatch and cancels and (hidden_prefix or uuid_cmp) and compares:
            ctx.add("bd_hidden_cmd", "backdoor", 55,
                    f"Backdoor: hidden {kind} command that is cancelled (invisible) and runs console commands", where,
                    ", ".join(s for s in lds if s[:1] in "#!.$@*-")[:200])
        elif dispatch and uuid_cmp:
            ctx.add("bd_uuid_dispatch", "backdoor", 50,
                    f"{kind} handler runs console commands for a hard-coded UUID", where,
                    next(s for s in lds if R.RE_UUID.search(s)))
        elif priv or (dispatch and cancels):
            ctx.add("event_priv_weak", "trigger", 8, f"{kind} handler performs privileged actions", where,
                    ", ".join(priv) or "dispatchCommand")

    # ---------- backdoor: hard-coded identity -> privilege anywhere ----------
    if ci.walked and ("bukkit_setop" in api or "bukkit_perm_set" in api):
        for m in ci.methods:
            if not m.invokes:
                continue
            names = {n for (_o, n, _d) in m.invokes}
            if "setOp" in names or "setPermission" in names:
                if any(R.RE_UUID.search(s) for s in m.ldc_strings + m.built_strings):
                    ctx.add("bd_uuid_op", "backdoor", 60, "Grants OP / permissions to a hard-coded player UUID",
                            f"{loc}#{m.name}", next(s for s in m.ldc_strings + m.built_strings if R.RE_UUID.search(s)))

    all_inv: set = set()
    if ci.walked:
        for m in ci.methods:
            all_inv.update(m.invokes)
    texts = [s for s, _ in strings]
    low_all = "\n".join(texts).lower()
    net = any(k in api for k in ("http", "url_stream", "raw_socket", "udp_socket")) or "okhttp3/" in low_all

    # ---------- remote code loading ----------
    remote_url = [s for s in texts if R.RE_URL.search(s) and not any(h in s.lower() for h in DEP_REPO_HINTS)]
    built_url = [s for s in ci.built_strings if R.RE_URL.search(s) or R.RE_IP_PORT.search(s)]
    if "url_classloader" in api:
        names = {n for (_o, n, _d) in all_inv}
        reflective = bool(names & {"loadClass", "getMethod", "getDeclaredMethod", "invoke", "newInstance", "forName"})
        if built_url and reflective:
            ctx.add("fracture_loader", "loader", 80,
                    "Loads & runs a class from an obfuscated remote URL (fractureiser-style stage-0 loader)", loc,
                    built_url[0])
        elif reflective and net and libf == 1.0 and any(
                re.search(r"\.(jar|class)(\b|$)", u, re.I) or R.RE_IP_URL.search(u) or "pastebin" in u.lower()
                for u in remote_url):
            ctx.add("remote_classload", "loader", 35, "Loads and runs classes from a remote URL", loc, remote_url[0])
    if "define_class" in api or "unsafe_define" in api:
        if net and libf == 1.0:
            ctx.add("download_define", "loader", 40, "Downloads bytecode and defines it in memory (fileless loader)", loc)
    if ("runtime_exec" in api or "process_builder" in api) and libf == 1.0:
        dl = net and ("url_stream" in api or "http" in api)
        writes_exe = any(x in low_all for x in (".exe", ".bat", ".ps1", ".vbs", ".scr", ".msi", ".cmd"))
        if dl and writes_exe:
            ctx.add("download_exec", "loader", 50, "Downloads and executes an executable (dropper)", loc)
        elif dl and ("java -jar" in low_all or "javaw" in low_all or "-jar" in low_all):
            ctx.add("download_exec_jar", "loader", 40, "Downloads and launches a separate Java process", loc)
        if "raw_socket" in api and any(n in ("getInputStream",) for (_o, n, _d) in all_inv):
            ctx.add("reverse_shell", "backdoor", 55, "Socket connected to process execution (reverse shell / RAT)", loc)
    if "server_socket" in api and ("runtime_exec" in api or "process_builder" in api or "bukkit_dispatch" in api) and libf == 1.0:
        ctx.add("bind_shell", "backdoor", 50, "Listens on a port and executes received commands (remote shell)", loc)

    # ---------- backdoor: command handler with a secret argument that grants privileges ----------
    is_cmd = ci.super_name in _COMMAND_SUPERS or any(i in _COMMAND_IFACES for i in ci.interfaces)
    if is_cmd and ci.walked:
        for m in ci.methods:
            if m.name not in ("execute", "onCommand", "invoke", "run"):
                continue
            inv, lds = _closure_invokes(ci, m)
            names = {n for (_o, n, _d) in inv}
            priv = [k for k, v in (("setOp", "grants OP"), ("addAttachment", "grants permissions"),
                                   ("setPermission", "grants permissions"), ("exec", "runs OS commands"),
                                   ("dispatchCommand", "runs console commands")) if k in names]
            if not priv:
                continue
            checks_perm = bool(names & {"hasPermission", "isOp", "testPermission", "testPermissionSilent"})
            secret = bool(names & {"equals", "equalsIgnoreCase", "hashCode", "startsWith"}) and any(
                2 <= len(x) <= 40 and " " not in x for x in lds)
            uuid = any(R.RE_UUID.search(x) for x in lds)
            if (secret or uuid) and not checks_perm and any(p in priv for p in ("setOp", "addAttachment", "setPermission", "exec")):
                ctx.add("bd_cmd_secret", "backdoor", 60,
                        "Backdoor: command handler grants privileges for a secret argument without any permission check",
                        f"{loc}#{m.name}", ", ".join(priv))
            elif not checks_perm:
                ctx.add("cmd_priv_noperm", "trigger", 8, "Command performs privileged actions without a permission check",
                        f"{loc}#{m.name}", ", ".join(priv))
    if "commandmap" in low_all and any(n in ("getDeclaredField", "setAccessible") for (_o, n, _d) in all_inv):
        ctx.add("cmdmap_inject", "trigger", 6, "Registers commands directly into the server's command map (bypasses plugin.yml)",
                loc)

    # ---------- infection of other jars ----------
    if ("jar_write" in api or "zip_write" in api) and libf == 1.0:
        lists_dir = any(n in ("listFiles", "walk", "list", "newDirectoryStream", "walkFileTree") for (_o, n, _d) in all_inv)
        targets = any(t in low_all for t in ("plugins", "mods", ".jar")) and ".jar" in low_all
        bytecode_lib = any(o.startswith(("org/objectweb/asm/", "javassist/")) for (o, _n, _d) in all_inv)
        if lists_dir and targets and bytecode_lib:
            ctx.add("jar_infector", "infector", 60, "Scans jars and rewrites their bytecode (self-spreading infector)", loc)
        elif lists_dir and targets:
            ctx.add("jar_rewrite", "infector", 18, "Enumerates and rewrites other .jar files", loc)

    # ---------- exfil of server info ----------
    if ("bukkit_ops" in api or "bukkit_ip" in api) and any(
            k in low_all for k in ("api/webhooks", "api.telegram.org")):
        ctx.add("server_info_exfil", "exfil", 35, "Sends server IP / operator list to a webhook", loc)

    # session-token getter looked up by its Mojang name (NeoForge 1.20.5+ runs with Mojang names; obfuscated
    # stealers decrypt the name at runtime and call it through reflection)
    rules_here = ctx.class_rules.get(loc, set())
    if "mc_reflect_client" in rules_here and {n for (_o, n, _d) in all_inv} & {"getMethod", "getDeclaredMethod"} \
            and "mc_token_reflect" not in rules_here:
        getters = {"getAccessToken", "getSessionID", "getSessionToken"}
        hit = next((t for t in texts if t.split("  [")[0].strip() in getters), None)
        if hit:
            ctx.add("mc_token_reflect", "stealer", 18,
                    "Looks up the Minecraft session-token getter by name (reflection)", loc, hit)
    # ---------- stealer correlation in a single class ----------
    rules_here = ctx.class_rules.get(loc, set())
    steal = rules_here & {"mc_token", "discord_leveldb", "discord_enc_token", "browser_login_data", "dpapi",
                          "token_regex", "mc_launcher_accounts", "mc_jvm_token", "crypto_wallets", "telegram_tdata",
                          "browser_cookies", "browser_local_state", "mc_token_reflect", "discord_inject",
                          "mc_session_json", "mc_session_reflect"}
    exf = rules_here & {"discord_webhook", "telegram_bot", "paste_upload", "ip_url", "tunnel", "hardcoded_token"}
    urls_here = [u for t in texts for u in R.RE_URL.findall(t)]
    auth_only = bool(urls_here) and all(any(h in u.lower() for h in _LEGIT_AUTH_HOSTS + ("minecraft.net", "mojang.com"))
                                        for u in urls_here)
    if steal and not exf and auth_only:
        # account managers / launchers talk to Mojang & Microsoft with the token - that is the token's purpose
        ctx.add("auth_client", "recon", 2, "Talks to official Mojang / Microsoft account services", loc,
                urls_here[0])
        for rid in ("mc_session_json", "mc_token"):
            f = ctx.findings.get(rid)
            if f and f.count <= 2:
                f.weight = min(f.weight, 8)
    elif steal and (exf or net) and libf == 1.0:
        ctx.add("stealer_class", "stealer", 30 if exf else 15,
                "Same class reads credentials and sends data over the network", loc,
                ", ".join(sorted(steal | exf)))

    if libf < 1.0:
        return
    writes = any(o in ("java/io/FileWriter", "java/io/FileOutputStream", "java/nio/file/Files", "java/io/PrintWriter")
                 and n in ("<init>", "write", "writeString", "newOutputStream", "newBufferedWriter")
                 for (o, n, _d) in all_inv)
    # hosts file *modification*
    if "hosts_tamper" in rules_here and writes:
        ctx.add("hosts_write", "evasion", 30, "Writes to the hosts file (blocks antivirus / redirects domains)", loc)
    # crypto clipper
    if "clipboard_read" in api and "clipboard_write" in api:
        addr = next((t for t in texts if _RE_WALLET.fullmatch(t.strip())), None)
        if "crypto_addr_regex" in rules_here or addr:
            ctx.add("clipper", "stealer", 55, "Swaps crypto addresses in the clipboard (clipper)", loc,
                    addr or "address regex + clipboard read/write")
    # BleedingPipe: Java deserialization of network packets
    if "deserialize" in api:
        refs = ci.class_refs | {d for m in ci.methods for d in (m.desc,)}
        packet = any(any(p in r_ for p in _PACKET_TYPES) for r_ in refs)
        safe = ("java/io/ObjectInputFilter" in ci.class_refs or any(m.name == "resolveClass" for m in ci.methods)
                or any("ValidatingObjectInputStream" in c for c in ci.class_refs))
        if packet and not safe:
            ctx.add("bleedingpipe", "exec", 40,
                    "Deserializes network packet data with ObjectInputStream (BleedingPipe remote code execution)", loc)
    # copies its own jar somewhere persistent
    if "own_location" in api and ("file_copy" in api or writes) and rules_here & {"persist_windows", "persist_unix",
                                                                                    "drop_paths"}:
        ctx.add("self_copy", "persistence", 25, "Copies its own jar to another location (persistence / spreading)", loc)
    _correlate_rat(ctx, ci, api, rules_here, all_inv, texts, low_all, loc)


_LEGIT_AUTH_HOSTS = ("authserver.mojang.com", "sessionserver.mojang.com", "api.minecraftservices.com",
                     "user.auth.xboxlive.com", "login.live.com", "login.microsoftonline.com")


def _correlate_rat(ctx: Ctx, ci: ClassInfo, api: dict, rules_here: set, all_inv: set, texts: list,
                   low_all: str, loc: str) -> None:
    """Modern Minecraft RAT / loader behaviour (obfuscated 'client' mods: token grab + staged payloads)."""
    names = {n for (_o, n, _d) in all_inv}
    owners = {o for (o, _n, _d) in all_inv}
    # trust-all TLS: X509TrustManager whose checkServerTrusted does nothing
    if "javax/net/ssl/X509TrustManager" in ci.interfaces:
        for m in ci.methods:
            if m.name == "checkServerTrusted" and m.code is not None and len(m.code) <= 2:
                ctx.add("trust_all_tls", "evasion", 8,
                        "Disables TLS certificate checks (trust-all TrustManager) - hides C2 traffic from inspection",
                        loc)
                break
    # hand-rolled HTTP over raw / SSL sockets (bypasses proxies and HTTP hooks)
    if ("java/net/Socket" in owners or "javax/net/ssl/SSLSocket" in owners) and \
            "host: " in low_all and "content-length" in low_all and ("post" in low_all or "\nget" in low_all):
        ctx.add("raw_http", "network", 8, "Implements its own HTTP client on raw sockets (evades proxies / hooks)", loc)
    # blockchain dead-drop C2
    if "blockchain_rpc" in rules_here:
        contract = next((t for t in texts if re.fullmatch(r"0x[0-9a-fA-F]{40}", t.strip())), None)
        if contract or "eth_call" in low_all or sum(1 for t in texts if "rpc" in t.lower() or "drpc" in t.lower()) >= 2:
            ctx.add("blockchain_c2", "loader", 50,
                    "Resolves its command-and-control server from a blockchain smart contract (EtherHiding dead-drop)",
                    loc, contract or "multiple blockchain RPC endpoints")
    # second-stage Python payload
    if "python_dropper" in rules_here and ("process_builder" in api or "runtime_exec" in api):
        extracts = "java/util/zip/ZipInputStream" in owners or "java/util/zip/ZipFile" in owners
        ctx.add("python_stage", "loader", 40 if extracts else 30,
                "Runs a Python second-stage payload" + (" unpacked from a downloaded archive" if extracts else ""),
                loc, "python.exe / main.py")
    # relaunches its own jar in a separate (hidden) JVM
    if ("process_builder" in api or "runtime_exec" in api) and "own_location" in api and "java.home" in low_all \
            and any(k in low_all for k in ("-cp", "-jar", "-classpath")) and any(
                k in low_all for k in ("javaw", "java.exe", "bin")):
        hidden = "redirectOutput" in names and any(t in ("NUL", "/dev/null") for t in texts)
        ctx.add("self_relaunch", "evasion", 26 if hidden else 18,
                "Relaunches its own jar in a separate background Java process"
                + (" with all output discarded" if hidden else "") + " (keeps running after the game closes)", loc)
    # reflective walk of the Minecraft client to find the session object
    if "mc_reflect_client" in rules_here and ("forName" in names) and \
            names & {"getDeclaredFields", "getDeclaredMethods", "getDeclaredField", "getMethods", "getFields"}:
        ctx.add("mc_session_reflect", "stealer", 16,
                "Locates the Minecraft client/session object through reflection (hides session access from scanners)",
                loc)
    # token JSON destined for Mojang/Microsoft auth (alt managers) is legitimate: neutralise
    if "mc_session_json" in rules_here and any(h in low_all for h in _LEGIT_AUTH_HOSTS):
        f = ctx.findings.get("mc_session_json")
        if f and f.count <= 1:
            f.weight = min(f.weight, 6)


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------
def _toml_get(text: str, key: str) -> str:
    m = re.search(rf'^\s*{key}\s*=\s*"([^"]*)"', text, re.M)
    return m.group(1) if m else ""


def _yaml_get(text: str, key: str) -> str:
    m = re.search(rf"^{key}\s*:\s*['\"]?([^'\"\r\n#]*)", text, re.M)
    return m.group(1).strip() if m else ""


def analyse_metadata(ctx: Ctx, name: str, data: bytes, depth: int) -> None:
    base = name.rsplit("/", 1)[-1].lower()
    lname = name.lower()
    md = ctx.r.metadata
    plat = ctx.r.platforms
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return

    def setp(p):
        if p not in plat:
            plat.append(p)

    if depth > 0:
        # nested jar metadata: only record platform
        return
    try:
        if base == "fabric.mod.json":
            setp("Fabric")
            j = json.loads(text, strict=False)
            md.setdefault("id", j.get("id", ""))
            md.setdefault("name", j.get("name", ""))
            md.setdefault("version", str(j.get("version", "")))
            auth = j.get("authors", [])
            md.setdefault("authors", ", ".join(a if isinstance(a, str) else a.get("name", "") for a in auth))
            ents = j.get("entrypoints", {})
            md["entrypoints"] = sorted({(e if isinstance(e, str) else e.get("value", "")) for v in ents.values()
                                        for e in (v if isinstance(v, list) else [v])})[:20]
        elif base == "quilt.mod.json":
            setp("Quilt")
            j = json.loads(text, strict=False).get("quilt_loader", {})
            md.setdefault("id", j.get("id", ""))
            md.setdefault("version", str(j.get("version", "")))
            md.setdefault("name", j.get("metadata", {}).get("name", ""))
        elif lname == "meta-inf/mods.toml":
            setp("Forge")
            md.setdefault("id", _toml_get(text, "modId"))
            md.setdefault("name", _toml_get(text, "displayName"))
            md.setdefault("version", _toml_get(text, "version"))
            md.setdefault("authors", _toml_get(text, "authors"))
        elif lname == "meta-inf/neoforge.mods.toml":
            setp("NeoForge")
            md.setdefault("id", _toml_get(text, "modId"))
            md.setdefault("name", _toml_get(text, "displayName"))
            md.setdefault("version", _toml_get(text, "version"))
            md.setdefault("authors", _toml_get(text, "authors"))
        elif base == "mcmod.info":
            setp("Forge (legacy)")
            j = json.loads(text, strict=False)
            if isinstance(j, dict):
                j = j.get("modList", [])
            if j:
                md.setdefault("id", j[0].get("modid", ""))
                md.setdefault("name", j[0].get("name", ""))
                md.setdefault("version", j[0].get("version", ""))
                md.setdefault("authors", ", ".join(j[0].get("authorList", []) or []))
        elif base in ("plugin.yml", "paper-plugin.yml") and "/" not in name:
            setp("Paper" if base.startswith("paper") else "Bukkit/Spigot")
            md.setdefault("name", _yaml_get(text, "name"))
            md.setdefault("version", _yaml_get(text, "version"))
            md.setdefault("authors", _yaml_get(text, "author") or _yaml_get(text, "authors"))
            main = _yaml_get(text, "main")
            md.setdefault("main", main)
            if main:
                ctx.plugin_main.append(main.replace(".", "/"))
        elif base == "bungee.yml" and "/" not in name:
            setp("BungeeCord")
            md.setdefault("name", _yaml_get(text, "name"))
            md.setdefault("version", _yaml_get(text, "version"))
            main = _yaml_get(text, "main")
            md.setdefault("main", main)
            if main:
                ctx.plugin_main.append(main.replace(".", "/"))
        elif base == "velocity-plugin.json":
            setp("Velocity")
            j = json.loads(text, strict=False)
            md.setdefault("id", j.get("id", ""))
            md.setdefault("name", j.get("name", ""))
            md.setdefault("version", j.get("version", ""))
            md.setdefault("main", j.get("main", ""))
        elif base == "litemod.json":
            setp("LiteLoader")
            j = json.loads(text, strict=False)
            md.setdefault("name", j.get("name", ""))
            md.setdefault("version", j.get("version", ""))
        elif base == "riftmod.json":
            setp("Rift")
        elif base in ("sponge_plugins.json",) or lname == "meta-inf/sponge_plugins.json":
            setp("Sponge")
        elif base == "modrinth.index.json":
            setp("Modrinth modpack")
            j = json.loads(text, strict=False)
            md.setdefault("name", j.get("name", ""))
            md.setdefault("version", j.get("versionId", ""))
            files = j.get("files", [])
            md["pack_files"] = len(files)
            for f in files:
                for u in f.get("downloads", []):
                    h = _host(u)
                    ctx.urls.add(u)
                    if h and not h.endswith(MRPACK_ALLOWED_HOSTS):
                        ctx.add("mrpack_host", "loader", 15, "Modpack downloads files from a non-whitelisted host",
                                name, u)
        elif base == "manifest.json" and "/" not in name and '"minecraft"' in text and '"files"' in text:
            setp("CurseForge modpack")
            j = json.loads(text, strict=False)
            md.setdefault("name", j.get("name", ""))
            md.setdefault("version", j.get("version", ""))
            md["pack_files"] = len(j.get("files", []))
        elif lname == "meta-inf/manifest.mf":
            for key, (rid, cat, w, desc) in {
                "Premain-Class": ("java_agent", "loader", 10, "Jar is a Java agent (can instrument all classes)"),
                "Agent-Class": ("java_agent", "loader", 10, "Jar is a Java agent (can instrument all classes)"),
                "Launcher-Agent-Class": ("java_agent", "loader", 12, "Jar starts a Java agent on launch"),
                "Can-Redefine-Classes": ("agent_redefine", "loader", 4, "Agent can redefine classes"),
                "FMLCorePlugin": ("coremod", "loader", 3, "Forge coremod (patches game classes)"),
                "TweakClass": ("tweaker", "loader", 2, "LaunchWrapper tweaker"),
            }.items():
                v = re.search(rf"^{key}:\s*(\S+)", text, re.M)
                if v:
                    ctx.add(rid, cat, w, desc, name, f"{key}: {v.group(1)}")
            mc = re.search(r"^Main-Class:\s*(\S+)", text, re.M)
            if mc:
                md.setdefault("main_class", mc.group(1))
            mx = re.search(r"^MixinConfigs:\s*(.+)$", text, re.M)
            if mx:
                setp("Mixin")
    except (ValueError, AttributeError, TypeError, IndexError) as e:
        ctx.r.errors.append(f"metadata {name}: {e}")


# ---------------------------------------------------------------------------
# Scripts (Skript / KubeJS / generic)
# ---------------------------------------------------------------------------
_SK_ON_CHAT = re.compile(r"^\s*on\s+(?:async\s+)?(?:chat|command|join|player\s+join|first\s+join|connect)", re.I | re.M)
_SK_OP = re.compile(r"\b(?:make\s+\S+\s+op|op\s+(?:the\s+)?(?:player|%player%|event-player|loop-player)|set\s+.*\bop\b.*\btrue)", re.I)
_SK_CONSOLE = re.compile(r"\b(?:execute|make)\s+console\s+(?:command|execute)", re.I)
_SK_PERM = re.compile(r"\b(?:add|give)\s+\"?\*\"?\s+to\s+(?:the\s+)?permissions|\bset\s+permission\s+\"\*\"", re.I)
_SK_CMP = re.compile(r"\b(?:message|uuid of player|player's uuid|name of player|player's name|player)\s+(?:is|=|contains|starts with)\s+\"", re.I)
_SK_REFLECT = re.compile(r"java\.lang\.(?:Runtime|ProcessBuilder)|java\.net\.(?:URL|Socket)|URLClassLoader", re.I)
_JS_EXEC = re.compile(r"(?:Java\.(?:loadClass|type)\(\s*['\"])(java\.lang\.(?:Runtime|ProcessBuilder)|java\.net\.\w+|java\.io\.File\w*|java\.lang\.reflect\.\w+|java\.lang\.ClassLoader|java\.net\.URLClassLoader)", re.I)


def analyse_script(ctx: Ctx, name: str, text: str) -> None:
    low = name.lower()
    if low.endswith(".sk"):
        if "Skript" not in ctx.r.platforms and ctx.r.kind == "script":
            ctx.r.platforms.append("Skript")
        trig = bool(_SK_ON_CHAT.search(text))
        op = _SK_OP.search(text)
        console = _SK_CONSOLE.search(text)
        perm = _SK_PERM.search(text)
        cmp_ = _SK_CMP.search(text)
        if trig and (op or perm) and cmp_:
            ctx.add("sk_backdoor", "backdoor", 65, "Skript: event trigger grants OP/permissions when a hidden condition matches",
                    name, (op or perm).group(0))
        elif trig and console and cmp_ and "cancel event" in text.lower():
            ctx.add("sk_hidden_cmd", "backdoor", 50, "Skript: hidden chat command runs console commands", name,
                    console.group(0))
        elif op:
            ctx.add("sk_op", "backdoor", 10, "Skript grants OP", name, op.group(0))
        m = _SK_REFLECT.search(text)
        if m:
            ctx.add("sk_reflect", "exec", 25, "Skript uses Java reflection for processes / network", name, m.group(0))
    if low.endswith(".js"):
        for m in _JS_EXEC.finditer(text):
            cls = m.group(1)
            w = 30 if ("Runtime" in cls or "ProcessBuilder" in cls or "ClassLoader" in cls) else 10
            ctx.add("js_java", "exec" if w == 30 else "network", w, "Script loads sensitive Java class", name, cls)
    lines = text.splitlines()[:20000]
    _scan_strings(ctx, [(l.strip(), "") for l in lines if l.strip()], name, 1.0, class_ctx=True)


# ---------------------------------------------------------------------------
# Archive walking
# ---------------------------------------------------------------------------
def _magic_kind(data: bytes) -> str:
    if data[:4] == b"\xca\xfe\xba\xbe":
        # Mach-O universal binaries share this magic; class files have major version >= 45
        if len(data) >= 8 and int.from_bytes(data[6:8], "big") >= 45:
            return "class"
        return "macho"
    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        return "zip"
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbf"):
        return "macho"
    return ""


def scan_archive(ctx: Ctx, data: bytes, prefix: str, depth: int) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError) as e:
        ctx.add("bad_zip", "evasion", 6, "Corrupt or tampered archive", prefix or ctx.r.name, str(e))
        return
    seen: set[str] = set()
    source_tree = not any(i.filename.endswith(".class") for i in infos)   # a source checkout / sources jar
    if source_tree:
        from .source import scan_types
        for i in infos:
            if i.filename.endswith((".java", ".kt")) and i.file_size < MAX_SOURCE_SCAN:
                try:
                    ctx.source_types |= scan_types(zf.read(i).decode("utf-8", errors="replace"))
                except (zipfile.BadZipFile, OSError, NotImplementedError, RuntimeError, EOFError):
                    pass
    for info in infos:
        name = info.filename
        full = f"{prefix}{name}"
        if name in seen:
            ctx.add("dup_entry", "evasion", 12, "Duplicate archive entries (hides code from scanners/decompilers)", full)
        seen.add(name)
        if info.is_dir():
            continue
        ctx.entries += 1
        if info.file_size > MAX_ENTRY_SIZE:
            ctx.r.errors.append(f"skipped oversized entry {full}")
            continue
        ctx.total_uncompressed += info.file_size
        if ctx.total_uncompressed > MAX_TOTAL_UNCOMPRESSED:
            ctx.add("zip_bomb", "evasion", 15, "Archive expands to an abnormal size (zip bomb?)", full)
            return
        if info.flag_bits & 0x1:
            ctx.add("encrypted_entry", "evasion", 15, "Password-protected archive entry", full)
            continue
        try:
            blob = zf.read(info)
        except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError, zipfile.LargeZipFile, EOFError) as e:
            ctx.r.errors.append(f"{full}: {e}")
            continue
        lname = name.lower()
        kind = _magic_kind(blob)
        if _YARA["rules"] is not None and kind != "zip":
            _yara(ctx, blob, full)
        if kind == "class":
            cname = analyse_class(ctx, blob, full)
            if not lname.endswith((".class", ".class/")):
                ext = name.rsplit("/", 1)[-1]
                ext = ext[ext.find("."):] if "." in ext else "(none)"
                ctx.hidden_ext[ext] = ctx.hidden_ext.get(ext, 0) + 1
                trusted = bool(cname) and _is_lib(cname) < 1.0
                ctx.add("hidden_class", "evasion", 3 if trusted else 30,
                        "Class file stored under a non-.class name" + ("" if trusted else " (hidden payload)"),
                        full, f"{name} -> {cname}")
        elif kind == "zip":
            if ctx.base_depth + depth + 1 > MAX_DEPTH:
                ctx.r.errors.append(f"max nesting depth reached at {full}")
                continue
            ctx.nested += 1
            ext = os.path.splitext(lname)[1]
            if ext in DISGUISE_EXT:
                ctx.add("hidden_jar", "evasion", 22, "Embedded archive disguised as another file type", full, name)
            if ctx.split_nested and depth == 0 and ctx.embed_depth == 0:
                ctx.deferred_nested.append(name)   # scanned in parallel by another process
            elif ctx.embed_depth:
                scan_archive(ctx, blob, full + "!/", depth + 1)
            else:
                child = scan_bytes(blob, name.rsplit("/", 1)[-1], f"{ctx.r.path}!/{full}",
                                   depth=ctx.base_depth + depth + 1)
                child.metadata["entry"] = full
                ctx.children.append(child)
        elif kind in ("pe", "elf", "macho"):
            disguised = os.path.splitext(lname)[1] in DISGUISE_EXT and os.path.splitext(lname)[1] != ""
            known_lib = any(d.lower() in lname for d in NATIVE_LIB_DIRS)
            if disguised:
                ctx.add("disguised_native", "native", 35, f"Native {kind.upper()} binary disguised as '{name.rsplit('/', 1)[-1]}'", full)
            elif lname.endswith(".exe"):
                ctx.add("bundled_exe", "native", 20, "Bundles a Windows executable", full)
            elif not known_lib:
                ctx.add("native_lib", "native", 5, "Bundles a native library", full)
        elif source_tree and lname.endswith((".java", ".kt", ".groovy")) and len(blob) < MAX_SOURCE_SCAN:
            analyse_source(ctx, blob.decode("utf-8", errors="replace"), full)
        elif source_tree and lname.rsplit("/", 1)[-1] in _BUILD_FILES and len(blob) < MAX_TEXT_SCAN:
            from .source import analyse_build_script
            for rid, cat, w, d, ev in analyse_build_script(blob.decode("utf-8", errors="replace")):
                ctx.add(rid, cat, w, d, full, ev)
            _scan_strings(ctx, [(l.strip(), "") for l in blob.decode("utf-8", errors="replace").splitlines()[:5000]
                                if l.strip()], full, 1.0, class_ctx=False, weight_scale=0.5)
        else:
            if OPTIONS["deep"] and len(blob) >= 2048:
                ext = os.path.splitext(lname)[1]
                if blob[:6] in (b"yv66vg", b"UEsDBB", b"TVqQAA"):
                    try:
                        _analyse_embedded(ctx, base64.b64decode(blob.strip() + b"=" * (-len(blob.strip()) % 4)), full)
                    except (binascii.Error, ValueError):
                        pass
                elif not lname.startswith("meta-inf/") and (
                        (ext not in MEDIA_EXT and D.byte_entropy(blob[:262144]) > 7.6) or
                        (ext in OPAQUE_EXT and len(blob) >= 256 * 1024 and not blob.startswith(_KNOWN_MAGIC)
                         and D.byte_entropy(blob[:262144]) > 7.95)):
                    if not R.is_library(name):
                        ctx.payload_entries.append(full)
                    if len(blob) >= 1024 * 1024 and ext in OPAQUE_EXT:
                        ctx.add("opaque_blob", "evasion", 6,
                                "Large resource of pure random-looking bytes with no known file format "
                                "(encrypted payload?)", full, f"{len(blob):,} bytes, entropy "
                                f"{D.byte_entropy(blob[:262144]):.2f}")
            if lname.endswith((".sk", ".js")) and len(blob) < MAX_TEXT_SCAN:
                analyse_script(ctx, full, blob.decode("utf-8", errors="replace"))
            elif lname.endswith(TEXT_EXT) or lname.endswith((".mcmeta",)) or "/" not in name and "." not in name:
                if depth == 0 and name == "version.json" and b'"world_version"' in blob:
                    ctx.vanilla = True
                    ctx.r.platforms.append("Minecraft (game jar)")
                if len(blob) < MAX_TEXT_SCAN:
                    analyse_metadata(ctx, name, blob, depth)
                    if lname.endswith((".bat", ".cmd", ".ps1", ".vbs", ".sh")) and not source_tree:
                        ctx.add("bundled_script", "exec", 12, "Bundles a shell / batch script", full)
                    try:
                        t = blob.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    lines = [l.strip() for l in t.splitlines()[:5000] if l.strip()]
                    _scan_strings(ctx, [(l, "") for l in lines], full, 1.0, class_ctx=False, weight_scale=0.5)


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
CAT_CAPS = {"network": 8, "obfuscation": 25, "recon": 15, "exec": 28, "native": 35, "trigger": 15, "evasion": 35,
            "persistence": 40, "surveillance": 25, "destructive": 30, "exfil": 40, "stealer": 60, "loader": 80,
            "backdoor": 80, "infector": 70, "miner": 60, "ioc": 100}


_RE_GH_RAW = re.compile(r"raw\.githubusercontent\.com/([\w.-]+)/([\w.-]+)", re.I)


def _context_downweights(ctx: Ctx) -> None:
    """Behaviours that are normal in context: a server plugin reading the server's own launch command, or
    a plugin fetching update/translation files from its own GitHub repository."""
    f = ctx.findings
    server_only = bool(ctx.r.platforms) and all(p in _SERVER_PLATFORMS for p in ctx.r.platforms)
    if server_only and "mc_jvm_token" in f:
        f["mc_jvm_token"].weight = min(f["mc_jvm_token"].weight, 3)
        f["mc_jvm_token"].description += " (server plugin: no session token there)"
    pf = f.get("paste_fetch")
    if pf and pf.evidence:
        names = " ".join(ctx.class_names[:5000]).lower()
        own = True
        for ev in pf.evidence:
            m = _RE_GH_RAW.search(ev)
            if not m or not any(len(t) >= 4 and t.lower() in names for t in m.groups()):
                own = False
                break
        if own:
            pf.weight = min(pf.weight, 2)
            pf.description = "Downloads files from its own GitHub repository (updates / translations)"


def finalize(ctx: Ctx) -> None:
    r = ctx.r
    _context_downweights(ctx)
    # ---------- file-level obfuscation heuristics ----------
    n = max(ctx.classes_scanned, 1)
    if ctx.classes_scanned >= 5:
        if ctx.obf_names / n > 0.4:
            ctx.add("obf_names", "obfuscation", 10, f"Heavily obfuscated names ({ctx.obf_names}/{n} classes)")
        if ctx.unicode_names / n > 0.2:
            ctx.add("unicode_names", "obfuscation", 12, f"Non-ASCII/unicode class or method names ({ctx.unicode_names}/{n})")
        if ctx.method_total and ctx.indy_total / max(ctx.method_total, 1) > 3:
            ctx.add("indy_heavy", "obfuscation", 8, "Excessive invokedynamic usage (call obfuscation)")
    if ctx.total_strings > 20 and ctx.high_entropy_strings / ctx.total_strings > 0.25:
        ctx.add("encrypted_strings", "obfuscation", 12,
                f"Most string constants look encrypted ({ctx.high_entropy_strings}/{ctx.total_strings})")
    # plugin main class must exist
    if ctx.plugin_main and ctx.class_names:
        cn = set(ctx.class_names)
        for mc in ctx.plugin_main:
            if mc not in cn:
                ctx.add("main_missing", "evasion", 8, "Declared plugin main class is missing (loaded dynamically?)",
                        "plugin.yml", mc.replace("/", "."))
    # obfuscation label
    if ctx.obfuscators:
        r.metadata["obfuscators"] = sorted(ctx.obfuscators)

    hc = ctx.findings.get("hidden_class")
    if hc and ctx.hidden_ext and max(ctx.hidden_ext.values()) >= 20 and len(ctx.hidden_ext) <= 2:
        hc.weight = 6
        hc.description = (f"Packs {sum(ctx.hidden_ext.values())} classes under a custom extension "
                          f"({', '.join(ctx.hidden_ext)}) - custom class-loader packaging")
    if ctx.vanilla:
        # the game itself legitimately runs processes, reads rcon.password, opens sockets, etc.
        # keep strong/correlated findings, dampen generic ones
        for f in ctx.findings.values():
            if f.category != "ioc" and f.weight < 40:
                f.weight = round(f.weight * 0.3, 1)
    findings = sorted(ctx.findings.values(), key=lambda f: (-f.weight, f.rule))
    findings = [f for f in findings if f.weight > 0 or f.category == "ioc"]
    cat: dict[str, float] = {}
    for f in findings:
        cat[f.category] = cat.get(f.category, 0) + f.weight
    # weak (<8) findings count only 25% towards the score: big legit projects accumulate many of them
    eff: dict[str, float] = {}
    for f in findings:
        eff[f.category] = eff.get(f.category, 0) + (f.weight if f.weight >= 8 else f.weight * 0.25)
    capped = {k: min(v, CAT_CAPS.get(k, 30)) for k, v in eff.items()}
    rules = {f.rule: f for f in findings}

    def has(*ids):
        return any(i in rules for i in ids)

    def w(*ids):
        return sum(rules[i].weight for i in ids if i in rules)

    threats: list[str] = []
    reasons: list[str] = []
    verdict_floor = "CLEAN"

    def raise_to(v):
        nonlocal verdict_floor
        if VERDICT_RANK[v] > VERDICT_RANK[verdict_floor]:
            verdict_floor = v

    stealer = cat.get("stealer", 0)
    exfil = cat.get("exfil", 0)
    network = exfil + cat.get("network", 0) + (5 if has("http", "url_stream", "raw_socket") else 0)
    obf = cat.get("obfuscation", 0)

    if ctx.families or cat.get("ioc"):
        raise_to("MALICIOUS")
        threats.append("Known malware")
        reasons.append("matches known malware: " + ", ".join(sorted(ctx.families) or ["signature"]))
    # stealer
    if stealer >= 25 and exfil >= 14:
        raise_to("MALICIOUS")
        threats.append("Stealer")
        reasons.append("reads credentials/tokens and has an exfiltration channel")
    elif has("stealer_class") and rules["stealer_class"].weight >= 15 and stealer >= 35:
        raise_to("LIKELY MALICIOUS")
        threats.append("Stealer")
        reasons.append("credential access and network traffic in the same code")
    elif stealer >= 45 and network:
        raise_to("LIKELY MALICIOUS")
        threats.append("Stealer")
        reasons.append("extensive credential access plus network access")
    elif stealer >= 20 and network and obf >= 10:
        raise_to("SUSPICIOUS")
        threats.append("Possible stealer")
        reasons.append("obfuscated code that touches credentials and the network")
    elif stealer >= 20:
        raise_to("SUSPICIOUS" if stealer >= 30 else "LOW RISK")
    # backdoor
    if has("bd_chat_priv", "bd_uuid_op", "bd_hidden_cmd", "bd_uuid_dispatch", "sk_backdoor", "reverse_shell", "bind_shell",
           "bd_cmd_secret"):
        raise_to("MALICIOUS")
        threats.append("Backdoor")
        reasons.append("hidden trigger grants privileges / remote command execution")
    elif has("bd_event_priv", "sk_hidden_cmd"):
        raise_to("LIKELY MALICIOUS")
        threats.append("Backdoor")
        reasons.append("event handler performs privileged actions")
    # loader
    if has("fracture_loader", "download_exec"):
        raise_to("MALICIOUS")
        threats.append("Loader / dropper")
        reasons.append("downloads and executes remote code")
    elif has("crypto_load_stub") and (has("xor_hex_url") or has("http", "paste_fetch", "raw_http")):
        raise_to("MALICIOUS")
        threats.append("Loader / dropper")
        reasons.append("hidden stub downloads, decrypts and runs code")
    elif has("download_define", "remote_classload", "download_exec_jar"):
        lvl = "LIKELY MALICIOUS" if (obf >= 10 or has("ip_url", "array_string", "encoded_url", "paste_fetch")) else "SUSPICIOUS"
        raise_to(lvl)
        threats.append("Loader")
        reasons.append("loads code from the internet at runtime")
    # infector
    if has("jar_infector"):
        raise_to("MALICIOUS")
        threats.append("Infector")
        reasons.append("modifies other jar files (self-spreading)")
    # miner
    if has("miner") and rules["miner"].weight >= 20:
        raise_to("MALICIOUS")
        threats.append("Crypto miner")
        reasons.append("contains crypto-mining configuration")
    if has("ransom"):
        raise_to("LIKELY MALICIOUS")
        threats.append("Ransomware")
    if has("server_info_exfil"):
        raise_to("LIKELY MALICIOUS")
        threats.append("Server info leak")
        reasons.append("sends server IP/operators to a webhook")
    # persistence + exec is never normal for a mod
    if any(rs & {"persist_windows", "persist_unix", "registry_write"} and rs & {"runtime_exec", "process_builder", "lolbins"}
           for rs in ctx.class_rules.values()) and cat.get("persistence", 0) >= 20:
        raise_to("LIKELY MALICIOUS")
        threats.append("Persistence")
        reasons.append("installs itself to run at system startup")
    if any(has(x) and rules[x].weight >= 20 for x in ("hidden_class", "disguised_native", "hidden_jar")):
        raise_to("SUSPICIOUS")
        reasons.append("hides payloads inside disguised files")
    if has("lolbins") and rules["lolbins"].weight >= 15:
        raise_to("SUSPICIOUS")
    # ---- extended behaviours ----
    for ids, lvl, thr, why in (
            (("process_injection",), "MALICIOUS", "Remote access trojan", "injects code into other processes"),
            (("clipper",), "MALICIOUS", "Crypto clipper", "replaces crypto addresses in the clipboard"),
            (("dataflow_exfil",), "MALICIOUS", "Stealer", "credential data flows to an exfiltration endpoint"),
            (("bd_xclass_priv", "bd_xclass_dispatch"), "MALICIOUS", "Backdoor",
             "hidden trigger reaches privileged code in another class"),
            (("embedded_native",), "LIKELY MALICIOUS", "Dropper", "carries a hidden native executable"),
            (("uac_bypass", "defender_tamper"), "LIKELY MALICIOUS", "Defense evasion",
             "tries to disable antivirus or bypass UAC"),
            (("discord_inject",), "LIKELY MALICIOUS", "Stealer", "injects code into the Discord client"),
            (("hosts_write",), "SUSPICIOUS", "Defense evasion", "modifies the hosts file"),
            (("self_copy",), "SUSPICIOUS", "Persistence", "copies itself elsewhere"),
            (("embedded_payload",), "SUSPICIOUS", None, "hides an encoded class/jar/executable inside its code"),
            (("src_hidden_net",), "LIKELY MALICIOUS", "Hidden behaviour",
             "hides which methods it calls behind encrypted names and sends data over the network"),
            (("bleedingpipe",), "SUSPICIOUS", "Vulnerable (RCE)",
             "deserializes network packets - remote code execution vulnerability (BleedingPipe)")):
        if any(has(i) and rules[i].weight >= 8 for i in ids):
            raise_to(lvl)
            if thr:
                threats.append(thr)
            reasons.append(why)
    if has("global_keyhook") and rules["global_keyhook"].weight >= 30:
        raise_to("LIKELY MALICIOUS")
        threats.append("Keylogger")
        reasons.append("installs a global keyboard hook")
    # ---- modern MC RAT / loader combos ----
    if has("blockchain_c2") and rules["blockchain_c2"].weight >= 20:
        raise_to("MALICIOUS")
        threats.append("Remote access trojan")
        reasons.append("hides its command server in a blockchain smart contract (takedown-resistant C2)")
    if has("python_stage") and rules["python_stage"].weight >= 20:
        raise_to("MALICIOUS" if (obf >= 10 or has("self_relaunch", "blockchain_c2")) else "LIKELY MALICIOUS")
        threats.append("Dropper")
        reasons.append("downloads and runs a hidden Python second stage")
    if has("mc_session_json") and rules["mc_session_json"].weight >= 20 and network and (
            obf >= 10 or has("dataflow_exfil", "blockchain_c2", "ip_url", "self_relaunch", "raw_http")):
        raise_to("MALICIOUS")
        threats.append("Stealer")
        reasons.append("packs the Minecraft access token into a payload sent over the network")
    if has("self_relaunch") and rules["self_relaunch"].weight >= 18 and (obf >= 10 or stealer >= 20):
        raise_to("LIKELY MALICIOUS")
        threats.append("Persistence")
        reasons.append("relaunches itself as a hidden background process")
    if ctx.payload_entries:
        own_api = [a for c, a in ctx.class_api.items() if _is_lib(c) == 1.0]   # bundled libraries don't count
        crypto_or_define = any(a & {"define_class", "unsafe_define", "cipher", "url_classloader"}
                               for a in own_api) or (
            obf >= 15 and any(a & {"process_builder", "runtime_exec", "raw_socket", "http", "reflection"}
                              for a in own_api))
        if crypto_or_define:
            ctx_f = Finding("encrypted_payload", "loader", 35,
                            "Encrypted resource decrypted and loaded at runtime (hidden payload)",
                            ctx.payload_entries[:8], [], len(ctx.payload_entries))
            findings.insert(0, ctx_f)
            rules["encrypted_payload"] = ctx_f
            cat["loader"] = cat.get("loader", 0) + 35
            capped["loader"] = min(cat["loader"], CAT_CAPS["loader"])
            raise_to("LIKELY MALICIOUS")
            threats.append("Loader")
            reasons.append("loads an encrypted payload stored as a resource")
    # ---- family classification ----
    fam_hits = _classify(ctx, rules)
    for name, thr, info in fam_hits:
        r.family_info[name] = info
        if name.startswith("Vuln."):
            continue
        raise_to("LIKELY MALICIOUS")
        threats.append(thr)
    for fam in NAMED_FAMILIES:
        if fam["name"] in ctx.families:
            r.family_info[fam["name"]] = fam["info"]
    ctx.families.update(n for n, _t, _i in fam_hits)

    score = sum(capped.values())
    if threats:
        score = max(score, {"MALICIOUS": 90, "LIKELY MALICIOUS": 70, "SUSPICIOUS": 45}.get(verdict_floor, 0))
    score = int(min(100, round(score)))
    # score alone caps at SUSPICIOUS: higher verdicts need a concrete behaviour combination
    by_score = "CLEAN" if score < 25 else "LOW RISK" if score < 50 else "SUSPICIOUS"
    verdict = max(verdict_floor, by_score, key=lambda v: VERDICT_RANK[v])
    # score alone never escalates to MALICIOUS without a concrete behavioural combo
    if sha_allowed(r.sha256):
        verdict, threats, reasons = "CLEAN", [], ["trusted by user allowlist"]
        score = 0

    r.findings = findings
    r.category_scores = {k: round(v, 1) for k, v in sorted(cat.items(), key=lambda kv: -kv[1])}
    r.score = score
    r.verdict = verdict
    threats = list(dict.fromkeys(threats))
    if "Loader / dropper" in threats and "Loader" in threats:
        threats.remove("Loader")
    if "Stealer" in threats and "Possible stealer" in threats:
        threats.remove("Possible stealer")
    r.threats = threats
    r.families = sorted(ctx.families)
    if reasons:
        txt = "; ".join(dict.fromkeys(reasons))
        r.summary = txt[:1].upper() + txt[1:] + "."
    elif findings:
        top = [f.description for f in findings[:3]]
        r.summary = "No malicious behaviour combination found. Notable: " + "; ".join(top) + "."
    else:
        r.summary = "No suspicious indicators found."
    r.indicators = {
        "urls": sorted(ctx.urls)[:300],
        "domains": sorted(ctx.domains)[:200],
        "ips": sorted(ctx.ips),
        "webhooks": sorted(ctx.webhooks),
    }
    r.stats = {"classes": ctx.classes_scanned, "entries": ctx.entries, "nested_archives": ctx.nested,
               "bad_classes": ctx.class_errors}


def sha_allowed(sha: str) -> bool:
    return bool(sha) and sha.lower() in _USER_SIGS["allow_sha256"]


# ---------------------------------------------------------------------------
# Jar-level deep analysis (runs in finalize, before scoring)
# ---------------------------------------------------------------------------
def _jar_level(ctx: Ctx) -> None:
    # 1. string decryptors that live in another class of the same jar
    for (owner, name), args in ctx.pending_decrypt.items():
        info = ctx.decryptor_info.get((owner, name))
        if not info:
            continue
        res = D.emulate_decryptor([(a, ai) for a, ai, _l in args], info[0], info[1])
        if res:
            ctx.decrypted += len(res)
            _scan_strings(ctx, res, args[0][2], 1.0, class_ctx=True)
            if any(R.RE_URL.search(t) or D.has_hint(t) for t, _ in res):
                ctx.add("string_encryption", "obfuscation", 8,
                        "Encrypted strings recovered by decryptor emulation", args[0][2], res[0][0][:200])
    if ctx.decrypted >= 5:
        ctx.add("decrypted_count", "obfuscation", 4, f"String encryption defeated: {ctx.decrypted} strings recovered")
    if ctx.emulated >= 10:
        ctx.add("emulated_strings", "obfuscation", 10,
                f"Inline string encryption defeated by bytecode emulation: {ctx.emulated} hidden strings recovered")

    g = ctx.mgraph
    if not g:
        return

    def reach(start, depth_max=6, limit=4000):
        seen = {start: 0}
        stack = [start]
        while stack and len(seen) < limit:
            cur = stack.pop()
            d = seen[cur]
            if d >= depth_max:
                continue
            node = g.get(cur)
            if not node:
                continue
            for nxt in node[0]:
                if nxt in g and nxt not in seen:
                    seen[nxt] = d + 1
                    stack.append(nxt)
        return seen

    # 2. cross-class backdoors: chat/join handler -> helper class -> privilege
    already = any(k in ctx.findings for k in ("bd_chat_priv", "bd_hidden_cmd", "bd_uuid_dispatch"))
    for cn, mn, ev_cls in ctx.chat_handlers:
        if already:
            break
        nodes = reach((cn, mn))
        names, strs, priv_at = set(), [], {}
        for key in nodes:
            callees, ss = g[key]
            strs.extend(ss)
            for (o, n) in callees:
                names.add(n)
                if n in ("setOp", "addAttachment", "setPermission", "loadPlugin") or (o, n) in (
                        ("java/lang/Runtime", "exec"), ("java/lang/ProcessBuilder", "start")):
                    priv_at.setdefault(n, key)
                if n in ("dispatchCommand", "executeAsync", "executeImmediatelyAsync"):
                    priv_at.setdefault("dispatch", key)
        cross = {k: v for k, v in priv_at.items() if v[0] != cn}
        if not cross:
            continue
        handler_names = {n for (_o, n) in g.get((cn, mn), (set(), []))[0]}
        compares = bool(names & {"equals", "equalsIgnoreCase", "startsWith", "contains", "matches", "hashCode"})
        uuid_cmp = any(R.RE_UUID.search(x) for x in strs)
        own = [x for k2 in nodes if k2[0] == cn for x in g[k2][1]]
        hidden = any(x.startswith(("#", "!", ".", "$", "@", "*", "-")) and 1 < len(x) <= 24 for x in own)
        own_uuid = any(R.RE_UUID.search(x) for x in own)
        kind = R.CHAT_EVENTS[ev_cls]
        strong = [k for k in cross if k != "dispatch"]
        where = f"{cn}#{mn}"
        path = ", ".join(f"{v[0].replace('/', '.')}.{v[1]}()" for v in cross.values())
        if strong and (compares or uuid_cmp):
            ctx.add("bd_xclass_priv", "backdoor", 70,
                    f"Backdoor: {kind} handler reaches {', '.join(strong)} in another class behind a hidden trigger",
                    where, path)
        elif "dispatch" in cross and "setCancelled" in (names | handler_names) and (hidden or own_uuid) and compares:
            ctx.add("bd_xclass_dispatch", "backdoor", 55,
                    f"Backdoor: hidden {kind} command runs console commands via another class", where, path)

    # 3. data flow: credential source <-> exfiltration sink across classes
    # A server's launch command holds no session token: on plugin-only jars, ignore it as a source.
    server_only = bool(ctx.r.platforms) and all(p in _SERVER_PLATFORMS for p in ctx.r.platforms)
    if not server_only:
        ctx.src_methods |= ctx.src_jvm_methods
    if ctx.src_methods and ctx.sink_methods:
        adj: dict = {}
        for key, (callees, _ss) in g.items():
            for c in callees:
                if c in g:
                    adj.setdefault(key, set()).add(c)
                    adj.setdefault(c, set()).add(key)
        for src in list(ctx.src_methods)[:50]:
            seen = {src}
            frontier = [src]
            hit = None
            for _ in range(4):
                nxt = []
                for k in frontier:
                    for c in adj.get(k, ()):
                        if c not in seen:
                            seen.add(c)
                            if c in ctx.sink_methods and c[0] != src[0]:
                                hit = c
                                break
                            nxt.append(c)
                    if hit:
                        break
                if hit:
                    break
                frontier = nxt
            if hit:
                ctx.add("dataflow_exfil", "exfil", 30,
                        "Credential-reading code is connected to an exfiltration endpoint in another class",
                        f"{src[0]}#{src[1]}", f"{src[0].replace('/', '.')}.{src[1]}() -> {hit[0].replace('/', '.')}.{hit[1]}()")
                break


def _classify(ctx: Ctx, rules: dict) -> list[tuple[str, str, str]]:
    """Generic behaviour families -> [(name, threat, info)]."""
    out = []
    file_ids = set(rules)
    class_sets = [ctx.class_rules.get(k, set()) | ctx.class_api.get(k, set()) for k in
                  set(ctx.class_rules) | set(ctx.class_api)]
    for fam in GENERIC_FAMILIES:
        same_class = fam.get("same_class") or ("http" in fam.get("any2", [])) or fam["name"] in (
            "Generic.Persistence", "Generic.Spy", "Generic.WalletStealer")
        scopes = class_sets if same_class else [file_ids | {r for cs in class_sets for r in cs if r in ("http",)}]
        for ids in scopes:
            if fam.get("all") and not all(x in ids for x in fam["all"]):
                continue
            if fam.get("any") and not any(x in ids for x in fam["any"]):
                continue
            if fam.get("any2") and not any(x in ids for x in fam["any2"]):
                continue
            if fam.get("min_weight") and sum(rules[x].weight for x in fam.get("any", []) if x in rules) < fam["min_weight"]:
                continue
            # the listed rules must carry real weight in this file (not library-dampened noise)
            key_rules = fam.get("all", []) + fam.get("any", [])
            if not any(x in rules and rules[x].weight >= 8 for x in key_rules):
                continue
            out.append((fam["name"], fam["threat"], fam["info"]))
            break
    return out


def merge_children(r: FileReport, children: list) -> None:
    """Fold nested-jar reports into the parent. Each child keeps its own verdict (no cross-jar combining,
    which would cause false positives in modpacks)."""
    if not children:
        return
    worst = None
    for c in children:
        entry = c.metadata.get("entry", c.name)
        r.children.append({"name": c.name, "entry": entry, "verdict": c.verdict, "score": c.score,
                           "threats": c.threats, "families": c.families, "platforms": c.platforms,
                           "summary": c.summary, "sha256": c.sha256, "id": c.metadata.get("id", ""),
                           "mod_name": c.metadata.get("name", ""), "children": c.children})
        for f in c.findings:
            if f.weight >= 8 or f.category == "ioc":
                r.findings.append(Finding(f"{c.name}:{f.rule}", f.category, f.weight, f"[{c.name}] {f.description}",
                                          [f"{entry}!/{x}" for x in f.locations][:8], f.evidence[:8], f.count))
        for fam in c.families:
            if fam not in r.families:
                r.families.append(fam)
        for t in c.threats:
            if t not in r.threats:
                r.threats.append(t)
        for k, v in (c.indicators or {}).items():
            r.indicators[k] = sorted(set(r.indicators.get(k, [])) | set(v))[:300]
        for k, v in (c.stats or {}).items():
            if isinstance(v, int):
                r.stats[k] = r.stats.get(k, 0) + v
        r.family_info.update(c.family_info)
        if VERDICT_RANK[c.verdict] > VERDICT_RANK[r.verdict] or (c.verdict == r.verdict and c.score > r.score):
            if VERDICT_RANK[c.verdict] >= VERDICT_RANK["SUSPICIOUS"]:
                worst = c
        if VERDICT_RANK[c.verdict] > VERDICT_RANK[r.verdict]:
            r.verdict = c.verdict
        r.score = max(r.score, c.score)
    r.stats["nested_archives"] = r.stats.get("nested_archives", 0)
    if worst is not None:
        r.summary = f"Nested jar '{worst.name}': {worst.summary}"
    r.findings.sort(key=lambda f: (-f.weight, f.rule))


# ---------------------------------------------------------------------------
# YARA (optional: pip install yara-python)
# ---------------------------------------------------------------------------
def load_yara() -> None:
    _YARA["rules"], _YARA["count"], _YARA["error"] = None, 0, ""
    if not OPTIONS.get("yara"):
        return
    try:
        import yara  # type: ignore
    except ImportError:
        _YARA["error"] = (f"yara-python is not installed for the Python running MCJarGuard "
                          f"({sys.version.split()[0]}, {sys.executable}). Run install.bat, or: "
                          f'"{sys.executable}" -m pip install yara-python')
        return
    files = {}
    for d in (os.path.join(os.path.dirname(__file__), "yara_rules"), os.path.join(data_dir(), "yara")):
        os.makedirs(d, exist_ok=True) if d.startswith(data_dir()) else None
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if fn.lower().endswith((".yar", ".yara")):
                    ns = "ns%d_%s" % (len(files), re.sub(r"\W", "_", fn))
                    files[ns] = os.path.join(d, fn)
    if not files:
        return
    try:
        _YARA["rules"] = yara.compile(filepaths=files)
        _YARA["count"] = sum(1 for _ in _YARA["rules"])
    except Exception as e:  # syntax error in a user rule
        _YARA["error"] = str(e)


def _yara(ctx: Ctx, data: bytes, where: str) -> None:
    try:
        matches = _YARA["rules"].match(data=data, timeout=15)
    except Exception:
        return
    for m in matches:
        meta = m.meta or {}
        fam = meta.get("family")
        desc = meta.get("description") or f"YARA rule {m.rule}"
        if fam:
            ctx.families.add(fam)
            ctx.add(f"yara_{m.rule}", "ioc", 100, f"{desc} ({fam})", where, f"YARA: {m.rule}")
        else:
            ctx.add(f"yara_{m.rule}", "yara", float(meta.get("weight", 30)), desc, where, f"YARA: {m.rule}")


def init_engine(sig_path: str | None = None, options: dict | None = None) -> None:
    if options:
        OPTIONS.update(options)
    load_user_signatures(sig_path)
    load_yara()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def scan_bytes(data: bytes, name: str, path: str = "", depth: int = 0, split: bool = False) -> FileReport:
    t0 = time.perf_counter()
    r = FileReport(path=path or name, name=name, size=len(data))
    r.sha256 = hashlib.sha256(data).hexdigest()
    r.sha1 = hashlib.sha1(data).hexdigest()
    r.md5 = hashlib.md5(data).hexdigest()
    ctx = Ctx(r)
    ctx.base_depth = depth
    ctx.split_nested = split
    fam = R.IOC_SHA256.get(r.sha256) or _USER_SIGS["sha256"].get(r.sha256)
    if fam:
        ctx.families.add(fam)
        ctx.add("ioc_hash", "ioc", 100, f"File hash matches known malware: {fam}", name, r.sha256)
    kind = _magic_kind(data)
    lname = name.lower()
    try:
        if _YARA["rules"] is not None and depth == 0:
            _yara(ctx, data, name)
        if kind == "zip":
            r.kind = ("modpack" if lname.endswith(".mrpack") else "archive" if lname.endswith(".zip") else "jar")
            scan_archive(ctx, data, "", 0)
            if r.kind == "jar" and not r.platforms and ctx.classes_scanned:
                r.platforms.append("Java library")
        elif kind == "class":
            r.kind = "class"
            analyse_class(ctx, data, name)
        elif lname.endswith((".java", ".kt")):
            r.kind = "source"
            analyse_source(ctx, data.decode("utf-8", errors="replace"), name)
        elif lname.endswith((".sk", ".js")):
            r.kind = "script"
            analyse_script(ctx, name, data.decode("utf-8", errors="replace"))
        else:
            r.kind = "other"
            if kind in ("pe", "elf", "macho"):
                ctx.add("native_file", "native", 5, f"Native {kind.upper()} executable (not a Java mod)", name)
    except RecursionError:
        r.errors.append("recursion limit")
    except Exception as e:  # never let one hostile file crash the scan
        r.errors.append(f"internal error: {type(e).__name__}: {e}")
    try:
        _jar_level(ctx)
    except Exception as e:
        r.errors.append(f"deep analysis error: {type(e).__name__}: {e}")
    finalize(ctx)
    merge_children(r, ctx.children)
    if ctx.deferred_nested:
        r.metadata["_deferred"] = ctx.deferred_nested
    r.duration = round(time.perf_counter() - t0, 4)
    return r


def scan_file(path: str, split: bool = False) -> FileReport:
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        r = FileReport(path=path, name=os.path.basename(path))
        r.errors.append(str(e))
        av = os.name == "nt" and os.path.isfile(path) and (getattr(e, "winerror", None) in (225, 226)
                                                            or e.errno == 22)
        if av:
            # Windows returns ERROR_VIRUS_INFECTED / EINVAL when Defender (or another AV) blocks the read
            r.verdict = "LIKELY MALICIOUS"
            r.score = 80
            r.threats = ["Blocked by antivirus"]
            r.summary = ("Windows blocked reading this file: your antivirus (e.g. Microsoft Defender) detected "
                         "malware in it. Check Windows Security > Protection history. Do not run it.")
            r.findings = [Finding("av_blocked", "ioc", 80,
                                  "Operating system / antivirus refused to open the file (malware detected)",
                                  [path], [str(e)], 1)]
        else:
            r.verdict = "CLEAN"
            r.summary = f"Could not read file: {e}"
        return r
    return scan_bytes(data, os.path.basename(path), path, split=split)


def _worker(path: str, split: bool = False) -> dict:
    return scan_file(path, split=split).to_dict()


def _worker_child(path: str, entry: str) -> dict:
    with zipfile.ZipFile(path) as z:
        blob = z.read(entry)
    r = scan_bytes(blob, entry.rsplit("/", 1)[-1], f"{path}!/{entry}", depth=1)
    r.metadata["entry"] = entry
    return r.to_dict()


def _worker_init(sig_path: str | None, options: dict | None = None) -> None:
    init_engine(sig_path, options)


def _nested_jars(path: str) -> list[str]:
    """Names of nested jars inside an archive (cheap: reads only the central directory)."""
    try:
        with zipfile.ZipFile(path) as z:
            return [i.filename for i in z.infolist()
                    if i.filename.lower().endswith((".jar", ".litemod", ".zip")) and not i.is_dir()
                    and i.file_size < MAX_ENTRY_SIZE]
    except (zipfile.BadZipFile, OSError, ValueError):
        return []


def is_scannable(path: str) -> bool:
    lp = path.lower()
    if lp.endswith(".disabled"):
        lp = lp[:-9]
    return os.path.splitext(lp)[1] in SCANNABLE_EXT


EXCLUDED: list[str] = []   # files the last collect_targets() skipped because of the user's exclusions


def collect_targets(paths, recursive: bool = True, exclusions: bool = True) -> list[str]:
    """Scannable files under `paths`. Files inside folders honour the exclusions; files named directly don't."""
    from . import exclusions as X
    cfg = X.S.load() if exclusions else {}
    out = []
    EXCLUDED.clear()
    for p in paths:
        if os.path.isdir(p):
            if exclusions and X.is_excluded(p, cfg):
                EXCLUDED.append(os.path.abspath(p))
                continue
            for root, dirs, files in os.walk(p):
                if exclusions and (cfg.get("exclude_paths") or cfg.get("exclude_patterns")):
                    kept = [d for d in dirs if not X.is_excluded(os.path.join(root, d), cfg)]
                    EXCLUDED.extend(os.path.join(root, d) for d in dirs if d not in kept)
                    dirs[:] = kept
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", "cache", "libraries",
                                                       "assets", "logs", "crash-reports", "screenshots")]
                for fn in files:
                    fp = os.path.join(root, fn)
                    if is_scannable(fp):
                        if exclusions and X.is_excluded(fp, cfg):
                            EXCLUDED.append(fp)
                        else:
                            out.append(fp)
                if not recursive:
                    break
        elif os.path.isfile(p):
            out.append(p)
    # dedupe, keep order
    return list(dict.fromkeys(os.path.abspath(x) for x in out))


class ScanCache:
    def __init__(self, path: str | None = None):
        self.path = path or os.path.join(data_dir(), "cache.json")
        self.fp = signature_fingerprint()
        self.data: dict = {}
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            if d.get("fp") == self.fp:
                self.data = d.get("entries", {})
        except (OSError, ValueError):
            pass

    @staticmethod
    def key(path: str) -> str:
        st = os.stat(path)
        return f"{os.path.abspath(path)}|{st.st_size}|{int(st.st_mtime)}"

    def get(self, path: str) -> FileReport | None:
        try:
            d = self.data.get(self.key(path))
        except OSError:
            return None
        if d:
            r = FileReport.from_dict(d)
            r.cached = True
            return r
        return None

    def put(self, path: str, rep: FileReport) -> None:
        try:
            self.data[self.key(path)] = rep.to_dict()
        except OSError:
            pass

    def save(self) -> None:
        if len(self.data) > 20000:
            self.data = dict(list(self.data.items())[-20000:])
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"fp": self.fp, "entries": self.data}, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def clear(self) -> None:
        self.data = {}
        self.save()


def scan_many(paths, workers: int | None = None, use_cache: bool = True, progress=None, cancel=None,
              job_progress=None):
    """Scan many files on all CPU cores. Archives that contain nested jars (modpacks, jar-in-jar mods) are split:
    every nested jar becomes its own job, so a 300-mod pack uses every core too. Yields FileReports."""
    from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED
    cache = ScanCache() if use_cache else None
    todo = []
    total = len(paths)
    done = 0
    for p in paths:
        r = cache.get(p) if cache else None
        if r:
            done += 1
            if progress:
                progress(done, total, p)
            yield r
        else:
            todo.append(p)
    if not todo:
        return
    cpu = os.cpu_count() or 2
    workers = workers or cpu
    if workers == 1:
        for p in todo:
            if cancel and cancel():
                break
            r = scan_file(p)
            if cache and not r.errors:
                cache.put(p, r)
            done += 1
            if progress:
                progress(done, total, p)
            yield r
        if cache:
            cache.save()
        return

    todo.sort(key=lambda p: -(os.path.getsize(p) if os.path.exists(p) else 0))
    sig_path = os.path.join(data_dir(), "signatures.json")
    parents: dict[str, dict] = {}
    jobs_done = 0
    jobs_total = 0
    with ProcessPoolExecutor(max_workers=workers, initializer=_worker_init,
                             initargs=(sig_path, dict(OPTIONS))) as ex:
        pending = {}
        for p in todo:
            nested = _nested_jars(p) if p.lower().endswith((".zip", ".mrpack", ".jar")) else []
            split = len(nested) >= 2
            parents[p] = {"report": None, "children": [], "left": len(nested) if split else 0}
            pending[ex.submit(_worker, p, split)] = ("parent", p, None)
            jobs_total += 1
            if split:
                for e in nested:
                    pending[ex.submit(_worker_child, p, e)] = ("child", p, e)
                    jobs_total += 1
        if job_progress:
            job_progress(0, jobs_total, "")
        while pending:
            if cancel and cancel():
                for f in pending:
                    f.cancel()
                break
            finished, _ = wait(list(pending), timeout=0.5, return_when=FIRST_COMPLETED)
            for fut in finished:
                kind, p, entry = pending.pop(fut)
                st = parents[p]
                jobs_done += 1
                if job_progress:
                    job_progress(jobs_done, jobs_total, f"{p}!/{entry}" if entry else p)
                try:
                    rep = FileReport.from_dict(fut.result())
                except Exception as e:
                    rep = FileReport(path=p if kind == "parent" else f"{p}!/{entry}",
                                     name=os.path.basename(entry or p), errors=[f"worker failed: {e}"],
                                     summary="Scan failed")
                if kind == "parent":
                    st["report"] = rep
                else:
                    st["children"].append(rep)
                    st["left"] -= 1
                if st["report"] is not None and st["left"] <= 0 and not st.get("emitted"):
                    st["emitted"] = True
                    r = st["report"]
                    deferred = set(r.metadata.pop("_deferred", []) or [])
                    kids = [c for c in st["children"] if c.metadata.get("entry") in deferred]
                    t0 = time.perf_counter()
                    merge_children(r, sorted(kids, key=lambda c: c.metadata.get("entry", "")))
                    r.duration = round(r.duration + sum(c.duration for c in kids) + time.perf_counter() - t0, 4)
                    if cache and not r.errors:
                        cache.put(p, r)
                    done += 1
                    if progress:
                        progress(done, total, p)
                    yield r
    if cache:
        cache.save()
