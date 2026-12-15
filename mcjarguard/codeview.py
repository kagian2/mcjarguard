"""Readable code view of a class, with the lines behind each finding highlighted.

This is a small, *static* decompiler: it walks the bytecode with a symbolic stack and prints Java-like
statements (calls, assignments, ifs as gotos). Nothing is executed. It is meant to let a person see *why*
MCJarGuard flagged a class ("this line reads your session token, this one posts it to a webhook"), not to
reproduce compilable source.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile

from .classfile import ClassFormatError, parse_class

MAX_LINES = 6000

# API calls that are worth pointing at even without a matching finding string.
HOT_CALLS = {
    "getAccessToken": "reads the Minecraft session token", "getSessionId": "reads the Minecraft session id",
    "getSessionID": "reads the Minecraft session id", "getToken": "reads a session/access token",
    "func_148254_d": "reads the Minecraft session token", "method_1674": "reads the Minecraft session token",
    "openConnection": "opens a network connection", "getOutputStream": "sends data",
    "setOp": "gives operator status", "dispatchCommand": "runs a console command",
    "exec": "runs a system command", "start": None, "defineClass": "turns downloaded bytes into running code",
    "getDeclaredMethod": "looks up a method by name (reflection)", "getMethod": "looks up a method by name (reflection)",
    "getenv": "reads environment variables", "getSystemClipboard": "accesses the clipboard",
    "setContents": "replaces the clipboard", "doFinal": "decrypts/encrypts data", "loadClass": "loads a class",
    "addPermission": "grants a permission", "setPermission": "grants a permission",
}
HOT_TYPES = {"java/lang/ProcessBuilder": "runs a system command", "java/net/URLClassLoader": "loads code from a URL",
             "java/net/Socket": "opens a raw network socket"}

_BIN = {0x60: "+", 0x64: "-", 0x68: "*", 0x6C: "/", 0x70: "%", 0x78: "<<", 0x7A: ">>", 0x7C: ">>>",
        0x7E: "&", 0x80: "|", 0x82: "^"}
_CMP0 = {0x99: "==", 0x9A: "!=", 0x9B: "<", 0x9C: ">=", 0x9D: ">", 0x9E: "<="}
_CMP2 = {0x9F: "==", 0xA0: "!=", 0xA1: "<", 0xA2: ">=", 0xA3: ">", 0xA4: "<=", 0xA5: "==", 0xA6: "!="}
_CONV = {0x85: "long", 0x86: "float", 0x87: "double", 0x88: "int", 0x89: "float", 0x8A: "double", 0x8B: "int",
         0x8C: "long", 0x8D: "double", 0x8E: "int", 0x8F: "long", 0x90: "float", 0x91: "byte", 0x92: "char",
         0x93: "short"}
_NEWARRAY = {4: "boolean", 5: "char", 6: "float", 7: "double", 8: "byte", 9: "short", 10: "int", 11: "long"}
_LOADT = ["int", "long", "float", "double", "Object"]
_ACC = [(0x0001, "public"), (0x0002, "private"), (0x0004, "protected"), (0x0008, "static"), (0x0010, "final"),
        (0x0020, "synchronized"), (0x0100, "native"), (0x0400, "abstract")]


# --------------------------------------------------------------------------- loading
def _open_member(zf: zipfile.ZipFile, name: str) -> bytes:
    try:
        return zf.read(name)
    except KeyError:
        # mrpack / CurseForge packs keep jars under overrides/ ; try a suffix match
        for n in zf.namelist():
            if n.endswith("/" + name) or n == name:
                return zf.read(n)
        raise


def load_class(path, loc: str) -> bytes:
    """Return the class bytes for a finding location like 'a/B.class' or 'inner.jar!/a/B.class#method'.
    `path` is a file path or the file's bytes."""
    parts = loc.split("#")[0].split(" (")[0].split("!/")
    data = path if isinstance(path, (bytes, bytearray)) else open(path, "rb").read()
    for p in parts:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            data = _open_member(zf, p)
    return data


def class_locations(report) -> list[str]:
    """Distinct class locations named by a report's findings, most important finding first."""
    seen: list[str] = []
    for f in sorted(report.findings, key=lambda f: -f.weight):
        for l in f.locations:
            l = l.split("#")[0].split(" (")[0]
            if l.rsplit("!/", 1)[-1].endswith(_VIEWABLE) and l not in seen:
                seen.append(l)
    return seen


_VIEWABLE = (".class", ".java", ".kt", ".groovy", ".gradle", ".gradle.kts", "pom.xml", ".sk", ".js")


def is_text(loc: str) -> bool:
    return not loc.split(" (")[0].endswith(".class")


def render_text(data: bytes, findings=(), loc: str = "") -> list[tuple[str, str | None, str]]:
    """Source / script files: the file itself, with the lines behind each finding highlighted."""
    text = data.decode("utf-8", errors="replace")
    needles = _needles(findings, loc.split(" (")[0])
    out: list[tuple[str, str | None, str]] = [(f"// {loc.split(' (')[0].rsplit('/', 1)[-1]}  (source file, never run)",
                                               "comment", "")]
    for ln in text.splitlines()[:MAX_LINES]:
        low = ln.lower()
        note = next((r for nd, r in needles if nd.strip(".(") and nd.strip(".(") in low and len(nd.strip(".(")) >= 4), "")
        if not note:
            for call, why in HOT_CALLS.items():
                if why and f".{call.lower()}(" in low:
                    note = why
                    break
        kind = "hot" if note else ("comment" if ln.lstrip().startswith(("//", "*", "/*", "#")) else None)
        out.append((ln.rstrip(), kind, note))
    return out


# --------------------------------------------------------------------------- names
def _cls(internal: str, own: str = "") -> str:
    if not internal:
        return "?"
    dims = 0
    while internal.startswith("["):
        dims += 1
        internal = internal[1:]
    if dims:
        internal = _desc_type(internal, own)
    elif internal == own:
        internal = own.rsplit("/", 1)[-1]
    elif internal.startswith(("java/", "javax/")):
        internal = internal.rsplit("/", 1)[-1]
    else:
        internal = internal.replace("/", ".")
    return internal.replace("$", ".") + "[]" * dims


def _desc_types(desc: str, own: str = "") -> tuple[list[str], str]:
    out: list[str] = []
    i = 1
    while i < len(desc) and desc[i] != ")":
        j = i
        while desc[j] == "[":
            j += 1
        if desc[j] == "L":
            j = desc.index(";", j)
        out.append(_desc_type(desc[i:j + 1], own))
        i = j + 1
    return out, _desc_type(desc[i + 1:], own)


def _desc_type(t: str, own: str = "") -> str:
    prim = {"B": "byte", "C": "char", "D": "double", "F": "float", "I": "int", "J": "long", "S": "short",
            "Z": "boolean", "V": "void"}
    dims = 0
    while t.startswith("["):
        dims += 1
        t = t[1:]
    base = prim.get(t[:1]) if t[:1] in prim else _cls(t[1:-1], own) if t.startswith("L") else t
    return (base or "?") + "[]" * dims


def _lit(s: str) -> str:
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    s = "".join(c if 32 <= ord(c) < 127 or ord(c) > 159 else "\\u%04x" % ord(c) for c in s)
    return '"' + (s if len(s) <= 400 else s[:397] + "...") + '"'


# --------------------------------------------------------------------------- decompiler
class _New:
    __slots__ = ("t", "text")

    def __init__(self, t):
        self.t = t
        self.text = None


class _Bool(str):
    """An expression known to be boolean (so `if (x == 0)` prints as `if (!x)`)."""


class _Arr:
    __slots__ = ("t", "size", "items")

    def __init__(self, t, size):
        self.t = t
        self.size = size
        self.items: dict = {}


def _txt(v) -> str:
    if isinstance(v, _New):
        return v.text or f"new {v.t}"
    if isinstance(v, _Arr):
        if v.items:
            try:
                n = int(v.size)
            except ValueError:
                n = 0
            if n and len(v.items) == n and all(str(i) in v.items for i in range(n)):
                return f"new {v.t}[]{{{', '.join(v.items[str(i)] for i in range(n))}}}"
        return f"new {v.t}[{v.size}]"
    return v


class _Decryptor:
    """Runs the class's own static String->String helpers in the sandboxed emulator to show what a call returns."""

    def __init__(self, ci):
        self.ci = ci
        self.cache: dict = {}
        self.budget = 1_500_000
        self.methods = {(m.name, m.desc): m for m in ci.methods}

    def __call__(self, owner, name, desc, args, caller=""):
        if owner != self.ci.name or self.budget <= 0 or not args:
            return None
        if not desc.endswith(")Ljava/lang/String;") or not desc.startswith("(Ljava/lang/String;"):
            return None
        a0 = args[0]
        if not (isinstance(a0, str) and a0.startswith('"')):
            return None
        m = self.methods.get((name, desc))
        if m is None or not m.code or not (m.access & 0x0008):
            return None
        key = (name, desc, tuple(args), caller)
        if key in self.cache:
            return self.cache[key]
        res = None
        try:
            from .emulator import Emulator, Wide, _str
            vals = []
            argt, _r = _desc_types(desc)
            for t, a in zip(argt, args):
                if t == "String":
                    lit = _unlit(a)
                    if lit is None:
                        return None
                    vals.append(lit)
                elif t in ("int", "long"):
                    vals.append(Wide(int(a.rstrip("L"))) if t == "long" else int(a))
                else:
                    return None
            em = Emulator(self.ci, budget=min(self.budget, 200_000))
            start = em.budget
            em.run_clinit()
            if caller:   # stack-trace keyed decryptors (Allatori style) look at who called them
                em.frames.append((self.ci.name.replace("/", "."), caller))
            r = em.invoke(m, vals, 0)
            self.budget -= start - max(em.budget, 0)
            r = _str(r)
            if r is not None and r != vals[0] and all(32 <= ord(c) < 127 or c in "\r\n\t" or ord(c) > 159 for c in r):
                res = r
        except Exception:  # noqa: BLE001
            res = None
        self.cache[key] = res
        return res


def _unlit(s: str):
    if not (s.startswith('"') and s.endswith('"')) or s.endswith('..."'):
        return None
    body = s[1:-1]
    try:
        return re.sub(r'\\(u[0-9a-fA-F]{4}|.)', lambda m: chr(int(m.group(1)[1:], 16)) if m.group(1)[0] == "u"
                      else {"n": "\n", "r": "\r", "t": "\t"}.get(m.group(1), m.group(1)), body)
    except ValueError:
        return None


def _method(ci, m, own: str, dec=None) -> list[str]:
    code = m.code
    cp = ci._cp
    static = bool(m.access & 0x0008)
    params, ret = _desc_types(m.desc, own)
    names: dict[int, str] = {}
    slot = 0
    if not static:
        names[0] = "this"
        slot = 1
    for k, p in enumerate(params):
        names[slot] = f"arg{k}"
        slot += 2 if p in ("long", "double") else 1
    declared = set(names)
    targets: set[int] = set()
    pc = 0
    n = len(code)
    ops: list[tuple[int, int]] = []
    while pc < n:                                     # first pass: instruction starts + branch targets
        op = code[pc]
        ops.append((pc, op))
        ln = _oplen(code, pc)
        if 0x99 <= op <= 0xA8 or op in (0xC6, 0xC7):
            targets.add(pc + struct.unpack_from(">h", code, pc + 1)[0])
        elif op in (0xC8, 0xC9):
            targets.add(pc + struct.unpack_from(">i", code, pc + 1)[0])
        elif op in (0xAA, 0xAB):
            for t in _switch_targets(code, pc):
                targets.add(t)
        if ln <= 0:
            break
        pc += ln
    lines: list[str] = []
    st: list = []

    def pop():
        return st.pop() if st else "?"

    def emit(s):
        lines.append(s)

    def local(i, kind):
        if i not in names:
            names[i] = f"v{i}"
        return names[i]

    for pc, op in ops:
        if pc in targets:
            if st:
                st.clear()
            emit(f"L{pc}:")
        try:
            if op == 0x00:
                continue
            if op == 0x01:
                st.append("null")
            elif 0x02 <= op <= 0x08:
                st.append(str(op - 0x03))
            elif op in (0x09, 0x0A):
                st.append(f"{op - 0x09}L")
            elif 0x0B <= op <= 0x0D:
                st.append(f"{op - 0x0B}.0f")
            elif op in (0x0E, 0x0F):
                st.append(f"{op - 0x0E}.0")
            elif op == 0x10:
                st.append(str(struct.unpack_from(">b", code, pc + 1)[0]))
            elif op == 0x11:
                st.append(str(struct.unpack_from(">h", code, pc + 1)[0]))
            elif op in (0x12, 0x13, 0x14):
                idx = code[pc + 1] if op == 0x12 else struct.unpack_from(">H", code, pc + 1)[0]
                v = cp[idx]
                tag = ci._cpt.get(idx)
                if tag == 8:
                    st.append(_lit(v if isinstance(v, str) else ""))
                elif tag == 7:
                    st.append(f"{_cls(v, own)}.class")
                elif tag == 5:
                    st.append(f"{v}L")
                else:
                    st.append(repr(v) if v is not None else "?")
            elif 0x15 <= op <= 0x19:
                st.append(local(code[pc + 1], op - 0x15))
            elif 0x1A <= op <= 0x2D:
                st.append(local((op - 0x1A) % 4, (op - 0x1A) // 4))
            elif 0x2E <= op <= 0x35:
                i = pop()
                a = pop()
                st.append(f"{_txt(a)}[{_txt(i)}]")
            elif 0x36 <= op <= 0x3A or 0x3B <= op <= 0x4E:
                if op <= 0x3A:
                    i, kind = code[pc + 1], op - 0x36
                else:
                    i, kind = (op - 0x3B) % 4, (op - 0x3B) // 4
                if not st and kind == 4:
                    v = "<caught exception>"
                    emit(f"}} catch (Throwable {local(i, kind)}) {{  // error handler")
                    declared.add(i)
                    continue
                v = _txt(pop())
                nm = local(i, kind)
                if i not in declared:
                    declared.add(i)
                    emit(f"{_LOADT[kind] if kind < 4 else 'var'} {nm} = {v};")
                else:
                    emit(f"{nm} = {v};")
            elif 0x4F <= op <= 0x56:
                v, i, a = _txt(pop()), _txt(pop()), pop()
                if isinstance(a, _Arr) and any(x is a for x in st) and len(a.items) < 256:
                    a.items[i] = v
                else:
                    emit(f"{_txt(a)}[{i}] = {v};")
            elif op in (0x57, 0x58):
                v = pop()
                t = _txt(v)
                if "(" in t:
                    emit(t + ";")
            elif op == 0x59:
                st.append(st[-1] if st else "?")
            elif op in (0x5A, 0x5D):            # dup_x1 / dup2_x1 (longs count as one stack entry here)
                a, b = pop(), pop()
                st.extend([a, b, a])
            elif op in (0x5B, 0x5E):
                a, b, c = pop(), pop(), pop()
                st.extend([a, c, b, a])
            elif op == 0x5C:
                if len(st) >= 2:
                    st.extend(st[-2:])
                else:
                    st.append(st[-1] if st else "?")
            elif op == 0x5F:
                a, b = pop(), pop()
                st.extend([a, b])
            elif op in _BIN or op - 1 in _BIN or op - 2 in _BIN or op - 3 in _BIN:
                base = next(k for k in (op, op - 1, op - 2, op - 3) if k in _BIN)
                b, a = _txt(pop()), _txt(pop())
                st.append(f"({a} {_BIN[base]} {b})")
            elif 0x74 <= op <= 0x77:
                st.append(f"-{_txt(pop())}")
            elif op == 0x84:
                i, c = code[pc + 1], struct.unpack_from(">b", code, pc + 2)[0]
                emit(f"{local(i, 0)} += {c};")
            elif op in _CONV:
                st.append(f"({_CONV[op]}) {_txt(pop())}")
            elif 0x94 <= op <= 0x98:
                b, a = _txt(pop()), _txt(pop())
                st.append(f"compare({a}, {b})")
            elif op in _CMP0 or op in (0xC6, 0xC7):
                v = _txt(pop())
                t = pc + struct.unpack_from(">h", code, pc + 1)[0]
                if op in (0xC6, 0xC7):
                    emit(f"if ({v} {'==' if op == 0xC6 else '!='} null) goto L{t};")
                elif isinstance(v, _Bool) and op in (0x99, 0x9A):
                    emit(f"if ({'!' if op == 0x99 else ''}{v}) goto L{t};")
                else:
                    emit(f"if ({v} {_CMP0[op]} 0) goto L{t};")
            elif op in _CMP2:
                b, a = _txt(pop()), _txt(pop())
                t = pc + struct.unpack_from(">h", code, pc + 1)[0]
                emit(f"if ({a} {_CMP2[op]} {b}) goto L{t};")
            elif op in (0xA7, 0xC8):
                off = struct.unpack_from(">h" if op == 0xA7 else ">i", code, pc + 1)[0]
                emit(f"goto L{pc + off};")
            elif op in (0xAA, 0xAB):
                v = _txt(pop())
                emit(f"switch ({v}) {{ {', '.join(f'case {k}: goto L{t}' for k, t in _switch_cases(code, pc))} }}")
            elif 0xAC <= op <= 0xB0:
                emit(f"return {_txt(pop())};")
            elif op == 0xB1:
                emit("return;")
            elif op in (0xB2, 0xB3, 0xB4, 0xB5):
                ref = cp[struct.unpack_from(">H", code, pc + 1)[0]]
                owner, name, _d = ref if isinstance(ref, tuple) else ("?", "?", "?")
                if op == 0xB2:
                    st.append(f"{_cls(owner, own)}.{name}")
                elif op == 0xB3:
                    emit(f"{_cls(owner, own)}.{name} = {_txt(pop())};")
                elif op == 0xB4:
                    st.append(f"{_txt(pop())}.{name}")
                else:
                    v = _txt(pop())
                    emit(f"{_txt(pop())}.{name} = {v};")
            elif 0xB6 <= op <= 0xB9:
                ref = cp[struct.unpack_from(">H", code, pc + 1)[0]]
                owner, name, d = ref if isinstance(ref, tuple) else ("?", "?", "()V")
                argt, rt = _desc_types(d, own)
                args = [_txt(pop()) for _ in argt][::-1]
                args = [("true" if x == "1" else "false" if x == "0" else x) if t == "boolean" else x
                        for t, x in zip(argt, args)]
                a = ", ".join(args)
                if op == 0xB8:
                    expr = f"{_cls(owner, own)}.{name}({a})"
                    plain = dec(owner, name, d, args, m.name) if dec else None
                    if plain is not None:
                        expr += f" /* = {_lit(plain)} */"
                    recv = None
                else:
                    recv = pop()
                    if name == "<init>":
                        if isinstance(recv, _New) and recv.text is None:
                            recv.text = f"new {recv.t}({a})"
                            if not any(x is recv for x in st):
                                emit(recv.text + ";")
                            continue
                        expr = f"{'super' if recv == 'this' and owner != ci.name else 'this'}({a})"
                        emit(expr + ";")
                        continue
                    expr = f"{_txt(recv)}.{name}({a})"
                if rt == "void":
                    emit(expr + ";")
                else:
                    st.append(_Bool(expr) if rt == "boolean" else expr)
            elif op == 0xBA:
                idx = struct.unpack_from(">H", code, pc + 1)[0]
                bsi, name, d = ci._indy.get(idx, (0, "?", "()V"))
                argt, rt = _desc_types(d, own)
                args = [_txt(pop()) for _ in argt][::-1]
                bsm = ci._bsm[bsi] if 0 <= bsi < len(ci._bsm) else (("?", "?"), [])
                if bsm[0][1] in ("makeConcatWithConstants", "makeConcat"):
                    recipe = bsm[1][0] if bsm[1] and isinstance(bsm[1][0], str) else "\x01" * len(args)
                    parts, it, buf = [], iter(args), ""
                    for ch in recipe:
                        if ch == "\x01":
                            if buf:
                                parts.append(_lit(buf))
                                buf = ""
                            parts.append(next(it, "?"))
                        else:
                            buf += ch
                    if buf:
                        parts.append(_lit(buf))
                    st.append(("(" + " + ".join(parts) + ")") if len(parts) > 1 else (parts[0] if parts else '""'))
                else:
                    target = next((x for x in bsm[1] if isinstance(x, tuple) and len(x) == 3), None)
                    lam = f"{_cls(target[0], own)}::{target[1]}" if target else f"/* lambda {name} */"
                    if rt == "void":
                        emit(lam + ";")
                    else:
                        st.append(lam)
            elif op == 0xBB:
                st.append(_New(_cls(cp[struct.unpack_from(">H", code, pc + 1)[0]] or "?", own)))
            elif op == 0xBC:
                st.append(_Arr(_NEWARRAY.get(code[pc + 1], '?'), _txt(pop())))
            elif op == 0xBD:
                st.append(_Arr(_cls(cp[struct.unpack_from('>H', code, pc + 1)[0]] or '?', own), _txt(pop())))
            elif op == 0xBE:
                st.append(f"{_txt(pop())}.length")
            elif op == 0xBF:
                emit(f"throw {_txt(pop())};")
            elif op == 0xC0:
                st.append(f"(({_cls(cp[struct.unpack_from('>H', code, pc + 1)[0]] or '?', own)}) {_txt(pop())})")
            elif op == 0xC1:
                st.append(f"({_txt(pop())} instanceof {_cls(cp[struct.unpack_from('>H', code, pc + 1)[0]] or '?', own)})")
            elif op in (0xC2, 0xC3):
                emit(f"/* {'enter' if op == 0xC2 else 'exit'} synchronized ({_txt(pop())}) */")
            elif op == 0xC5:
                dims = code[pc + 3]
                ds = [_txt(pop()) for _ in range(dims)][::-1]
                t = _cls(cp[struct.unpack_from(">H", code, pc + 1)[0]] or "?", own)
                st.append(f"new {t.split('[')[0]}{''.join(f'[{d}]' for d in ds)}")
            elif op == 0xC4:
                sub = code[pc + 1]
                i = struct.unpack_from(">H", code, pc + 2)[0]
                if 0x15 <= sub <= 0x19:
                    st.append(local(i, sub - 0x15))
                elif 0x36 <= sub <= 0x3A:
                    v = _txt(pop())
                    nm = local(i, sub - 0x36)
                    emit(f"{nm} = {v};")
                elif sub == 0x84:
                    emit(f"{local(i, 0)} += {struct.unpack_from('>h', code, pc + 4)[0]};")
            else:
                emit(f"/* opcode 0x{op:02x} */")
        except (IndexError, struct.error, TypeError, KeyError, StopIteration):
            emit(f"/* could not decode instruction at {pc} */")
    return lines


def _oplen(code: bytes, pc: int) -> int:
    from .classfile import _OPLEN
    op = code[pc]
    ln = _OPLEN[op]
    if ln:
        return ln
    if op == 0xC4:
        return 6 if code[pc + 1] == 0x84 else 4
    pad = (4 - (pc + 1) % 4) % 4
    q = pc + 1 + pad
    if op == 0xAA:
        lo, hi = struct.unpack_from(">ii", code, q + 4)
        return 1 + pad + 12 + 4 * (hi - lo + 1)
    npairs = struct.unpack_from(">i", code, q + 4)[0]
    return 1 + pad + 8 + 8 * npairs


def _switch_cases(code: bytes, pc: int) -> list[tuple[str, int]]:
    pad = (4 - (pc + 1) % 4) % 4
    q = pc + 1 + pad
    default = pc + struct.unpack_from(">i", code, q)[0]
    out: list[tuple[str, int]] = []
    if code[pc] == 0xAA:
        lo, hi = struct.unpack_from(">ii", code, q + 4)
        for k in range(min(hi - lo + 1, 512)):
            out.append((str(lo + k), pc + struct.unpack_from(">i", code, q + 12 + 4 * k)[0]))
    else:
        for k in range(min(struct.unpack_from(">i", code, q + 4)[0], 512)):
            key, off = struct.unpack_from(">ii", code, q + 8 + 8 * k)
            out.append((str(key), pc + off))
    out.append(("default", default))
    return out


def _switch_targets(code: bytes, pc: int) -> list[int]:
    return [t for _k, t in _switch_cases(code, pc)]


# --------------------------------------------------------------------------- rendering
def _needles(findings, loc: str) -> list[tuple[str, str]]:
    """(lowercase needle, reason) pairs from the findings that point at this class."""
    base = loc.split("#")[0]
    out: list[tuple[str, str]] = []
    for f in findings:
        if not any(l.split("#")[0] == base or l.split("#")[0].endswith("!/" + base) or base.endswith(l.split("#")[0])
                   for l in f.locations):
            continue
        for ev in f.evidence:
            ev = ev.strip()
            if not ev or len(ev) < 4:
                continue
            m = re.fullmatch(r"[\w$.]+\.([\w$<>]+)", ev)
            if m and "." in ev and " " not in ev and not ev.startswith("http"):
                out.append(("." + m.group(1).lower() + "(", f.description))   # an API call like java.net.URL.openConnection
            else:
                out.append((ev.lower()[:60], f.description))
    return out


def render(data: bytes, findings=(), loc: str = "") -> list[tuple[str, str | None, str]]:
    """Return [(text, kind, note)] lines. kind: None | 'hot' | 'comment' | 'head' ; note = why it is hot."""
    try:
        ci = parse_class(data)
    except ClassFormatError as e:
        return [(f"// Could not read this class: {e}", "comment", "")]
    ci.walk_code()
    hidden: dict = {}
    try:
        from .emulator import deobfuscate_class
        hidden = deobfuscate_class(ci, budget=400_000)
    except Exception:  # noqa: BLE001 - the view must never fail because of the emulator
        hidden = {}
    needles = _needles(findings, loc)
    own = ci.name
    dec = _Decryptor(ci)
    out: list[tuple[str, str | None, str]] = []
    kind = "interface" if ci.access & 0x0200 else "enum" if ci.access & 0x4000 else "class"
    head = f"{kind} {_cls(own).replace('.', '.')}"
    if ci.super_name and ci.super_name != "java/lang/Object":
        head += f" extends {_cls(ci.super_name, own)}"
    if ci.interfaces:
        head += " implements " + ", ".join(_cls(i, own) for i in ci.interfaces)
    out.append((f"// {own.replace('/', '.')}  (read from bytecode, never run)", "comment", ""))
    out.append((head + " {", "head", ""))
    for fname, fdesc in ci.fields[:200]:
        out.append((f"    {_desc_type(fdesc, own)} {fname};", None, ""))
    for m in ci.methods:
        params, ret = _desc_types(m.desc, own)
        mods = " ".join(w for bit, w in _ACC if m.access & bit)
        sig = ", ".join(f"{p} arg{k}" for k, p in enumerate(params))
        if m.name == "<clinit>":
            title = "static"
        elif m.name == "<init>":
            title = f"{mods + ' ' if mods else ''}{_cls(own).rsplit('.', 1)[-1]}({sig})"
        else:
            title = f"{mods + ' ' if mods else ''}{ret} {m.name}({sig})"
        out.append(("", None, ""))
        if not m.code:
            out.append((f"    {title};", "head", ""))
            continue
        out.append((f"    {title} {{", "head", ""))
        if m.name in hidden:
            out.append(("        // Strings this method decrypts at runtime (recovered by the emulator):", "comment", ""))
            for s in hidden[m.name][:12]:
                note = next((r for nd, r in needles if nd in s.lower()), "")
                out.append((f"        //   {_lit(s)}", "hot" if note else "comment", note))
        body = _method(ci, m, own, dec)
        if body and body[-1] == "return;" and ret == "void" and not any(x.startswith("L") and x.endswith(":") for x in body[-2:-1]):
            body.pop()
        for ln in body:
            low = ln.lower()
            note = next((r for nd, r in needles if nd in low), "")
            if not note:
                for call, why in HOT_CALLS.items():
                    if why and f".{call.lower()}(" in low:
                        note = why
                        break
            if not note:
                for t, why in HOT_TYPES.items():
                    if f"new {_cls(t, own).lower()}(" in low:
                        note = why
                        break
            pad = "    " if ln.startswith("L") and ln.endswith(":") else "        "
            out.append((pad + ln, "hot" if note else None, note))
            if len(out) > MAX_LINES:
                out.append(("    // ... (class is too large to show completely)", "comment", ""))
                out.append(("}", "head", ""))
                return out
        out.append(("    }", "head", ""))
    out.append(("}", "head", ""))
    return out


def render_any(data: bytes, findings=(), loc: str = ""):
    return render_text(data, findings, loc) if is_text(loc) else render(data, findings, loc)


def text(data: bytes, findings=(), loc: str = "", color: bool = False) -> str:
    rows = []
    for t, kind, note in render_any(data, findings, loc):
        if kind == "hot":
            t = f"{t}    // <- {note}"
            if color:
                t = f"\x1b[31;1m{t}\x1b[0m"
        rows.append(t)
    return "\n".join(rows)


def snippets(data: bytes, findings=(), loc: str = "", context: int = 2, limit: int = 40) -> list[tuple[str, str | None, str]]:
    """Only the hot lines plus a little context and the method headers, for compact views."""
    rows = render_any(data, findings, loc)
    keep: set[int] = set()
    for i, (_t, kind, _n) in enumerate(rows):
        if kind == "hot":
            keep.update(range(max(0, i - context), min(len(rows), i + context + 1)))
            j = i
            while j > 0 and rows[j][0].lstrip().startswith("//") and "decrypts at runtime" not in rows[j][0]:
                j -= 1
            if "decrypts at runtime" in rows[j][0]:
                keep.add(j)
            j = i
            while j > 0 and rows[j][1] != "head":
                j -= 1
            keep.add(j)
    out: list[tuple[str, str | None, str]] = []
    last = -2
    for i in sorted(keep):
        if i != last + 1 and out:
            out.append(("        ...", "comment", ""))
        out.append(rows[i])
        last = i
        if len(out) >= limit:
            break
    return out


def flagged_snippets(report, data, max_classes: int = 4, limit: int = 120) -> list[dict]:
    """[{loc, rows}] for the classes behind a report's important findings (used by the browser scanner)."""
    from .engine import FileReport
    sub = FileReport.from_dict(report.to_dict())
    sub.findings = [f for f in report.findings if f.weight >= 8 or f.category == "ioc"]
    out = []
    for loc in class_locations(sub)[:max_classes]:
        try:
            rows = snippets(load_class(data, loc), report.findings, loc, limit=limit)
        except (OSError, KeyError, ValueError, zipfile.BadZipFile):
            continue
        if rows:
            out.append({"loc": loc, "rows": [list(r) for r in rows]})
    return out
