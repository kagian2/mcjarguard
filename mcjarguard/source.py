"""Static analysis of Java / Kotlin *source code* (for scanning GitHub projects and source dumps).

The bytecode engine already knows what malicious code does: which API calls, strings and combinations matter.
Instead of writing a second rule set, this module turns a source file into the same ClassInfo structure the class
parser produces (string literals, method references with resolved owners, per-method call lists), so every rule
and correlation in the engine applies to source too. It's a heuristic reader, not a compiler: owners of calls are
resolved from imports, declarations and `new` expressions, which is enough for the APIs malware relies on.
"""
from __future__ import annotations

import re

from . import rules as R
from .classfile import ClassInfo, MethodInfo

MAX_SOURCE = 1_500_000

_JAVA_LANG = {"String", "StringBuilder", "StringBuffer", "System", "Runtime", "Thread", "Class", "ClassLoader",
              "Process", "ProcessBuilder", "Math", "Integer", "Long", "Byte", "Character", "Object", "Throwable",
              "Exception", "RuntimeException", "Boolean", "Short", "Double", "Float", "Iterable", "Runnable"}
# Calls whose receiver type can't be seen (chained calls) are resolved by name only when the name is distinctive.
_GENERIC = {"get", "put", "set", "add", "run", "start", "stop", "close", "write", "read", "append", "toString",
            "equals", "hashCode", "getName", "getBytes", "length", "size", "contains", "remove", "send", "open",
            "connect", "load", "init", "update", "execute", "invoke", "getInstance", "decode", "encode", "valueOf",
            "getValue", "getKey", "of", "format", "trim", "split", "replace", "substring", "flush", "print",
            "println", "accept", "apply", "call", "test", "getType", "getId", "getPath", "toPath", "exists",
            "delete", "list", "listFiles", "getParent", "mkdirs", "isEmpty", "copy", "move", "post", "submit",
            "newInstance", "getResourceAsStream", "getResource", "forName", "getClass", "getMethod", "join"}

_STR = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'|//[^\n]*|/\*[\s\S]*?\*/')
_PKG = re.compile(r"^\s*package\s+([\w.]+)\s*;?", re.M)
_IMPORT = re.compile(r"(?:^|;)\s*import\s+(?:static\s+)?([\w.]+)(\.\*)?\s*(?=;|$)", re.M)
_TYPE_DECL = re.compile(r"\b(?:class|interface|enum|record|object)\s+([A-Za-z_$][\w$]*)([^{]*)\{")
_METHOD = re.compile(
    r"(?:(?:public|private|protected|static|final|synchronized|abstract|native|default|override|open|suspend|"
    r"internal)\s+)*(?:<[^>]{1,80}>\s*)?(?:fun\s+|([\w$.<>\[\], ?]{1,80}?)\s+)([A-Za-z_$][\w$]*)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"
    r"\s*(?::\s*[\w$.<>?, \[\]]+)?\s*(?:throws\s+[\w$., ]+)?\s*\{")
_CALL = re.compile(r"(?:\b(new)\s+([A-Za-z_$][\w$.]*)\s*(?:<[^<>()]*>)?\s*\(|"
                   r"(?:([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*|([)\]\"])\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\()")
_VARDECL = re.compile(r"\b((?:[a-z_][\w$]*\.)*[A-Z][\w$]*(?:\.[A-Z][\w$]*)*)(?:<[^;(){}=]*?>)?(?:\[\])*\s+([a-z_$][\w$]*)\s*(?=[=;,):])")
_VARNEW = re.compile(r"\b(?:var|val|final\s+var)\s+([a-z_$][\w$]*)\s*(?::\s*([A-Z][\w$]*))?\s*=\s*(?:new\s+)?([A-Z][\w$]*)?")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "throw", "else", "try",
             "super", "this", "assert", "when", "fun", "class"}


def _unescape(lit: str) -> str:
    if lit.startswith('"""'):
        return lit[3:-3]
    body = lit[1:-1]

    def rep(m):
        e = m.group(1)
        if e[0] == "u":
            try:
                return chr(int(e[1:].lstrip("u"), 16))
            except ValueError:
                return e
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        return {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "s": " ", "0": "\0"}.get(e, e)
    return re.sub(r"\\(u+[0-9a-fA-F]{4}|[0-7]{1,3}|.)", rep, body)


def _name_index() -> dict[str, str]:
    """Method name -> owner for distinctive API names that only one rule owner uses."""
    owners: dict[str, set] = {}
    for (owner, name) in R.API_EXACT:
        owners.setdefault(name, set()).add(owner)
    return {n: next(iter(o)) for n, o in owners.items() if len(o) == 1 and n not in _GENERIC and len(n) >= 6}


_BY_NAME: dict[str, str] | None = None
_KNOWN_OWNERS: set = set()
_ARRAY_STR = re.compile(r"new\s+String\s*\(\s*new\s+(?:char|byte)\s*\[\s*\]\s*\{([-\d,\s xXa-fA-F'()(char)(byte)]{4,20000})\}")


def _match_brace(code: str, start: int) -> int:
    depth = 0
    for i in range(start, len(code)):
        c = code[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(code)


import ast as _ast

_SAFE_NODES = (_ast.Expression, _ast.BinOp, _ast.UnaryOp, _ast.Constant, _ast.Name, _ast.Load, _ast.Add, _ast.Sub,
               _ast.Mult, _ast.Mod, _ast.BitXor, _ast.BitAnd, _ast.BitOr, _ast.LShift, _ast.RShift, _ast.USub,
               _ast.Invert, _ast.FloorDiv)


def _safe_eval(expr: str, i: int, n: int):
    """Evaluate a tiny integer expression in `i` (loop index) / `len` safely: only arithmetic, no calls/names."""
    expr = re.sub(r"\((?:char|int|byte|short|long)\)", "", expr).replace(">>>", ">>").strip()
    expr = re.sub(r"(\d+)[lL]\b", r"\1", expr)
    if len(expr) > 200 or "__" in expr:
        return None
    try:
        tree = _ast.parse(expr, mode="eval")
    except SyntaxError:
        return None
    for node in _ast.walk(tree):
        if not isinstance(node, _SAFE_NODES) or isinstance(node, _ast.Name) and node.id not in ("i", "n"):
            return None
        if isinstance(node, _ast.Constant) and not isinstance(node.value, int):
            return None
    try:
        return int(eval(compile(tree, "<expr>", "eval"), {"__builtins__": {}}, {"i": i, "n": n}))  # noqa: S307 - AST-whitelisted arithmetic
    except (ArithmeticError, ValueError, TypeError):
        return None


_ARR_DECL = re.compile(r"(?:char|byte)\s*\[\s*\]\s*([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+(?:char|byte)\s*\[\s*\]\s*)?\{([-\d,\s xXa-fA-F]{4,20000})\}")
_XOR_LOOP = re.compile(r"for\s*\(\s*int\s+(\w+)\s*=\s*0\s*;\s*\1\s*<\s*([A-Za-z_$][\w$]*)\.length\s*;\s*\1\s*\+\+\s*\)\s*\{?\s*"
                       r"\2\s*\[\s*\1\s*\]\s*=\s*(?:\(\s*(?:char|byte)\s*\))?\s*\(?\s*\2\s*\[\s*\1\s*\]\s*\^\s*([^;]{1,200});")
_SB_CHAIN = re.compile(r"new\s+StringBuilder\s*\(\s*\)((?:\s*\.\s*append\s*\(\s*'\x01\d+\x01'\s*\)){4,})\s*\.\s*toString\s*\(\s*\)")


def _decode_arrays(code: str) -> list[str]:
    out: list[str] = []
    for m in _ARRAY_STR.finditer(code):
        vals = []
        for tok in m.group(1).split(","):
            tok = re.sub(r"\((?:char|byte)\)", "", tok).strip()
            try:
                vals.append(int(tok, 0) & 0xFFFF)
            except ValueError:
                vals = []
                break
        if len(vals) >= 4:
            out.append("".join(chr(v & 0xFF if v < 0x100 else v) for v in vals))
    # char[] a = {...}; for (int i = 0; i < a.length; i++) a[i] = (char) (a[i] ^ EXPR(i));
    arrays = {}
    for m in _ARR_DECL.finditer(code):
        try:
            arrays[m.group(1)] = [int(t.strip(), 0) for t in m.group(2).split(",") if t.strip()]
        except ValueError:
            continue
    for m in _XOR_LOOP.finditer(code):
        name, expr = m.group(2), m.group(3).strip()
        vals = arrays.get(name)
        if not vals:
            continue
        while expr.endswith(")") and expr.count(")") > expr.count("("):
            expr = expr[:-1].rstrip()
        expr = re.sub(r"\b" + re.escape(m.group(1)) + r"\b", "i", expr).replace(name + ".length", "n")
        dec = []
        for i, v in enumerate(vals):
            k = _safe_eval(expr, i, len(vals))
            if k is None:
                dec = []
                break
            dec.append((v ^ k) & 0xFFFF)
        if dec:
            out.append("".join(chr(c) for c in dec))
    return out


def scan_types(text: str) -> set[str]:
    """Internal names of the types a source file declares (for resolving calls between project files)."""
    code = _STR.sub(lambda m: " ", text[:MAX_SOURCE])
    pkg_m = _PKG.search(code)
    pkg = pkg_m.group(1).replace(".", "/") + "/" if pkg_m else ""
    return {pkg + m.group(1) for m in _TYPE_DECL.finditer(code)}


def parse_source(text: str, path: str, project_types: set | None = None) -> list[ClassInfo]:
    """Build ClassInfos (one per declared type) from a .java / .kt file. Empty list if it declares no type."""
    global _BY_NAME
    if _BY_NAME is None:
        _BY_NAME = _name_index()
        _KNOWN_OWNERS.update(o for (o, _n) in R.API_EXACT)
        _KNOWN_OWNERS.update(R.API_OWNER_ANY)
    project_types = project_types or set()
    if len(text) > MAX_SOURCE:
        text = text[:MAX_SOURCE]
    lits: list[str] = []
    chars: list[str] = []

    def strip(m):
        t = m.group(0)
        if t.startswith("/"):
            return " " if t.startswith("//") else "\n" * t.count("\n")
        if t.startswith("'"):
            chars.append(_unescape('"' + t[1:-1] + '"'))
            return f" '\x01{len(chars) - 1}\x01' "
        lits.append(_unescape(t))
        return f' "\x00{len(lits) - 1}\x00" '
    code = _STR.sub(strip, text)
    # new StringBuilder().append('h').append('t')...toString()  ->  one literal
    def sb(m):
        lits.append("".join(chars[int(i)] for i in re.findall(r"'\x01(\d+)\x01'", m.group(1))))
        return f'"\x00{len(lits) - 1}\x00"'
    code = _SB_CHAIN.sub(sb, code)
    # fold constant concatenation: "http://" + "1.2.3.4" -> one literal (common way to dodge scanners)
    pat = re.compile(r'"\x00(\d+)\x00"\s*\+\s*"\x00(\d+)\x00"')

    def fold(m):
        lits.append(lits[int(m.group(1))] + lits[int(m.group(2))])
        return f'"\x00{len(lits) - 1}\x00"'
    for _ in range(12):
        code, k = pat.subn(fold, code)
        if not k:
            break

    pkg_m = _PKG.search(code)
    pkg = pkg_m.group(1).replace(".", "/") + "/" if pkg_m else ""
    imports: dict[str, str] = {}
    wild: list[str] = []
    for m in _IMPORT.finditer(code):
        full = m.group(1).replace(".", "/")
        if m.group(2):
            wild.append(full + "/")
        else:
            imports[full.rsplit("/", 1)[-1]] = full
    decls = []
    for m in _TYPE_DECL.finditer(code):
        decls.append((m, m.end() - 1, _match_brace(code, m.end() - 1)))
    if not decls:
        return []
    local_types = {m.group(1) for m, _s, _e in decls}
    simple_project = {}
    for t in project_types:
        simple_project.setdefault(t.rsplit("/", 1)[-1], []).append(t)

    def resolve(t: str) -> str:
        t = re.sub(r"<.*", "", t).strip().rstrip("[]?").strip()
        if not t:
            return ""
        if "." in t and t[0].islower():
            return t.replace(".", "/")
        first = t.split(".")[0]
        if first in imports:
            return imports[first] + ("/" + "/".join(t.split(".")[1:]) if "." in t else "")
        if first in local_types:
            return pkg + t.replace(".", "$")
        if pkg + t in project_types:
            return pkg + t
        if t in _JAVA_LANG:
            return "java/lang/" + t
        for w in wild:                                   # pick the wildcard package that has a known API class
            if (w + t) in _KNOWN_OWNERS or (w + t) in project_types:
                return w + t
        if len(simple_project.get(t, ())) == 1:
            return simple_project[t][0]
        if len(wild) == 1:
            return wild[0] + t
        return pkg + t if t[:1].isupper() else t

    built = _decode_arrays(code)
    # variable -> type, for resolving receiver.method(...)
    vtypes: dict[str, str] = {}
    for m in _VARDECL.finditer(code):
        if m.group(1) not in _KEYWORDS:
            vtypes.setdefault(m.group(2), resolve(m.group(1)))
    for m in _VARNEW.finditer(code):
        t = m.group(2) or m.group(3)
        if t:
            vtypes.setdefault(m.group(1), resolve(t))

    def lit_of(seg: str) -> list[str]:
        return [lits[int(i)] for i in re.findall(r'"\x00(\d+)\x00"', seg)]

    mlist = list(_METHOD.finditer(code))
    method_names = {m.group(2) for m in mlist if m.group(2) not in _KEYWORDS}
    # String f(String) helpers: candidate string decryptors
    decryptors = {m.group(2) for m in mlist
                  if re.search(r"\bString\s*$", (m.group(1) or "").strip() + " ")
                  and re.match(r"\s*(?:final\s+)?String\s+\w+\s*(?:,\s*(?:int|long)\s+\w+\s*)?$", m.group(3))}
    dec_call = re.compile(r'(?:\b([A-Z][\w$]*)\s*\.\s*)?\b([A-Za-z_$][\w$]*)\s*\(\s*"\x00(\d+)\x00"\s*(?:,\s*(-?\d+)\s*)?\)')

    supers: dict[str, str] = {}

    def calls(seg: str, own: str) -> list[tuple[str, str, str]]:
        out = []
        for m in _CALL.finditer(seg):
            if m.group(1):
                t = resolve(m.group(2))
                out.append((t, "<init>", "()V"))
                continue
            recv, chained, name = m.group(3), m.group(4), m.group(5)
            if name in _KEYWORDS:
                continue
            owner = ""
            if recv:
                recv = re.sub(r"\s+", "", recv)
                parts = recv.split(".")
                if parts[0] in ("this", "super") and len(parts) == 1:
                    owner = own
                elif parts[0] in vtypes and len(parts) == 1:
                    owner = vtypes[parts[0]]
                elif parts[-1][:1].isupper():
                    owner = resolve(".".join(p for p in parts if p))
                elif parts[0] in imports or parts[0][:1].isupper():
                    owner = resolve(parts[0])
            elif chained == '"':
                owner = "java/lang/String"
            elif not chained:
                owner = own              # unqualified call: same class, else inherited from the superclass
                if name not in method_names and supers.get(own):
                    owner = supers[own]
            if not owner or owner == own and name not in method_names:
                owner = _BY_NAME.get(name, owner or "?")
            desc = "(Z)V" if name == "setOp" else "()V"
            out.append((owner, name, desc))
        return out

    # methods, assigned to the innermost declared type that contains them
    infos: list[tuple[int, int, ClassInfo, str]] = []
    for m, s0, e0 in decls:
        # nesting path for the internal name: Outer$Inner
        outer = [d for d in decls if d[1] < s0 < d[2] and d[0] is not m]
        outer.sort(key=lambda d: d[1])
        name = "$".join([d[0].group(1) for d in outer] + [m.group(1)])
        own = pkg + name
        ci = ClassInfo()
        ci.name = own
        ci.walked = True
        head = m.group(2) or ""
        ext = re.search(r"\bextends\s+([\w$.]+)", head) or re.search(r":\s*([\w$.]+)\s*\(", head)
        if ext:
            ci.super_name = resolve(ext.group(1))
            supers[own] = ci.super_name
        impl = re.search(r"\bimplements\s+([\w$.,<> ]+)", head) or re.search(r":\s*([\w$.,<>() ]+)$", head)
        if impl:
            ci.interfaces = [resolve(x.strip()) for x in re.sub(r"<[^>]*>|\(\)", "", impl.group(1)).split(",")
                             if x.strip()]
        infos.append((s0, e0, ci, own))

    def owner_of(pos: int):
        best = None
        for s0, e0, ci, own in infos:
            if s0 <= pos <= e0 and (best is None or s0 > best[0]):
                best = (s0, e0, ci, own)
        return best

    spans: dict[int, list] = {id(ci): [] for _s, _e, ci, _o in infos}
    for m in mlist:
        name = m.group(2)
        if name in _KEYWORDS or (m.group(1) or "").strip() in ("new", "return", "else"):
            continue
        holder = owner_of(m.start())
        if holder is None:
            continue
        _s0, _e0, ci, own = holder
        end = _match_brace(code, m.end() - 1)
        params = [p.strip() for p in m.group(3).split(",") if p.strip()]
        ptypes = []
        for p in params:
            p = re.sub(r"@\w+(\([^)]*\))?\s*|\bfinal\s+", "", p)
            if ":" in p:                                    # kotlin: name: Type
                pn, pt = [x.strip() for x in p.split(":", 1)]
            else:
                bits = p.rsplit(None, 1)
                pt, pn = (bits[0], bits[1]) if len(bits) == 2 else (bits[0], "")
            rt = resolve(pt)
            if pn:
                vtypes[pn] = rt
            ptypes.append(rt)
        desc = "(" + "".join(f"L{t};" for t in ptypes) + ")V"
        static = re.search(r"\bstatic\b", code[max(0, m.start() - 40):m.start() + len(m.group(0))]) is not None
        mi = MethodInfo(name if name != ci.name.rsplit("$", 1)[-1].rsplit("/", 1)[-1] else "<init>", desc,
                        0x0008 if static else 0x0001, None)
        body = code[m.end():end]
        spans[id(ci)].append((m.start(), end))
        mi.invokes = calls(body, own)
        mi.ldc_strings = lit_of(body)
        mi.int_consts = [int(x, 0) for x in re.findall(r"(?<![\w.])(-?(?:0[xX][0-9a-fA-F]+|\d+))(?![\w.])", body)[:400]
                         if len(x) < 12]
        for dm in dec_call.finditer(body):
            cls_, fn, li, ia = dm.groups()
            target = resolve(cls_) if cls_ else own
            if fn in decryptors or cls_ and fn not in _KEYWORDS and target in project_types:
                if len(mi.decrypt_calls) < 2000:
                    mi.decrypt_calls.append((lits[int(li)], target, fn, int(ia) if ia else None))
        if name in decryptors:
            mi.desc = "(Ljava/lang/String;" + ("I" if "int" in m.group(3) else "") + ")Ljava/lang/String;"
        ci.methods.append(mi)
    out: list[ClassInfo] = []
    for s0, e0, ci, own in infos:
        seg_start, seg_end = s0, e0
        rest = code[seg_start:seg_end]
        cut = sorted(spans[id(ci)] + [(d[0], d[1]) for d in infos if s0 < d[0] < e0], reverse=True)
        for a, b in cut:
            if seg_start <= a < seg_end:
                rest = rest[:a - seg_start] + rest[b + 1 - seg_start:]
        cl = MethodInfo("<clinit>", "()V", 0x0008, None)
        cl.invokes = calls(rest, own)
        cl.ldc_strings = lit_of(rest)
        ci.methods.insert(0, cl)
        body_all = code[s0:e0]
        ci.strings = list(dict.fromkeys(lit_of(body_all) if len(infos) > 1 else lits))
        ci.built_strings = [b for b in built if len(infos) == 1 or b in body_all] or (built if ci is infos[0][2] else [])
        ci.utf8 = ci.strings + list(imports.values())
        for mi in ci.methods:
            ci.method_refs.update(mi.invokes)
            for o, _n, _d in mi.invokes:
                if o and o != "?":
                    ci.class_refs.add(o)
        for fm in re.finditer(r"\b([A-Z][\w$]*)\s*\.\s*([a-z_]\w*)\b(?!\s*\()", body_all):
            ci.field_refs.add((resolve(fm.group(1)), fm.group(2), ""))
        out.append(ci)
    return out


BUILD_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "pom.xml",
               "gradle.properties", "init.gradle")
_BUILD_EXEC = re.compile(r"\b(?:commandLine|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|\"(?:cmd|powershell|bash|sh)"
                         r"(?:\.exe)?\"|['\"]-(?:enc|EncodedCommand)['\"]|\bexec\s*\{|\.execute\(\))")
_BUILD_NET = re.compile(r"(?:new\s+URL\s*\(|\bURL\s*\(|\.openStream\(\)|\.toURL\(\)\.(?:text|readText|openStream)|"
                        r"HttpClient|\bcurl\b|\bwget\b|Invoke-WebRequest|DownloadString|DownloadFile)")
_BUILD_LOAD = re.compile(r"\b(?:URLClassLoader|defineClass|GroovyShell|ScriptEngine)\b")
_BUILD_REMOTE = re.compile(r"apply\s*\(?\s*from\s*[:=]\s*['\"](https?://[^'\"]+)")


def analyse_build_script(text: str) -> list[tuple[str, str, float, str, str]]:
    """Findings for Gradle/Maven build scripts that run or download code while the project is built.
    Returns (rule, category, weight, description, evidence)."""
    out = []
    plain = _STR.sub(lambda m: m.group(0) if not m.group(0).startswith("/") else " ", text)
    ex = _BUILD_EXEC.search(plain)
    net = _BUILD_NET.search(plain)
    load = _BUILD_LOAD.search(plain)
    if ex:
        out.append(("build_exec", "exec", 12, "Build script runs system commands when the project is built",
                    ex.group(0)))
    if net:
        out.append(("build_net", "network", 6, "Build script downloads data from the internet", net.group(0)))
    if load:
        out.append(("build_load", "loader", 25, "Build script loads or evaluates code from outside the project",
                    load.group(0)))
    rem = _BUILD_REMOTE.search(plain)
    if rem:
        out.append(("build_remote", "network", 4, "Build script includes another build script from the internet",
                    rem.group(1)[:200]))
    if (ex or load) and net:
        out.append(("build_dropper", "loader", 45,
                    "Build script downloads something and runs it: building this project would execute remote code",
                    (net.group(0) + " ... " + (ex or load).group(0))[:200]))
    for m in R.RE_IP_URL.finditer(plain):
        ip = m.group(1)
        if not ip.startswith(R.PRIVATE_IP_PREFIXES):
            out.append(("build_ip", "network", 15, "Build script contacts a raw IP address", m.group(0)))
            break
    return out
