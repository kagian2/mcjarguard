"""Sandboxed JVM bytecode emulator for string de-obfuscation.

Interprets the integer / long / array / String / StringBuilder subset of the JVM instruction set in pure Python, so
it can run the inline decryption loops that obfuscators (and most Minecraft RATs) use to hide every string.

Safety: this is an interpreter, not a JVM. It never loads or runs the sample's code natively, never touches files,
network or reflection; any call it does not model is replaced by an "unknown" value. Every emulation is bounded by
an instruction budget.
"""
from __future__ import annotations

import struct

from .classfile import ClassInfo, STRING, CLASS, INTEGER, LONG, FLOAT, DOUBLE


class _Unknown:
    __slots__ = ()

    def __repr__(self):
        return "?"


U = _Unknown()


class Wide:
    """Category-2 value (long/double) - occupies one slot in our model but two in the JVM's."""
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v


class Arr:
    __slots__ = ("kind", "data")

    def __init__(self, kind: str, n: int):
        self.kind = kind
        self.data = [0] * n if kind in "CBISZJ" else [None] * n


class Obj:
    __slots__ = ("cls", "val", "fields")

    def __init__(self, cls):
        self.cls = cls
        self.val = None       # str for String, list for StringBuilder
        self.fields = {}


class _Stop(Exception):
    pass


def _i32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i64(x):
    x &= 0xFFFFFFFFFFFFFFFF
    return x - 0x10000000000000000 if x & 0x8000000000000000 else x


def _arg_count(desc: str) -> tuple[list[str], str]:
    """Parse a method descriptor -> ([arg type chars], return type)."""
    args = []
    i = 1
    while desc[i] != ")":
        c = desc[i]
        if c == "L":
            j = desc.index(";", i)
            args.append(desc[i:j + 1])
            i = j + 1
        elif c == "[":
            j = i
            while desc[j] == "[":
                j += 1
            if desc[j] == "L":
                j = desc.index(";", j)
            args.append(desc[i:j + 1])
            i = j + 1
        else:
            args.append(c)
            i += 1
    return args, desc[i + 1:]


def _str(v):
    if isinstance(v, str):
        return v
    if isinstance(v, Obj) and isinstance(v.val, str):
        return v.val
    return None


def _chars(v):
    if isinstance(v, Arr) and v.kind == "C" and all(isinstance(x, int) for x in v.data):
        return "".join(chr(x & 0xFFFF) for x in v.data)
    return None


def _bytes(v):
    if isinstance(v, Arr) and v.kind == "B" and all(isinstance(x, int) for x in v.data):
        return bytes(x & 0xFF for x in v.data)
    return None


class Emulator:
    def __init__(self, ci: ClassInfo, budget: int = 400_000, max_depth: int = 4):
        self.ci = ci
        self.cp = ci._cp
        self.cpt = ci._cpt
        self.budget = budget
        self.max_depth = max_depth
        self.statics: dict = {}
        self.out: list[str] = []
        self._seen: set = set()
        self.frames: list[tuple[str, str]] = []   # emulated call stack (for stack-trace keyed decryptors)
        self.methods = {}
        for m in ci.methods:
            self.methods.setdefault((m.name, m.desc), m)

    # ------------------------------------------------------------------
    def emit(self, s):
        if isinstance(s, str) and s and s not in self._seen and len(s) < 4000:
            self._seen.add(s)
            self.out.append(s)

    def run_clinit(self):
        m = self.methods.get(("<clinit>", "()V"))
        if m and m.code:
            self.invoke(m, [], 0)

    def run_method(self, m):
        args, _r = _arg_count(m.desc)
        argv = [] if m.access & 0x0008 else [U]
        argv += [Wide(U) if a in "JD" else U for a in args]
        self.invoke(m, argv, 0)

    # ------------------------------------------------------------------
    def invoke(self, m, argv, depth):
        if not m.code or self.budget <= 0:
            return U
        loc = {}
        slot = 0
        for v in argv:
            loc[slot] = v
            slot += 2 if isinstance(v, Wide) else 1
        self.frames.append((self.ci.name.replace("/", "."), m.name))
        try:
            return self._exec(m.code, loc, depth)
        except (_Stop, IndexError, KeyError, TypeError, ValueError, ZeroDivisionError, struct.error,
                AttributeError, OverflowError, RecursionError, MemoryError):
            return U
        finally:
            self.frames.pop()

    def _call(self, owner, name, desc, args, recv, depth, static):
        """Model a method call. args: list (in order); recv: receiver or None."""
        argt, ret = _arg_count(desc)
        r = U
        s_recv = _str(recv)
        # ---- own-class methods: emulate recursively (decryptor helpers)
        if owner == self.ci.name and depth < self.max_depth:
            tm = self.methods.get((name, desc))
            if tm is not None and tm.code:
                argv = ([] if static else [recv]) + list(args)
                return self.invoke(tm, argv, depth + 1)
        if owner == "java/lang/String":
            if name == "<init>" and isinstance(recv, Obj):
                val = None
                if desc == "([C)V":
                    val = _chars(args[0])
                elif desc == "([CII)V":
                    c = _chars(args[0])
                    if c is not None and isinstance(args[1], int) and isinstance(args[2], int):
                        val = c[args[1]:args[1] + args[2]]
                elif desc in ("([B)V", "([BLjava/nio/charset/Charset;)V", "([BLjava/lang/String;)V"):
                    b = _bytes(args[0])
                    if b is not None:
                        val = b.decode("utf-8", errors="replace")
                elif desc in ("([BII)V", "([BIILjava/nio/charset/Charset;)V", "([BIILjava/lang/String;)V"):
                    b = _bytes(args[0])
                    if b is not None and isinstance(args[1], int) and isinstance(args[2], int):
                        val = b[args[1]:args[1] + args[2]].decode("utf-8", errors="replace")
                elif desc == "(Ljava/lang/String;)V":
                    val = _str(args[0])
                elif desc == "()V":
                    val = ""
                elif desc == "([III)V":
                    a = args[0]
                    if isinstance(a, Arr) and all(isinstance(x, int) for x in a.data):
                        try:
                            val = "".join(chr(x) for x in a.data[args[1]:args[1] + args[2]])
                        except (TypeError, ValueError):
                            val = None
                if val is not None:
                    recv.val = val
                    self.emit(val)
                return None
            if s_recv is not None:
                if name == "toCharArray":
                    a = Arr("C", len(s_recv))
                    a.data = [ord(c) & 0xFFFF for c in s_recv]
                    return a
                if name == "length":
                    return len(s_recv)
                if name == "charAt" and isinstance(args[0], int):
                    return ord(s_recv[args[0]])
                if name in ("intern", "toString", "trim", "strip"):
                    return s_recv.strip() if name in ("trim", "strip") else s_recv
                if name == "getBytes":
                    b = s_recv.encode("utf-8", errors="replace")
                    a = Arr("B", len(b))
                    a.data = [x - 256 if x > 127 else x for x in b]
                    return a
                if name == "concat" and _str(args[0]) is not None:
                    v = s_recv + _str(args[0])
                    self.emit(v)
                    return v
                if name == "substring" and all(isinstance(x, int) for x in args):
                    return s_recv[args[0]:args[1]] if len(args) == 2 else s_recv[args[0]:]
                if name == "hashCode":
                    h = 0
                    for c in s_recv:
                        h = _i32(31 * h + ord(c))
                    return h
                if name in ("toLowerCase", "toUpperCase"):
                    return s_recv.lower() if name == "toLowerCase" else s_recv.upper()
                if name == "equals":
                    o = _str(args[0])
                    return U if o is None else int(o == s_recv)
                if name == "replace" and len(args) == 2:
                    a0, a1 = args
                    if isinstance(a0, int) and isinstance(a1, int):
                        return s_recv.replace(chr(a0), chr(a1))
                    if _str(a0) is not None and _str(a1) is not None:
                        return s_recv.replace(_str(a0), _str(a1))
                if name == "isEmpty":
                    return int(not s_recv)
                if name in ("indexOf", "lastIndexOf") and args:
                    a0 = args[0]
                    needle = chr(a0 & 0xFFFF) if isinstance(a0, int) else _str(a0)
                    if needle is not None and len(args) == 1:
                        return s_recv.find(needle) if name == "indexOf" else s_recv.rfind(needle)
                if name in ("startsWith", "endsWith", "contains") and _str(args[0]) is not None and len(args) == 1:
                    o = _str(args[0])
                    return int(s_recv.startswith(o) if name == "startsWith" else s_recv.endswith(o)
                               if name == "endsWith" else o in s_recv)
                if name == "repeat" and isinstance(args[0], int) and 0 <= args[0] * len(s_recv) <= 100_000:
                    return s_recv * args[0]
                if name == "split" and _str(args[0]) is not None and len(_str(args[0])) == 1:
                    parts = s_recv.split(_str(args[0]))
                    a = Arr("A", len(parts))
                    a.data = parts
                    return a
            if name == "valueOf" and static:
                v = args[0] if args else U
                c = _chars(v)
                if c is not None:
                    self.emit(c)
                    return c
                if isinstance(v, int) and argt and argt[0] == "C":
                    return chr(v & 0xFFFF)
                if _str(v) is not None:
                    return _str(v)
                if isinstance(v, int) and argt and argt[0] == "I":
                    return str(v)
            if name == "copyValueOf" and static:
                c = _chars(args[0])
                if c is not None:
                    self.emit(c)
                    return c
            if name == "join" and static:
                return U
        elif owner in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
            if name == "<init>" and isinstance(recv, Obj):
                if desc == "(Ljava/lang/String;)V" and _str(args[0]) is not None:
                    recv.val = list(_str(args[0]))
                elif desc in ("()V", "(I)V"):
                    recv.val = []
                return None
            sb = recv.val if isinstance(recv, Obj) and isinstance(recv.val, list) else None
            if name == "append":
                if sb is None:
                    return recv
                a = args[0]
                t = argt[0]
                if t == "C" and isinstance(a, int):
                    sb.append(chr(a & 0xFFFF))
                elif t in ("I", "B", "S") and isinstance(a, int):
                    sb.extend(str(a))
                elif t == "J" and isinstance(a, Wide) and isinstance(a.v, int):
                    sb.extend(str(a.v))
                elif t == "Z" and isinstance(a, int):
                    sb.extend("true" if a else "false")
                elif t == "[C" and _chars(a) is not None:
                    sb.extend(_chars(a))
                elif _str(a) is not None:
                    sb.extend(_str(a))
                else:
                    recv.val = None   # content no longer known
                return recv
            if sb is not None:
                if name == "toString":
                    v = "".join(sb)
                    self.emit(v)
                    return v
                if name == "reverse":
                    sb.reverse()
                    return recv
                if name == "length":
                    return len(sb)
                if name == "charAt" and isinstance(args[0], int):
                    return ord(sb[args[0]])
                if name == "setCharAt" and isinstance(args[0], int) and isinstance(args[1], int):
                    sb[args[0]] = chr(args[1] & 0xFFFF)
                    return None
                if name == "insert" and isinstance(args[0], int) and _str(args[1]) is not None:
                    sb[args[0]:args[0]] = list(_str(args[1]))
                    return recv
                if name == "setLength" and isinstance(args[0], int):
                    del sb[args[0]:]
                    return None
                if name == "deleteCharAt" and isinstance(args[0], int):
                    del sb[args[0]]
                    return recv
        elif owner == "java/lang/Character" and name in ("valueOf", "toString") and args and isinstance(args[0], int):
            return chr(args[0] & 0xFFFF) if name == "toString" else args[0]
        elif owner == "java/lang/Integer":
            if name == "parseInt" and _str(args[0]) is not None:
                try:
                    return _i32(int(_str(args[0]), args[1] if len(args) > 1 and isinstance(args[1], int) else 10))
                except ValueError:
                    raise _Stop()
            if name == "valueOf" and args and isinstance(args[0], int):
                return args[0]
            if name == "intValue" and isinstance(recv, int):
                return recv
            if name == "toString" and static and args and isinstance(args[0], int):
                return str(args[0])
        elif owner == "java/util/Arrays" and name == "copyOfRange" and isinstance(args[0], Arr) \
                and isinstance(args[1], int) and isinstance(args[2], int):
            a = Arr(args[0].kind, 0)
            a.data = (args[0].data[args[1]:args[2]] + [0] * max(0, args[2] - len(args[0].data)))
            return a
        elif owner == "java/util/Arrays" and name == "copyOf" and isinstance(args[0], Arr) and isinstance(args[1], int):
            a = Arr(args[0].kind, 0)
            a.data = (args[0].data[:args[1]] + [0] * max(0, args[1] - len(args[0].data)))
            return a
        elif owner == "java/lang/System" and name == "arraycopy":
            src, sp, dst, dp, n = args
            if isinstance(src, Arr) and isinstance(dst, Arr) and all(isinstance(x, int) for x in (sp, dp, n)):
                dst.data[dp:dp + n] = src.data[sp:sp + n]
            return None
        elif owner == "java/util/Base64$Decoder" and name == "decode" and args:
            return self._b64(args[0])
        elif owner == "java/util/Base64" and name in ("getDecoder", "getMimeDecoder", "getUrlDecoder"):
            return Obj("java/util/Base64$Decoder")
        elif owner == "java/lang/Object" and name == "<init>":
            return None
        elif owner == "java/lang/Thread" and name == "currentThread":
            return Obj("java/lang/Thread")
        elif owner == "java/lang/Thread" and name == "getStackTrace":
            # [0] Thread.getStackTrace, [1] the current method, [2] its caller ...
            return self._trace([("java.lang.Thread", "getStackTrace")] + self.frames[::-1])
        elif owner in _THROWABLES and name == "<init>" and isinstance(recv, Obj):
            recv.val = ("trace", self.frames[::-1])
            return None
        elif name == "getStackTrace" and isinstance(recv, Obj) and isinstance(recv.val, tuple) \
                and recv.val[0] == "trace":
            return self._trace(recv.val[1])
        elif owner == "java/lang/StackTraceElement" and isinstance(recv, Obj) and isinstance(recv.val, tuple):
            if name == "getClassName":
                return recv.val[0]
            if name == "getMethodName":
                return recv.val[1]
        elif owner in _CRYPTO:
            return self._crypto(owner, name, desc, args, recv, static)
        elif owner in _B64_STATIC and name in ("parseBase64Binary", "decodeBase64") and static and args:
            return self._b64(args[0])
        elif owner == "javax/xml/bind/DatatypeConverter" and name == "parseHexBinary" and _str(args[0]) is not None:
            try:
                return _barr(bytes.fromhex(_str(args[0])))
            except ValueError:
                raise _Stop()
        elif owner == "java/lang/Integer" and name in ("rotateLeft", "rotateRight") and all(isinstance(a, int) for a in args):
            v, k = args[0] & 0xFFFFFFFF, args[1] & 31
            if name == "rotateRight":
                k = (32 - k) & 31
            return _i32((v << k | v >> (32 - k)) & 0xFFFFFFFF)
        elif owner == "java/lang/Math" and name == "abs" and args and isinstance(args[0], int):
            return _i32(abs(args[0]))
        elif owner in ("java/lang/Byte", "java/lang/Short", "java/lang/Long") and name.startswith("parse") \
                and _str(args[0]) is not None:
            try:
                v = int(_str(args[0]), args[1] if len(args) > 1 and isinstance(args[1], int) else 10)
            except ValueError:
                raise _Stop()
            return Wide(_i64(v)) if owner == "java/lang/Long" else v
        # unknown call: result unknown
        if ret == "V":
            return None
        return Wide(U) if ret in ("J", "D") else U

    # ------------------------------------------------------------------
    @staticmethod
    def _trace(frames):
        a = Arr("A", len(frames))
        for i, fr in enumerate(frames):
            o = Obj("java/lang/StackTraceElement")
            o.val = fr
            a.data[i] = o
        return a

    def _b64(self, v):
        import base64
        raw = _str(v)
        if raw is None:
            b = _bytes(v)
            raw = b.decode("latin-1") if b is not None else None
        if raw is None:
            return U
        raw = raw.strip()
        try:
            b = base64.b64decode(raw.replace("-", "+").replace("_", "/") + "=" * (-len(raw) % 4))
        except Exception:
            raise _Stop()
        return _barr(b)

    def _indy(self, bsm_i, args, argt):
        bsm = self.ci._bsm[bsm_i] if 0 <= bsm_i < len(self.ci._bsm) else None
        if not bsm or bsm[0][0] != "java/lang/invoke/StringConcatFactory":
            return U
        parts = []
        for a, t in zip(args, argt):
            v = _fmt(a, t)
            if v is None:
                return U
            parts.append(v)
        if bsm[0][1] == "makeConcat":
            out = "".join(parts)
        else:
            recipe = bsm[1][0] if bsm[1] and isinstance(bsm[1][0], str) else None
            if recipe is None:
                return U
            consts = list(bsm[1][1:])
            ai = iter(parts)
            out = []
            for ch in recipe:
                if ch == "\x01":
                    out.append(next(ai, ""))
                elif ch == "\x02":
                    c = consts.pop(0) if consts else ""
                    out.append(str(c))
                else:
                    out.append(ch)
            out = "".join(out)
        self.emit(out)
        return out

    def _crypto(self, owner, name, desc, args, recv, static):
        import hashlib
        if owner == "java/security/MessageDigest":
            if name == "getInstance" and static and _str(args[0]) is not None:
                alg = _str(args[0]).lower().replace("-", "")
                if alg not in ("md5", "sha1", "sha256", "sha512", "sha384", "sha224"):
                    return U
                o = Obj(owner)
                o.val = hashlib.new(alg)
                return o
            h = recv.val if isinstance(recv, Obj) and recv.val is not None and hasattr(recv.val, "digest") else None
            if h is None:
                return U if desc[-1] != "V" else None
            if name in ("update", "digest") and args:
                b = _bytes(args[0])
                if b is None:
                    recv.val = None
                    return U if name == "digest" else None
                h.update(b)
            if name == "digest":
                return _barr(h.digest())
            return None
        if owner in ("javax/crypto/spec/SecretKeySpec", "javax/crypto/spec/IvParameterSpec") and name == "<init>":
            if isinstance(recv, Obj):
                b = _bytes(args[0])
                if b is not None and len(args) >= 3 and isinstance(args[1], int) and isinstance(args[2], int):
                    b = b[args[1]:args[1] + args[2]]
                recv.val = ("key", b, _str(args[-1]) if owner.endswith("SecretKeySpec") else "IV")
            return None
        if owner == "javax/crypto/Cipher":
            if name == "getInstance" and static and _str(args[0]) is not None:
                o = Obj(owner)
                o.val = {"t": _str(args[0]).upper()}
                return o
            st = recv.val if isinstance(recv, Obj) and isinstance(recv.val, dict) else None
            if st is None:
                return U if desc[-1] != "V" else None
            if name == "init" and len(args) >= 2:
                st["mode"] = args[0]
                k = args[1].val if isinstance(args[1], Obj) else None
                st["key"] = k[1] if isinstance(k, tuple) else None
                iv = args[2].val if len(args) > 2 and isinstance(args[2], Obj) else None
                st["iv"] = iv[1] if isinstance(iv, tuple) else None
                return None
            if name == "doFinal" and args:
                b = _bytes(args[0])
                t = st["t"].split("/")
                if b is None or st.get("mode") != 2 or not st.get("key") or t[0] != "AES":
                    return U
                from . import aes
                mode = t[1] if len(t) > 1 else "ECB"
                pad = len(t) < 3 or t[2] != "NOPADDING"
                out = aes.decrypt(st["key"], b, mode, st.get("iv"), pad) if mode in ("ECB", "CBC") else None
                if out is None:
                    raise _Stop()
                return _barr(out)
        return U if desc[-1] != "V" else None

    # ------------------------------------------------------------------
    def _exec(self, code: bytes, loc: dict, depth: int):
        st: list = []
        pc = 0
        n = len(code)
        cp = self.cp
        cpt = self.cpt
        push = st.append
        pop = st.pop
        while True:
            self.budget -= 1
            if self.budget <= 0 or pc >= n:
                raise _Stop()
            op = code[pc]
            # ---------------- constants
            if op == 0x00:
                pc += 1
            elif op == 0x01:
                push(None); pc += 1
            elif 0x02 <= op <= 0x08:
                push(op - 3); pc += 1
            elif op in (0x09, 0x0A):
                push(Wide(op - 0x09)); pc += 1
            elif 0x0B <= op <= 0x0D:
                push(float(op - 0x0B)); pc += 1
            elif op in (0x0E, 0x0F):
                push(Wide(float(op - 0x0E))); pc += 1
            elif op == 0x10:
                v = code[pc + 1]
                push(v - 256 if v > 127 else v); pc += 2
            elif op == 0x11:
                push(struct.unpack_from(">h", code, pc + 1)[0]); pc += 3
            elif op in (0x12, 0x13, 0x14):
                idx = code[pc + 1] if op == 0x12 else struct.unpack_from(">H", code, pc + 1)[0]
                tag = cpt.get(idx)
                v = cp[idx]
                if tag == STRING:
                    push(v)
                elif tag in (INTEGER, FLOAT):
                    push(v)
                elif tag in (LONG, DOUBLE):
                    push(Wide(v))
                elif tag == CLASS:
                    push(Obj("java/lang/Class"))
                else:
                    push(U)
                pc += 2 if op == 0x12 else 3
            # ---------------- loads / stores
            elif 0x15 <= op <= 0x19:
                push(loc.get(code[pc + 1], U)); pc += 2
            elif 0x1A <= op <= 0x2D:
                push(loc.get((op - 0x1A) % 4, U)); pc += 1
            elif 0x2E <= op <= 0x35:
                i = pop(); a = pop()
                if isinstance(a, Arr) and isinstance(i, int):
                    v = a.data[i]
                    if op == 0x34 and isinstance(v, int):
                        v &= 0xFFFF
                    push(Wide(v) if op in (0x2F, 0x31) and not isinstance(v, Wide) else v)
                else:
                    push(Wide(U) if op in (0x2F, 0x31) else U)
                pc += 1
            elif 0x36 <= op <= 0x3A:
                loc[code[pc + 1]] = pop(); pc += 2
            elif 0x3B <= op <= 0x4E:
                loc[(op - 0x3B) % 4] = pop(); pc += 1
            elif 0x4F <= op <= 0x56:
                v = pop(); i = pop(); a = pop()
                if isinstance(a, Arr) and isinstance(i, int):
                    if isinstance(v, int):
                        if op == 0x54:
                            v = ((v & 0xFF) ^ 0x80) - 0x80
                        elif op == 0x55:
                            v &= 0xFFFF
                        elif op == 0x56:
                            v = ((v & 0xFFFF) ^ 0x8000) - 0x8000
                    a.data[i] = v.v if isinstance(v, Wide) else v
                pc += 1
            # ---------------- stack
            elif op == 0x57:
                pop(); pc += 1
            elif op == 0x58:
                v = pop()
                if not isinstance(v, Wide):
                    pop()
                pc += 1
            elif op == 0x59:
                push(st[-1]); pc += 1
            elif op == 0x5A:
                v1 = pop(); v2 = pop(); push(v1); push(v2); push(v1); pc += 1
            elif op == 0x5B:
                v1 = pop(); v2 = pop()
                if isinstance(v2, Wide):
                    push(v1); push(v2); push(v1)
                else:
                    v3 = pop(); push(v1); push(v3); push(v2); push(v1)
                pc += 1
            elif op == 0x5C:
                v1 = st[-1]
                if isinstance(v1, Wide):
                    push(v1)
                else:
                    v2 = st[-2]; push(v2); push(v1)
                pc += 1
            elif op in (0x5D, 0x5E):
                v1 = pop()
                if isinstance(v1, Wide):
                    v2 = pop()
                    if op == 0x5E and not isinstance(v2, Wide):
                        v3 = pop(); push(v1); push(v3); push(v2); push(v1)
                    else:
                        push(v1); push(v2); push(v1)
                else:
                    v2 = pop(); v3 = pop()
                    if op == 0x5E and not isinstance(v3, Wide):
                        v4 = pop(); push(v2); push(v1); push(v4); push(v3); push(v2); push(v1)
                    else:
                        push(v2); push(v1); push(v3); push(v2); push(v1)
                pc += 1
            elif op == 0x5F:
                v1 = pop(); v2 = pop(); push(v1); push(v2); pc += 1
            # ---------------- int / long arithmetic
            elif 0x60 <= op <= 0x83:
                kind = (op - 0x60) % 4      # 0 int, 1 long, 2 float, 3 double
                base = (op - 0x60) // 4     # add sub mul div rem neg shl shr ushr and or xor
                if base == 5:               # neg
                    a = pop()
                    av = a.v if isinstance(a, Wide) else a
                    r = U if not isinstance(av, (int, float)) else -av
                    if isinstance(r, int):
                        r = _i32(r) if kind == 0 else _i64(r)
                    push(Wide(r) if kind in (1, 3) else r)
                    pc += 1
                    continue
                b = pop(); a = pop()
                wide = kind in (1, 3)
                av = a.v if isinstance(a, Wide) else a
                bv = b.v if isinstance(b, Wide) else b
                if base >= 6:               # shifts/logic: (ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor)
                    sub = op - 0x78
                    is_long = sub % 2 == 1
                    kind_op = sub // 2      # 0 shl 1 shr 2 ushr 3 and 4 or 5 xor
                    if isinstance(av, int) and isinstance(bv, int) and not isinstance(av, bool):
                        if kind_op == 0:
                            r = (av << (bv & (63 if is_long else 31)))
                        elif kind_op == 1:
                            r = av >> (bv & (63 if is_long else 31))
                        elif kind_op == 2:
                            mask = 0xFFFFFFFFFFFFFFFF if is_long else 0xFFFFFFFF
                            r = (av & mask) >> (bv & (63 if is_long else 31))
                        elif kind_op == 3:
                            r = av & bv
                        elif kind_op == 4:
                            r = av | bv
                        else:
                            r = av ^ bv
                        r = _i64(r) if is_long else _i32(r)
                    else:
                        r = U
                    push(Wide(r) if is_long else r)
                    pc += 1
                    continue
                if isinstance(av, (int, float)) and isinstance(bv, (int, float)):
                    if base == 0:
                        r = av + bv
                    elif base == 1:
                        r = av - bv
                    elif base == 2:
                        r = av * bv
                    elif base == 3:
                        if bv == 0:
                            raise _Stop()
                        r = int(av / bv) if kind < 2 else av / bv
                    else:
                        if bv == 0:
                            raise _Stop()
                        r = av - bv * int(av / bv) if kind < 2 else av % bv
                    if kind == 0:
                        r = _i32(int(r))
                    elif kind == 1:
                        r = _i64(int(r))
                else:
                    r = U
                push(Wide(r) if wide else r)
                pc += 1
            elif op == 0x84:                # iinc
                idx = code[pc + 1]
                c = code[pc + 2]
                c = c - 256 if c > 127 else c
                v = loc.get(idx, U)
                loc[idx] = _i32(v + c) if isinstance(v, int) else U
                pc += 3
            elif 0x85 <= op <= 0x93:        # conversions
                a = pop()
                av = a.v if isinstance(a, Wide) else a
                if not isinstance(av, (int, float)):
                    r = U
                elif op in (0x85,):
                    r = Wide(int(av))
                elif op == 0x86:
                    r = float(av)
                elif op == 0x87:
                    r = Wide(float(av))
                elif op == 0x88:
                    r = _i32(int(av))
                elif op == 0x89:
                    r = float(av)
                elif op == 0x8A:
                    r = Wide(float(av))
                elif op in (0x8B, 0x8E):
                    r = _i32(int(av))
                elif op in (0x8C, 0x8F):
                    r = Wide(_i64(int(av)))
                elif op == 0x8D:
                    r = Wide(float(av))
                elif op == 0x90:
                    r = float(av)
                elif op == 0x91:
                    r = ((int(av) & 0xFF) ^ 0x80) - 0x80
                elif op == 0x92:
                    r = int(av) & 0xFFFF
                else:
                    r = ((int(av) & 0xFFFF) ^ 0x8000) - 0x8000
                if r is U and op in (0x85, 0x87, 0x8A, 0x8C, 0x8D, 0x8F):
                    r = Wide(U)
                push(r)
                pc += 1
            elif 0x94 <= op <= 0x98:        # compares
                b = pop(); a = pop()
                av = a.v if isinstance(a, Wide) else a
                bv = b.v if isinstance(b, Wide) else b
                if isinstance(av, (int, float)) and isinstance(bv, (int, float)):
                    push((av > bv) - (av < bv))
                else:
                    push(U)
                pc += 1
            # ---------------- branches
            elif 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                off = struct.unpack_from(">h", code, pc + 1)[0]
                if op <= 0x9E or op in (0xC6, 0xC7):
                    v = pop()
                    if op in (0xC6, 0xC7):
                        known = v is not U
                        cond = (v is None) if op == 0xC6 else (v is not None)
                    else:
                        known = isinstance(v, int)
                        cond = known and [v == 0, v != 0, v < 0, v >= 0, v > 0, v <= 0][op - 0x99]
                else:
                    b = pop(); a = pop()
                    if op >= 0xA5:
                        known = a is not U and b is not U
                        cond = known and ((a is b) if op == 0xA5 else (a is not b))
                    else:
                        known = isinstance(a, int) and isinstance(b, int)
                        cond = known and [a == b, a != b, a < b, a >= b, a > b, a <= b][op - 0x9F]
                pc = pc + off if (known and cond) else pc + 3
            elif op == 0xA7:
                pc += struct.unpack_from(">h", code, pc + 1)[0]
            elif op == 0xC8:
                pc += struct.unpack_from(">i", code, pc + 1)[0]
            elif op == 0xAA:                # tableswitch
                p = pc + 1 + ((4 - (pc + 1) % 4) % 4)
                dflt, low, high = struct.unpack_from(">iii", code, p)
                k = pop()
                if isinstance(k, int) and low <= k <= high:
                    pc += struct.unpack_from(">i", code, p + 12 + (k - low) * 4)[0]
                else:
                    pc += dflt
            elif op == 0xAB:                # lookupswitch
                p = pc + 1 + ((4 - (pc + 1) % 4) % 4)
                dflt, npairs = struct.unpack_from(">ii", code, p)
                k = pop()
                target = dflt
                if isinstance(k, int):
                    for j in range(npairs):
                        mk, off = struct.unpack_from(">ii", code, p + 8 + j * 8)
                        if mk == k:
                            target = off
                            break
                pc += target
            elif 0xAC <= op <= 0xB0:
                return pop()
            elif op == 0xB1:
                return None
            # ---------------- fields
            elif 0xB2 <= op <= 0xB5:
                idx = struct.unpack_from(">H", code, pc + 1)[0]
                ref = cp[idx]
                owner, name, desc = ref if isinstance(ref, tuple) else ("?", "?", "I")
                wide = desc in ("J", "D")
                if op == 0xB2:
                    push(self.statics.get((owner, name), Wide(U) if wide else U))
                elif op == 0xB3:
                    v = pop()
                    if owner == self.ci.name:
                        self.statics[(owner, name)] = v
                elif op == 0xB4:
                    o = pop()
                    push(o.fields.get(name, Wide(U) if wide else U) if isinstance(o, Obj) else (Wide(U) if wide else U))
                else:
                    v = pop(); o = pop()
                    if isinstance(o, Obj):
                        o.fields[name] = v
                pc += 3
            # ---------------- invokes
            elif 0xB6 <= op <= 0xB9:
                idx = struct.unpack_from(">H", code, pc + 1)[0]
                ref = cp[idx]
                owner, name, desc = ref if isinstance(ref, tuple) else ("?", "?", "()V")
                argt, ret = _arg_count(desc)
                args = [pop() for _ in argt][::-1]
                static = op == 0xB8
                recv = None if static else pop()
                r = self._call(owner, name, desc, args, recv, depth, static)
                if ret != "V":
                    if r is None and ret not in ("V",):
                        r = U
                    if ret in ("J", "D") and not isinstance(r, Wide):
                        r = Wide(r if isinstance(r, (int, float)) else U)
                    push(r)
                pc += 5 if op == 0xB9 else 3
            elif op == 0xBA:                # invokedynamic: Java 9+ string concatenation; lambdas -> unknown
                idx = struct.unpack_from(">H", code, pc + 1)[0]
                indy = self.ci._indy.get(idx)
                if indy is None:
                    raise _Stop()
                bsm_i, iname, idesc = indy
                argt, ret = _arg_count(idesc)
                args = [pop() for _ in argt][::-1]
                r = self._indy(bsm_i, args, argt) if ret == "Ljava/lang/String;" else U
                if ret != "V":
                    push(Wide(U) if ret in ("J", "D") else r)
                pc += 5
            # ---------------- objects / arrays
            elif op == 0xBB:
                idx = struct.unpack_from(">H", code, pc + 1)[0]
                push(Obj(cp[idx] if isinstance(cp[idx], str) else "?"))
                pc += 3
            elif op == 0xBC:
                cnt = pop()
                kind = {4: "Z", 5: "C", 6: "F", 7: "D", 8: "B", 9: "S", 10: "I", 11: "J"}.get(code[pc + 1], "I")
                if not isinstance(cnt, int) or cnt < 0 or cnt > 1_000_000:
                    raise _Stop()
                push(Arr(kind, cnt))
                pc += 2
            elif op == 0xBD:
                cnt = pop()
                if not isinstance(cnt, int) or cnt < 0 or cnt > 1_000_000:
                    raise _Stop()
                push(Arr("A", cnt))
                pc += 3
            elif op == 0xBE:
                a = pop()
                push(len(a.data) if isinstance(a, Arr) else (len(a) if isinstance(a, str) else U))
                pc += 1
            elif op == 0xBF:
                raise _Stop()
            elif op == 0xC0:
                pc += 3
            elif op == 0xC1:
                pop(); push(U); pc += 3
            elif op in (0xC2, 0xC3):
                pop(); pc += 1
            elif op == 0xC4:                # wide
                op2 = code[pc + 1]
                idx = struct.unpack_from(">H", code, pc + 2)[0]
                if op2 == 0x84:
                    c = struct.unpack_from(">h", code, pc + 4)[0]
                    v = loc.get(idx, U)
                    loc[idx] = _i32(v + c) if isinstance(v, int) else U
                    pc += 6
                elif 0x15 <= op2 <= 0x19:
                    push(loc.get(idx, U)); pc += 4
                elif 0x36 <= op2 <= 0x3A:
                    loc[idx] = pop(); pc += 4
                else:
                    raise _Stop()
            elif op == 0xC5:
                dims = code[pc + 3]
                for _ in range(dims):
                    pop()
                push(U)
                pc += 4
            else:                           # jsr/ret and anything exotic
                raise _Stop()


_THROWABLES = {"java/lang/Throwable", "java/lang/Exception", "java/lang/RuntimeException", "java/lang/Error",
               "java/lang/IllegalStateException", "java/lang/IllegalArgumentException"}
_CRYPTO = {"java/security/MessageDigest", "javax/crypto/Cipher", "javax/crypto/spec/SecretKeySpec",
           "javax/crypto/spec/IvParameterSpec"}
_B64_STATIC = {"javax/xml/bind/DatatypeConverter", "org/apache/commons/codec/binary/Base64"}


def _barr(b: bytes) -> "Arr":
    a = Arr("B", len(b))
    a.data = [x - 256 if x > 127 else x for x in b]
    return a


def _fmt(v, t: str):
    """Java's String.valueOf for a concat argument of descriptor type t (None when unknown)."""
    if t == "C":
        return chr(v & 0xFFFF) if isinstance(v, int) else None
    if t == "Z":
        return ("true" if v else "false") if isinstance(v, int) else None
    if t in ("I", "B", "S"):
        return str(v) if isinstance(v, int) else None
    if t == "J":
        return str(v.v) if isinstance(v, Wide) and isinstance(v.v, int) else None
    if v is None:
        return "null"
    return _str(v)


def _printable(s: str) -> bool:
    if len(s) < 2:
        return False
    ok = sum(1 for c in s if 32 <= ord(c) < 127 or c in "\r\n\t")
    return ok >= 0.9 * len(s)


def _worth_emulating(m) -> bool:
    if not m.code or len(m.code) < 12:
        return False
    if m.decrypt_calls:
        return True
    noisy = any(not _printable(s) for s in m.built_strings)
    # char/byte array stores in a loop with xor -> inline string decryption
    loop_xor = b"\x82" in m.code and (b"\x55" in m.code or b"\x54" in m.code)
    return noisy or (loop_xor and len(m.int_consts) >= 8)


def deobfuscate_class(ci: ClassInfo, budget: int = 600_000, per_method: int = 200_000) -> dict:
    """Emulate <clinit> and every method that decrypts strings inline.

    Returns {method_name: [recovered printable strings]}; the recovered strings are also appended to the
    method's built_strings and ci.built_strings so every later rule sees them.  Returns {} when nothing to do.
    """
    if not ci.walked:
        ci.walk_code()
    targets = [m for m in ci.methods if _worth_emulating(m)]
    ci.emulated = True
    if not targets:
        return {}
    res: dict = {}
    statics: dict = {}
    left = budget
    clinit = next((m for m in ci.methods if m.name == "<clinit>"), None)
    order = ([clinit] if clinit is not None and clinit.code else []) + [m for m in targets if m is not clinit]
    for m in order:
        if left <= 0:
            break
        em = Emulator(ci, budget=min(left, per_method))
        em.statics = statics
        start = em.budget
        if m.name == "<clinit>":
            em.invoke(m, [], 0)
        else:
            em.run_method(m)
        left -= start - max(em.budget, 0)
        got = [x for x in em.out if _printable(x)]
        if got:
            known = set(m.built_strings) | set(m.ldc_strings)
            new = [x for x in got if x not in known]
            if new:
                res.setdefault(m.name, []).extend(new)
                m.built_strings.extend(new)
                ci.built_strings.extend(new)
    return res
