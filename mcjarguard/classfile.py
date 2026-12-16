"""Minimal, fast, defensive Java class-file parser.

Extracts everything the detection engine needs without running any code:
constant-pool strings, class/method/field references, per-method call sites,
and strings that were hidden by building them from byte/char arrays
(``new String(new byte[]{...})``), including single-byte XOR obfuscation.
"""
from __future__ import annotations

import struct

_U2 = struct.Struct(">H")
_U4 = struct.Struct(">I")
_I4 = struct.Struct(">i")

# Constant pool tags
UTF8, INTEGER, FLOAT, LONG, DOUBLE, CLASS, STRING = 1, 3, 4, 5, 6, 7, 8
FIELDREF, METHODREF, IMETHODREF, NAMETYPE = 9, 10, 11, 12
METHODHANDLE, METHODTYPE, DYNAMIC, INVOKEDYNAMIC, MODULE, PACKAGE = 15, 16, 17, 18, 19, 20

_FIXED_SIZE = {INTEGER: 4, FLOAT: 4, LONG: 8, DOUBLE: 8, CLASS: 2, STRING: 2,
               FIELDREF: 4, METHODREF: 4, IMETHODREF: 4, NAMETYPE: 4,
               METHODHANDLE: 3, METHODTYPE: 2, DYNAMIC: 4, INVOKEDYNAMIC: 4,
               MODULE: 2, PACKAGE: 2}


class ClassFormatError(Exception):
    pass


def _build_oplen() -> list[int]:
    t = [1] * 256
    for op in (0x10, 0x12, 0xA9, 0xBC):            # bipush ldc ret newarray
        t[op] = 2
    for op in range(0x15, 0x1A):                    # xload idx
        t[op] = 2
    for op in range(0x36, 0x3B):                    # xstore idx
        t[op] = 2
    for op in (0x11, 0x13, 0x14, 0x84, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
               0xB8, 0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7):
        t[op] = 3
    for op in range(0x99, 0xA9):                    # if*, goto, jsr
        t[op] = 3
    t[0xC5] = 4                                     # multianewarray
    for op in (0xB9, 0xBA, 0xC8, 0xC9):             # invokeinterface/dynamic, goto_w, jsr_w
        t[op] = 5
    t[0xAA] = t[0xAB] = t[0xC4] = 0                 # variable length
    return t


_OPLEN = _build_oplen()
_PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
_STRING_CTOR_DESCS = {"([B)V", "([C)V", "([BLjava/lang/String;)V", "([BLjava/nio/charset/Charset;)V",
                      "([BI)V", "([BII)V", "([CII)V", "([III)V"}
_BLOB_MAGICS = (b"\xca\xfe\xba\xbe", b"PK\x03\x04", b"MZ", b"\x7fELF")
_SB = "java/lang/StringBuilder"
_SB_APPEND_CHAR = "(C)Ljava/lang/StringBuilder;"
_DECRYPT_DESCS = {"(Ljava/lang/String;)Ljava/lang/String;", "(Ljava/lang/String;I)Ljava/lang/String;",
                  "(ILjava/lang/String;)Ljava/lang/String;", "(Ljava/lang/String;J)Ljava/lang/String;"}
_XOR_HINTS = (b"http", b"discord", b"webhook", b".com", b".net", b".org", b"\\appdata", b"token",
              b"/api/", b"leveldb", b"java.", b"java/", b"cmd", b"powershell", b".jar", b".exe")


class MethodInfo:
    __slots__ = ("name", "desc", "access", "code", "invokes", "ldc_strings", "built_strings", "int_consts",
                 "decrypt_calls", "blobs")

    def __init__(self, name: str, desc: str, access: int, code: bytes | None):
        self.name = name
        self.desc = desc
        self.access = access
        self.code = code
        self.invokes: list[tuple[str, str, str]] = []
        self.ldc_strings: list[str] = []
        self.built_strings: list[str] = []
        self.int_consts: list[int] = []
        self.decrypt_calls: list[tuple[str, str, str, int | None]] = []  # (arg, owner, name, int arg)
        self.blobs: list[bytes] = []  # embedded binaries rebuilt from byte arrays


class ClassInfo:
    __slots__ = ("name", "super_name", "interfaces", "access", "major", "strings", "utf8",
                 "method_refs", "field_refs", "class_refs", "methods", "fields",
                 "built_strings", "indy_count", "string_ctor_bytes", "walked", "_cp", "_cpt", "emulated",
                 "_indy", "_bsm")

    def __init__(self):
        self.name = ""
        self.super_name = ""
        self.interfaces: list[str] = []
        self.access = 0
        self.major = 0
        self.strings: list[str] = []
        self.utf8: list[str] = []
        self.method_refs: set[tuple[str, str, str]] = set()
        self.field_refs: set[tuple[str, str, str]] = set()
        self.class_refs: set[str] = set()
        self.methods: list[MethodInfo] = []
        self.fields: list[tuple[str, str]] = []
        self.built_strings: list[str] = []
        self.indy_count = 0
        self.string_ctor_bytes = False
        self.walked = False
        self._cpt: dict[int, int] = {}   # cp index -> tag (for ldc typing in the emulator)
        self.emulated = False
        self._indy: dict[int, tuple[int, str, str]] = {}   # cp index -> (bootstrap index, name, descriptor)
        self._bsm: list[tuple[tuple, list]] = []            # bootstrap methods: ((owner, name), [static args])

    # -- bytecode analysis -------------------------------------------------
    def walk_code(self) -> None:
        """Resolve per-method call sites and reconstruct array-built strings."""
        if self.walked:
            return
        self.walked = True
        cp = self._cp
        for m in self.methods:
            if m.code:
                try:
                    _walk_method(m, cp)
                except (IndexError, struct.error):
                    pass  # truncated / hostile bytecode: keep what we got
                for s in m.built_strings:
                    self.built_strings.append(s)


def _decode_utf8(raw: bytes) -> str:
    """Class files use *modified* UTF-8: NUL is C0 80 and characters above U+FFFF are CESU-8 surrogate pairs.
    Obfuscators' encrypted strings are full of both, so decode them exactly."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        s = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="surrogatepass")
        try:
            return s.encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeDecodeError:
            return s   # lone surrogates: keep them as code units, like the JVM does
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def parse_class(data: bytes) -> ClassInfo:
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        raise ClassFormatError("bad magic")
    ci = ClassInfo()
    ci.major = _U2.unpack_from(data, 6)[0]
    count = _U2.unpack_from(data, 8)[0]
    pos = 10
    # cp entries: (tag, a, b) ; utf8 stored as str in a
    cp: list = [None] * count
    i = 1
    n = len(data)
    try:
        while i < count:
            tag = data[pos]
            pos += 1
            if tag == UTF8:
                ln = _U2.unpack_from(data, pos)[0]
                pos += 2
                cp[i] = (UTF8, _decode_utf8(data[pos:pos + ln]), None)
                pos += ln
            elif tag in (CLASS, STRING, METHODTYPE, MODULE, PACKAGE):
                cp[i] = (tag, _U2.unpack_from(data, pos)[0], None)
                pos += 2
            elif tag in (FIELDREF, METHODREF, IMETHODREF, NAMETYPE, DYNAMIC, INVOKEDYNAMIC):
                a, b = _U2.unpack_from(data, pos)[0], _U2.unpack_from(data, pos + 2)[0]
                cp[i] = (tag, a, b)
                pos += 4
            elif tag == INTEGER:
                cp[i] = (INTEGER, _I4.unpack_from(data, pos)[0], None)
                pos += 4
            elif tag == FLOAT:
                cp[i] = (tag, struct.unpack_from(">f", data, pos)[0], None)
                pos += 4
            elif tag in (LONG, DOUBLE):
                cp[i] = (tag, struct.unpack_from(">q" if tag == LONG else ">d", data, pos)[0], None)
                pos += 8
                i += 1
            elif tag == METHODHANDLE:
                cp[i] = (tag, data[pos], _U2.unpack_from(data, pos + 1)[0])
                pos += 3
            else:
                raise ClassFormatError(f"bad cp tag {tag} at {i}")
            if pos > n:
                raise ClassFormatError("truncated constant pool")
            i += 1
    except struct.error as e:
        raise ClassFormatError("truncated constant pool") from e

    def utf(idx):
        e = cp[idx] if 0 < idx < count else None
        return e[1] if e and e[0] == UTF8 else ""

    def cls(idx):
        e = cp[idx] if 0 < idx < count else None
        return utf(e[1]) if e and e[0] == CLASS else ""

    # resolve symbolic info
    resolved: list = [None] * count
    for idx in range(1, count):
        e = cp[idx]
        if not e:
            continue
        tag = e[0]
        if tag == UTF8:
            ci.utf8.append(e[1])
        elif tag == STRING:
            s = utf(e[1])
            ci.strings.append(s)
            resolved[idx] = s
        elif tag == CLASS:
            c = utf(e[1])
            ci.class_refs.add(c)
            resolved[idx] = c
        elif tag in (METHODREF, IMETHODREF, FIELDREF):
            owner = cls(e[1])
            nt = cp[e[2]] if 0 < e[2] < count else None
            if nt and nt[0] == NAMETYPE:
                ref = (owner, utf(nt[1]), utf(nt[2]))
                (ci.field_refs if tag == FIELDREF else ci.method_refs).add(ref)
                resolved[idx] = ref
                if (tag == METHODREF and owner == "java/lang/String" and ref[1] == "<init>"
                        and ref[2] in _STRING_CTOR_DESCS):
                    ci.string_ctor_bytes = True
        elif tag == INTEGER:
            resolved[idx] = e[1]
        elif tag in (LONG, DOUBLE, FLOAT):
            resolved[idx] = e[1]
        elif tag == INVOKEDYNAMIC:
            ci.indy_count += 1
            nt = cp[e[2]] if 0 < e[2] < count else None
            if nt and nt[0] == NAMETYPE:
                ci._indy[idx] = (e[1], utf(nt[1]), utf(nt[2]))
    ci._cp = resolved
    ci._cpt = {idx: cp[idx][0] for idx in range(1, count) if cp[idx] and cp[idx][0] in
               (STRING, CLASS, INTEGER, LONG, FLOAT, DOUBLE, METHODTYPE, METHODHANDLE, DYNAMIC)}

    try:
        ci.access = _U2.unpack_from(data, pos)[0]
        ci.name = cls(_U2.unpack_from(data, pos + 2)[0])
        ci.super_name = cls(_U2.unpack_from(data, pos + 4)[0])
        icount = _U2.unpack_from(data, pos + 6)[0]
        pos += 8
        for _ in range(icount):
            ci.interfaces.append(cls(_U2.unpack_from(data, pos)[0]))
            pos += 2
        # fields
        fcount = _U2.unpack_from(data, pos)[0]
        pos += 2
        for _ in range(fcount):
            _acc, ni, di, ac = struct.unpack_from(">HHHH", data, pos)
            ci.fields.append((utf(ni), utf(di)))
            pos += 8
            for _ in range(ac):
                alen = _U4.unpack_from(data, pos + 2)[0]
                pos += 6 + alen
        # methods
        mcount = _U2.unpack_from(data, pos)[0]
        pos += 2
        for _ in range(mcount):
            acc, ni, di, ac = struct.unpack_from(">HHHH", data, pos)
            pos += 8
            code = None
            for _ in range(ac):
                aname = utf(_U2.unpack_from(data, pos)[0])
                alen = _U4.unpack_from(data, pos + 2)[0]
                if aname == "Code" and alen >= 8:
                    clen = _U4.unpack_from(data, pos + 10)[0]
                    code = data[pos + 14:pos + 14 + clen]
                pos += 6 + alen
            ci.methods.append(MethodInfo(utf(ni), utf(di), acc, code))
        # class attributes: BootstrapMethods (needed to emulate Java 9+ string concatenation)
        acount = _U2.unpack_from(data, pos)[0]
        pos += 2
        for _ in range(acount):
            aname = utf(_U2.unpack_from(data, pos)[0])
            alen = _U4.unpack_from(data, pos + 2)[0]
            if aname == "BootstrapMethods" and ci._indy:
                q = pos + 6
                for _ in range(_U2.unpack_from(data, q)[0]):
                    mh, nargs = _U2.unpack_from(data, q + 2)[0], _U2.unpack_from(data, q + 4)[0]
                    args = [_U2.unpack_from(data, q + 6 + 2 * k)[0] for k in range(nargs)]
                    q += 4 + 2 * nargs
                    h = cp[mh] if 0 < mh < count else None
                    target = resolved[h[2]] if h and h[0] == METHODHANDLE and 0 < h[2] < count else None
                    sargs = []
                    for a in args:
                        e = cp[a] if 0 < a < count else None
                        if e and e[0] == METHODHANDLE and 0 < e[2] < count:
                            sargs.append(resolved[e[2]])          # lambda target (owner, name, desc)
                        else:
                            sargs.append(resolved[a] if 0 < a < count else None)
                    ci._bsm.append((target[:2] if isinstance(target, tuple) else ("?", "?"), sargs))
            pos += 6 + alen
    except struct.error:
        pass  # truncated tail: constant pool info is still valuable
    return ci


def _emit_array(buf: list[int], out: list[str]) -> None:
    if len(buf) < 4:
        return
    if all(0 <= v < 0x110000 for v in buf):
        bs = bytes(v & 0xFF for v in buf)
        if all(v < 256 for v in buf) and all(b in _PRINTABLE for b in bs):
            out.append(bs.decode("latin-1"))
            return
        if all(v < 0x110000 and (v >= 0x20 or v in (9, 10, 13)) for v in buf) and any(v > 255 for v in buf):
            try:
                out.append("".join(chr(v) for v in buf))
            except ValueError:
                pass
            return
    # single-byte XOR brute force for hidden URLs / paths
    if len(buf) >= 6:
        bs = bytes(v & 0xFF for v in buf)
        for key in range(1, 256):
            dec = bytes(b ^ key for b in bs)
            if all(b in _PRINTABLE for b in dec):
                low = dec.lower()
                if any(h in low for h in _XOR_HINTS):
                    out.append(dec.decode("latin-1") + f"  [xor 0x{key:02x}]")
                    return


def _emit_blob(buf: list[int], m: MethodInfo) -> bool:
    if len(buf) >= 64:
        head = bytes(v & 0xFF for v in buf[:4])
        if any(head.startswith(mg) for mg in _BLOB_MAGICS):
            m.blobs.append(bytes(v & 0xFF for v in buf))
            return True
    return False


def _walk_method(m: MethodInfo, cp: list) -> None:
    code = m.code
    n = len(code)
    pc = 0
    last_int = None
    last_str = None
    last_str_pc = -99
    buf: list[int] | None = None
    sb: list[str] = []
    oplen = _OPLEN
    invokes = m.invokes
    ints = m.int_consts
    prev_op = -1
    while pc < n:
        op = code[pc]
        ln = oplen[op]
        if 0x02 <= op <= 0x08:                       # iconst_m1..5
            last_int = op - 3
        elif op == 0x10:                             # bipush
            v = code[pc + 1]
            last_int = v - 256 if v > 127 else v
            if len(ints) < 512:
                ints.append(last_int)
        elif op == 0x11:                             # sipush
            last_int = struct.unpack_from(">h", code, pc + 1)[0]
            if len(ints) < 512:
                ints.append(last_int)
        elif op == 0x12 or op == 0x13:               # ldc / ldc_w
            idx = code[pc + 1] if op == 0x12 else _U2.unpack_from(code, pc + 1)[0]
            v = cp[idx] if idx < len(cp) else None
            if isinstance(v, int):
                last_int = v
                if len(ints) < 512:
                    ints.append(v)
            elif isinstance(v, str):
                m.ldc_strings.append(v)
                last_str, last_str_pc = v, pc
        elif op in (0x54, 0x55, 0x4F):               # bastore castore iastore
            if buf is not None and last_int is not None:
                buf.append(last_int & 0xFFFF if op == 0x55 else last_int)
            last_int = None
        elif op == 0xBC:                             # newarray
            if buf and not _emit_blob(buf, m):
                _emit_array(buf, m.built_strings)
            buf = []
        elif 0xB6 <= op <= 0xB9:                     # invoke*
            idx = _U2.unpack_from(code, pc + 1)[0]
            ref = cp[idx] if idx < len(cp) else None
            if isinstance(ref, tuple):
                if ref[1] == "setOp" and prev_op == 0x03:
                    ref = (ref[0], "setOp(false)", ref[2])   # de-op (e.g. "deop everyone on join") isn't granting OP
                invokes.append(ref)
                owner, name, desc = ref
                if owner == "java/lang/String" and name == "<init>" and buf:
                    if not _emit_blob(buf, m):
                        _emit_array(buf, m.built_strings)
                    buf = None
                elif owner == _SB and name == "append" and desc == _SB_APPEND_CHAR and last_int is not None:
                    if 0 <= last_int < 0x110000:
                        sb.append(chr(last_int))
                    last_int = None
                elif owner == _SB and name == "toString":
                    if len(sb) >= 4:
                        m.built_strings.append("".join(sb))
                    sb = []
                elif op == 0xB8 and desc in _DECRYPT_DESCS and last_str is not None and pc - last_str_pc <= 8:
                    # static String decrypt(String[, int]) called on a literal: candidate string decryptor
                    if len(m.decrypt_calls) < 2000:
                        m.decrypt_calls.append((last_str, owner, name, last_int if "I" in desc else None))
                    last_str = None
        elif op == 0xAA:                             # tableswitch
            p = pc + 1 + ((4 - (pc + 1) % 4) % 4)
            low = _I4.unpack_from(code, p + 4)[0]
            high = _I4.unpack_from(code, p + 8)[0]
            ln = (p - pc) + 12 + max(0, high - low + 1) * 4
        elif op == 0xAB:                             # lookupswitch
            p = pc + 1 + ((4 - (pc + 1) % 4) % 4)
            npairs = _I4.unpack_from(code, p + 4)[0]
            ln = (p - pc) + 8 + max(0, npairs) * 8
        elif op == 0xC4:                             # wide
            ln = 6 if pc + 1 < n and code[pc + 1] == 0x84 else 4
        prev_op = op
        pc += ln if ln > 0 else 1
    if buf and not _emit_blob(buf, m):
        _emit_array(buf, m.built_strings)
    if len(sb) >= 4:
        m.built_strings.append("".join(sb))
