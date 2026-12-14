"""Deep-analysis helpers: string-decryptor emulation, XOR key search, entropy.

These trade CPU time for recall: they recover strings that obfuscators (Allatori, Stringer-lite, ZKM-lite,
custom XOR loops used by most Minecraft stealers) hide behind a static `String decrypt(String)` method.
"""
from __future__ import annotations

import base64
import binascii
import math
import re

_OK_CHARS = re.compile(r"[\w\s./:\\\-?=&%#@+,;()\[\]{}'\"!*$~|<>^`]")
HINTS = ("http", "discord", "webhook", ".com", ".net", ".org", ".io", "appdata", "token", "api", "leveldb",
         "local storage", ".jar", ".exe", ".dll", "cmd", "powershell", "java.", "java/", "minecraft", "session",
         "\\", "/", "login", "password", "cookies", "user")


def looks_plain(s: str, min_len: int = 3) -> bool:
    if len(s) < min_len:
        return False
    if any(ord(c) < 32 and c not in "\t\r\n" for c in s) or any(0x7F <= ord(c) < 0xA0 for c in s):
        return False
    good = len(_OK_CHARS.findall(s))
    if good / len(s) < 0.9:
        return False
    letters = sum(c.isalpha() for c in s)
    return letters >= max(2, len(s) // 4)


def has_hint(s: str) -> bool:
    low = s.lower()
    return any(h in low for h in HINTS)


def byte_entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


# ---------------------------------------------------------------------------
# String decryptor emulation
# ---------------------------------------------------------------------------
def _candidates(s: str, keys: list[int], key_strs: list[str], arg_int):
    """Yield (algorithm label, decrypted text)."""
    ks = list(keys)
    if arg_int is not None:
        ks = [arg_int] + ks
    for k in ks:
        k &= 0xFFFF
        if k == 0:
            continue
        yield f"xor {k}", "".join(chr(ord(c) ^ k) for c in s)
        yield f"xor {k}+i", "".join(chr((ord(c) ^ (k + i)) & 0xFFFF) for i, c in enumerate(s))
        yield f"xor {k}^i", "".join(chr(ord(c) ^ k ^ (i & 0xFF)) for i, c in enumerate(s))
        if k < 128:
            yield f"shift -{k}", "".join(chr((ord(c) - k) & 0xFFFF) for c in s)
            yield f"shift +{k}", "".join(chr((ord(c) + k) & 0xFFFF) for c in s)
    for ks_ in key_strs:
        if 1 <= len(ks_) <= 64:
            yield f"xor key '{ks_[:12]}'", "".join(chr(ord(c) ^ ord(ks_[i % len(ks_)])) for i, c in enumerate(s))
    yield "reverse", s[::-1]
    # base64 layer + xor with key strings / ints
    if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4))
        except (binascii.Error, ValueError):
            raw = b""
        if raw:
            for ks_ in key_strs:
                if 1 <= len(ks_) <= 64:
                    kb = ks_.encode("utf-8", "ignore") or b"\0"
                    yield f"b64+xor '{ks_[:12]}'", bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw)).decode("latin-1")
            for k in ks[:16]:
                k &= 0xFF
                if k:
                    yield f"b64+xor {k}", bytes(b ^ k for b in raw).decode("latin-1")


def emulate_decryptor(args: list[tuple[str, int | None]], keys: list[int], key_strs: list[str]) -> list[tuple[str, str]]:
    """Find one (algorithm, key) that turns most encrypted literals into plain text; apply it to all.

    Returns [(plaintext, how)]. Consistency across many literals is what makes this trustworthy: a random key
    can make one string printable by chance, not 60% of them."""
    if not args:
        return []
    keys = list(dict.fromkeys(k for k in keys if k))[:48]
    key_strs = list(dict.fromkeys(key_strs))[:12]
    sample = args[:24]
    score: dict[str, int] = {}
    for s, ai in sample:
        if looks_plain(s, 2) and not any(ord(c) > 0x7E for c in s):
            continue  # already plain: not encrypted
        seen = set()
        for alg, out in _candidates(s, keys, key_strs, ai):
            base_alg = alg if ai is None else alg.replace(f" {ai & 0xFFFF}", " <arg>", 1)
            if base_alg in seen:
                continue
            if looks_plain(out, 2):
                seen.add(base_alg)
                score[base_alg] = score.get(base_alg, 0) + 1
    if not score:
        return []
    best, hits = max(score.items(), key=lambda kv: kv[1])
    tried = sum(1 for s, _ in sample if not (looks_plain(s, 2) and not any(ord(c) > 0x7E for c in s)))
    if hits < max(2, int(tried * 0.6)) and not (tried == 1 and hits == 1):
        return []
    out = []
    for s, ai in args:
        for alg, txt in _candidates(s, keys, key_strs, ai):
            a2 = alg if ai is None else alg.replace(f" {ai & 0xFFFF}", " <arg>", 1)
            if a2 == best:
                if looks_plain(txt, 2) and (tried > 1 or has_hint(txt)):
                    out.append((txt, f"decrypted ({best})"))
                break
    return out


def xor_blob(raw: bytes, key_strs: list[str]) -> str | None:
    """Multi-byte XOR search for binary blobs (e.g. Base64-decoded config) using the class's own strings as keys."""
    if len(raw) < 6:
        return None
    for ks in key_strs[:40]:
        if not 2 <= len(ks) <= 64:
            continue
        kb = ks.encode("utf-8", "ignore")
        if not kb:
            continue
        dec = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw[:4096]))
        try:
            t = dec.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if looks_plain(t, 6) and has_hint(t):
            return t
    return None
