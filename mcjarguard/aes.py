"""Pure-Python AES decryption (ECB / CBC, PKCS#5 padding) for the bytecode emulator.

Malware often hides its webhook / C2 strings with javax.crypto AES and a key baked into the class. The emulator
uses this module to undo that statically; nothing here ever runs code from the scanned file.
"""
from __future__ import annotations


def _xt(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


def _build_sbox() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1 | q >> 7) & 0xFF) ^ ((q << 2 | q >> 6) & 0xFF) ^ ((q << 3 | q >> 5) & 0xFF) \
            ^ ((q << 4 | q >> 4) & 0xFF)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


SBOX, INV_SBOX = _build_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
_M9 = [_mul(i, 9) for i in range(256)]
_M11 = [_mul(i, 11) for i in range(256)]
_M13 = [_mul(i, 13) for i in range(256)]
_M14 = [_mul(i, 14) for i in range(256)]


def _expand(key: bytes) -> list[list[int]]:
    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def _decrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    rounds = len(rk) - 1
    s = [b ^ k for b, k in zip(block, rk[rounds])]
    for r in range(rounds - 1, -1, -1):
        # inverse shift rows (column-major state)
        s = [s[((i // 4 - i % 4) % 4) * 4 + i % 4] for i in range(16)]
        s = [INV_SBOX[b] for b in s]
        s = [b ^ k for b, k in zip(s, rk[r])]
        if r:
            o = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                o += [_M14[a0] ^ _M11[a1] ^ _M13[a2] ^ _M9[a3],
                      _M9[a0] ^ _M14[a1] ^ _M11[a2] ^ _M13[a3],
                      _M13[a0] ^ _M9[a1] ^ _M14[a2] ^ _M11[a3],
                      _M11[a0] ^ _M13[a1] ^ _M9[a2] ^ _M14[a3]]
            s = o
    return bytes(s)


def decrypt(key: bytes, data: bytes, mode: str = "ECB", iv: bytes | None = None, padding: bool = True) -> bytes | None:
    """Decrypt; returns None when the key/length is invalid or the padding is wrong (wrong key)."""
    if len(key) not in (16, 24, 32) or not data or len(data) % 16 or len(data) > 1 << 20:
        return None
    rk = _expand(key)
    out = bytearray()
    prev = iv if (mode == "CBC" and iv and len(iv) == 16) else None
    if mode == "CBC" and prev is None:
        return None
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        p = _decrypt_block(rk, blk)
        if prev is not None:
            p = bytes(a ^ b for a, b in zip(p, prev))
            prev = blk
        out += p
    if padding:
        n = out[-1]
        if not 1 <= n <= 16 or out[-n:] != bytes([n]) * n:
            return None
        del out[-n:]
    return bytes(out)
