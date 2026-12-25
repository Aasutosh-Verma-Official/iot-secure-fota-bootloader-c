"""
ed25519_ref.py - Pure-Python RFC 8032 Ed25519 reference signer and verifier.
Zero external crypto dependencies (uses Python stdlib hashlib.sha512 only).
Used to cross-verify the compiled C99 Ed25519 implementation independently.

Author: Aasutosh Verma (MIT License)
"""
from __future__ import annotations

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * I) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


BY = (4 * pow(5, P - 2, P)) % P
BX = _recover_x(BY, 0)
assert BX is not None
BASE = (BX, BY, 1, (BX * BY) % P)
IDENT = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalar_mult(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = IDENT
    addend = pt
    while s > 0:
        if s & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        s >>= 1
    return res


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    xn = (x * zi) % P
    yn = (y * zi) % P
    val = yn | ((xn & 1) << 255)
    return val.to_bytes(32, "little")


def _decode_point(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    val = int.from_bytes(enc, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return _encode_point(_scalar_mult(a, BASE))


def sign(msg: bytes, seed: bytes, pubkey: bytes | None = None) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if pubkey is None:
        pubkey = public_key_from_seed(seed)
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])

    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    r_enc = _encode_point(_scalar_mult(r, BASE))
    k = int.from_bytes(hashlib.sha512(r_enc + pubkey + msg).digest(), "little") % L
    s = (r + k * a) % L
    return r_enc + s.to_bytes(32, "little")


def verify(sig: bytes, msg: bytes, pubkey: bytes) -> bool:
    if len(sig) != 64 or len(pubkey) != 32:
        return False
    r_enc = sig[:32]
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    a_pt = _decode_point(pubkey)
    r_pt = _decode_point(r_enc)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + pubkey + msg).digest(), "little") % L
    lhs = _scalar_mult(s, BASE)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _encode_point(lhs) == _encode_point(rhs)
