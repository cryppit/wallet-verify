"""Independent re-implementation of what a Shamir-section page should output, given the random bytes the probe fed it.

`entropy_stream` reproduces the probe's deterministic crypto.getRandomValues bytes (splitmix32, little-endian words,
each call starting on a fresh word). `split`/`combine` are Shamir secret sharing over GF(2^8) with the AES polynomial
0x11b, one polynomial per secret byte, written from the arithmetic rather than copied from any wallet's code."""
from __future__ import annotations

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x ^= (_x << 1) ^ (0x11B if _x & 0x80 else 0)
    _x &= 0xFF
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def gmul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def gdiv(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    return 0 if a == 0 else _EXP[(_LOG[a] + 255 - _LOG[b]) % 255]


def split(secret: bytes, total: int, need: int, coef: bytes) -> list[tuple[int, bytes]]:
    """Sections x = 1..total; byte b uses y = s_b + a_1 x + ... + a_{need-1} x^{need-1}, a_i = coef[b*(need-1) + i - 1]."""
    k = need - 1
    if len(coef) != len(secret) * k:
        raise ValueError("need (need-1) coefficient bytes per secret byte")
    out = []
    for x in range(1, total + 1):
        y = bytearray()
        for b, s in enumerate(secret):
            acc = 0
            for a in reversed(coef[b * k:(b + 1) * k]):
                acc = gmul(acc, x) ^ a
            y.append(gmul(acc, x) ^ s)
        out.append((x, bytes(y)))
    return out


def combine(points: list[tuple[int, bytes]]) -> bytes:
    """Lagrange interpolation at 0."""
    n = len(points[0][1])
    out = bytearray(n)
    for i, (xi, yi) in enumerate(points):
        li = 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                li = gmul(li, gdiv(xj, xj ^ xi))
        for b in range(n):
            out[b] ^= gmul(yi[b], li)
    return bytes(out)


def entropy_stream(seed: int, n: int) -> bytes:
    """The bytes the probe hands out for crypto.getRandomValues with this seed, for calls whose sizes are multiples of 4."""
    s = seed & 0xFFFFFFFF
    out = bytearray()
    while len(out) < n:
        s = (s + 0x9E3779B9) & 0xFFFFFFFF
        z = s
        z = ((z ^ (z >> 16)) * 0x85EBCA6B) & 0xFFFFFFFF
        z = ((z ^ (z >> 13)) * 0xC2B2AE35) & 0xFFFFFFFF
        z ^= z >> 16
        out += z.to_bytes(4, "little")
    return bytes(out[:n])


def check_sections(sections: list[tuple[int, bytes]], need: int, fed: bytes, secret: bytes | None = None) -> dict:
    """Do these sections come from exactly one polynomial per byte whose coefficients are a contiguous run of the fed
    random bytes (and, if given, whose constant term is `secret`)? Returns the findings, each a plain sentence."""
    total = len(sections)
    recovered = combine(sections[:need])
    k = need - 1
    findings: dict = {"recovered_secret_hex": recovered.hex(), "checks": []}

    def ok(cond: bool, text: str):
        findings["checks"].append({"pass": bool(cond), "check": text})

    if secret is not None:
        ok(recovered == secret, "the secret rebuilt from the sections is the test phrase's own entropy")
    # Solve for the coefficients from need points (x = 1..need) and compare with the fed bytes.
    coef = None
    if k == 0:
        ok(all(y == recovered for _, y in sections), "1-of-n: every section is the secret itself")
    else:
        for off in range(0, len(fed) - len(recovered) * k + 1, 4):
            cand = fed[off:off + len(recovered) * k]
            if split(recovered, total, need, cand) == sections:
                coef, findings["coef_offset"] = cand, off
                break
        ok(coef is not None, f"every section equals the Shamir split of that secret with coefficients taken "
                             f"directly from the random bytes the page was given ({len(recovered) * k} bytes)")
    findings["pass"] = all(c["pass"] for c in findings["checks"])
    return findings
