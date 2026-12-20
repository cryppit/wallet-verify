"""The Python side of the formula check must agree with the probe and with GF(2^8) as Shamir sections use it."""
from pathlib import Path

from wallet_verify import check
from wallet_verify.formula import combine, entropy_stream, gdiv, gmul, split

FIX = Path(__file__).parent / "fixtures"


def test_entropy_stream_matches_the_bytes_the_browser_received():
    r = check(FIX / "bytes.html", entropy_seed=7, dimensions=["repeat"])
    assert r.baseline_output["hex"] == entropy_stream(7, 64).hex()


def test_gf256_known_answers():
    # AES field (0x11b): 0x53 and 0xCA are inverses; 0x57 * 0x83 = 0xC1 (FIPS-197 section 4.2)
    assert gmul(0x53, 0xCA) == 0x01
    assert gmul(0x57, 0x83) == 0xC1
    assert gdiv(0xC1, 0x83) == 0x57


def test_split_and_combine_round_trip_and_degree():
    secret = bytes(range(32))
    coef = bytes((7 * i + 3) & 0xFF for i in range(64))  # need 3: two coefficients per byte
    sections = split(secret, total=5, need=3, coef=coef)
    assert [x for x, _ in sections] == [1, 2, 3, 4, 5]
    assert combine(sections[:3]) == secret
    assert combine([sections[4], sections[1], sections[3]]) == secret
    # a 1-of-n split has no coefficients: every section is the secret itself
    assert all(y == secret for _, y in split(secret, 3, 1, b""))


def test_check_sections_passes_honest_sections_and_catches_tampering():
    from wallet_verify.formula import check_sections
    fed = entropy_stream(1, 64)
    secret = bytes(32)
    honest = split(secret, 3, 2, fed[32:64])
    good = check_sections(honest, need=2, fed=fed, secret=secret)
    assert good["pass"] and good["coef_offset"] == 32
    # one y byte nudged: a hidden bit riding in a section
    x, y = honest[2]
    tampered = honest[:2] + [(x, y[:5] + bytes([y[5] ^ 1]) + y[6:])]
    assert not check_sections(tampered, need=2, fed=fed, secret=secret)["pass"]
    # coefficients the page chose itself instead of the bytes it was given
    chosen = split(secret, 3, 2, bytes(range(32)))
    assert not check_sections(chosen, need=2, fed=fed, secret=secret)["pass"]
    # the right coefficients but a different secret
    assert not check_sections(split(bytes([1]) * 32, 3, 2, fed[32:64]), need=2, fed=fed, secret=secret)["pass"]
