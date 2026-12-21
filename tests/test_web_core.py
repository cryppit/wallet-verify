"""The browser verifier's own arithmetic (web/src/core.js), checked against independent references: Python's hashlib
for BLAKE2b and PBKDF2, wallet_verify/formula.py for Shamir and the probe's random stream, and the BIP 39 English
wordlist's published SHA-256. core.js runs in Node here exactly as it is inlined into the page."""
import hashlib
import json
import secrets
import os
import subprocess
import unicodedata
from pathlib import Path

import pytest

from wallet_verify.formula import check_sections, entropy_stream, split

ROOT = Path(__file__).resolve().parents[1]
WORDS = (ROOT / "web/vendor/bip39-english.txt").read_text().split()

RUNNER = r"""
const fs = require("fs"), vm = require("vm");
const ctx = { crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, console };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
const WV = ctx.WV, req = JSON.parse(fs.readFileSync(0, "utf8"));
const h = WV.hex, b = WV.unhex;
(async () => {
  const out = {};
  for (const [k, [op, ...a]] of Object.entries(req)) {
    if (op === "blake2b") out[k] = h(WV.blake2b(b(a[0]), a[1], new TextEncoder().encode(a[2])));
    else if (op === "split") out[k] = WV.split(b(a[0]), a[1], a[2], b(a[3])).map(([x, y]) => [x, h(y)]);
    else if (op === "combine") out[k] = h(WV.combine(a[0].map(([x, y]) => [x, b(y)])));
    else if (op === "stream") out[k] = h(WV.entropyStream(a[0], a[1]));
    else if (op === "check") out[k] = WV.checkSections(a[0].map(([x, y]) => [x, b(y)]), a[1], b(a[2]), a[3] === null ? null : b(a[3]));
    else if (op === "phrase") out[k] = await WV.phraseOf(b(a[0]), a[1]);
    else if (op === "seed") out[k] = h(await WV.bip39Seed(a[0]));
    else if (op === "fp") out[k] = h(WV.seedFingerprint(b(a[0])));
    else if (op === "sha256") out[k] = h(await WV.sha256(new TextEncoder().encode(a[0])));
  }
  process.stdout.write(JSON.stringify(out));
})();
"""


def node(req: dict) -> dict:
    p = subprocess.run(["node", "-e", RUNNER, str(ROOT / "web/src/core.js")], input=json.dumps(req),
                       capture_output=True, text=True, check=True)
    return json.loads(p.stdout)


def phrase_of(entropy: bytes) -> str:
    bits = int.from_bytes(entropy, "big") << 8 | hashlib.sha256(entropy).digest()[0]
    return " ".join(WORDS[(bits >> (11 * (23 - i))) & 0x7FF] for i in range(24))


def test_wordlist_is_bip39_english():
    raw = (ROOT / "web/vendor/bip39-english.txt").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def test_blake2b_matches_hashlib_including_personalization():
    cases = {}
    want = {}
    for i, n in enumerate([0, 1, 3, 127, 128, 129, 255, 256, 1000]):
        data = secrets.token_bytes(n)
        for size, person in [(64, ""), (32, "Zcash_HD_Seed_FP"), (32, ""), (20, "ZcashAbcdefghijk")]:
            k = f"{i}-{size}-{person}"
            cases[k] = ["blake2b", data.hex(), size, person]
            want[k] = hashlib.blake2b(data, digest_size=size, person=person.encode()).hexdigest()
    assert node(cases) == want


def test_shamir_split_and_combine_match_formula_py():
    req, want = {}, {}
    for i, (total, need) in enumerate([(3, 2), (5, 3), (1, 1), (4, 4)]):
        secret, coef = secrets.token_bytes(32), secrets.token_bytes(32 * (need - 1))
        sp = split(secret, total, need, coef)
        req[f"s{i}"] = ["split", secret.hex(), total, need, coef.hex()]
        want[f"s{i}"] = [[x, y.hex()] for x, y in sp]
        req[f"c{i}"] = ["combine", [[x, y.hex()] for x, y in sp[:need]]]
        want[f"c{i}"] = secret.hex()
    assert node(req) == want


def test_entropy_stream_matches_the_probe_and_formula_py():
    got = node({f"{seed}": ["stream", seed, 256] for seed in (1, 2, 99, 0xFFFFFFFF)})
    assert got == {f"{seed}": entropy_stream(seed, 256).hex() for seed in (1, 2, 99, 0xFFFFFFFF)}


def test_check_sections_passes_honest_sections_and_fails_tampered_ones():
    fed = entropy_stream(7, 256)
    secret = bytes(32)
    coef = fed[64:96]  # the page's second 32-byte read
    secs = split(secret, 3, 2, coef)
    enc = [[x, y.hex()] for x, y in secs]
    bad = [list(s) for s in enc]
    bad[2][1] = bad[2][1][:-2] + format(int(bad[2][1][-2:], 16) ^ 1, "02x")
    other = [[x, y.hex()] for x, y in split(bytes([1]) + bytes(31), 3, 2, coef)]
    out = node({"ok": ["check", enc, 2, fed.hex(), secret.hex()], "bit": ["check", bad, 2, fed.hex(), secret.hex()],
                "secret": ["check", other, 2, fed.hex(), secret.hex()], "nosecret": ["check", enc, 2, fed.hex(), None]})
    py = check_sections(secs, 2, fed, secret)
    assert out["ok"]["pass"] is True and out["ok"]["coef_offset"] == py["coef_offset"] == 64
    assert out["bit"]["pass"] is False
    assert out["secret"]["pass"] is False
    assert out["nosecret"]["pass"] is True


def test_phrase_seed_and_fingerprint_match_bip39_and_zip32():
    ents = [bytes(32), b"\xff" * 32, secrets.token_bytes(32)]
    req, want = {}, {}
    for i, e in enumerate(ents):
        p = phrase_of(e)
        seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", p).encode(), b"mnemonic", 2048)
        req[f"p{i}"] = ["phrase", e.hex(), WORDS]
        want[f"p{i}"] = p
        req[f"s{i}"] = ["seed", p]
        want[f"s{i}"] = seed.hex()
        req[f"f{i}"] = ["fp", seed.hex()]
        want[f"f{i}"] = hashlib.blake2b(bytes([len(seed)]) + seed, digest_size=32, person=b"Zcash_HD_Seed_FP").hexdigest()
    assert want["p0"] == " ".join(["abandon"] * 23 + ["art"])
    assert node(req) == want


# ---- Known-answer keys table (web/data/known-keys.json), made by web/known_keys.py with tools/derive (zcash_keys).
KEYS = ROOT / "web/data/known-keys.json"


def test_known_keys_table_shape():
    t = json.loads(KEYS.read_text())
    assert t["count"] == len(t["digests"]) == 1000
    assert all(len(d) == 32 and int(d, 16) >= 0 for d in t["digests"])
    assert len(set(t["digests"])) == 1000
    assert "zcash_keys 0.17.0" in t["reference"]


def test_known_keys_entropy_rule_matches_the_table_note():
    import sys
    sys.path.insert(0, str(ROOT / "web"))
    import known_keys
    assert known_keys.entropy(0) == hashlib.sha256(b"wallet-verify known keys 0").digest()
    assert known_keys.phrase(bytes(32)) == " ".join(["abandon"] * 23 + ["art"])


@pytest.mark.skipif(not os.environ.get("WALLET_VERIFY_DERIVE"), reason="set WALLET_VERIFY_DERIVE to a built tools/derive")
def test_known_keys_table_regenerates_from_zcash_keys():
    import sys
    sys.path.insert(0, str(ROOT / "web"))
    import known_keys
    t = json.loads(KEYS.read_text())
    for i in (0, 1, 499, 999):
        assert known_keys.digest(os.environ["WALLET_VERIFY_DERIVE"], i) == t["digests"][i]
