"""Whole-output check of the ChloHen TNWG core: for random seed phrases (plus the all-zero and all-one phrases) and
random coefficients, every byte the core returns must be accounted for. Keys and addresses must equal zcash_keys' own
(built separately); the seed fingerprint is the ZIP 32 fingerprint; each section is the Shamir split with exactly the
given coefficients; each section check is the SHA-256 of its section; every other field is the fixed value; and no
file holds any key beyond those. A core that changed or added anything for some secrets fails for any that trigger it.
Usage: python3 targets/chlohen_tnwg_addresses.py PAGE.html CSP.txt OUT_DIR N DERIVE_BIN"""
import hashlib
import json
import secrets
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wallet_verify import check  # noqa: E402
from wallet_verify.formula import split  # noqa: E402

PAGE, CSP, OUT, N, DERIVE = Path(sys.argv[1]), Path(sys.argv[2]).read_text().strip(), Path(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
READY = "() => document.body && document.body.dataset.state === 'ready'"


def phrase_of(entropy: bytes, words: list[str]) -> str:
    bits = int.from_bytes(entropy, "big") << 8 | hashlib.sha256(entropy).digest()[0]
    return " ".join(words[(bits >> (11 * (23 - i))) & 0x7FF] for i in range(24))


def derive(phrase: str) -> dict:
    seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", phrase).encode(), b"mnemonic", 2048)
    out = subprocess.run([DERIVE], input=seed.hex(), capture_output=True, text=True, check=True).stdout.splitlines()
    d = {"addr": [], "recv": []}
    for line in out:
        k, rest = line.split(" ", 1)
        if k in ("addr", "recv"):
            d[k].append(rest.split(" "))
        else:
            d[k] = rest
    return d


FIXED = {"format": "chlohen-tnwg-public-1", "section_format": "chlohen-tnwg-section-1",
         "tool": "chlohen-tnwg-web 0.4.7 (zcash_keys 0.17.0, offline browser)"}


def run(page):
    words = page.evaluate("() => TNWG.call({ op: 'wordlist' }).words")
    cases = [bytes(32), b"\xff" * 32] + [secrets.token_bytes(32) for _ in range(N - 2)]
    failures, t0 = [], time.time()
    PUB = {"format", "network", "coin_type", "seed_fingerprint", "need", "total", "sections", "holders", "account", "ufvk",
           "uivk", "addresses", "transparent_index0", "created", "tool", "randomness"}
    SEC = {"format", "network", "seed_fingerprint", "x", "need", "total", "holder", "y"}
    for ent in cases:
        phrase = phrase_of(ent, words)
        coef = secrets.token_bytes(32)
        m = page.evaluate("(r) => TNWG.call(r)", {"op": "new", "network": "testnet", "accept_unaudited": False, "need": 2,
                                                  "total": 3, "holders": {}, "count": 2, "created": 1797724800,
                                                  "coef": coef.hex(), "phrase": phrase})
        p, secs = m["public"], m["sections"]
        d = derive(phrase)
        seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", phrase).encode(), b"mnemonic", 2048)
        fp = hashlib.blake2b(bytes([len(seed)]) + seed, digest_size=32, person=b"Zcash_HD_Seed_FP").hexdigest()
        expect_secs = {x: y.hex() for x, y in split(ent, 3, 2, coef)}
        checks = {str(x): hashlib.sha256(b"chlohen-tnwg-share-1|" + fp.encode() + b"|" + bytes([x]) + b"|" + bytes.fromhex(y)).hexdigest()
                  for x, y in expect_secs.items()}
        got = {"keys": sorted(m), "dice_record": m.get("dice_record"), "pub_keys": sorted(p), "ufvk": p["ufvk"], "uivk": p["uivk"], "t0": p["transparent_index0"],
               "addr": [[str(a["index"]), a["unified"]] for a in p["addresses"]],
               "recv": [[str(a["index"]), a["sapling"], a["transparent"], str(a["has_orchard"]).lower()] for a in p["addresses"]],
               "addr_keys": [sorted(a) for a in p["addresses"]], "fingerprint": p["seed_fingerprint"], "section_checks": p["sections"],
               "fixed": [p["format"], p["network"], p["coin_type"], p["need"], p["total"], p["holders"], p["account"], p["created"],
                         p["tool"], p["randomness"]],
               "sections": [[sorted(s), s["format"], s["network"], s["seed_fingerprint"], s["x"], s["need"], s["total"], s["holder"],
                             s["y"]] for s in secs]}
        want = {"keys": ["dice_record", "public", "sections"], "dice_record": "", "pub_keys": sorted(PUB), "ufvk": d["ufvk"], "uivk": d["uivk"], "t0": d["t0"],
                "addr": d["addr"], "recv": d["recv"],
                "addr_keys": [sorted({"index", "unified", "transparent", "sapling", "has_orchard"})] * 2,
                "fingerprint": fp, "section_checks": checks,
                "fixed": [FIXED["format"], "testnet", 1, 2, 3, {}, 0, 1797724800, FIXED["tool"], {"source": "existing-phrase"}],
                "sections": [[sorted(SEC), FIXED["section_format"], "testnet", fp, x, 2, 3, "", y] for x, y in expect_secs.items()]}
        if got != want:
            failures.append({"entropy": ent.hex(), "diff": [k for k in got if got[k] != want[k]]})
    return {"cases": len(cases), "failure_count": len(failures), "failures": failures[:20], "seconds": round(time.time() - t0, 1)}


OUT.mkdir(parents=True, exist_ok=True)
r = check(PAGE, run, csp=CSP, ready=READY, dimensions=[], timeout_ms=120_000)
res = r.baseline_output
res.update({"page_sha256": r.sha256, "nonlocal_requests": r.nonlocal_requests, "page_errors": r.page_errors})
(OUT / f"addresses-{N}.json").write_text(json.dumps(res, indent=1))
print(json.dumps({k: res[k] for k in ("cases", "failure_count", "seconds", "nonlocal_requests")}))
