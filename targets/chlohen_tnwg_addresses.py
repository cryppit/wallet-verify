"""Address check of the ChloHen TNWG core against an independent derivation (zcash_keys, built separately): for random
seed phrases plus the all-zero and all-one phrases, the page's keys and addresses must equal zcash_keys' own. A core
that printed different addresses for some secrets would fail for any secret that triggers it.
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


def run(page):
    words = page.evaluate("() => TNWG.call({ op: 'wordlist' }).words")
    cases = [bytes(32), b"\xff" * 32] + [secrets.token_bytes(32) for _ in range(N - 2)]
    failures, t0 = [], time.time()
    for ent in cases:
        phrase = phrase_of(ent, words)
        p = page.evaluate("(r) => TNWG.call(r)", {"op": "new", "network": "testnet", "accept_unaudited": False, "need": 2,
                                                  "total": 3, "holders": {}, "count": 2, "created": 1797724800,
                                                  "coef": secrets.token_hex(32), "phrase": phrase})["public"]
        d = derive(phrase)
        got = {"ufvk": p["ufvk"], "uivk": p["uivk"], "t0": p["transparent_index0"],
               "addr": [[str(a["index"]), a["unified"]] for a in p["addresses"]],
               "recv": [[str(a["index"]), a["sapling"], a["transparent"], str(a["has_orchard"]).lower()] for a in p["addresses"]]}
        want = {"ufvk": d["ufvk"], "uivk": d["uivk"], "t0": d["t0"], "addr": d["addr"], "recv": d["recv"]}
        if got != want:
            failures.append({"entropy": ent.hex(), "diff": [k for k in got if got[k] != want[k]]})
    return {"cases": len(cases), "failure_count": len(failures), "failures": failures[:20], "seconds": round(time.time() - t0, 1)}


OUT.mkdir(parents=True, exist_ok=True)
r = check(PAGE, run, csp=CSP, ready=READY, dimensions=[], timeout_ms=120_000)
res = r.baseline_output
res.update({"page_sha256": r.sha256, "nonlocal_requests": r.nonlocal_requests, "page_errors": r.page_errors})
(OUT / f"addresses-{N}.json").write_text(json.dumps(res, indent=1))
print(json.dumps({k: res[k] for k in ("cases", "failure_count", "seconds", "nonlocal_requests")}))
