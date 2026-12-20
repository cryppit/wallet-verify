"""Bulk formula check of the ChloHen TNWG core: random seed phrases and random coefficients go straight into the
page's own WebAssembly core (TNWG.call op "new", the call the Make button makes), and every section that comes back
must be the Shamir split of that phrase's entropy with exactly those coefficients. A core that leaked key bits into the
sections only for some secrets would fail here for any secret that triggers it.
Usage: python3 targets/chlohen_tnwg_bulk.py PAGE.html CSP.txt OUT_DIR N"""
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wallet_verify import check  # noqa: E402
from wallet_verify.formula import split  # noqa: E402

PAGE, CSP, OUT, N = Path(sys.argv[1]), Path(sys.argv[2]).read_text().strip(), Path(sys.argv[3]), int(sys.argv[4])
READY = "() => document.body && document.body.dataset.state === 'ready'"
SHAPES = [(3, 2), (5, 3), (1, 1)]  # (total, need)
BATCH = 50


def phrase_of(entropy: bytes, words: list[str]) -> str:
    """BIP 39: 256 bits of entropy + the first 8 bits of its SHA-256, in 11-bit words."""
    bits = int.from_bytes(entropy, "big") << 8 | hashlib.sha256(entropy).digest()[0]
    return " ".join(words[(bits >> (11 * (23 - i))) & 0x7FF] for i in range(24))


def bulk(page):
    words = page.evaluate("() => TNWG.call({ op: 'wordlist' }).words")
    assert len(words) == 2048
    assert phrase_of(bytes(32), words) == " ".join(["abandon"] * 23 + ["art"])
    assert phrase_of(b"\xff" * 32, words) == " ".join(["zoo"] * 23 + ["vote"])
    cases = [bytes(32), b"\xff" * 32] + [secrets.token_bytes(32) for _ in range(N - 2)]
    failures, done, t0 = [], 0, time.time()
    for start in range(0, len(cases), BATCH):
        reqs = []
        for i, ent in enumerate(cases[start:start + BATCH]):
            total, need = SHAPES[(start + i) % len(SHAPES)]
            coef = secrets.token_bytes(32 * (need - 1))
            reqs.append({"ent": ent.hex(), "coef": coef.hex(), "total": total, "need": need,
                         "req": {"op": "new", "network": "testnet", "accept_unaudited": False, "need": need, "total": total,
                                 "holders": {}, "count": 1, "created": 1797724800, "coef": coef.hex(),
                                 "phrase": phrase_of(ent, words)}})
        outs = page.evaluate("(rs) => rs.map((r) => { const o = TNWG.call(r.req); return o.error ? { error: o.message || o.error }"
                             " : { sections: o.sections.map((s) => [s.x, s.y]) }; })", reqs)
        for r, o in zip(reqs, outs):
            expect = [[x, y.hex()] for x, y in split(bytes.fromhex(r["ent"]), r["total"], r["need"], bytes.fromhex(r["coef"]))]
            if "error" in o or o["sections"] != expect:
                failures.append({"entropy": r["ent"], "coef": r["coef"], "shape": [r["total"], r["need"]], "got": o})
        done += len(reqs)
    return {"cases": done, "failures": failures[:20], "failure_count": len(failures), "seconds": round(time.time() - t0, 1)}


OUT.mkdir(parents=True, exist_ok=True)
r = check(PAGE, bulk, csp=CSP, ready=READY, dimensions=[], timeout_ms=120_000)
res = r.baseline_output
res.update({"page_sha256": r.sha256, "wasm_modules": r.runs["baseline"]["wasm_modules"], "sources": r.sources,
            "nonlocal_requests": r.nonlocal_requests, "page_errors": r.page_errors})
(OUT / f"bulk-{N}.json").write_text(json.dumps(res, indent=1))
print(json.dumps({k: res[k] for k in ("cases", "failure_count", "seconds", "wasm_modules", "nonlocal_requests")}))
