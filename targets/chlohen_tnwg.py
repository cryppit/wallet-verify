"""ChloHen TNWG offline page: split a known test phrase (and a dice wallet) into sections and record the public file
and the sections. Usage: python3 targets/chlohen_tnwg.py PAGE.html CSP.txt OUT_DIR"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wallet_verify import check  # noqa: E402
from wallet_verify.report import markdown  # noqa: E402
from wallet_verify.formula import check_sections, entropy_stream  # noqa: E402

PAGE, CSP, OUT = Path(sys.argv[1]), Path(sys.argv[2]).read_text().strip(), Path(sys.argv[3])
ABANDON = " ".join(["abandon"] * 23 + ["art"])  # public BIP 39 test phrase: never holds funds
DICE = "3 1 4 1 5 2 6 5 3 5 6 2 4 6 4 3 3 2 1 6 4 2 6 4 3 3 1 2 5 1 6 1 3 4 5 6 1 2 3 4"
READY = "() => document.body && document.body.dataset.state === 'ready'"


def phrase_2of3(page):
    page.evaluate("(p) => TNWG.setPhrase(p)", ABANDON)
    page.evaluate("([t, n]) => TNWG.setSections(t, n)", [3, 2])
    made = page.evaluate("() => TNWG.make()")
    return {"public": made["public"], "sections": made["sections"]}


def dice_2of3(page):
    page.evaluate("() => TNWG.setMode('dice')")
    page.evaluate("(t) => TNWG.setThrows(t)", DICE)
    page.evaluate("([t, n]) => TNWG.setSections(t, n)", [3, 2])
    made = page.evaluate("() => TNWG.make()")
    return {"public": made["public"], "sections": made["sections"]}


OUT.mkdir(parents=True, exist_ok=True)
results = {}
for name, adapter in [("phrase-2of3", phrase_2of3), ("dice-2of3", dice_2of3)]:
    r = results[name] = check(PAGE, adapter, csp=CSP, ready=READY, timeout_ms=90_000)
    (OUT / f"{name}.json").write_text(json.dumps(r.to_json(), indent=1, default=str))
    print(name, "deterministic" if r.deterministic else f"VARIES WITH {sorted(r.varies_with)}",
          "| sources:", r.sources, "| non-local requests:", r.nonlocal_requests, "| errors:", len(r.page_errors))
# The card prints its creation time: the one field documented to follow the clock.
report = markdown("ChloHen TNWG: entropy probe", results, allowed={"now": {"public.created"}})

# Formula check: since the probe chose every random byte, recompute what each section must be and compare.
# The test phrase (abandon x23 + art) has 32 zero bytes of BIP 39 entropy, so its secret is known in advance.
report += "\n## Formula check\n\nThe probe chose every random byte the page received, so each section can be recomputed " \
          "independently (Shamir over GF(2^8), polynomial 0x11b, re-implemented from the arithmetic) and compared.\n\n"
formula = {}
for name, adapter, secret in [("phrase-2of3", phrase_2of3, bytes(32)), ("dice-2of3", dice_2of3, None)]:
    for seed in (1, 2):
        r = results[name] if seed == 1 else check(PAGE, adapter, csp=CSP, ready=READY, entropy_seed=seed,
                                                    dimensions=["repeat"], timeout_ms=90_000)
        secs = [(s_["x"], bytes.fromhex(s_["y"])) for s_ in r.baseline_output["sections"]]
        f = formula[f"{name} seed {seed}"] = check_sections(secs, need=2, fed=entropy_stream(seed, 256), secret=secret)
        report += f"- **{name}, entropy seed {seed}: {'PASS' if f['pass'] else 'FAIL'}**"
        report += f" (coefficients = random bytes {f.get('coef_offset')}..{f.get('coef_offset', 0) + 31}).\n"
        for c in f["checks"]:
            report += f"  - {'yes' if c['pass'] else 'NO'}: {c['check']}\n"
(OUT / "formula.json").write_text(json.dumps(formula, indent=1))
(OUT / "REPORT.md").write_text(report)
print("formula:", {k: v["pass"] for k, v in formula.items()})
