# How strong is each claim

Every claim in the README carries one of these labels. A claim gets the label of the evidence actually behind it, never
a stronger one. When a claim rests on two kinds of evidence, it gets both.

- **Published known answers**: matches values published by someone else (the GF(2^8) examples in FIPS-197).
- **Cross-check with a reference library**: the page's output equals what a separate, widely used library computes
  from the same inputs (`zcash_keys` 0.17.0 for keys and addresses, through `tools/derive`).
- **Recomputed by our own code**: our own re-implementation (`wallet_verify/formula.py`, Shamir over GF(2^8)) gives
  the same result as the page.
- **Own cases**: tests we wrote ourselves, mostly small fixture pages in `tests/fixtures/`.
- **Ran once, output not kept**: a run happened, but its output is not in this repository.
- **Read from source, not run**: you can check it by reading the code or a file, not by running a command.

**Known-bad gates.** A checker that never says no proves nothing. Each fixture page in `tests/fixtures/` cheats in one
known way (reads the clock, the time zone, the language, the window size, the pixel density or `Math.random`; calls
the network; leaks only on some dates). The probe must catch each one and name the cause, and must pass the clean
page. `tests/test_formula.py` does the same for the formula check: a section with one bit changed, coefficients the
page chose itself, or a different secret must all fail. CI runs these on every push.

**Receipts.** [receipts.tsv](receipts.tsv) has one row per README claim: the claim, its label, the exact command (run
from the repository root), the result we saw, the date and the commit. The rows dated 21 Dec 2026 were run on top of
commit 7b0c2ec with the files of the commit that added the table, on macOS arm64 with Python 3.13 and Playwright
1.59.0. The browsers were the newest builds already on that machine (Chromium headless shell 1255, Firefox 1572),
chosen with `WALLET_VERIFY_USE_CACHE=1`; CI uses Playwright's own builds on Ubuntu 24.04.

**The ChloHen rows** need two files this repository does not ship, because they are another project's: the ChloHen
TNWG 0.4.7 offline page (`PAGE.html`; `shasum -a 256` must print `9e34ed9c…12d8`) and its Content-Security-Policy,
which 0.4.7 ships as a meta tag (copied to `receipts/chlohen-tnwg-0.4.7/csp.txt`). The address check also needs
`tools/derive` built (`cargo build --release`). On 21 Dec it used a copy built on 19 Dec from the same source and
lock file, because a fresh build needs crate downloads. The summaries of the 21 Dec runs are in
`receipts/chlohen-tnwg-0.4.7/`.
