# wallet-verify

Independent, keyless checks that a wallet page's output depends only on what it says it depends on.

**How strong is each claim?** Each claim below carries an evidence label (published known answers, cross-check with a
reference library, recomputed by our own code, own cases, ran once, read from source), explained in
[EVIDENCE.md](EVIDENCE.md). [receipts.tsv](receipts.tsv) gives, for each claim, the exact command that reproduces it
and what it printed when we last ran it.

**Entropy probe.** Loads the page in real browsers with a script injected before any of the page's own code. The script
records every read of a source that could make the output vary, and replaces the randomness and clock sources with
deterministic ones:

- randomness: `crypto.getRandomValues`, `crypto.randomUUID`, `Math.random`, Web Crypto key generation;
- clocks and place: `Date`, `performance.now`, `Event.timeStamp`, time zone and locale reads;
- fingerprinting surfaces (the [EFF Cover Your Tracks](https://coveryourtracks.eff.org/) list and more): navigator,
  screen and window properties, canvas, WebGL, audio, fonts, storage, cookies;
- network and other contexts: `fetch`, XHR, WebSocket, WebRTC, beacons, workers. Every request to anything but the page
  itself is blocked and recorded.

It then holds the page's declared entropy fixed and changes one thing at a time: the clock (including dates years
apart), time zone, language, window size, pixel density, a separate seed for `Math.random`, and the browser (Chromium,
and Firefox with `privacy.resistFingerprinting`, the setting Tor Browser uses). If the output changes, the page depends
on something besides its inputs and its entropy, and the report names which change did it and which output fields
moved.

*Evidence: own cases. A fixture page that cheats in each of these ways (clock, rare dates, time zone, language, window
size, pixel density, `Math.random`, network) must be caught; these are the known-bad gates. The rest of the list
above: read from source.*

**Formula check.** Because the probe chose every random byte the page received, a page whose output follows a published
formula can be recomputed independently and compared. `wallet_verify/formula.py` does this for Shamir sections over
GF(2^8) (polynomial 0x11b). *Evidence: published known answers (FIPS-197) and own cases, including tampered sections
that must fail.*

## What it does not prove

- It tests the inputs and environments it was given. A page that leaks only for some secrets (for example, only when
  the phrase has a certain property) is not ruled out by testing; reading the code and a published, checkable
  derivation for the coefficients close that gap.
- It sees the page's main window and frames. A page that starts a worker is reported (`new Worker`), but the probe does
  not run inside it.
- It is not a security audit.

## Use

```
pip install playwright pytest
playwright install chromium firefox   # the browser builds matching your Playwright
python3 -m pytest                  # fixture pages that cheat in each way must be caught; a clean page must pass
python3 targets/chlohen_tnwg.py PAGE.html CSP.txt OUT/
```

`check(page, adapter, csp=..., ready=...)` runs any page; the adapter drives the page and returns its output as JSON.
The probe also records every WebAssembly module's imports: a module that imports nothing can't reach a clock,
randomness or the network on its own.

## ChloHen TNWG

```
python3 targets/chlohen_tnwg.py PAGE.html CSP.txt OUT/                 # probe + formula check, two wallets
python3 targets/chlohen_tnwg_bulk.py PAGE.html CSP.txt OUT/ 100000     # random phrases and coefficients into the core
python3 targets/chlohen_tnwg_addresses.py PAGE.html CSP.txt OUT/ 20000 DERIVE   # whole output vs zcash_keys
```

The bulk checks call the page's WebAssembly core directly (it has no imports, so it is a pure function of what the page
passes in). Every section must equal the Shamir split with exactly the given coefficients; every key and address must
equal `zcash_keys`' own (DERIVE: `tools/derive`, built with `cargo build --release`, prints them for a BIP 39 seed straight from `zcash_keys` 0.17.0); every other field must
be its fixed value or its documented hash, with no extra keys. Results for 0.4.7 (SHA-256 `9e34ed9c…12d8`), run on
20 Dec 2026: 100,000 and 20,000 random phrases, 0 failures. The output files of that run weren't kept in this
repository; the commands above reproduce it, and the fixture tests in `tests/` are what CI runs.

*Evidence: sections recomputed by our own code; keys and addresses cross-checked with `zcash_keys` 0.17.0. The 20 Dec
run: ran once, output not kept. A re-run on 21 Dec gave the same result (100,000 and 20,000 phrases, 0 failures); its
summaries and the page's CSP are in [receipts/chlohen-tnwg-0.4.7/](receipts/chlohen-tnwg-0.4.7/).*
