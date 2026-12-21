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

## In the browser, no install (web/)

`web/` builds one offline HTML file that runs the main checks in any browser: pick the wallet file, get PASS, FAIL or
UNKNOWN FILE with a checklist underneath. It is meant to sit next to each frozen wallet release (for example on
Arweave), so anyone can check the file they downloaded without Python.

```
python3 web/build.py            # writes web/dist/wallet-verify.html and prints its SHA-256
```

How it works: the page makes an empty frame, replaces that frame's randomness, clock, `Math.random` and WebAssembly
functions from outside, then writes the wallet file into the same frame unchanged (`document.open` keeps the frame's
window, so the replacements stay). The wallet's own security policy still applies, and so does the verifier's, which
lists only the script hashes of the wallet files it knows: a changed file isn't run at all. Then, like the harness, it
runs each wallet twice with the same randomness, once with other randomness, with the clock in 2000, 2027 and 2031,
with other `Math.random` values and at three window widths, and compares the output; recomputes every section (Shamir
over GF(2^8)) from the random bytes it handed out; and puts 200 random phrases through the wallet core, recomputing
the sections, the ZIP 32 seed fingerprint, the section checks and every fixed field in its own code. Keys and addresses
are checked against known answers: `web/known_keys.py` runs 1,000 fixed phrases through `tools/derive` (`zcash_keys`
0.17.0) and keeps a digest of each one's UFVK, UIVK, first two addresses with their receivers and transparent address
0 (`web/data/known-keys.json`, 38 KB); the page puts the same phrases through the wallet and compares. A same-origin page
can get around in-page replacements (a fresh frame has untouched functions), so the page looks for that and reports
it: a new frame, worker or pop-up, a read of a replaced function's source, or the randomness source no longer being
its own at the end. A built-in self-test runs seven small pages, six of which cheat in one way each (`Math.random`, the
clock, the window size, a fresh frame, the network, a leaking section); each must fail exactly the checks it should.

What it does not do, compared with the harness: it checks keys and addresses only for those 1,000 fixed, public
phrases, not for random ones (that needs a Zcash key deriver in the page itself); it doesn't vary the time zone, language or pixel density, or switch browsers (open it
in a second browser and compare the result code); and it covers fewer phrases. The harness stays the release gate.

Results for ChloHen TNWG 0.4.7 (SHA-256 `9e34ed9c…12d8`) on 21 Dec 2026, page opened from disk: PASS in Chromium
159, Firefox 159 and WebKit 26.6 (headless Playwright builds), the same result code `23f908bcc72f0f5c` in all three,
and the self-test passed in all three. In real Safari 26.5.2 on macOS, opened from disk by hand: PASS, same result
code, and the self-test passed (all seven pages as expected). Phones not tested yet. The wallet read `crypto.getRandomValues`
twice per wallet made (32 bytes at start-up, 32 for the section coefficients), called `Math.random` 21 times (for
its animations; it didn't change any output), and loaded one WebAssembly module with no imports.

*Evidence: the page's arithmetic (BLAKE2b, Shamir, BIP 39, PBKDF2 seed, fingerprint) cross-checked against Python's
`hashlib` and `wallet_verify/formula.py` in `tests/test_web_core.py`; the word list is the published BIP 39 list
(known SHA-256); the browser checks are own cases (`tests/test_web_page.py`, with the self-test pages as known-bad
gates). Keys and addresses: known answers from `zcash_keys` 0.17.0 for 1,000 fixed phrases (with one table entry
changed, the page reported exactly that phrase).*
