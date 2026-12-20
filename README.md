# wallet-verify

Independent, keyless checks that a wallet page's output depends only on what it says it depends on.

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

**Formula check.** Because the probe chose every random byte the page received, a page whose output follows a published
formula can be recomputed independently and compared. `wallet_verify/formula.py` does this for Shamir sections over
GF(2^8) (polynomial 0x11b).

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
