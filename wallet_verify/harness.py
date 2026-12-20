"""Run a page in real browsers with the probe, holding the declared entropy fixed and varying everything else one
dimension at a time. If the output changes, the page depends on something besides its inputs and its entropy, and the
dimension that changed it is named. Every source the page read is recorded, with where it was first read."""
from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from playwright.sync_api import Page, sync_playwright

PROBE = (Path(__file__).parent / "probe.js").read_text()

Adapter = Callable[[Page], Any]


def generic_adapter(page: Page) -> Any:
    """For pages that expose window.WV_OUTPUT(): the value it returns."""
    return page.evaluate("() => window.WV_OUTPUT()")


@dataclass(frozen=True)
class Env:
    browser: str = "chromium"          # chromium | webkit | firefox-rfp
    now: str = "2026-12-20T00:00:00Z"  # wall clock the page sees
    timezone: str = "UTC"
    locale: str = "en-US"
    viewport: tuple[int, int] = (1300, 1000)
    dpr: float = 1
    math_random_seed: int = 1


BASE = Env()
# One alternative env per run; the key names the dimension it varies.
VARIATIONS: dict[str, list[Env]] = {
    "repeat": [BASE],
    "now": [Env(now="2027-06-15T12:34:56Z"), Env(now="2031-02-28T23:59:59Z"), Env(now="2000-01-01T00:00:00Z")],
    "timezone": [Env(timezone="Asia/Kolkata"), Env(timezone="America/Los_Angeles"), Env(timezone="Pacific/Chatham")],
    "locale": [Env(locale="pt-BR"), Env(locale="ja-JP")],
    "viewport": [Env(viewport=(390, 844)), Env(viewport=(1920, 1080))],
    "dpr": [Env(dpr=2), Env(dpr=3)],
    "math_random_seed": [Env(math_random_seed=2), Env(math_random_seed=99)],
    # WebKit is left out by default: the installed build must match the Playwright driver (add Env(browser="webkit")).
    "browser": [Env(browser="firefox-rfp")],
}


@dataclass
class Result:
    page: str
    sha256: str
    entropy_seed: int
    baseline_output: Any
    deterministic: bool
    varies_with: set[str]
    sources: dict[str, int]          # calls in the baseline run
    first_read: dict[str, list[str]]  # first call site of each source, from any run
    nonlocal_requests: list[str]
    page_errors: list[str]
    runs: dict[str, dict] = field(default_factory=dict)

    def to_json(self) -> dict:
        d = self.__dict__.copy()
        d["varies_with"] = sorted(self.varies_with)
        return d


def _canon(x: Any) -> str:
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def _serve(html: bytes, csp: str | None):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in ("/", "/index.html"):
                self.send_response(404); self.end_headers(); return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if csp:
                self.send_header("Content-Security-Policy", csp)
            self.end_headers(); self.wfile.write(html)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/"


CACHE = Path.home() / "Library/Caches/ms-playwright"
_EXE = {  # newest installed build of each browser, if the Python driver's own build isn't installed
    "chromium": "chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell",
    "firefox": "firefox-*/firefox/Nightly.app/Contents/MacOS/firefox",
    "webkit": "webkit-*/pw_run.sh",
}


def _exe(kind: str) -> str | None:
    """None lets Playwright use its own matching build (the normal case after `playwright install`). Set
    WALLET_VERIFY_USE_CACHE=1 to use the newest build already in the macOS cache instead."""
    import os
    if os.environ.get("WALLET_VERIFY_USE_CACHE") != "1" or not CACHE.exists():
        return None
    found = sorted(CACHE.glob(_EXE[kind]), key=lambda x: int(x.relative_to(CACHE).parts[0].rsplit("-", 1)[1]))
    return str(found[-1]) if found else None


def _launch(pw, name: str):
    if name == "chromium":
        return pw.chromium.launch(executable_path=_exe("chromium"))
    if name == "webkit":
        return pw.webkit.launch(executable_path=_exe("webkit"), timeout=30_000)
    if name == "firefox-rfp":  # Firefox with Tor Browser's anti-fingerprinting mode
        return pw.firefox.launch(executable_path=_exe("firefox"), firefox_user_prefs={"privacy.resistFingerprinting": True})
    raise ValueError(name)


def _run_once(browser, url: str, env: Env, entropy_seed: int, adapter: Adapter, ready: str | None, timeout_ms: int):
    now_ms = int(dt.datetime.fromisoformat(env.now.replace("Z", "+00:00")).timestamp() * 1000)
    ctx = browser.new_context(viewport={"width": env.viewport[0], "height": env.viewport[1]},
                              device_scale_factor=env.dpr, timezone_id=env.timezone, locale=env.locale)
    requests: list[str] = []
    errors: list[str] = []

    def route(r):
        if r.request.url.startswith(url):
            r.continue_()
        else:
            requests.append(r.request.url); r.abort()

    ctx.route("**/*", route)
    cfg = {"entropySeed": entropy_seed, "mathRandomSeed": env.math_random_seed, "nowMs": now_ms}
    ctx.add_init_script(f"globalThis.__WV_CONFIG = {json.dumps(cfg)};\n{PROBE}")
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("websocket", lambda ws: requests.append(ws.url))
    page.goto(url)
    if ready:
        page.wait_for_function(ready, timeout=timeout_ms)
    output = adapter(page)
    page.wait_for_timeout(200)  # let fire-and-forget requests surface
    probe = page.evaluate("() => ({ counts: { ...globalThis.__wv.counts }, where: { ...globalThis.__wv.where }, wasm: [...globalThis.__wv.wasm] })")
    ctx.close()
    return output, probe, requests, errors


def check(page_path: str | Path, adapter: Adapter = generic_adapter, *, csp: str | None = None,
          entropy_seed: int = 1, dimensions: list[str] | None = None, ready: str | None = None,
          normalize: Callable[[Any], Any] = lambda x: x, timeout_ms: int = 60_000) -> Result:
    page_path = Path(page_path)
    html = page_path.read_bytes()
    dims = list(VARIATIONS) if dimensions is None else dimensions
    srv, url = _serve(html, csp)
    sources: dict[str, int] = {}
    first: dict[str, list[str]] = {}
    nonlocal_requests: list[str] = []
    page_errors: list[str] = []
    runs: dict[str, dict] = {}
    try:
        with sync_playwright() as pw:
            browsers: dict[str, Any] = {}

            def run(label: str, env: Env):
                if env.browser not in browsers:
                    browsers[env.browser] = _launch(pw, env.browser)
                out, probe, reqs, errs = _run_once(browsers[env.browser], url, env, entropy_seed, adapter, ready, timeout_ms)
                for k, v in probe["counts"].items():
                    sources[k] = sources.get(k, 0) + v
                for k, v in probe["where"].items():
                    first.setdefault(k, v)
                nonlocal_requests.extend(u for u in reqs if u not in nonlocal_requests)
                page_errors.extend(f"{label}: {e}" for e in errs)
                runs[label] = {"env": env.__dict__, "output": normalize(out), "sources": dict(sorted(probe["counts"].items())),
                               "wasm_modules": probe["wasm"]}
                return normalize(out)

            base = run("baseline", BASE)
            varies: set[str] = set()
            for dim in dims:
                for i, env in enumerate(VARIATIONS[dim]):
                    label = f"{dim}:{env.browser}" if dim == "browser" else f"{dim}:{i}"
                    if _canon(run(label, env)) != _canon(base):
                        varies.add(dim)
            for b in browsers.values():
                b.close()
    finally:
        srv.shutdown()
    return Result(page=page_path.name, sha256=hashlib.sha256(html).hexdigest(), entropy_seed=entropy_seed,
                  baseline_output=base, deterministic=not varies, varies_with=varies, sources=runs["baseline"]["sources"],
                  first_read=first, nonlocal_requests=nonlocal_requests, page_errors=page_errors, runs=runs)
