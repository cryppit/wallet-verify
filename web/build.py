"""Build the single-file browser verifier: web/src/* plus the BIP 39 word list and the self-test pages, inlined into one
HTML file whose security policy lists only its own script and style and the scripts of the wallet files it runs.
Usage: python3 web/build.py [OUT.html]   (default web/dist/wallet-verify.html; prints the file's SHA-256)"""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

WEB = Path(__file__).resolve().parent
ROOT = WEB.parent
VERSION = "0.1.0"
SRC = ["core.js", "probe.js", "run.js", "profiles.js", "ui.js"]
# The wallet files this verifier runs: their own policies (receipts/), whose script and style hashes go into ours.
WALLET_POLICIES = [ROOT / "receipts/chlohen-tnwg-0.4.7/csp.txt"]
SELFTEST_EXPECT = {  # each cheating page and the checks it must fail (tests/test_web_page.py has the same table)
    "clean": [], "mathrandom": ["math_random", "formula"], "clock": ["clock", "formula"], "viewport": ["viewport"],
    "escape": ["escape", "repeat", "formula", "clock", "math_random", "viewport"], "network": ["network"], "leak": ["formula"],
}


def sha256_b64(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def js_value(x) -> str:
    """JSON that can sit inside an inline <script>: no '<' at all, so no '</script>' or '<!--'."""
    return json.dumps(x).replace("<", "\\u003c")


def fixtures() -> dict[str, str]:
    toy = (WEB / "fixtures/toy.html").read_text()
    out = {}
    for name, subs in json.loads((WEB / "fixtures/cheats.json").read_text()).items():
        html = toy.replace("{{NAME}}", name)
        for marker, code in subs.items():
            html = html.replace(f"/*{marker}*/", code)
        script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
        out[name] = html.replace("{{SCRIPT_HASH}}", sha256_b64(script))
    return out


def policy_sources(csp: str, directive: str) -> list[str]:
    for part in csp.split(";"):
        bits = part.split()
        if bits and bits[0] == directive:
            return [b.strip("'") for b in bits[1:] if b.startswith("'sha256-")]
    return []


def build(out: Path) -> str:
    words = (WEB / "vendor/bip39-english.txt").read_text().split()
    assert len(words) == 2048
    fx = fixtures()
    body = "\n".join((WEB / "src" / f).read_text() for f in SRC[:-1])
    keys = json.loads((WEB / "data/known-keys.json").read_text())["digests"]
    body += f"\nWV.KNOWN_KEYS = {js_value(keys)};"
    body += f"\nWV.WORDS = {js_value(words)};\nWV.FIXTURES = {js_value(fx)};\nWV.SELFTEST_EXPECT = {js_value(SELFTEST_EXPECT)};\n"
    body += (WEB / "src" / SRC[-1]).read_text()
    script = f"\n(function () {{\n{body}\n}})();\n"
    style = (WEB / "src/style.css").read_text()
    wallet_scripts, wallet_styles = [], []
    for p in WALLET_POLICIES:
        csp = p.read_text().strip()
        wallet_scripts += policy_sources(csp, "script-src")
        wallet_styles += policy_sources(csp, "style-src")
    fixture_scripts = [sha256_b64(re.search(r"<script>(.*?)</script>", h, re.S).group(1)) for h in fx.values()]
    q = lambda xs: " ".join(f"'{x}'" for x in xs)
    csp = (f"default-src 'none'; script-src {q([sha256_b64(script)] + wallet_scripts + fixture_scripts)} 'wasm-unsafe-eval'; "
           f"style-src {q([sha256_b64(style)] + wallet_styles)}; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'")
    page = (WEB / "src/page.html").read_text()
    page = page.replace("{{CSP}}", csp).replace("{{VERSION}}", VERSION).replace("{{STYLE}}", style).replace("{{SCRIPT}}", script)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page)
    return hashlib.sha256(page.encode()).hexdigest()


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else WEB / "dist/wallet-verify.html"
    print(build(target), target)
