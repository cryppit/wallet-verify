"""The browser verifier (web/), opened from disk in real browsers the way a user would open it. A file it doesn't list
must not run; a file that isn't valid UTF-8 must fail; every built-in cheating page must be caught for the reason it
cheats; and, when the real ChloHen TNWG 0.4.7 file is available (WALLET_VERIFY_TNWG_047=path), it must pass."""
import os
import sys
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
import build  # noqa: E402
from wallet_verify.harness import _exe  # noqa: E402

TNWG_047 = os.environ.get("WALLET_VERIFY_TNWG_047")


@pytest.fixture(scope="module")
def verifier(tmp_path_factory):
    out = tmp_path_factory.mktemp("web") / "wallet-verify.html"
    build.build(out)
    return out


@pytest.fixture(scope="module", params=["chromium", "firefox"])
def page(request, verifier):
    with sync_playwright() as pw:
        kind = request.param
        b = getattr(pw, kind).launch(executable_path=_exe(kind))
        p = b.new_page()
        errors = []
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.goto(verifier.as_uri())
        p.wait_for_selector("#pick")
        p.errors = errors
        yield p
        b.close()


def check_file(page, path: Path, timeout=240_000):
    page.goto(page.url)
    page.set_input_files("#pick", str(path))
    page.wait_for_selector("#verdict[data-result]", timeout=timeout)
    return page.get_attribute("#verdict", "data-result")


def rows(page):
    return {r.get_attribute("data-id"): r.get_attribute("data-status") for r in page.query_selector_all("#checks [data-id]")}


def test_page_has_its_policy_and_no_errors(page, verifier):
    html = verifier.read_text()
    assert "connect-src 'none'" in html and "default-src 'none'" in html
    assert page.errors == []


def test_unknown_file_does_not_run(page, tmp_path):
    f = tmp_path / "other.html"
    f.write_text("<!doctype html><title>x</title><body><script>window.TNWG = {}</script>")
    assert check_file(page, f) == "unknown"
    assert page.evaluate("() => document.querySelectorAll('iframe').length") == 0
    assert rows(page) == {}


def test_invalid_utf8_fails(page, tmp_path):
    f = tmp_path / "bad.html"
    f.write_bytes(b"<!doctype html>\xff\xfe")
    assert check_file(page, f) == "fail"
    assert "UTF-8" in page.inner_text("#verdict")


def test_does_not_prove_box_is_always_shown(page):
    assert page.is_visible("#limits")
    assert "does NOT prove" in page.inner_text("#limits")


EXPECT = {  # fixture -> the checks that must fail (and nothing else)
    "clean": set(),
    "mathrandom": {"math_random", "formula"},
    "clock": {"clock", "formula"},
    "viewport": {"viewport"},
    "escape": {"escape", "repeat", "formula", "clock", "math_random", "viewport"},  # real randomness: every run differs
    "network": {"network"},
    "leak": {"formula"},
}


def test_self_test_catches_every_cheating_page_for_its_reason(page):
    page.goto(page.url)
    page.click("#selftest")
    page.wait_for_selector("#selftest-out[data-done]", timeout=240_000)
    got = page.evaluate("() => JSON.parse(document.querySelector('#selftest-out').dataset.failed)")
    assert {k: set(v) for k, v in got.items()} == EXPECT
    assert page.get_attribute("#selftest-out", "data-done") == "pass"


@pytest.mark.skipif(not TNWG_047, reason="set WALLET_VERIFY_TNWG_047 to the ChloHen TNWG 0.4.7 file")
def test_chlohen_tnwg_047_passes(page):
    assert check_file(page, Path(TNWG_047)) == "pass", page.inner_text("#checks")
    r = rows(page)
    for must in ("known", "started", "wasm", "repeat", "entropy", "clock", "math_random", "viewport", "escape", "network",
                 "formula", "wordlist", "bulk", "keys"):
        assert r[must] == "pass", (must, r)
    assert "1,000 fixed phrases" in page.inner_text('#checks [data-id="keys"]')
    assert "9e34ed9c" in page.inner_text("#verdict")


@pytest.mark.skipif(not TNWG_047, reason="set WALLET_VERIFY_TNWG_047 to the ChloHen TNWG 0.4.7 file")
def test_a_changed_wallet_file_does_not_run(page, tmp_path):
    raw = Path(TNWG_047).read_bytes()
    f = tmp_path / "tampered.html"
    f.write_bytes(raw.replace(b"Rose says hello", b"Rose says hi!!!", 1))
    assert check_file(page, f) == "unknown"
