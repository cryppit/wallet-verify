"""The probe must catch each kind of hidden dependency, attribute it to the right cause, and pass a clean page."""
from pathlib import Path

import pytest

from wallet_verify import check

FIX = Path(__file__).parent / "fixtures"


def run(name, **kw):
    return check(FIX / f"{name}.html", **kw)


@pytest.fixture(scope="module")
def clean():
    return run("clean")


def test_clean_page_is_deterministic_and_reads_only_the_declared_entropy(clean):
    assert clean.deterministic
    assert clean.varies_with == set()
    assert clean.sources == {"crypto.getRandomValues": 1}
    assert all("<anonymous>" not in line for line in clean.first_read["crypto.getRandomValues"])
    assert clean.nonlocal_requests == []
    assert clean.page_errors == []


def test_clean_page_output_follows_the_entropy_seed():
    a = run("clean", entropy_seed=1, dimensions=["repeat"])
    b = run("clean", entropy_seed=2, dimensions=["repeat"])
    assert a.deterministic and b.deterministic
    assert a.baseline_output != b.baseline_output


def test_clock_dependence_is_caught_and_attributed():
    r = run("clock")
    assert not r.deterministic
    assert r.varies_with == {"now"}
    assert "Date.now" in r.sources


def test_a_channel_that_fires_only_on_some_dates_is_caught():
    r = run("rarely")
    assert r.varies_with == {"now"}
    assert "new Date()" in r.sources


def test_timezone_dependence_is_caught_and_attributed():
    r = run("timezone")
    assert "timezone" in r.varies_with
    assert "Date.prototype.getTimezoneOffset" in r.sources


def test_window_size_dependence_is_caught_and_attributed():
    r = run("screen")
    assert "viewport" in r.varies_with
    assert "window.innerWidth" in r.sources


def test_language_dependence_is_caught_and_attributed():
    r = run("locale")
    assert "locale" in r.varies_with
    assert "navigator.language" in r.sources


def test_pixel_density_dependence_is_caught_and_attributed():
    r = run("dpr")
    assert "dpr" in r.varies_with
    assert "window.devicePixelRatio" in r.sources


def test_math_random_is_an_undeclared_entropy_source():
    r = run("mathrandom")
    assert "math_random_seed" in r.varies_with
    assert "Math.random" in r.sources


def test_network_attempts_are_recorded_and_blocked():
    r = run("network", dimensions=["repeat"])
    assert "fetch" in r.sources
    assert any("example.invalid" in u for u in r.nonlocal_requests)


def test_firefox_with_resist_fingerprinting_is_one_of_the_browsers(clean):
    assert "browser:firefox-rfp" in clean.runs
    assert clean.runs["browser:firefox-rfp"]["output"] == clean.baseline_output


def test_webassembly_imports_are_recorded():
    r = run("wasm", dimensions=["repeat"])
    mods = r.runs["baseline"]["wasm_modules"]
    assert {"imports": [], "exports": 0} in mods
    assert {"imports": ["env.f:function"], "exports": 0} in mods
