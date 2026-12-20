"""Plain-language Markdown report for one or more check() results."""
from __future__ import annotations

from typing import Any

from .harness import VARIATIONS, Result


def _flat(x: Any, p: str = ""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _flat(v, f"{p}.{k}" if p else k)
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from _flat(v, f"{p}[{i}]")
    else:
        yield p, x


def changed_fields(r: Result) -> dict[str, list[str]]:
    """For each varied dimension, the output fields that differed from the baseline."""
    base = dict(_flat(r.baseline_output))
    out: dict[str, set[str]] = {}
    for label, run in r.runs.items():
        if label == "baseline":
            continue
        o = dict(_flat(run["output"]))
        diff = {k for k in base.keys() | o.keys() if base.get(k) != o.get(k)}
        if diff:
            out.setdefault(label.split(":")[0], set()).update(diff)
    return {k: sorted(v) for k, v in out.items()}


def markdown(title: str, results: dict[str, Result], allowed: dict[str, set[str]] | None = None) -> str:
    """`allowed` maps a dimension to the fields documented to depend on it (e.g. {"now": {"public.created"}})."""
    allowed = allowed or {}
    r0 = next(iter(results.values()))
    lines = [f"# {title}", "", f"Page: `{r0.page}`, SHA-256 `{r0.sha256}`.", "",
             "Each case was run once as a baseline and again with one thing changed at a time, with the page's "
             "declared entropy (`crypto.getRandomValues`) held fixed: " +
             ", ".join(f"{d} ({len(v)})" for d, v in VARIATIONS.items()) + ". Every source the page read was recorded.", ""]
    for name, r in results.items():
        cf = changed_fields(r)
        unexpected = {d: [f for f in fs if f not in allowed.get(d, set())] for d, fs in cf.items()}
        unexpected = {d: fs for d, fs in unexpected.items() if fs}
        verdict = "PASS" if not unexpected and not r.nonlocal_requests and not r.page_errors else "FAIL"
        lines += [f"## {name}: {verdict}", ""]
        if not cf:
            lines.append("- The output was identical in every run.")
        for d, fs in cf.items():
            note = " (documented)" if all(f in allowed.get(d, set()) for f in fs) else " **(not documented)**"
            lines.append(f"- Changing **{d}** changed: {', '.join(f'`{f}`' for f in fs)}{note}.")
        lines.append(f"- Requests to anything but the page itself: {len(r.nonlocal_requests)}. Page errors: {len(r.page_errors)}.")
        lines += ["", "| Source read (baseline run) | Calls | First call site |", "|---|---|---|"]
        for api in sorted(set(r.sources) | set(r.first_read)):
            site = (r.first_read.get(api) or ["?"])[0].replace("|", "\\|")
            lines.append(f"| `{api}` | {r.sources.get(api, 0)} | `{site}` |")
        lines.append("")
    return "\n".join(lines)
