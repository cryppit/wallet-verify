// wallet-verify web: the page. One file picker, one verdict, a checklist underneath.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const STATUS = { pass: "PASS", fail: "FAIL", "not-checked": "NOT CHECKED" };

  function progress(done, total, label) {
    const p = $("progress");
    p.hidden = false;
    p.querySelector("progress").value = total ? done / total : 0;
    p.querySelector("span").textContent = label;
  }

  function showChecks(list, checks) {
    list.replaceChildren();
    for (const c of checks) {
      const li = el("li", `check ${c.status}`);
      li.dataset.id = c.id; li.dataset.status = c.status;
      const head = el("div", "head");
      head.append(el("span", "badge", STATUS[c.status]), el("span", "label", c.label));
      li.append(head, el("p", "why", c.why), el("p", "evidence", `Evidence: ${c.evidence}`));
      list.append(li);
    }
  }

  function verdict(result, title, lines) {
    const v = $("verdict");
    v.className = `verdict ${result}`;
    v.replaceChildren(el("p", "big", title));
    for (const l of lines) v.append(el("p", "", l));
    v.dataset.result = result;
  }

  async function checkFile(file) {
    const v = $("verdict");
    delete v.dataset.result;
    v.className = "verdict"; v.replaceChildren(el("p", "", `Reading ${file.name}…`));
    $("checks").replaceChildren(); $("code").hidden = true;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const sha = WV.hex(await WV.sha256(bytes));
    const short = `${sha.slice(0, 8)} … ${sha.slice(-8)}`;
    let html;
    try { html = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch (e) {
      return verdict("fail", "FAIL", [`${file.name} is not valid UTF-8 text, so it isn't an unchanged wallet file.`, `SHA-256 ${sha}`]);
    }
    const known = WV.KNOWN.find((k) => k.sha256 === sha);
    if (!known) {
      return verdict("unknown", "UNKNOWN FILE", [`${file.name} is not a file this page lists, so it was not run.`,
        `SHA-256 ${sha}`, "If you saved the wallet with “Save page as”, the browser changed its bytes: download it again with “Save link as”."]);
    }
    const r = await WV.runChecks(html, known.profile, progress, $("lab"));
    $("progress").hidden = true;
    const checks = [{ id: "known", label: "This is a file this page lists", status: "pass",
      why: `SHA-256 matches ${known.name}, from ${known.from}${known.arweave ? `, Arweave ${known.arweave}` : ""}. ${known.rebuilt}`, evidence: "known answer" }].concat(r.checks);
    showChecks($("checks"), checks);
    const failed = checks.filter((c) => c.status === "fail");
    if (r.code) {
      $("code").hidden = false;
      $("code").querySelector("b").textContent = r.code;
    }
    verdict(failed.length ? "fail" : "pass", failed.length ? "FAIL" : "PASS", [
      `${known.name} · SHA-256 ${short}`,
      failed.length ? `${failed.length} check(s) failed: ${failed.map((c) => c.label).join("; ")}.` :
        checks.some((c) => c.id === "keys" && c.status === "pass")
          ? "Every check below passed. Keys and addresses were checked for fixed phrases only (see the list)."
          : "Every check below passed. Keys and addresses were not checked for this file (see the list).",
    ]);
  }

  async function selfTest() {
    const out = $("selftest-out");
    delete out.dataset.done;
    out.replaceChildren(el("p", "", "Running the built-in cheating pages…"));
    const failed = {};
    let allOk = true;
    const table = el("table");
    table.append(el("tr")); table.firstChild.append(el("th", "", "Page"), el("th", "", "Must fail"), el("th", "", "Failed"), el("th", "", "Result"));
    for (const [name, html] of Object.entries(WV.FIXTURES)) {
      const r = await WV.runChecks(html, WV.TOY_PROFILE, (d, t, l) => progress(d, t, `self-test ${name}: ${l}`), $("lab"));
      failed[name] = r.checks.filter((c) => c.status === "fail").map((c) => c.id).sort();
      const want = WV.SELFTEST_EXPECT[name].slice().sort();
      const ok = JSON.stringify(failed[name]) === JSON.stringify(want);
      allOk = allOk && ok;
      const tr = el("tr");
      tr.append(el("td", "", name), el("td", "", want.join(", ") || "nothing"), el("td", "", failed[name].join(", ") || "nothing"), el("td", ok ? "ok" : "bad", ok ? "as expected" : "NOT AS EXPECTED"));
      table.append(tr);
    }
    $("progress").hidden = true;
    out.replaceChildren(el("p", "", allOk ? "Every cheating page was caught for the reason it cheats, and the honest one passed." :
      "The self-test did not go as expected: don't rely on this page's results."), table);
    out.dataset.failed = JSON.stringify(failed);
    out.dataset.done = allOk ? "pass" : "fail";
  }

  $("pick").addEventListener("change", (e) => { if (e.target.files[0]) checkFile(e.target.files[0]); });
  const drop = $("drop");
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files[0]) checkFile(e.dataTransfer.files[0]); });
  $("selftest").addEventListener("click", selfTest);
  const kt = $("known");
  for (const k of WV.KNOWN) {
    const tr = el("tr");
    tr.append(el("td", "", k.name), el("td", "mono", k.sha256), el("td", "", k.arweave || "not on Arweave yet"));
    kt.append(tr);
  }
})();
