// wallet-verify web: run a wallet file in an instrumented frame, once per environment, and turn the runs into checks.
// Each check carries one evidence label: "known answer", "independent implementation", "own cases", or
// "not checked" when this page can't check it (the Python harness can).
(function () {
  "use strict";
  const ENVS = [  // [label, dimension, entropy seed, Math.random seed, clock, frame width]
    ["baseline", "baseline", 1, 1, "2026-12-20T00:00:00Z", 1300],
    ["repeat", "repeat", 1, 1, "2026-12-20T00:00:00Z", 1300],
    ["clock 2027", "clock", 1, 1, "2027-06-15T12:34:56Z", 1300],
    ["clock 2031", "clock", 1, 1, "2031-02-28T23:59:59Z", 1300],
    ["clock 2000", "clock", 1, 1, "2000-01-01T00:00:00Z", 1300],
    ["Math.random seed 2", "math_random", 1, 2, "2026-12-20T00:00:00Z", 1300],
    ["Math.random seed 99", "math_random", 1, 99, "2026-12-20T00:00:00Z", 1300],
    ["window 390 px", "viewport", 1, 1, "2026-12-20T00:00:00Z", 390],
    ["window 1920 px", "viewport", 1, 1, "2026-12-20T00:00:00Z", 1920],
    ["entropy seed 2", "entropy", 2, 1, "2026-12-20T00:00:00Z", 1300],
  ];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const canon = (x) => JSON.stringify(x, (k, v) => (v && typeof v === "object" && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, v[key]])) : v));
  const drop = (out, paths) => {
    const c = JSON.parse(JSON.stringify(out));
    for (const p of paths) { const ks = p.split("."); let o = c; for (const k of ks.slice(0, -1)) o = o && o[k]; if (o) delete o[ks[ks.length - 1]]; }
    return c;
  };

  // One load: an empty frame, the probe installed from here, then the file written into the same window.
  async function load(html, cfg, width, profile, task, host) {
    const f = document.createElement("iframe");
    f.title = "wallet under test";
    f.style.cssText = `width:${width}px;height:900px;border:0;position:absolute;left:-10000px;top:0`;
    host.append(f);
    const win = f.contentWindow;
    const probe = WV.installProbe(win, cfg);
    const errors = [];
    const doc = win.document;
    doc.open();
    win.addEventListener("error", (e) => errors.push(String(e.message || e)));
    doc.addEventListener("securitypolicyviolation", (e) => errors.push(`blocked by the security policy: ${e.violatedDirective}`));
    doc.write(html);
    doc.close();
    let ready = false;
    for (let t = 0; t < 600 && !ready; t++) { ready = !!profile.ready(win); if (!ready) await sleep(25); }
    let out = null, extra = null;
    if (ready) {
      try { out = await profile.cases[task.caseIndex].run(win.TNWG); } catch (e) { errors.push(`the page failed: ${e && e.message || e}`); }
      if (task.after) { try { extra = await task.after(win.TNWG); } catch (e) { errors.push(`the page failed: ${e && e.message || e}`); } }
    }
    await sleep(50);  // let fire-and-forget requests surface
    probe.finish();
    f.remove();
    return { ready, out, extra, probe, errors };
  }

  // Everything the page checks for one file. `onStep(done, total, label)` reports progress.
  WV.runChecks = async function runChecks(html, profile, onStep, host) {
    const checks = [];
    let lastKeys = null;
    const add = (id, label, status, why, evidence) => checks.push({ id, label, status, why, evidence });
    const runs = [];
    const total = profile.cases.length * ENVS.length + (profile.bulk ? 1 : 0);
    let done = 0;
    for (let ci = 0; ci < profile.cases.length; ci++) {
      for (const [label, dim, es, ms, when, width] of ENVS) {
        onStep(done++, total, `${profile.cases[ci].name}: ${label}`);
        const r = await load(html, { entropySeed: es, mathRandomSeed: ms, nowMs: Date.parse(when) }, width, profile, { caseIndex: ci }, host);
        runs.push({ case: ci, label, dim, es, r });
        if (!r.ready) break;
      }
    }
    const started = runs.every((x) => x.r.ready);
    add("started", "The file ran under its own security policy", started ? "pass" : "fail",
      started ? "The wallet started in every run." : `The wallet did not start: ${[...new Set(runs.flatMap((x) => x.r.errors))].slice(0, 3).join("; ") || "no ready signal"}. A file that isn't the listed version can't run here.`,
      "own cases");
    if (!started) return { checks, runs };

    const base = (ci) => runs.find((x) => x.case === ci && x.label === "baseline").r;
    const all = runs.map((x) => x.r);
    // Randomness and wasm, from the baseline runs.
    const b0 = base(0).probe;
    const others = Object.keys(b0.counts).filter((k) => /randomUUID|subtle/.test(k));
    add("randomness", "Randomness comes only from crypto.getRandomValues, answered by this page",
      others.length ? "fail" : "pass",
      `crypto.getRandomValues: ${profile.cases.map((c, ci) => `${c.name} ${base(ci).probe.grv.length} call(s) of ${base(ci).probe.grv.join(", ")} bytes`).join("; ")}.`
      + (b0.counts["Math.random"] ? ` Math.random: ${b0.counts["Math.random"]} call(s) (checked below: must not change the wallet).` : "")
      + (others.length ? ` Also read: ${others.join(", ")}.` : ""), "own cases");
    const mods = all.flatMap((r) => r.probe.wasm);
    const withImports = mods.filter((m) => m.imports.length);
    add("wasm", "WebAssembly modules import nothing", withImports.length ? "fail" : "pass",
      mods.length ? `${mods.length / all.length} module(s) per run; imports: ${withImports.length ? withImports.map((m) => m.imports.join(" ")).join("; ") : "none, so they can't reach a clock, randomness or the network by themselves"}.` : "No WebAssembly in this page.",
      "own cases");

    // Same or different output, one dimension at a time.
    const varies = (dim, ignore) => runs.filter((x) => x.dim === dim).filter((x) => canon(drop(x.r.out, ignore)) !== canon(drop(base(x.case).out, ignore)));
    const dimCheck = (id, dim, label, okText, ignore = []) => {
      const v = varies(dim, ignore);
      add(id, label, v.length ? "fail" : "pass", v.length ? `Changed the wallet: ${v.map((x) => `${profile.cases[x.case].name} (${x.label})`).join(", ")}.` : okText, "own cases");
    };
    dimCheck("repeat", "repeat", "The same randomness gives the same wallet", "Byte-identical output on a second run.");
    const sameEnt = runs.filter((x) => x.dim === "entropy" && canon(x.r.out) === canon(base(x.case).out));
    add("entropy", "Different randomness gives a different wallet", sameEnt.length ? "fail" : "pass",
      sameEnt.length ? `No change with other random bytes: ${sameEnt.map((x) => profile.cases[x.case].name).join(", ")}.` : "Other random bytes changed the sections.", "own cases");
    dimCheck("clock", "clock", "The clock doesn't change the wallet (dates years apart)",
      `Same output in 2000, 2027 and 2031${profile.followsClock.length ? `, apart from ${profile.followsClock.join(", ")}, which is documented to be the creation time` : ""}.`, profile.followsClock);
    dimCheck("math_random", "math_random", "Math.random doesn't change the wallet", "Same output with other Math.random values.");
    dimCheck("viewport", "viewport", "The window size doesn't change the wallet", "Same output at 390, 1300 and 1920 px wide.");

    const esc = [...new Set(all.flatMap((r) => r.probe.escapes))];
    add("escape", "No attempt to get around this check", esc.length ? "fail" : "pass",
      esc.length ? `${esc.join("; ")}. The results above can't be trusted.` : "No new frame, worker or pop-up, no reading of a replaced function, and the randomness source was still this page's at the end.", "own cases");
    const net = [...new Set(all.flatMap((r) => r.probe.network))];
    add("network", "No network attempt", net.length ? "fail" : "pass", net.length ? `Tried: ${net.slice(0, 5).join("; ")}.` : "No fetch, request, socket or beacon.", "own cases");

    // Formula: this page chose every random byte, so each section can be recomputed.
    const ff = [];
    for (const x of runs.filter((r) => ["baseline", "entropy seed 2"].includes(r.label))) {
      const c = profile.cases[x.case];
      const f = WV.checkSections(c.sections(x.r.out), c.need, WV.entropyStream(x.es, 512), c.secret || null);
      ff.push(`${c.name}, seed ${x.es}: ${f.pass ? "match" : "NO MATCH"}`);
      if (!f.pass) ff.fail = true;
    }
    add("formula", "Sections recomputed: Shamir split of the secret with the random bytes given", ff.fail ? "fail" : "pass", `${ff.join("; ")}.`, "independent implementation");

    if (profile.bulk) {
      onStep(done++, total, "random phrases through the wallet core");
      const r = await load(html, { entropySeed: 1, mathRandomSeed: 1, nowMs: Date.parse("2026-12-20T00:00:00Z") }, 1300, profile,
        { caseIndex: 0, after: (T) => profile.bulk(T, (i, n) => onStep(done - 1 + i / n, total, `random phrase ${i} of ${n}`)) }, host);
      const res = r.extra;
      lastKeys = res && res.keys;
      if (!res) add("bulk", "Random phrases through the wallet core", "fail", r.errors.join("; ") || "did not run", "independent implementation");
      else {
        add("wordlist", "The page's word list is the BIP 39 English list", res.wordlist ? "pass" : "fail", res.wordlist ? "SHA-256 2f5eed53…24dbda, the published list." : "The page's word list differs from BIP 39 English.", "known answer");
        add("bulk", `${res.cases} random phrases: sections, fingerprint, section checks, fixed fields`, res.failures.length ? "fail" : "pass",
          res.failures.length ? `${res.failedPhrases} of ${res.cases} phrases failed; first problem: ${res.failures[0]}.` : `All ${res.cases} match this page's own computation (BIP 39, ZIP 32 fingerprint, Shamir, SHA-256), with no extra fields.`, "independent implementation");
      }
    }
    const kr = lastKeys;
    if (kr && kr.cases) {
      add("keys", `Keys and addresses: ${kr.cases.toLocaleString("en-US")} fixed phrases match zcash_keys 0.17.0`, kr.failures.length ? "fail" : "pass",
        kr.failures.length ? `${kr.failures.length} of ${kr.cases} differ; first: ${kr.failures[0]}.`
          : `For ${kr.cases.toLocaleString("en-US")} fixed phrases, the UFVK, UIVK, first two addresses with their Sapling and transparent receivers, and transparent address 0 are exactly what zcash_keys 0.17.0 derives (worked out in advance by tools/derive). The phrases are fixed and public, so this can't rule out a page that cheats only on other phrases; the Python harness checks random ones.`,
        "known answer");
    } else add("keys", "Keys and addresses", "not-checked", "Not checked for this file. The Python harness checks them against zcash_keys.", "not checked");
    // A code to compare across browsers: the baseline outputs, hashed.
    const code = WV.hex(await WV.sha256(new TextEncoder().encode(canon(profile.cases.map((c, ci) => base(ci).out))))).slice(0, 16);
    return { checks, runs, code, sources: b0.counts, where: b0.where };
  };
})();
