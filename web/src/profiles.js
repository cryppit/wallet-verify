// wallet-verify web: the files this page knows, and how to drive each one (the same steps as targets/chlohen_tnwg*.py).
(function () {
  "use strict";
  const ABANDON = Array(23).fill("abandon").concat("art").join(" ");  // public BIP 39 test phrase: never holds funds
  const DICE = "3 1 4 1 5 2 6 5 3 5 6 2 4 6 4 3 3 2 1 6 4 2 6 4 3 3 1 2 5 1 6 1 3 4 5 6 1 2 3 4";
  const BIP39_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
  const enc = (s) => new TextEncoder().encode(s);
  const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { out.set(p, i); i += p.length; } return out; };
  const sorted = (o) => Object.keys(o).sort().join(",");
  const sectionsOf = (out) => out.sections.map((s) => [s.x, WV.unhex(s.y)]);
  const ready = (win) => !!(win.document.body && win.document.body.dataset.state === "ready" && win.TNWG);

  const CASES = [
    { name: "phrase 2-of-3", need: 2, secret: new Uint8Array(32), sections: sectionsOf,
      run: async (T) => { T.setPhrase(ABANDON); T.setSections(3, 2); const m = await T.make(); return { public: m.public, sections: m.sections }; } },
    { name: "dice 2-of-3", need: 2, secret: null, sections: sectionsOf,
      run: async (T) => { T.setMode("dice"); T.setThrows(DICE); T.setSections(3, 2); const m = await T.make(); return { public: m.public, sections: m.sections }; } },
  ];

  const PUB = ["format", "network", "coin_type", "seed_fingerprint", "need", "total", "sections", "holders", "account", "ufvk",
    "uivk", "addresses", "transparent_index0", "created", "tool", "randomness"].sort().join(",");
  const SEC = ["format", "network", "seed_fingerprint", "x", "need", "total", "holder", "y"].sort().join(",");

  // Random phrases and coefficients straight into the core (the call the Make button makes); everything except the keys
  // and addresses is recomputed here. Same checks as targets/chlohen_tnwg_addresses.py, minus zcash_keys.
  async function chlohenBulk(tool, T, progress, n) {
    const words = T.call({ op: "wordlist" }).words;
    const wordlist = WV.hex(await WV.sha256(enc(words.join("\n") + "\n"))) === BIP39_SHA256;
    const failures = [], failedPhrases = new Set();
    const ents = [new Uint8Array(32), new Uint8Array(32).fill(255)];
    while (ents.length < n) ents.push(crypto.getRandomValues(new Uint8Array(32)));
    for (let i = 0; i < ents.length; i++) {
      if (i % 10 === 0) progress(i, ents.length);
      const ent = ents[i], coef = crypto.getRandomValues(new Uint8Array(32));
      const phrase = await WV.phraseOf(ent, WV.WORDS);
      const m = T.call({ op: "new", network: "testnet", accept_unaudited: false, need: 2, total: 3, holders: {}, count: 2,
                         created: 1797724800, coef: WV.hex(coef), phrase });
      const bad = (what) => { failures.push(`phrase #${i} (entropy ${WV.hex(ent).slice(0, 16)}…): ${what}`); failedPhrases.add(i); };
      if (!m || m.error) { bad(`the core refused it: ${m && (m.message || m.error)}`); continue; }
      const fp = WV.hex(WV.seedFingerprint(await WV.bip39Seed(phrase)));
      const secs = WV.split(ent, 3, 2, coef).map(([x, y]) => ({ x, y: WV.hex(y) }));
      const checks = {};
      for (const s of secs) checks[String(s.x)] = WV.hex(await WV.sha256(cat(enc(`chlohen-tnwg-share-1|${fp}|`), Uint8Array.of(s.x), enc("|"), WV.unhex(s.y))));
      const p = m.public;
      if (sorted(m) !== "dice_record,public,sections" || m.dice_record !== "") bad("unexpected top-level fields");
      if (sorted(p) !== PUB) bad(`public file fields: ${sorted(p)}`);
      if (p.seed_fingerprint !== fp) bad("seed fingerprint");
      if (JSON.stringify(Object.entries(p.sections).sort()) !== JSON.stringify(Object.entries(checks).sort())) bad("section checks");
      const fixed = [p.format, p.network, p.coin_type, p.need, p.total, JSON.stringify(p.holders), p.account, p.created, p.tool, JSON.stringify(p.randomness)];
      const want = ["chlohen-tnwg-public-1", "testnet", 1, 2, 3, "{}", 0, 1797724800, tool, '{"source":"existing-phrase"}'];
      if (JSON.stringify(fixed) !== JSON.stringify(want)) bad(`fixed fields: ${JSON.stringify(fixed)}`);
      if (p.addresses.length !== 2 || p.addresses.some((a) => sorted(a) !== ["index", "unified", "transparent", "sapling", "has_orchard"].sort().join(","))) bad("address fields");
      if (m.sections.length !== 3) { bad("section count"); continue; }
      m.sections.forEach((s, k) => {
        if (sorted(s) !== SEC) bad(`section ${k + 1} fields`);
        if (s.format !== "chlohen-tnwg-section-1" || s.network !== "testnet" || s.seed_fingerprint !== fp || s.need !== 2 || s.total !== 3 || s.holder !== "") bad(`section ${k + 1} fixed fields`);
        if (s.x !== secs[k].x || s.y !== secs[k].y) bad(`section ${k + 1} is not the Shamir split of the phrase's entropy with the given coefficients`);
      });
    }
    // Keys and addresses: the fixed phrases of web/data/known-keys.json, whose keys zcash_keys 0.17.0 worked out in
    // advance (web/known_keys.py). Same text as tools/derive prints, hashed, compared with the table.
    const keys = { cases: 0, failures: [] };
    const K = WV.KNOWN_KEYS || [];
    for (let i = 0; i < K.length; i++) {
      if (i % 25 === 0) progress(ents.length + i, ents.length + K.length);
      const phrase = await WV.phraseOf(await WV.sha256(enc(`wallet-verify known keys ${i}`)), WV.WORDS);
      const m = T.call({ op: "new", network: "testnet", accept_unaudited: false, need: 2, total: 3, holders: {}, count: 2,
                         created: 1797724800, coef: WV.hex(crypto.getRandomValues(new Uint8Array(32))), phrase });
      keys.cases++;
      if (!m || m.error) { keys.failures.push(`fixed phrase #${i}: the core refused it`); continue; }
      const p = m.public;
      let text = `ufvk ${p.ufvk}\nuivk ${p.uivk}\n`;
      for (const a of p.addresses) text += `addr ${a.index} ${a.unified}\nrecv ${a.index} ${a.sapling || ""} ${a.transparent || ""} ${a.has_orchard}\n`;
      text += `t0 ${p.transparent_index0}\n`;
      if (WV.hex(await WV.sha256(enc(text))).slice(0, 32) !== K[i]) keys.failures.push(`fixed phrase #${i}: keys or addresses differ from zcash_keys 0.17.0`);
    }
    progress(ents.length + K.length, ents.length + K.length);
    return { wordlist, cases: ents.length, failures, failedPhrases: failedPhrases.size, keys };
  }

  const CHLOHEN_047 = { cases: CASES, ready, followsClock: ["public.created"],
    bulk: (T, progress) => chlohenBulk("chlohen-tnwg-web 0.4.7 (zcash_keys 0.17.0, offline browser)", T, progress, WV.bulkCount || 200) };

  // The files this page runs. Anything else is "unknown" and is not run (this page's security policy would block it
  // anyway: it lists only these files' script hashes).
  WV.KNOWN = [
    { name: "ChloHen TNWG 0.4.7 (offline, Testnet)", sha256: "9e34ed9c0419406c20633b8b955267c8dabe4a23761a35de87845d68e1d812d8",
      from: "jacknrose.co.uk/tnwg/offline", arweave: null,
      rebuilt: "Cryppit rebuilt this exact file, byte for byte, from its published source (20 Dec 2026).", profile: CHLOHEN_047 },
  ];

  // The built-in cheating pages (web/fixtures/toy.html) are driven the same way, without the bulk step.
  WV.TOY_PROFILE = { cases: CASES, ready, followsClock: ["public.created"], bulk: null };
})();
