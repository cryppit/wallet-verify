// wallet-verify web: the arithmetic the browser verifier does itself, written from the specifications (RFC 7693
// for BLAKE2b, BIP 39, ZIP 32's seed fingerprint, Shamir over GF(2^8) with polynomial 0x11b) and checked in
// tests/test_web_core.py against Python's hashlib and wallet_verify/formula.py. No wallet code is copied here.
var WV = (function () {
  "use strict";
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  const unhex = (s) => {
    if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error("not hex");
    return Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
  };
  const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

  // ---- BLAKE2b (RFC 7693), 64-bit words as BigInt: slow but short enough to read against the RFC.
  const M64 = (1n << 64n) - 1n;
  const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
              0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
  const SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]];
  const rotr = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;
  const le64 = (b, i) => { let x = 0n; for (let j = 7; j >= 0; j--) x = (x << 8n) | BigInt(b[i + j]); return x; };

  function compress(h, block, t, last) {
    const m = []; for (let i = 0; i < 16; i++) m.push(le64(block, 8 * i));
    const v = h.concat(IV);
    v[12] ^= t & M64; v[13] ^= t >> 64n;
    if (last) v[14] ^= M64;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr(v[d] ^ v[a], 32);
      v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 24);
      v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 63);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10];
      G(0, 4, 8, 12, m[s[0]], m[s[1]]); G(1, 5, 9, 13, m[s[2]], m[s[3]]);
      G(2, 6, 10, 14, m[s[4]], m[s[5]]); G(3, 7, 11, 15, m[s[6]], m[s[7]]);
      G(0, 5, 10, 15, m[s[8]], m[s[9]]); G(1, 6, 11, 12, m[s[10]], m[s[11]]);
      G(2, 7, 8, 13, m[s[12]], m[s[13]]); G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }

  // Unkeyed BLAKE2b with a digest size of 1..64 bytes and an optional 16-byte personalization.
  function blake2b(data, outLen, personal) {
    if (!(outLen >= 1 && outLen <= 64)) throw new Error("digest size");
    const p = new Uint8Array(64);
    p[0] = outLen; p[2] = 1; p[3] = 1;
    if (personal && personal.length) { if (personal.length > 16) throw new Error("personal"); p.set(personal, 48); }
    const h = IV.map((x, i) => x ^ le64(p, 8 * i));
    const block = new Uint8Array(128);
    let t = 0n, i = 0;
    while (data.length - i > 128) { block.set(data.subarray(i, i + 128)); t += 128n; compress(h, block, t, false); i += 128; }
    block.fill(0); block.set(data.subarray(i)); t += BigInt(data.length - i); compress(h, block, t, true);
    const out = new Uint8Array(64);
    h.forEach((x, k) => { for (let j = 0; j < 8; j++) out[8 * k + j] = Number((x >> BigInt(8 * j)) & 0xffn); });
    return out.slice(0, outLen);
  }

  // ---- GF(2^8), polynomial 0x11b, generator 3 (the arithmetic, not any wallet's tables).
  const EXP = new Array(512).fill(0), LOG = new Array(256).fill(0);
  for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 0xff; }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  const gmul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
  const gdiv = (a, b) => { if (!b) throw new Error("division by zero"); return a ? EXP[(LOG[a] + 255 - LOG[b]) % 255] : 0; };

  // Sections x = 1..total; byte b uses y = s_b + a_1 x + ... + a_{need-1} x^{need-1}, a_i = coef[b*(need-1) + i - 1].
  function split(secret, total, need, coef) {
    const k = need - 1;
    if (coef.length !== secret.length * k) throw new Error("need (need-1) coefficient bytes per secret byte");
    const out = [];
    for (let x = 1; x <= total; x++) {
      const y = new Uint8Array(secret.length);
      for (let b = 0; b < secret.length; b++) {
        let acc = 0;
        for (let i = k - 1; i >= 0; i--) acc = gmul(acc, x) ^ coef[b * k + i];
        y[b] = gmul(acc, x) ^ secret[b];
      }
      out.push([x, y]);
    }
    return out;
  }

  // Lagrange interpolation at 0.
  function combine(points) {
    const out = new Uint8Array(points[0][1].length);
    points.forEach(([xi, yi], i) => {
      let li = 1;
      points.forEach(([xj], j) => { if (i !== j) li = gmul(li, gdiv(xj, xj ^ xi)); });
      for (let b = 0; b < out.length; b++) out[b] ^= gmul(yi[b], li);
    });
    return out;
  }

  // The bytes the probe hands out for crypto.getRandomValues with this seed (splitmix32, little-endian words; each
  // call starts on a fresh word, so this is exact for calls whose sizes are multiples of 4).
  function entropyStream(seed, n) {
    let s = seed >>> 0;
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i += 4) {
      s = (s + 0x9e3779b9) >>> 0;
      let z = s;
      z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
      z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
      z = (z ^ (z >>> 16)) >>> 0;
      for (let j = 0; j < 4 && i + j < n; j++) out[i + j] = (z >>> (8 * j)) & 0xff;
    }
    return out;
  }

  // Do these sections come from one polynomial per byte whose coefficients are a contiguous run of the fed random
  // bytes (and, if given, whose constant term is `secret`)?
  function checkSections(sections, need, fed, secret) {
    const total = sections.length, k = need - 1;
    const recovered = combine(sections.slice(0, need));
    const f = { recovered_secret_hex: hex(recovered), checks: [] };
    const ok = (cond, text) => f.checks.push({ pass: !!cond, check: text });
    const same = (a) => a.length === sections.length && a.every(([x, y], i) => x === sections[i][0] && eq(y, sections[i][1]));
    if (secret) ok(eq(recovered, secret), "the secret rebuilt from the sections is the phrase's own entropy");
    if (k === 0) ok(sections.every(([, y]) => eq(y, recovered)), "1-of-n: every section is the secret itself");
    else {
      let found = false;
      for (let off = 0; off + recovered.length * k <= fed.length; off += 4) {
        if (same(split(recovered, total, need, fed.subarray(off, off + recovered.length * k)))) { f.coef_offset = off; found = true; break; }
      }
      ok(found, `every section equals the Shamir split of that secret with coefficients taken directly from the random bytes the page was given (${recovered.length * k} bytes)`);
    }
    f.pass = f.checks.every((c) => c.pass);
    return f;
  }

  const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

  // BIP 39: 256 bits of entropy + the first 8 bits of its SHA-256, in 11-bit words.
  async function phraseOf(entropy, words) {
    if (entropy.length !== 32 || words.length !== 2048) throw new Error("24-word phrases only");
    const bits = Array.from(entropy, (b) => b.toString(2).padStart(8, "0")).join("")
      + (await sha256(entropy))[0].toString(2).padStart(8, "0");
    const out = [];
    for (let i = 0; i < 24; i++) out.push(words[parseInt(bits.slice(11 * i, 11 * i + 11), 2)]);
    return out.join(" ");
  }

  async function bip39Seed(phrase) {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey("raw", enc.encode(phrase.normalize("NFKD")), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-512", salt: enc.encode("mnemonic"), iterations: 2048 }, key, 512);
    return new Uint8Array(bits);
  }

  // ZIP 32 seed fingerprint: BLAKE2b-256("Zcash_HD_Seed_FP", [len(seed)] || seed).
  function seedFingerprint(seed) {
    const d = new Uint8Array(seed.length + 1); d[0] = seed.length; d.set(seed, 1);
    return blake2b(d, 32, new TextEncoder().encode("Zcash_HD_Seed_FP"));
  }

  return { hex, unhex, eq, blake2b, gmul, split, combine, entropyStream, checkSections, sha256, phraseOf, bip39Seed, seedFingerprint };
})();
