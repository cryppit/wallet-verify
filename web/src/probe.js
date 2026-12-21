// wallet-verify web: the probe, installed from outside into an empty frame's window before the wallet file is written
// into it (document.open keeps the same window, so these replacements stay in place). It records every read of a
// source that could make the output vary and answers the randomness and clock sources deterministically, like
// wallet_verify/probe.js does in the Python harness. It also records attempts to get around it (a fresh frame, a
// worker, a pop-up, reading a replaced function's source) and network attempts: it reports them, it can't prevent them.
WV.installProbe = function installProbe(win, cfg) {
  "use strict";
  const counts = Object.create(null), where = Object.create(null);
  const escapes = [], network = [], grv = [], wasm = [];
  const ours = new Set();
  const log = (api) => {
    counts[api] = (counts[api] || 0) + 1;
    if (!(api in where)) {
      const lines = String(new Error().stack || "").split("\n").slice(1).filter((l) => l.includes("wallet") || !/wv_probe|installProbe|^Error$/.test(l));
      where[api] = lines.slice(0, 3).map((l) => l.trim());
    }
  };
  const mark = (f) => { ours.add(f); return f; };
  const gen = (seed) => {  // splitmix32, the same generator as the harness's probe and WV.entropyStream
    let s = seed >>> 0;
    return () => {
      s = (s + 0x9e3779b9) >>> 0;
      let z = s;
      z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
      z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
      return (z ^ (z >>> 16)) >>> 0;
    };
  };
  const entropy = gen(cfg.entropySeed), mathRng = gen(cfg.mathRandomSeed ^ 0x5bd1e995);

  // Randomness.
  const C = win.Crypto.prototype, grvReal = C.getRandomValues;
  const grvOurs = mark(function wv_probe_getRandomValues(arr) {
    log("crypto.getRandomValues");
    grvReal.call(this, arr);  // keep the original's type checks and errors
    const bytes = new win.Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
    for (let i = 0; i < bytes.length; i += 4) {
      const w = entropy();
      for (let j = 0; j < 4 && i + j < bytes.length; j++) bytes[i + j] = (w >>> (8 * j)) & 0xff;
    }
    grv.push(bytes.length);
    return arr;
  });
  C.getRandomValues = grvOurs;
  if (C.randomUUID) C.randomUUID = mark(function wv_probe_randomUUID() { log("crypto.randomUUID"); return "00000000-0000-4000-8000-000000000000"; });
  if (win.SubtleCrypto) {
    for (const m of ["generateKey", "deriveKey", "deriveBits", "encrypt", "sign"]) {
      const f = win.SubtleCrypto.prototype[m];
      if (f) win.SubtleCrypto.prototype[m] = mark(function wv_probe_subtle(...a) { log(`crypto.subtle.${m}`); return f.apply(this, a); });
    }
  }
  win.Math.random = mark(function wv_probe_random() { log("Math.random"); return mathRng() / 2 ** 32; });

  // Clocks: a fixed start that advances 1 ms per read, so code waiting for time to pass still terminates.
  let tick = 0;
  const now = () => cfg.nowMs + tick++;
  const RealDate = win.Date;
  const FakeDate = mark(function Date(...args) {
    if (!new.target) { log("Date()"); return new RealDate(now()).toString(); }
    if (args.length === 0) { log("new Date()"); return new RealDate(now()); }
    return new RealDate(...args);
  });
  FakeDate.prototype = RealDate.prototype;
  FakeDate.UTC = RealDate.UTC;
  FakeDate.parse = RealDate.parse;
  FakeDate.now = mark(function wv_probe_now() { log("Date.now"); return now(); });
  win.Date = FakeDate;
  for (const m of ["getTimezoneOffset", "toString", "toTimeString", "toLocaleString", "toLocaleDateString",
                   "toLocaleTimeString", "getHours", "getDate", "getDay", "getMonth", "getFullYear", "getMinutes"]) {
    const f = RealDate.prototype[m];
    RealDate.prototype[m] = mark(function wv_probe_dateLocal(...a) { log(`Date.prototype.${m}`); return f.apply(this, a); });
  }
  const P = win.Performance && win.Performance.prototype;
  if (P) {
    let ptick = 0;
    P.now = mark(function wv_probe_perfNow() { log("performance.now"); return 1000 + (cfg.nowMs % 100000) + ptick++; });
  }
  if (win.Intl && win.Intl.DateTimeFormat) {
    const ro = win.Intl.DateTimeFormat.prototype.resolvedOptions;
    win.Intl.DateTimeFormat.prototype.resolvedOptions = mark(function wv_probe_ro(...a) { log("Intl.DateTimeFormat.resolvedOptions"); return ro.apply(this, a); });
  }
  if (win.Temporal && win.Temporal.Now) {
    for (const m of Object.getOwnPropertyNames(win.Temporal.Now)) {
      const f = win.Temporal.Now[m];
      if (typeof f === "function") win.Temporal.Now[m] = mark(function wv_probe_temporal(...a) { log(`Temporal.Now.${m}`); return f.apply(this, a); });
    }
  }

  // Getters on environment and fingerprinting surfaces (the harness probe's list).
  const watch = (obj, prop, label) => {
    let o = obj;
    while (o && !Object.getOwnPropertyDescriptor(o, prop)) o = Object.getPrototypeOf(o);
    if (!o) return;
    const d = Object.getOwnPropertyDescriptor(o, prop);
    if (!d.configurable && d.get) return;  // unforgeable (window.location): can't be watched, and can't be replaced by the page either
    if (d.get) {
      Object.defineProperty(o, prop, { configurable: true, enumerable: d.enumerable, set: d.set,
        get: mark(function wv_probe_get() { log(label); return d.get.call(this); }) });
    } else if (typeof d.value === "function") {
      const f = d.value;
      o[prop] = mark(function wv_probe_fn(...a) { log(label); return f.apply(this, a); });
    }
  };
  for (const p of ["userAgent", "userAgentData", "language", "languages", "platform", "hardwareConcurrency", "deviceMemory",
                   "plugins", "mimeTypes", "webdriver", "maxTouchPoints", "doNotTrack", "cookieEnabled", "vendor", "oscpu",
                   "connection", "getBattery", "mediaDevices", "getGamepads", "storage", "credentials", "geolocation"]) watch(win.navigator, p, `navigator.${p}`);
  for (const p of ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth", "orientation"]) watch(win.screen, p, `screen.${p}`);
  for (const p of ["innerWidth", "innerHeight", "outerWidth", "outerHeight", "devicePixelRatio", "screenX", "screenY",
                   "matchMedia", "localStorage", "sessionStorage", "indexedDB", "caches", "name", "history", "location"]) watch(win, p, `window.${p}`);
  watch(win.document, "cookie", "document.cookie");
  watch(win.document, "referrer", "document.referrer");
  for (const [G, ms] of [["HTMLCanvasElement", ["toDataURL", "toBlob"]], ["CanvasRenderingContext2D", ["getImageData", "measureText"]],
                         ["WebGLRenderingContext", ["getParameter", "getSupportedExtensions", "readPixels"]],
                         ["WebGL2RenderingContext", ["getParameter", "getSupportedExtensions", "readPixels"]]]) {
    if (win[G]) for (const m of ms) watch(win[G].prototype, m, `${G}.${m}`);
  }

  // WebAssembly: record what every compiled module imports. A module that imports nothing can't reach a clock,
  // randomness or the network by itself.
  const W = win.WebAssembly;
  const seen = new WeakSet();
  const note = (m) => {
    if (!(m instanceof W.Module) || seen.has(m)) return m;
    seen.add(m);
    try {
      wasm.push({ imports: W.Module.imports(m).map((i) => `${i.module}.${i.name}:${i.kind}`), exports: W.Module.exports(m).length });
    } catch (e) { /* not a module */ }
    return m;
  };
  for (const fn of ["compile", "compileStreaming", "instantiate", "instantiateStreaming"]) {
    const f = W[fn];
    if (f) W[fn] = mark(function wv_probe_wasm(...a) {
      log(`WebAssembly.${fn}`);
      if (a[0] instanceof W.Module) note(a[0]);
      return f.apply(this, a).then((r) => { note(r instanceof W.Module ? r : r.module); return r; });
    });
  }
  const RealModule = W.Module;
  W.Module = new Proxy(RealModule, { construct(t, a, nt) { log("new WebAssembly.Module"); return note(Reflect.construct(t, a, nt)); } });

  // Ways around the probe: another realm with untouched functions.
  const FRAMES = /^(iframe|frame|object|embed)$/i;
  const ce = win.Document.prototype.createElement;
  win.Document.prototype.createElement = mark(function wv_probe_createElement(tag, ...a) {
    if (FRAMES.test(String(tag))) { log(`createElement(${tag})`); escapes.push(`created a <${String(tag).toLowerCase()}>`); }
    return ce.call(this, tag, ...a);
  });
  for (const [G, props] of [["HTMLIFrameElement", ["contentWindow", "contentDocument"]], ["HTMLObjectElement", ["contentWindow", "contentDocument"]]]) {
    if (!win[G]) continue;
    for (const p of props) {
      const d = Object.getOwnPropertyDescriptor(win[G].prototype, p);
      if (d && d.get) Object.defineProperty(win[G].prototype, p, { configurable: true, get: mark(function wv_probe_frame() { escapes.push(`read ${G}.${p}`); return d.get.call(this); }) });
    }
  }
  const html = Object.getOwnPropertyDescriptor(win.Element.prototype, "innerHTML");
  const scanHtml = (s) => { if (/<\s*(iframe|frame|object|embed)\b/i.test(String(s))) escapes.push("wrote a frame with innerHTML"); };
  Object.defineProperty(win.Element.prototype, "innerHTML", { configurable: true, get: html.get,
    set: mark(function wv_probe_innerHTML(v) { scanHtml(v); return html.set.call(this, v); }) });
  const iah = win.Element.prototype.insertAdjacentHTML;
  win.Element.prototype.insertAdjacentHTML = mark(function wv_probe_iah(pos, v) { scanHtml(v); return iah.call(this, pos, v); });
  win.open = mark(function wv_probe_open() { escapes.push("window.open"); return null; });
  for (const n of ["Worker", "SharedWorker"]) {
    const R = win[n];
    if (typeof R === "function") win[n] = new Proxy(R, { construct(t, a, nt) { escapes.push(`new ${n}`); return Reflect.construct(t, a, nt); } });
  }
  if (win.Worklet) {
    const am = win.Worklet.prototype.addModule;
    win.Worklet.prototype.addModule = mark(function wv_probe_worklet(...a) { escapes.push("Worklet.addModule"); return am.apply(this, a); });
  }
  const ts = win.Function.prototype.toString;
  win.Function.prototype.toString = mark(function wv_probe_toString() {
    if (ours.has(this)) escapes.push("read the source of a replaced function");
    return ts.call(this);
  });

  // Network (the frame's policy blocks it too; this records the attempt).
  const net = (what) => network.push(what);
  if (win.fetch) { const f = win.fetch; win.fetch = mark(function wv_probe_fetch(u, ...a) { net(`fetch ${String(u && u.url || u)}`); return f.call(this, u, ...a); }); }
  const xo = win.XMLHttpRequest && win.XMLHttpRequest.prototype.open;
  if (xo) win.XMLHttpRequest.prototype.open = mark(function wv_probe_xhr(m, u, ...a) { net(`XMLHttpRequest ${u}`); return xo.call(this, m, u, ...a); });
  for (const n of ["WebSocket", "EventSource", "RTCPeerConnection", "webkitRTCPeerConnection"]) {
    const R = win[n];
    if (typeof R === "function") win[n] = new Proxy(R, { construct(t, a, nt) { net(`new ${n} ${a[0] || ""}`); return Reflect.construct(t, a, nt); } });
  }
  if (win.navigator.sendBeacon) {
    const sb = win.Navigator.prototype.sendBeacon;
    win.Navigator.prototype.sendBeacon = mark(function wv_probe_beacon(u, ...a) { net(`sendBeacon ${u}`); return sb.call(this, u, ...a); });
  }

  return {
    counts, where, escapes, network, grv, wasm,
    // After the run: frames still attached, or the randomness source no longer ours, also count as getting around it.
    finish() {
      if (win.length > 0) escapes.push(`${win.length} frame(s) inside the page`);
      if (win.document.querySelector("iframe,frame,object,embed")) escapes.push("a frame element is in the page");
      if (win.Crypto.prototype.getRandomValues !== grvOurs) escapes.push("crypto.getRandomValues was replaced by the page");
      if (Object.prototype.hasOwnProperty.call(win.crypto, "getRandomValues")) escapes.push("crypto.getRandomValues was shadowed on the crypto object");
      if (win.Math.random !== undefined && !ours.has(win.Math.random)) escapes.push("Math.random was replaced by the page");
    },
  };
};
