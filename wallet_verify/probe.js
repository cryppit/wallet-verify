// wallet-verify probe. Injected before any page script. Records every read of a source that could make a page's output
// vary (randomness, clocks, time zone, screen, fingerprinting surfaces, storage, network, workers) and, in this
// harness, replaces the randomness and clock sources with deterministic ones so that runs can be compared.
// Configuration arrives as window.__WV_CONFIG = { entropySeed, mathRandomSeed, nowMs }.
(() => {
  "use strict";
  const cfg = globalThis.__WV_CONFIG || { entropySeed: 1, mathRandomSeed: 1, nowMs: Date.UTC(2026, 11, 20) };
  const counts = Object.create(null);
  const where = Object.create(null);
  const ownFrame = /__wv_probe__|<anonymous>:|^Error$/;  // the probe's own frames (injected code has no URL)
  const log = (api) => {
    counts[api] = (counts[api] || 0) + 1;
    if (!(api in where)) {
      const lines = String(new Error().stack || "").split("\n").slice(1).filter((l) => !ownFrame.test(l));
      where[api] = lines.slice(0, 3).map((l) => l.trim());
    }
  };
  Object.defineProperty(globalThis, "__wv", { value: { counts, where }, enumerable: false });

  // Deterministic generator (splitmix32) for each replaced randomness source.
  const gen = (seed) => {
    let s = seed >>> 0;
    return () => {
      s = (s + 0x9e3779b9) >>> 0;
      let z = s;
      z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
      z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
      return (z ^ (z >>> 16)) >>> 0;
    };
  };
  const entropy = gen(cfg.entropySeed);
  const mathRng = gen(cfg.mathRandomSeed ^ 0x5bd1e995);

  // Randomness.
  const C = globalThis.Crypto && Crypto.prototype;
  if (C) {
    const grv = C.getRandomValues;
    C.getRandomValues = function __wv_probe__getRandomValues(arr) {
      log("crypto.getRandomValues");
      grv.call(this, arr); // keep the original's type checks and errors
      const bytes = new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
      for (let i = 0; i < bytes.length; i += 4) {
        const w = entropy();
        for (let j = 0; j < 4 && i + j < bytes.length; j++) bytes[i + j] = (w >>> (8 * j)) & 0xff;
      }
      return arr;
    };
    if (C.randomUUID) {
      C.randomUUID = function __wv_probe__randomUUID() {
        log("crypto.randomUUID");
        const b = new Uint8Array(16);
        C.getRandomValues.call(this, b);
        b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
        const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
        return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
      };
    }
  }
  if (globalThis.SubtleCrypto) {
    for (const m of ["generateKey", "deriveKey", "deriveBits", "encrypt", "sign"]) {
      const f = SubtleCrypto.prototype[m];
      if (f) SubtleCrypto.prototype[m] = function __wv_probe__subtle(...a) { log(`crypto.subtle.${m}`); return f.apply(this, a); };
    }
  }
  Math.random = function __wv_probe__random() { log("Math.random"); return mathRng() / 2 ** 32; };

  // Clocks: a fixed start that advances 1 ms per read, so code waiting for time to pass still terminates.
  let tick = 0;
  const now = () => cfg.nowMs + tick++;
  const RealDate = Date;
  function FakeDate(...args) {
    if (!new.target) { log("Date()"); return new RealDate(now()).toString(); }
    if (args.length === 0) { log("new Date()"); return new RealDate(now()); }
    return new RealDate(...args);
  }
  FakeDate.prototype = RealDate.prototype;
  FakeDate.UTC = RealDate.UTC;
  FakeDate.parse = RealDate.parse;
  FakeDate.now = function __wv_probe__now() { log("Date.now"); return now(); };
  Object.defineProperty(FakeDate, "name", { value: "Date" });
  globalThis.Date = FakeDate;
  for (const m of ["getTimezoneOffset", "toString", "toTimeString", "toLocaleString", "toLocaleDateString", "toLocaleTimeString",
                   "getHours", "getDate", "getDay", "getMonth", "getFullYear", "getMinutes"]) {
    const f = RealDate.prototype[m];
    RealDate.prototype[m] = function __wv_probe__dateLocal(...a) { log(`Date.prototype.${m}`); return f.apply(this, a); };
  }
  if (globalThis.performance) {
    const P = Object.getPrototypeOf(performance);
    const pnow = 1000 + (cfg.nowMs % 100000);
    let ptick = 0;
    P.now = function __wv_probe__perfNow() { log("performance.now"); return pnow + ptick++; };
    const to = Object.getOwnPropertyDescriptor(P, "timeOrigin");
    if (to && to.get) Object.defineProperty(P, "timeOrigin", { get() { log("performance.timeOrigin"); return cfg.nowMs; }, configurable: true });
  }
  const Intl_ = globalThis.Intl;
  if (Intl_ && Intl_.DateTimeFormat) {
    const ro = Intl_.DateTimeFormat.prototype.resolvedOptions;
    Intl_.DateTimeFormat.prototype.resolvedOptions = function __wv_probe__ro(...a) { log("Intl.DateTimeFormat.resolvedOptions"); return ro.apply(this, a); };
  }
  const evTs = Object.getOwnPropertyDescriptor(Event.prototype, "timeStamp");
  if (evTs && evTs.get) Object.defineProperty(Event.prototype, "timeStamp", { get() { log("Event.timeStamp"); return evTs.get.call(this); }, configurable: true });

  // Getters on environment and fingerprinting surfaces (the EFF Cover Your Tracks list and more).
  const watchGetter = (obj, prop, label) => {
    let o = obj;
    while (o && !Object.getOwnPropertyDescriptor(o, prop)) o = Object.getPrototypeOf(o);
    if (!o) return;
    const d = Object.getOwnPropertyDescriptor(o, prop);
    if (d.get) {
      Object.defineProperty(o, prop, { configurable: true, enumerable: d.enumerable, set: d.set,
        get() { log(label); return d.get.call(this); } });
    } else if (typeof d.value === "function") {
      const f = d.value;
      o[prop] = function __wv_probe__fn(...a) { log(label); return f.apply(this, a); };
    }
  };
  for (const p of ["userAgent", "userAgentData", "language", "languages", "platform", "hardwareConcurrency", "deviceMemory",
                   "plugins", "mimeTypes", "webdriver", "maxTouchPoints", "doNotTrack", "cookieEnabled", "vendor", "oscpu",
                   "connection", "getBattery", "mediaDevices", "getGamepads", "storage", "credentials", "geolocation"]) {
    watchGetter(navigator, p, `navigator.${p}`);
  }
  for (const p of ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth", "orientation"]) {
    watchGetter(screen, p, `screen.${p}`);
  }
  for (const p of ["innerWidth", "innerHeight", "outerWidth", "outerHeight", "devicePixelRatio", "screenX", "screenY",
                   "matchMedia", "localStorage", "sessionStorage", "indexedDB", "caches", "openDatabase", "name", "history"]) {
    watchGetter(globalThis, p, `window.${p}`);
  }
  if (globalThis.document && document.fonts) watchGetter(document.fonts, "check", "document.fonts.check");
  watchGetter(document, "cookie", "document.cookie");
  watchGetter(document, "referrer", "document.referrer");
  if (globalThis.HTMLCanvasElement) {
    watchGetter(HTMLCanvasElement.prototype, "toDataURL", "canvas.toDataURL");
    watchGetter(HTMLCanvasElement.prototype, "toBlob", "canvas.toBlob");
  }
  if (globalThis.CanvasRenderingContext2D) {
    watchGetter(CanvasRenderingContext2D.prototype, "getImageData", "canvas2d.getImageData");
    watchGetter(CanvasRenderingContext2D.prototype, "measureText", "canvas2d.measureText");
  }
  for (const G of ["WebGLRenderingContext", "WebGL2RenderingContext"]) {
    if (globalThis[G]) {
      watchGetter(globalThis[G].prototype, "getParameter", "webgl.getParameter");
      watchGetter(globalThis[G].prototype, "getSupportedExtensions", "webgl.getSupportedExtensions");
      watchGetter(globalThis[G].prototype, "readPixels", "webgl.readPixels");
    }
  }

  // WebAssembly: record what every compiled module imports. A module with no imports can't reach a clock, a random
  // source or the network on its own: everything it computes comes from what the page passes in.
  const wasmModules = [];
  Object.defineProperty(globalThis.__wv, "wasm", { value: wasmModules, enumerable: false });
  const noteModule = (m) => {
    try {
      wasmModules.push({ imports: WebAssembly.Module.imports(m).map((i) => `${i.module}.${i.name}:${i.kind}`),
                         exports: WebAssembly.Module.exports(m).length });
    } catch (e) { /* not a module */ }
    return m;
  };
  for (const fn of ["compile", "compileStreaming", "instantiate", "instantiateStreaming"]) {
    const f = WebAssembly[fn];
    if (!f) continue;
    WebAssembly[fn] = function __wv_probe__wasm(...a) {
      log(`WebAssembly.${fn}`);
      if (a[0] instanceof WebAssembly.Module) noteModule(a[0]);
      return f.apply(this, a).then((r) => { noteModule(r instanceof WebAssembly.Module ? r : r.module); return r; });
    };
  }
  const RealModule = WebAssembly.Module;
  WebAssembly.Module = new Proxy(RealModule, { construct(t, a, nt) { log("new WebAssembly.Module"); return noteModule(Reflect.construct(t, a, nt)); } });

  // Constructors: audio fingerprinting, workers (contexts this probe can't see into), network.
  const watchCtor = (name, label) => {
    const R = globalThis[name];
    if (typeof R !== "function") return;
    const W = new Proxy(R, { construct(t, a, nt) { log(label); return Reflect.construct(t, a, nt); },
                             apply(t, th, a) { log(label); return Reflect.apply(t, th, a); } });
    globalThis[name] = W;
  };
  for (const n of ["AudioContext", "OfflineAudioContext", "webkitAudioContext", "Worker", "SharedWorker", "WebSocket",
                   "EventSource", "RTCPeerConnection", "webkitRTCPeerConnection", "BroadcastChannel", "SharedArrayBuffer"]) {
    watchCtor(n, n === "SharedArrayBuffer" ? "SharedArrayBuffer" : `new ${n}`);
  }
  if (globalThis.fetch) { const f = globalThis.fetch; globalThis.fetch = function __wv_probe__fetch(...a) { log("fetch"); return f.apply(this, a); }; }
  if (globalThis.XMLHttpRequest) watchGetter(XMLHttpRequest.prototype, "open", "XMLHttpRequest.open");
  if (navigator.sendBeacon) watchGetter(Navigator.prototype, "sendBeacon", "navigator.sendBeacon");
  if (navigator.serviceWorker) watchGetter(navigator, "serviceWorker", "navigator.serviceWorker");
})();
