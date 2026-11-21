"use strict";
// Restricted page tools: fixed DOM reading; interaction must be explicitly allowed.
// This module never starts a profile and never creates pages/contexts.
// Playwright >= 1.63; locator operations that accept a signal are handled separately from
// the irrevocable keyboard / connection setup.
const targetMeta = require("./target-meta.cjs");
const contracts = require("./local-api-contracts.cjs"); // this path fetches independently (does not go through index.cjs api())
const temporaryPorts = new Set();
// ── Tunnel spawn forensics ──────────
// stdio:"ignore" used to swallow ssh stderr, leaving tunnel failures with zero logs.
// This section only adds observability: stdin stays ignored; stdout/stderr are piped and
// collected with a bounded cap (4KB each; truncation flagged). On TUNNEL_UNAVAILABLE the
// exit code / signal / bounded stderr summary is attached to the existing fail() structured
// error (no new error types). ssh arguments, the 5-candidate port logic, the browser-id
// check, release/cleanup semantics and the no-direct-fallback rule are unchanged.
// This function is the single tunnel implementation for three paths (restricted tools,
// m1 via forM1.temporaryTunnel, and page-wait), so one fix benefits all three.
const TUNNEL_DIAGNOSTIC = Symbol("adspower.tunnel-diagnostic");
const SPAWN_LOG_CAP = 4096; // bounded cap (prevents memory growth)
function spawnLogSink() {
  return { stderr: "", stderrTruncated: false, stdout: "", stdoutTruncated: false, exitCode: null, signal: null, spawnError: null };
}
function collectSpawnStream(stream, sink, key) {
  if (!stream || typeof stream.on !== "function") return; // fixture fake proc without streams: skip
  stream.on("data", (chunk) => { // attaching data makes it flowing (no backpressure); bounded retention instead of discard
    const text = String(chunk == null ? "" : chunk);
    if (sink[key].length >= SPAWN_LOG_CAP) { sink[key + "Truncated"] = true; return; }
    const room = SPAWN_LOG_CAP - sink[key].length;
    if (text.length > room) { sink[key] += text.slice(0, room); sink[key + "Truncated"] = true; }
    else sink[key] += text;
  });
  stream.on("error", () => {}); // forensic stream errors never affect the tunnel
  stream.unref?.(); // forensic pipes do not keep the event loop alive
}
function attachSpawnLog(proc, sink) {
  if (!proc || typeof proc.on !== "function") return sink;
  collectSpawnStream(proc.stderr, sink, "stderr");
  collectSpawnStream(proc.stdout, sink, "stdout");
  proc.on("exit", (code, signal) => { sink.exitCode = code === undefined ? null : code; sink.signal = signal === undefined ? null : signal; });
  proc.on("error", (error) => { sink.spawnError = String((error && (error.code || error.message)) || "unknown").slice(0, 120); });
  return sink;
}
function tunnelDiagnostic(remotePort, attempts) {
  if (!attempts.length) return undefined;
  return { kind: "adspower-tunnel/v1", path: "restricted-temporaryTunnel", remotePort,
    attempts: attempts.map((a) => ({ localPort: a.port, exitCode: a.sink.exitCode, signal: a.sink.signal, spawnError: a.sink.spawnError,
      stderr: a.sink.stderr, stderrTruncated: a.sink.stderrTruncated, stderrBytes: a.sink.stderr.length,
      stdoutBytes: a.sink.stdout.length, stdoutTruncated: a.sink.stdoutTruncated })) };
}
const KEYS = new Set(["Tab", "Shift+Tab", "Escape", "Esc", "Enter"]);
const SCOPE = "Bounded light-DOM subtree of the single specified node only; iframes and child shadow-roots are not walked; not-seen/truncated does not prove site-wide absence; field redaction is not a general DLP guarantee";
function fail(code, diagnostic) { const e = new Error(code); e.code = code; if (diagnostic) e[TUNNEL_DIAGNOSTIC] = diagnostic; throw e; }
function check(signal) { if (signal.aborted) throw signal.reason || new Error("ABORTED"); }
function stringArg(v, key, max) {
  if (typeof v !== "string" || !v.trim() || v.length > max || /[\u0000-\u001f]/.test(v)) fail("INVALID_ARGUMENT:" + key);
  return v;
}
function selector(v, key) {
  const s = stringArg(v, key, 1024);
  // CSS only; no Playwright engine chains, XPath, JS or user functions.
  if (s.includes(">>") || /^\s*(?:xpath=|\/|css=|text=|javascript:)/i.test(s)) fail("INVALID_ARGUMENT:" + key);
  return s;
}
function integer(v, fallback, max, key) {
  if (v === undefined) return fallback;
  if (!Number.isSafeInteger(v) || v < 1 || v > max) fail("INVALID_ARGUMENT:" + key);
  return v;
}
function validate(args, kind) {
  if (!args || typeof args !== "object" || Array.isArray(args)) fail("INVALID_ARGUMENT:object");
  const enabled = targetMeta.enabled();
  const fields = kind === "target" ? ["user_id", "timeout_ms"] : ["user_id", "expected_url", "selector", "timeout_ms"];
  if (kind === "dom") {
    fields.push("mode", "max_chars", "max_nodes");
    if (enabled) fields.push("target_id", "browser_generation", "expected_host");
  } else if (kind !== "target") fields.push("allow_interaction");
  if (kind === "press") fields.push("key", "expected_active_selector", "ack_submit_risk");
  for (const k of Object.keys(args)) if (!fields.includes(k)) fail("INVALID_ARGUMENT:unknown_field");
  if (kind === "target" && !enabled) fail("INVALID_ARGUMENT:target_disabled");
  const a = { ...args };
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(stringArg(a.user_id, "user_id", 64))) fail("INVALID_ARGUMENT:user_id");
  a.timeout_ms = integer(a.timeout_ms, 15000, 30000, "timeout_ms");
  if (kind === "target") return a;

  const targetMode = kind === "dom" && a.target_id !== undefined;
  if (targetMode) {
    if (a.expected_url !== undefined) fail("INVALID_ARGUMENT:target_and_expected_url");
    stringArg(a.target_id, "target_id", 128);
    if (!/^[A-Za-z0-9_-]+$/.test(a.target_id)) fail("INVALID_ARGUMENT:target_id");
    if (typeof a.browser_generation !== "string" || !/^bg_[0-9a-f]{24}$/.test(a.browser_generation)) fail("INVALID_ARGUMENT:browser_generation");
    const host = targetMeta.normalizeExpectedHost(a.expected_host);
    if (!host) fail("INVALID_ARGUMENT:expected_host");
    a.expected_host = host;
    a.targetMode = true;
  } else {
    if (a.expected_host !== undefined || a.browser_generation !== undefined) fail("INVALID_ARGUMENT:target_fields_without_target_id");
    stringArg(a.expected_url, "expected_url", 2048);
    let u; try { u = new URL(a.expected_url); } catch { fail("INVALID_ARGUMENT:expected_url"); }
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password) fail("INVALID_ARGUMENT:expected_url");
    a.expected_url = u.href;
  }
  if (kind !== "press" || a.selector !== undefined) a.selector = selector(a.selector, "selector");
  if (kind === "dom") {
    a.mode = a.mode === undefined ? "node" : a.mode;
    if (!["node", "outer_html"].includes(a.mode)) fail("INVALID_ARGUMENT:mode");
    a.max_chars = integer(a.max_chars, 4000, 16384, "max_chars");
    a.max_nodes = integer(a.max_nodes, 100, 256, "max_nodes");
  } else {
    if (a.allow_interaction !== true) fail("INTERACTION_NOT_ALLOWED");
    if (kind === "press") {
      if (!KEYS.has(a.key)) fail("INVALID_ARGUMENT:key");
      if (a.key === "Esc") a.key = "Escape";
      if (a.ack_submit_risk !== undefined && typeof a.ack_submit_risk !== "boolean") fail("INVALID_ARGUMENT:ack_submit_risk");
      if (a.key === "Enter" && a.ack_submit_risk !== true) fail("SUBMIT_RISK_NOT_ACKNOWLEDGED");
      if (a.expected_active_selector !== undefined) a.expected_active_selector = selector(a.expected_active_selector, "expected_active_selector");
      if (a.selector === undefined) {
        if (!["Tab", "Shift+Tab"].includes(a.key)) fail("GLOBAL_KEY_NOT_ALLOWED");
        a.expected_active_selector = selector(a.expected_active_selector, "expected_active_selector");
      }
    }
  }
  return a;
}
function pause(ms, signal) {
  check(signal);
  return new Promise((resolve, reject) => {
    const done = () => { signal.removeEventListener("abort", abort); resolve(); };
    const timer = setTimeout(done, ms);
    const abort = () => { clearTimeout(timer); signal.removeEventListener("abort", abort); reject(signal.reason); };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
}
async function activeEndpoint(ctx, baseUrl, userId, signal, dispatch) {
  check(signal);
  const credential = await ctx.credentials.resolve("ADSPOWER_LOCAL_API_KEY");
  check(signal);
  const key = credential?.value;
  // Endpoint path and parameter name/location come from the contract.
  // This path's init shape stays {headers, signal}; headers still carry no Content-Type
  // (different from index.cjs api(); unchanged).
  const { url, init } = contracts.buildRequest("v1-browser-active", { user_id: userId }, baseUrl,
    key ? { Authorization: "Bearer " + key } : {}, signal);
  const send = () => fetch(url, init);
  const response = dispatch ? await dispatch(send) : await send();
  const body = await response.json();
  check(signal);
  if (!response.ok || body?.code !== 0) fail("ACTIVE_QUERY_FAILED");
  if (body.data?.status !== "Active") fail("ENV_NOT_ACTIVE");
  if (typeof body.data?.ws?.puppeteer !== "string") fail("ACTIVE_WS_MISSING");
  let ws; try { ws = new URL(body.data.ws.puppeteer); } catch { fail("INVALID_ACTIVE_WS"); }
  const baseHost = new URL(baseUrl).hostname;
  if (!["ws:", "wss:"].includes(ws.protocol) || ws.username || ws.password ||
      !["127.0.0.1", "localhost", "[::1]", baseHost].includes(ws.hostname) ||
      !/^\/devtools\/browser\/[A-Za-z0-9-]+$/.test(ws.pathname) || ws.search || ws.hash) fail("INVALID_ACTIVE_WS");
  return ws;
}
// ── Tunnel probe timeout (shares the same config key / env as index.cjs ensureTunnel; default 20000) ──
// The local forward can take a while to bind on a cold start (observed spikes up to ~10s;
// warm runs bind in well under a second), so the default covers cold-start spikes.
// Trade-off: a genuinely unavailable tunnel is detected later (20s). This path never falls
// back to a direct connection that might point at the wrong host/profile.
// Priority: env DSH_ADSPOWER_TUNNEL_PROBE_MS > config.tunnelProbeMs > default 20000
// (identical logic to index.cjs tunnelProbeMs(): same env name, same config key, same default).
// Only the timeout source is configurable: the 200ms polling / 1000ms fetch / ssh arguments /
// 5-candidate avoidance / browser-id check / release cleanup / fail codes are unchanged.
const TUNNEL_PROBE_ENV = "DSH_ADSPOWER_TUNNEL_PROBE_MS";
const TUNNEL_PROBE_DEFAULT_MS = 20000;
function tunnelProbeMs(config) {
  const raw = process.env[TUNNEL_PROBE_ENV];
  if (raw !== undefined && raw !== "") {
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 1) return Math.floor(n);
  }
  const c = config && config.tunnelProbeMs;
  if (Number.isFinite(c) && c >= 1) return Math.floor(c);
  return TUNNEL_PROBE_DEFAULT_MS;
}
async function temporaryTunnel(ws, config, spawn, legacyPorts, signal) {
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(ws.hostname);
  if (!config.tunnel || !loopback) return { endpoint: ws.href, release: async () => {} };
  const remotePort = Number(ws.port);
  if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) fail("INVALID_DEBUG_PORT");
  const attempts = []; // forensic ledger: per-candidate ssh exit code / signal / bounded stderr (attached only on TUNNEL_UNAVAILABLE)
  for (let i = 0; i < 5; i++) {
    check(signal);
    const port = remotePort + i;
    if (port > 65535 || temporaryPorts.has(port) || legacyPorts().has(port)) continue;
    temporaryPorts.add(port); // mutually exclusive with the legacy ensureTunnel; never reuse an old connection.
    let proc, exited = false, spawned = false, spawnError = false, definitelyNotSpawned = false, releasePromise, finishExit;
    const sink = spawnLogSink(); // forensic slot (read-only observation; never part of any decision)
    const processEnded = new Promise((resolve) => { finishExit = resolve; });
    const release = async () => {
      if (releasePromise) return releasePromise;
      releasePromise = (async () => {
        signal.removeEventListener("abort", abortRelease);
        if (proc && !exited && !definitelyNotSpawned) { try { proc.kill(); } catch {} }
        if (proc && !exited && !definitelyNotSpawned) {
          // kill() sent does not mean the process exited; without a confirmed exit, keep the port reserved and report cleanup failure explicitly.
          await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
              const error = new Error("TUNNEL_CLEANUP_TIMEOUT"); error.code = "CLEANUP_FAILED"; reject(error);
            }, 2000);
            processEnded.then(() => { clearTimeout(timer); resolve(); });
          });
        }
        temporaryPorts.delete(port);
      })();
      return releasePromise;
    };
    const abortRelease = () => { void release().catch(() => {}); };
    try {
      proc = spawn("ssh", ["-N", "-L", `127.0.0.1:${port}:127.0.0.1:${remotePort}`,
        "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no",
        "-o", "ExitOnForwardFailure=yes", config.sshHost], { stdio: ["ignore", "pipe", "pipe"] });
      attachSpawnLog(proc, sink); // forensics only: stdin still ignored; stdout/stderr bounded 4KB (spawn args and listeners unchanged)
      proc.on("spawn", () => { spawned = true; });
      proc.on("error", (error) => {
        spawnError = true;
        // error may also be a failed kill; with a pid / already spawned, never treat error as proof of exit.
        if (!proc.pid && !spawned && ["ENOENT", "EACCES", "ENOEXEC", "EAGAIN"].includes(error.code)) {
          definitelyNotSpawned = true; finishExit();
        }
      });
      proc.on("exit", () => { exited = true; finishExit(); });
      proc.unref?.();
      signal.addEventListener("abort", abortRelease, { once: true });
      check(signal);
      const end = Date.now() + tunnelProbeMs(config);
      while (Date.now() < end && !exited && !spawnError && !proc.killed && proc.exitCode == null) {
        try {
          const r = await fetch(`http://127.0.0.1:${port}/json/version`, {
            signal: AbortSignal.any([signal, AbortSignal.timeout(1000)]) });
          const j = await r.json();
          check(signal);
          // Besides proc liveness, verify the browser-id so we never attach to another profile's / a squatted port's CDP.
          if (r.ok && new URL(j.webSocketDebuggerUrl).pathname === ws.pathname && !exited && !spawnError && !proc.killed && proc.exitCode == null) {
            const endpoint = new URL(ws.href); endpoint.hostname = "127.0.0.1"; endpoint.port = String(port);
            return { endpoint: endpoint.href, release };
          }
        } catch { check(signal); }
        await pause(200, signal);
      }
    } catch (e) { await release(); check(signal); throw e; }
    attempts.push({ port, sink }); // candidate failed: retain evidence (success returns above and is not logged); summary is read at fail time, after release confirmed exit, so exit code/signal have landed
    await release();
  }
  fail("TUNNEL_UNAVAILABLE", tunnelDiagnostic(remotePort, attempts)); // never fall back to a direct connection that might point at the wrong host/profile.
}
// Fixed, synchronous, bounded function. Users supply data only, never expressions or functions.
function readNode(el, options, isSensitiveNode) {
  const m1 = typeof isSensitiveNode === "function";
  const nativeGet = (proto, name, node) => Object.getOwnPropertyDescriptor(proto, name).get.call(node);
  const owner = m1 ? nativeGet(Node.prototype, "ownerDocument", el) : el.ownerDocument;
  if ((m1 ? nativeGet(Document.prototype, "URL", owner) : owner.location.href) !== options.expected_url) throw new Error("TARGET_URL_CHANGED");
  const secretName = /password|passwd|token|secret|csrf|credential|authorization|cookie|session|api[-_]?key/i;
  const blockedTag = /^(script|style|noscript|template)$/i;
  const attrsAllowed = ["id", "name", "type", "role", "placeholder", "aria-label", "aria-disabled", "aria-expanded", "disabled", "readonly", "rows", "cols", "tabindex", "contenteditable", "hidden", "data-testid", "data-test-id"];
  const scrub = (s) => String(s ?? "").replace(/Bearer\s+[^\s<>"']+/gi, "[REDACTED]")
    .replace(/\b(?:sk-|ghp_|npm_)[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[REDACTED]");
  const escape = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  let remaining = options.max_chars, visited = 0, truncated = false, html = "", text = "";
  const fields = [];
  function limited(s, cap = remaining) {
    const raw = String(s ?? ""), bound = Math.min(cap, remaining);
    if (raw.length > bound) truncated = true;
    // Bound the string length before field redaction; never scan/copy unbounded DOM text.
    const clean = scrub(raw.slice(0, bound)), piece = clean.slice(0, remaining);
    if (piece.length < clean.length) truncated = true;
    remaining -= piece.length;
    return piece;
  }
  function walk(n, depth) {
    if (remaining <= 0 || visited >= options.max_nodes || depth > 20) { truncated = true; return; }
    if (m1 && n !== el && !Node.prototype.contains.call(el, n)) throw new Error("BOUND_SCOPE_UNSUPPORTED");
    visited++;
    const kind = m1 ? nativeGet(Node.prototype, "nodeType", n) : n.nodeType;
    if (kind === 3) {
      const value = limited(m1 ? nativeGet(Node.prototype, "nodeValue", n) : n.nodeValue); text += value;
      if (options.mode === "outer_html") html += escape(value);
      return;
    }
    if (kind !== 1) return;
    const tag = String(m1 ? nativeGet(Element.prototype, "localName", n) : n.localName || "").toLowerCase();
    const attr = name => m1 ? Element.prototype.getAttribute.call(n, name) : n.getAttribute(name);
    const has = name => m1 ? Element.prototype.hasAttribute.call(n, name) : n.hasAttribute(name);
    const type = String(attr("type") || "").toLowerCase();
    // Only the fixed M1 capture supplies this private callable. M0's default
    // two-argument reader retains its original sensitivity policy.
    const m1Sensitive = typeof isSensitiveNode === "function" && isSensitiveNode(n);
    const sensitive = m1Sensitive || blockedTag.test(tag) || ["password", "hidden", "file"].includes(type) || has("hidden") ||
      secretName.test((attr("name") || "") + " " + (attr("id") || ""));
    const attrs = {};
    for (const name of attrsAllowed) {
      const value = attr(name);
      if (value !== null) attrs[name] = m1Sensitive && !["type", "role", "aria-disabled", "aria-expanded", "disabled", "readonly", "rows", "cols", "tabindex", "contenteditable", "hidden"].includes(name) ? "[REDACTED]" : limited(value, 256);
      if (remaining <= 0) break;
    }
    const record = { tag, attributes: attrs, redacted: sensitive,
      disabled: n.disabled === true, read_only: n.readOnly === true, content_editable: n.isContentEditable === true };
    if (["input", "textarea", "select"].includes(tag)) record.live_value = sensitive ? "[REDACTED]" : limited(n.value ?? "", options.max_chars);
    fields.push(record);
    if (options.mode === "outer_html") {
      const attributes = Object.entries(attrs).map(([k, v]) => ` ${k}="${escape(v)}"`).join("");
      html += `<${tag}${attributes}>`;
    }
    if (sensitive) {
      if (options.mode === "outer_html") html += "[REDACTED]";
    } else {
      // Never read whole-tree textContent/innerHTML, never run events, never cross shadow/iframe.
      let child = m1 ? nativeGet(Node.prototype, "firstChild", n) : n.firstChild;
      while (child) {
        if (remaining <= 0 || visited >= options.max_nodes) { truncated = true; break; }
        walk(child, depth + 1); child = m1 ? nativeGet(Node.prototype, "nextSibling", child) : child.nextSibling;
      }
    }
    if (options.mode === "outer_html") html += `</${tag}>`;
  }
  walk(el, 0);
  if (html.length > options.max_chars) { html = html.slice(0, options.max_chars); truncated = true; }
  return { node: fields[0] || null, fields, text: text.slice(0, options.max_chars),
    ...(options.mode === "outer_html" ? { outer_html: html } : {}), visited_nodes: visited, truncated, complete: !truncated };
}
async function unique(page, css, signal, timeout, expectedUrl) {
  check(signal);
  const locator = page.locator("css=" + css);
  // locator.count uses kNoTimeout and takes no signal: disabled. The native strict attach pre-check carries signal+timeout.
  try {
    const sameDocument = await locator.evaluate((el, url) => el.ownerDocument.location.href === url,
      expectedUrl, { signal, timeout });
    check(signal);
    if (!sameDocument) fail("TARGET_URL_CHANGED");
  } catch (e) {
    check(signal);
    if (e.name === "TimeoutError") fail("SELECTOR_NOT_FOUND_IN_SCOPE");
    if (/strict mode violation/i.test(e.message || "")) fail("SELECTOR_NOT_UNIQUE");
    throw e;
  }
  return locator;
}
function register({ ctx, reg, chromium, spawn, checkPageThrottle, getConfig, legacyPorts, getDispatch }) {
  const scope = new AbortController(), running = new Set();
  let busy = false;
  async function execute(kind, args, exec) {
    let a;
    try { a = validate(args, kind); } catch (e) { return { ok: false, error: e.code || "INVALID_ARGUMENT" }; }
    const signal = AbortSignal.any([scope.signal, ...(exec?.signal ? [exec.signal] : []), AbortSignal.timeout(a.timeout_ms)]);
    if (signal.aborted) return { ok: false, error: "ABORTED_BEFORE_DISPATCH" };
    if (busy) return { ok: false, error: "PAGE_BUSY:new_tools" };
    // Never let a dangerous config lower the new tools' rate; legacy config gaps are not re-scoped here.
    const rate = checkPageThrottle();
    if (rate.throttled) return { ok: false, error: "THROTTLED " + rate.waitMs + "ms" };
    busy = true;
    const task = (async () => {
      let browser, browserClosePromise, tunnel, page, navHandler, closeHandler, actionStarted = false;
      const binding = new AbortController();
      const bound = AbortSignal.any([signal, binding.signal]);
      const closeOwnedBrowser = () => {
        if (!browser) return Promise.resolve();
        if (!browserClosePromise) browserClosePromise = Promise.resolve().then(() => browser.close());
        return browserClosePromise;
      };
      // evaluate's attach wait natively supports signal; the JSHandle.evaluate phase is kNoTimeout.
      // abort actively tears down this CDP transport so in-flight RPCs really reject; still await the original call to drain (no fake race).
      const abortBrowser = () => { void closeOwnedBrowser().catch(() => {}); };
      bound.addEventListener("abort", abortBrowser, { once: true });
      try {
        const config = getConfig();
        const ws = await activeEndpoint(ctx, config.baseUrl, a.user_id, bound, getDispatch?.(exec));
        check(bound);
        tunnel = await temporaryTunnel(ws, config, spawn, legacyPorts, bound);
        check(bound);
        // connectOverCDP takes no signal: wait for the real result, then clean up a late connection; never a fake Promise.race cancellation.
        browser = await chromium.connectOverCDP(tunnel.endpoint, { timeout: a.timeout_ms, noDefaults: true });
        check(bound);
        const generation = targetMeta.browserGenerationFromWs(ws);
        if (kind === "target") {
          const cdp = await browser.newBrowserCDPSession();
          let infos;
          try { infos = (await cdp.send("Target.getTargets")).targetInfos || []; }
          finally { await cdp.detach(); }
          check(bound);
          const pages = infos.filter((info) => info.type === "page" && typeof info.targetId === "string")
            .sort((x, y) => x.targetId.localeCompare(y.targetId));
          const observedAt = new Date().toISOString();
          return { ok: true, active: true, browser_generation: generation,
            targets: pages.slice(0, 50).map((info) => targetMeta.metaFromInfo(info, generation, observedAt)),
            total_targets: pages.length, limit: 50, truncated: pages.length > 50, observed_at: observedAt };
        }
        if (a.targetMode) {
          if (a.browser_generation !== generation) fail("STALE_TARGET");
          for (const candidate of browser.contexts().flatMap((c) => c.pages()).filter((p) => !p.isClosed())) {
            const id = await targetMeta.targetIdOf(candidate);
            if (id === a.target_id) { page = candidate; break; }
          }
          if (!page) fail("TARGET_PAGE_CLOSED");
          let actualHost;
          try { actualHost = new URL(page.url()).hostname.toLowerCase().replace(/\.$/, ""); } catch { actualHost = null; }
          if (actualHost !== a.expected_host) fail("TARGET_HOST_MISMATCH");
          a.expected_url = page.url();
        } else {
          const matching = browser.contexts().flatMap((c) => c.pages()).filter((p) => !p.isClosed() && p.url() === a.expected_url);
          if (matching.length !== 1) fail(matching.length ? "TARGET_PAGE_NOT_UNIQUE" : "TARGET_PAGE_NOT_FOUND");
          page = matching[0];
        }
        page.__adspowerBrowserGeneration = generation;
        navHandler = (frame) => { if (frame === page.mainFrame()) binding.abort(new Error("TARGET_URL_CHANGED")); };
        closeHandler = () => binding.abort(new Error("TARGET_PAGE_CLOSED"));
        page.on("framenavigated", navHandler); page.on("close", closeHandler);
        const verify = () => { check(bound); if (page.isClosed() || page.url() !== a.expected_url) fail("TARGET_URL_CHANGED"); };
        verify();
        const target = await unique(page, a.selector === undefined ? a.expected_active_selector : a.selector, bound, a.timeout_ms, a.expected_url);
        verify();
        let result;
        if (kind === "dom") {
          result = await target.evaluate(readNode, a, { signal: bound, timeout: a.timeout_ms });
        } else if (kind === "focus") {
          actionStarted = true;
          await target.focus({ signal: bound, timeout: a.timeout_ms });
          verify();
          const focused = await target.evaluate((el) => {
            let current = el.ownerDocument.activeElement;
            while (current?.shadowRoot?.activeElement) current = current.shadowRoot.activeElement;
            return current === el;
          }, null, { signal: bound, timeout: a.timeout_ms });
          if (!focused) fail("FOCUS_NOT_APPLIED");
          result = { action: "focus" };
        } else if (a.selector !== undefined) {
          actionStarted = true;
          await target.press(a.key, { signal: bound, timeout: a.timeout_ms });
          result = { action: "press", key: a.key };
        } else {
          const active = await target.evaluate((el, expectedUrl) => {
            let current = el.ownerDocument.activeElement;
            while (current?.shadowRoot?.activeElement) current = current.shadowRoot.activeElement;
            return el.ownerDocument.location.href === expectedUrl && current === el;
          }, a.expected_url, { signal: bound, timeout: a.timeout_ms });
          verify();
          if (!active) fail("ACTIVE_ELEMENT_MISMATCH");
          actionStarted = true;
          // keyboard.press takes no signal and a dispatched event is irrevocable; wait for completion before reporting cancellation.
          await page.keyboard.press(a.key);
          result = { action: "press", key: a.key, global: true };
        }
        verify();
        const output = { ok: true, ...result, scope: SCOPE };
        if (kind === "dom" && targetMeta.enabled()) output.target = await targetMeta.targetMeta(page, generation);
        if (JSON.stringify(output).length > 65536) fail("OUTPUT_LIMIT");
        return output;
      } catch (e) {
        if (e.code === "CLEANUP_FAILED") return { ok: false, error: ["dom", "target"].includes(kind) ? "CLEANUP_FAILED" : "CLEANUP_FAILED_ACTION_MAY_HAVE_RUN" };
        if (bound.aborted) {
          const boundCode = binding.signal.reason?.code || binding.signal.reason?.message;
          if (kind === "dom" && targetMeta.enabled() && ["TARGET_URL_CHANGED", "TARGET_PAGE_CLOSED"].includes(boundCode)) return { ok: false, error: boundCode };
          return { ok: false, error: (actionStarted ? "ABORTED_ACTION_MAY_HAVE_RUN" : "ABORTED") };
        }
        return { ok: false, error: e.code || (e.message === "TARGET_URL_CHANGED" ? e.message : "OPERATION_FAILED"),
          ...(e[TUNNEL_DIAGNOSTIC] ? { tunnelDiagnostic: e[TUNNEL_DIAGNOSTIC] } : {}) }; // extra field only when a tunnel forensic ledger exists (result otherwise unchanged)
      } finally {
        bound.removeEventListener("abort", abortBrowser);
        if (page && navHandler) page.off("framenavigated", navHandler);
        if (page && closeHandler) page.off("close", closeHandler);
        let cleanupError;
        try { await tunnel?.release(); } catch (e) { cleanupError = e; } // never call the legacy killTunnel(user_id).
        try { await closeOwnedBrowser(); } catch (e) { cleanupError = e; } // reuse the closePromise already observed at abort time.
        if (cleanupError) throw cleanupError;
      }
    })();
    running.add(task);
    try { return await task; }
    catch { return { ok: false, error: ["dom", "target"].includes(kind) ? "CLEANUP_FAILED" : "CLEANUP_FAILED_ACTION_MAY_HAVE_RUN" }; }
    finally { running.delete(task); busy = false; }
  }
  const common = { user_id: { type: "string" }, expected_url: { type: "string", description: "Full HTTP(S) URL of the unique existing tab; exact match" },
    selector: { type: "string", description: "Unique CSS selector; no JS/XPath/engine chains" }, timeout_ms: { type: "integer", description: "1..30000, default 15000" } };
  const enabled = targetMeta.enabled();
  if (enabled) reg({
    name: "adspower_page_target",
    description: "Read-only list of page targets in the current browser process: browser/active + temporary attach + Target.getTargets; no implicit start, no core-page writes. URLs redacted by default, max 50 entries, shares the 3s throttle.",
    parameters: { type: "object", properties: { user_id: common.user_id, timeout_ms: common.timeout_ms }, required: ["user_id"], additionalProperties: false },
    output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
    execute: (args, exec) => execute("target", args, exec),
  });
  for (const kind of ["dom", "press", "focus"]) {
    const properties = { ...common }, required = kind === "dom" && enabled ? ["user_id"] : ["user_id", "expected_url"];
    let targetOneOf;
    if (kind === "dom") {
      required.push("selector");
      if (enabled) {
        Object.assign(properties, {
          target_id: { type: "string", description: "CDP targetId returned by adspower_page_target" },
          browser_generation: { type: "string", pattern: "^bg_[0-9a-f]{24}$" },
          expected_host: { type: "string", description: "Required with target_id: the actual page hostname within the profile" },
        });
        targetOneOf = [{ oneOf: [
          { required: ["expected_url"], not: { required: ["target_id"] } },
          { required: ["target_id", "browser_generation", "expected_host"], not: { required: ["expected_url"] } },
        ] }];
      }
      Object.assign(properties, { mode: { type: "string", enum: ["node", "outer_html"] }, max_chars: { type: "integer", description: "1..16384, default 4000" }, max_nodes: { type: "integer", description: "1..256, default 100" } });
    } else {
      required.push("allow_interaction"); properties.allow_interaction = { type: "boolean", const: true };
      if (kind === "focus") required.push("selector");
      else {
        required.push("key"); Object.assign(properties, { key: { type: "string", enum: [...KEYS] },
          expected_active_selector: { type: "string", description: "Required for global Tab without a selector; must be unique and the current activeElement" },
          ack_submit_risk: { type: "boolean", description: "Enter requires explicit true; a key press may submit/publish and is not a business authorization" } });
      }
    }
    reg({ name: "adspower_page_" + kind,
      description: kind === "dom" ? (enabled ? "Restricted DOM read: legacy expected_url path or target_id+browser_generation+expected_host path; fixed fields + bounded redacted HTML, no arbitrary eval, target reads never write the core page. Shares the 3s throttle." : "Restricted DOM read: attach only to the unique expected_url page of an already-started profile; fixed fields + bounded redacted HTML including live values; no arbitrary eval. Shares the 3s page throttle.") :
        "Restricted " + kind + ": only an existing unique target page; explicit allow_interaction; Enter additionally requires submit-risk acknowledgment; not a substitute for business authorization. Shares the 3s page throttle.",
      parameters: { type: "object", properties, required, additionalProperties: false, ...(targetOneOf ? { allOf: targetOneOf } : {}) },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: (args, exec) => execute(kind, args, exec) });
  }
  // Conditional wait tool adspower_page_wait. Default off (DSH_ADSPOWER_PAGE_WAIT!=="1"):
  // register returns immediately — no tool registered, no listeners, no objects, so the tool
  // surface is unchanged. Trusted primitives (activeEndpoint/temporaryTunnel) are injected to
  // avoid a circular require.
  require("./page-wait.cjs").register({ ctx, reg, chromium, spawn, checkPageThrottle, getConfig, legacyPorts, getDispatch,
    activeEndpoint, temporaryTunnel, tunnelDiagnosticSymbol: TUNNEL_DIAGNOSTIC }); // inject the diagnostic symbol (avoids circular require): page-wait adds the extra field only when a tunnel forensic ledger exists
  ctx.effect(() => async () => { scope.abort(new Error("PLUGIN_UNLOADED")); await Promise.allSettled([...running]); });
}
module.exports = { register, reservesPort: (port) => temporaryPorts.has(port),
  // Trusted internal primitives only; none is registered as an eval/raw-CDP tool.
  forM1: Object.freeze({ activeEndpoint, temporaryTunnel, readNode }),
  tunnelDiagnosticSymbol: TUNNEL_DIAGNOSTIC }; // pure export of the diagnostic symbol for the m1/page-wait exits (adds only this key; existing key sets and order semantics unchanged)
