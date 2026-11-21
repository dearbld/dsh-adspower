// dsh-adspower — AdsPower Local API tool face for DSH.
// Scope: profile lifecycle + read-only observation + page automation on sites you control.
// Built-in throttling; CDP attach only (never launches a browser itself); headless is not
// passed (AdsPower default 0); the API key is resolved per operation via ctx.credentials;
// no third-party extensions are installed into profiles.
// Opt-in DSH_ADSPOWER_NO_IMPLICIT_START="1": legacy page tools (navigate, text, screenshot,
// click, fill, select, scroll) no longer start a stopped profile implicitly via getPage.
// Instead they query browser/active and connect only if the profile is already running;
// otherwise they return a structured ENV_NOT_STARTED error asking for adspower_env_start.
// Unset or any other value = legacy behavior (implicit browser/start).
const { chromium } = require("playwright-core");
const { spawn } = require("node:child_process");
const restricted = require("./restricted-page-tools.cjs");
const target = require("./target-meta.cjs");
const contracts = require("./local-api-contracts.cjs"); // LocalAPI endpoint contracts (single file, layered provenance)
const { randomUUID } = require("node:crypto");

// Default Local API base URL (AdsPower's documented local endpoint; resolves to loopback).
// Override with config.baseUrl when the AdsPower client runs elsewhere (e.g. a remote host).
const BASE_DEFAULT = "http://local.adspower.net:50325";
let BASE = BASE_DEFAULT; // may be overridden by config.baseUrl at apply time

// ── Throttle (built-in rate limiting, per tool key) ──
function makeThrottle(defaultMs) {
  const last = new Map(); // key -> ts
  return function check(key, ms) {
    const wait = ms || defaultMs;
    const now = Date.now();
    const prev = last.get(key) || 0;
    const gap = now - prev;
    if (gap < wait) {
      return { throttled: true, waitMs: wait - gap };
    }
    last.set(key, now);
    return { throttled: false };
  };
}

// ── LocalAPI HTTP (fetch; API key resolved per call) ──
const API_DIAGNOSTIC = Symbol("adspower.local-api-diagnostic"); // remote JSON cannot forge a local diagnostic.
const API_ERROR_NAMES = new Set(["Error", "TypeError", "SyntaxError", "AbortError", "TimeoutError"]);
const API_CONNECT_CODES = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "ENETUNREACH", "EHOSTUNREACH", "UND_ERR_CONNECT_TIMEOUT"]);
const API_ERROR_CODES = new Set([...API_CONNECT_CODES, "ECONNRESET", "ETIMEDOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT"]);
function apiDiagnostic(stage, url, local, observation, error, response) {
  let errorName = "OtherError", errorCode = null;
  try {
    if (API_ERROR_NAMES.has(error?.name)) errorName = error.name;
    if (API_ERROR_CODES.has(error?.cause?.code)) errorCode = error.cause.code;
    else if (API_ERROR_CODES.has(error?.code)) errorCode = error.code;
  } catch {} // never copy free-text message, cause, stack or response bodies.
  const upper = observation?.signal;
  const matchesReason = (signal) => signal?.aborted === true && error !== null && typeof error === "object" && error === signal.reason;
  return {
    kind: "adspower-local-api/v1",
    stage: stage === "request_or_headers" && API_CONNECT_CODES.has(errorCode) ? "connect" : stage,
    origin: url.origin === "null" ? null : url.origin,
    cancel_source: matchesReason(local) ? "local_timeout" : matchesReason(upper) ? "upper_reason_match" : "unattributed",
    local_signal_aborted: local.aborted,
    upper_signal_aborted: upper ? upper.aborted : null,
    upper_signal_propagated: false, // observation only; does not widen in-flight cancellation scope.
    load_generation: observation?.loadGeneration || "unknown",
    error_name: errorName, error_code: errorCode,
    http_status: Number.isInteger(response?.status) ? response.status : null,
  };
}
function withApiDiagnostic(error, source) {
  if (source?.[API_DIAGNOSTIC]) error[API_DIAGNOSTIC] = source[API_DIAGNOSTIC];
  return error;
}
function apiFailure(j) {
  return { ok: false, error: "code=" + j.code + " " + (j.msg || ""),
    ...(j[API_DIAGNOSTIC] ? { diagnostic: j[API_DIAGNOSTIC] } : {}) };
}
// The second argument is a contract command name; method and parameter locations are
// decided by the contract. Unknown commands / unknown parameter keys throw
// INVALID_COMMAND / UNKNOWN_PARAM; there is no silent fallback.
async function api(ctx, command, params, observation) {
  let key = "";
  // credentials.resolve returns a ResolvedCredential {value, source} object; use .value
  // (concatenating the object directly would produce "Bearer [object Object]").
  try { const c = await ctx.credentials.resolve("ADSPOWER_LOCAL_API_KEY"); key = (c && typeof c === "object" && "value" in c) ? String(c.value || "") : String(c || ""); } catch { key = ""; }
  const headers = { "Content-Type": "application/json" };
  if (key) headers["Authorization"] = "Bearer " + key;
  const local = AbortSignal.timeout(60000); // fixed deadline; does not merge the upper signal; no retries.
  const { url, init } = contracts.buildRequest(command, params, observation?.baseUrl || BASE, headers, local);
  let stage = "request_or_headers", res;
  try {
    const send = () => fetch(url, init);
    res = observation?.dispatch ? await observation.dispatch(send) : await send();
    stage = "read_body";
    return await res.json().catch((error) => ({ code: -1, msg: "non-json:" + res.status,
      [API_DIAGNOSTIC]: apiDiagnostic(stage, url, local, observation, error, res) }));
  } catch (error) {
    const diagnostic = apiDiagnostic(stage, url, local, observation, error, res);
    const failure = new Error("ADSPOWER_LOCAL_API_FAILED " + JSON.stringify(diagnostic));
    failure.name = diagnostic.error_name === "OtherError" ? "Error" : diagnostic.error_name;
    // Keep known system codes and native DOMException codes; other free-form codes stay out.
    try { if (API_ERROR_CODES.has(error?.code) || [20, 23].includes(error?.code)) failure.code = error.code; } catch {}
    failure[API_DIAGNOSTIC] = diagnostic;
    throw failure; // env tools still throw; never mask a tool failure as a normal ok:false return.
  }
}

// ── CDP page session pool (connect over ws; never launch / executablePath) ──
const pages = new Map(); // user_id -> { page, connectedAt }

// ── SSH tunnel (for remote AdsPower clients) ────────────
// browser/start returns a ws URL pointing at the AdsPower machine's own loopback
// (127.0.0.1:<debug_port>), and that CDP port only listens on loopback. When the
// AdsPower client runs on a remote machine, a direct connection from this process
// fails with ECONNREFUSED. The correct path is an SSH local forward:
//   ssh -N -L <localPort>:127.0.0.1:<debug_port> <sshHost>
// (no new listening surface; authentication via ssh keys).
// Never expose CDP on 0.0.0.0 (--remote-debugging-address=0.0.0.0): a bare CDP endpoint
// on all interfaces widens the attack surface.
// Config: set sshHost to enable tunneling for a remote client; tunnel:false forces it off.
// Default: off (AdsPower client running locally).
let SSH_HOST = "";
let TUNNEL_ENABLED = false;
const tunnels = new Map(); // localPort -> { proc, debugPort, userId }

// ── Tunnel spawn forensics ──────────
// stdio:"ignore" used to swallow ssh stderr, leaving tunnel failures with zero logs.
// This section only adds observability: stdin stays ignored; stdout/stderr are piped and
// collected with a bounded cap (4KB each; truncation flagged). On failure the exit code /
// signal / bounded stderr summary is attached to the existing structured error (same
// Symbol-diagnostic style; no new error types). ssh arguments, the 5-candidate port
// avoidance, the direct-ws fallback path and retry counts are unchanged.
const TUNNEL_DIAGNOSTIC = Symbol("adspower.tunnel-diagnostic"); // separate from API_DIAGNOSTIC; remote JSON cannot forge it.
const SPAWN_LOG_CAP = 4096; // bounded cap (prevents memory growth)
let lastTunnelFailure = null; // forensic ledger of the last all-candidates failure (attached on failure only; cleared on success)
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
function spawnLogSummary(sink) {
  return { exitCode: sink.exitCode, signal: sink.signal, spawnError: sink.spawnError,
    stderr: sink.stderr, stderrTruncated: sink.stderrTruncated, stderrBytes: sink.stderr.length,
    stdoutBytes: sink.stdout.length, stdoutTruncated: sink.stdoutTruncated };
}
function tunnelFailureSummary(ledger) {
  if (!ledger) return null;
  return { kind: "adspower-tunnel/v1", path: "legacy-ensureTunnel", userId: ledger.userId, debugPort: ledger.debugPort,
    attempts: ledger.attempts.map((a) => ({ localPort: a.localPort, ...spawnLogSummary(a.sink) })) };
}

function wsDebugPort(wsUrl) {
  try { const u = new URL(wsUrl); return { host: u.hostname, port: Number(u.port) || 0 }; } catch { return null; }
}

// ── Tunnel probe timeout ──
// The local forward can take a while to bind on a cold start (observed spikes up to ~10s;
// warm runs bind in well under a second). Default 20000ms covers cold-start spikes.
// Trade-off (deliberate): a genuinely unavailable tunnel is detected later (20s) before
// falling back to the original direct-ws path, which is preserved verbatim.
// First and subsequent candidates use the same value (each is a fresh tunnel that must bind).
// Config: tunnelProbeMs; env DSH_ADSPOWER_TUNNEL_PROBE_MS overrides config (read per call).
// Invalid values (non-finite / <1 / empty) fall back to the default without throwing.
let TUNNEL_PROBE_MS = 20000;
const TUNNEL_PROBE_ENV = "DSH_ADSPOWER_TUNNEL_PROBE_MS";
function tunnelProbeMs() {
  const raw = process.env[TUNNEL_PROBE_ENV];
  if (raw !== undefined && raw !== "") {
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 1) return Math.floor(n);
  }
  return TUNNEL_PROBE_MS;
}
/** Poll the local port until CDP answers (tunnel ready) or timeout. */
async function probeCdp(port, timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(1500) });
      if (r.ok) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

/** Create/reuse a tunnel; returns localPort on success, null on failure (caller falls back to direct ws). */
async function ensureTunnel(debugPort, userId) {
  if (!TUNNEL_ENABLED || !SSH_HOST || !debugPort) return null;
  for (const [lp, t] of tunnels) if (t.debugPort === debugPort && t.proc && !t.proc.killed) return lp;
  const attempts = []; // forensic ledger: per-candidate ssh exit code / signal / bounded stderr (attached only on total failure)
  for (let i = 0; i < 5; i++) { // same port preferred; increment to avoid collisions (up to 5 candidates)
    const localPort = debugPort + i;
    if (tunnels.has(localPort) || restricted.reservesPort(localPort)) continue; // never borrow the restricted tools' temporary tunnels
    // Disable ssh multiplexing: a shared ControlMaster can keep the forward alive after
    // the spawned shell exits (orphaned ssh -N holding the -L forward), making kill() a no-op.
    // A self-owned connection plus ExitOnForwardFailure means kill() terminates the real
    // process and forward failures exit immediately instead of leaving an empty shell.
    const proc = spawn("ssh", ["-N", "-L", `${localPort}:127.0.0.1:${debugPort}`, "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "ExitOnForwardFailure=yes", SSH_HOST], { stdio: ["ignore", "pipe", "pipe"] });
    const sink = attachSpawnLog(proc, spawnLogSink()); // forensics only: stdin still ignored; stdout/stderr bounded 4KB
    proc.on("error", () => {}); // missing ssh etc. must not crash the host
    proc.unref?.();
    tunnels.set(localPort, { proc, debugPort, userId });
    if (await probeCdp(localPort, tunnelProbeMs())) { lastTunnelFailure = null; return localPort; }
    attempts.push({ localPort, sink }); // summary is read later at failure time, so exit code/signal have landed
    try { proc.kill(); } catch {}
    tunnels.delete(localPort);
  }
  lastTunnelFailure = attempts.length ? { userId, debugPort, attempts } : null;
  return null;
}

/** Tear down tunnels; userId omitted = tear down all (unload path). */
function killTunnel(userId) {
  for (const [lp, t] of [...tunnels]) {
    if (userId !== undefined && t.userId !== userId) continue;
    try { t.proc.kill(); } catch {}
    tunnels.delete(lp);
  }
}

// ── Opt-in: legacy page tools do not start profiles implicitly (default off = legacy behavior).
// The environment variable is read per call; only "1" is honored.
const NO_IMPLICIT_START_ENV = "DSH_ADSPOWER_NO_IMPLICIT_START";
const noImplicitStart = () => process.env[NO_IMPLICIT_START_ENV] === "1";
// Structured errors for getPage when the switch is on (message starts with the code;
// the result also carries code and hint fields).
const PAGE_ERR = {
  ENV_NOT_STARTED: (uid) => `ENV_NOT_STARTED: profile ${uid} has no live page (not started). Page tools no longer start profiles implicitly; call adspower_env_start (user_id=${uid}) first, then retry`,
  ENV_ACTIVE_QUERY_FAILED: (uid, d) => `ENV_ACTIVE_QUERY_FAILED: failed to query whether profile ${uid} is running (browser/active) (${d}); page tools do not start profiles implicitly. Retry later, or check adspower_env_active first`,
  ACTIVE_WS_MISSING: (uid) => `ACTIVE_WS_MISSING: profile ${uid} reports Active but browser/active returned no ws; page tools do not start profiles implicitly. Call adspower_env_start first, then retry`,
};
function pageErr(code, uid, detail) {
  const e = new Error(PAGE_ERR[code](uid, detail));
  e.code = code;
  e.hint = code === "ENV_ACTIVE_QUERY_FAILED" ? "Retry later, or check adspower_env_active first" : "Call adspower_env_start first, then retry this tool";
  return e;
}
// Failure result for legacy page tools: structured getPage errors carry code/hint;
// everything else keeps the legacy shape (String(e) truncated to 200).
const pageFail = (e) => {
  const result = e && Object.hasOwn(PAGE_ERR, e.code)
    ? { ok: false, error: e.message, code: e.code, hint: e.hint }
    : e && e.code ? { ok: false, error: String(e.message || e.code).slice(0, 200), code: e.code }
    : { ok: false, error: String(e).slice(0, 200) };
  if (e?.[API_DIAGNOSTIC]) result.diagnostic = e[API_DIAGNOSTIC];
  if (e?.[TUNNEL_DIAGNOSTIC]) result.tunnelDiagnostic = e[TUNNEL_DIAGNOSTIC]; // extra field only when a tunnel forensic ledger exists
  return result;
};

async function getPage(ctx, userId, observation) {
  if (pages.has(userId)) {
    const e = pages.get(userId);
    try { if (!e.page.isClosed()) return e.page; } catch {}
    pages.delete(userId);
    killTunnel(userId);
  }
  let ws;
  if (noImplicitStart()) {
    // No live page in the pool: query only, never start. env_start does not put a page in
    // the pool, so env_start -> page tool also lands here and connects to the running browser.
    const act = await api(ctx, "v1-browser-active", { user_id: userId }, observation);
    if (act?.code !== 0) throw withApiDiagnostic(pageErr("ENV_ACTIVE_QUERY_FAILED", userId, "code=" + act?.code + " " + String(act?.msg || "").slice(0, 80)), act);
    if (act?.data?.status !== "Active") throw pageErr("ENV_NOT_STARTED", userId);
    ws = act?.data?.ws?.puppeteer;
    if (!ws) throw pageErr("ACTIVE_WS_MISSING", userId);
  } else {
    const st = await api(ctx, "v1-browser-start", { user_id: userId }, observation); // headless not passed = default 0; cdp_mask not passed = default 0
    ws = st?.data?.ws?.puppeteer;
    if (!ws) throw withApiDiagnostic(new Error("start returned no ws (code=" + st.code + " msg=" + (st.msg || "?") + ") — the profile may not be startable (serial number / network check failed)"), st);
  }
  // No new generation rules when target mode is off; when on, format errors exit before
  // tunnel/CDP setup so failed connections are not left behind.
  const generation = target.enabled() ? target.browserGenerationFromWs(ws) : null;
  // Remote loopback ws: build the tunnel first, then rewrite the host, otherwise
  // connectOverCDP fails with ECONNREFUSED.
  let wsTarget = ws;
  const dp = wsDebugPort(ws);
  let tunnelFailure = null;
  if (dp && dp.port) {
    const localPort = await ensureTunnel(dp.port, userId);
    if (localPort) {
      try { const u = new URL(ws); u.hostname = "127.0.0.1"; u.port = String(localPort); wsTarget = u.toString(); } catch {}
    } else {
      tunnelFailure = lastTunnelFailure; // read the forensic ledger only; the direct-ws fallback path is unchanged
    }
  }
  let browser;
  try {
    browser = await chromium.connectOverCDP(wsTarget);
  } catch (error) {
    // After all tunnel candidates fail, the direct fallback is refused (ECONNREFUSED):
    // attach the ssh forensic summary to the same error object (type/message/code unchanged).
    if (tunnelFailure && error && typeof error === "object") error[TUNNEL_DIAGNOSTIC] = tunnelFailureSummary(tunnelFailure);
    throw error;
  }
  const ctx0 = browser.contexts()[0] || (await browser.newContext());
  const page = ctx0.pages()[0] || (await ctx0.newPage());
  page.__adspowerBrowserGeneration = generation;
  pages.set(userId, { page, connectedAt: Date.now() });
  return page;
}

function textHead(s, n) { s = String(s == null ? "" : s); return s.length > n ? s.slice(0, n) + `…(total ${s.length})` : s; }

// ── Plugin body ──
module.exports = {
  name: "dsh-adspower",
  inject: ["tools", "credentials"],
  apply(ctx, config) {
    const apiLoadGeneration = "api_diag_v1_" + randomUUID();
    const m1Settings = config?.m1;
    if (m1Settings !== undefined && (!m1Settings || typeof m1Settings !== "object" || Array.isArray(m1Settings) || typeof m1Settings.enabled !== "boolean")) throw new Error("M1_INVALID_CONFIG");
    const m1 = m1Settings?.enabled === true ? require("./m1-runtime.cjs").create({ ctx, config, chromium, spawn, restricted, target, legacyPorts: () => new Set(tunnels.keys()) }) : null;
    const apiObservation = (exec) => ({ signal: exec?.signal, loadGeneration: apiLoadGeneration, ...(m1 ? m1.observation(exec) : {}) });
    // M1 owns its route and sessions; it must not alter another apply's old pool.
    if (!m1 && config && config.baseUrl) BASE = String(config.baseUrl);
    if (!m1 && config && config.sshHost) { SSH_HOST = String(config.sshHost); TUNNEL_ENABLED = true; } // remote client: tunnel on when sshHost is set
    if (!m1 && config && config.tunnel === false) TUNNEL_ENABLED = false; // explicit opt-out
    if (!m1 && config && Number.isFinite(config.tunnelProbeMs) && config.tunnelProbeMs >= 1) TUNNEL_PROBE_MS = Math.floor(config.tunnelProbeMs); // tunnel probe timeout (same value for all candidates; default 20000; env DSH_ADSPOWER_TUNNEL_PROBE_MS overrides; invalid values fall back)
    const th = makeThrottle((config && config.throttleMs) || 2000);
    const pageThMs = (config && config.pageThrottleMs) || 3000;
    // Mark page actions only; do not widen the bounded serialization contract for read-only
    // DOM, and do not treat a tool return as business verification.
    const pageActions = new Set([...(["navigate", "click", "fill", "select", "scroll", "close", "focus", "press"].map((s) => "adspower_page_" + s)), "adspower_page_act"]);
    const m1Family = new Set(["adspower_page_observe", "adspower_page_act", "adspower_operation_status"]);
    const actionObservation = () => ({ phase: "tool_return", businessVerification: "not_assessed" });
    const observationSchema = { type: "object", additionalProperties: false, required: ["phase", "businessVerification"],
      properties: { phase: { type: "string", const: "tool_return" }, businessVerification: { type: "string", const: "not_assessed" } } };
    // render injection (official contract (_args,value)=>blocks); failures still show the
    // machine-readable action-result boundary.
    const gRender = (_a, v) => [{ type: "text", text: (v && v.ok === false)
      ? ("⚠ " + (v.error || "failed") + (v.diagnostic ? "\n" + JSON.stringify(v.diagnostic) : "") +
        (v.observation?.phase === "tool_return" && v.observation?.businessVerification === "not_assessed"
          ? "\n" + JSON.stringify({ observation: actionObservation() }) : "")) : JSON.stringify(v) }];
    const regRaw = ctx.tools.register.bind(ctx.tools);
    const reg = (t) => regRaw({ ...t,
      ...(m1 && !m1Family.has(t.name) && !["adspower_env_list", "adspower_env_active", "adspower_page_target", "adspower_page_wait"].includes(t.name)
        ? { description: "Strict bound mode (m1) is enabled: this legacy entry point is not supported and returns M1_BOUND_REQUIRED; no fallback to raw page tools or implicit start. Default mode is unchanged. Original description: " + t.description } : {}),
      execute: async (args, exec) => {
        // Legacy tools only add a pre-dispatch abort check; M1 routes through its own
        // controlled path and never auto-redispatches.
        const value = exec?.signal?.aborted ? { ok: false, error: "ABORTED_BEFORE_DISPATCH" }
          : m1 ? await m1.execute(t, args, exec) : await t.execute(args, exec);
        // Copy instead of assigning to a possibly frozen result; original ok/error/unknown
        // states are preserved in full.
        return pageActions.has(t.name) && value && typeof value === "object" && !Array.isArray(value)
          ? { ...value, observation: actionObservation() } : value;
      },
      output: { ...(t.output || {}),
        ...(pageActions.has(t.name) ? { schema: { ...t.output.schema, properties: { ...t.output.schema.properties, observation: observationSchema } } } : {}),
        render: m1Family.has(t.name) ? (_a, value) => [{ type: "text", text: JSON.stringify(value) }] : gRender } });

    const throttled = (m) => ({ ok: false, error: "THROTTLED " + m + " — built-in rate limit; retry later" });

    // ═══ Profile layer (4) ═══
    reg({
      name: "adspower_env_list",
      description: "Read-only paginated list of AdsPower profiles (id, name, group, serial number, remark). Does not return proxy status and does not verify proxy connectivity; use adspower_env_active to check whether a profile is running. Do not infer state from remarks.",
      parameters: { type: "object", properties: { page: { type: "number", description: "Page number (default 1)" }, page_size: { type: "number", description: "Items per page (default 10, max 100)" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, total: { type: "number" }, envs: { type: "array", items: { type: "object" } }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("env_list"); if (t.throttled) return throttled(t.waitMs + "ms");
        const j = await api(ctx, "v1-user-list", { page: args?.page || 1, page_size: Math.min(args?.page_size || 10, 100) }, apiObservation(exec));
        if (j.code !== 0) return apiFailure(j);
        const list = (j.data?.list || []).map((u) => ({ user_id: u.user_id, name: u.name, group: u.group_name, serial_number: u.serial_number, remark: textHead(u.remark, 60) }));
        return { ok: true, total: j.data?.page?.total ?? list.length, envs: list };
      },
    });

    reg({
      name: "adspower_env_start",
      description: "Start an AdsPower profile (browser/start). headless is not enabled (default 0). Returns CDP ws availability. Built-in throttle.",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string", description: "AdsPower profile id" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, ws: { type: "string" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("env_start"); if (t.throttled) return throttled(t.waitMs + "ms");
        const j = await api(ctx, "v1-browser-start", { user_id: args?.user_id }, apiObservation(exec));
        if (j.code !== 0) return apiFailure(j);
        return { ok: true, ws: j.data?.ws?.puppeteer ? "(present; page tools can connect)" : "missing" };
      },
    });

    reg({
      name: "adspower_env_stop",
      description: "Stop an AdsPower profile (browser/stop) and clean up the matching page session pool entry. Built-in throttle.",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("env_stop"); if (t.throttled) return throttled(t.waitMs + "ms");
        pages.delete(args?.user_id);
        killTunnel(args?.user_id); // tunnel lifetime = page session
        const j = await api(ctx, "v1-browser-stop", { user_id: args?.user_id }, apiObservation(exec));
        if (j.code !== 0) return apiFailure(j);
        return { ok: true };
      },
    });

    reg({
      name: "adspower_env_active",
      description: "Check whether a profile is running (browser/active). Read-only. Built-in throttle.",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, active: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("env_active"); if (t.throttled) return throttled(t.waitMs + "ms");
        const j = await api(ctx, "v1-browser-active", { user_id: args?.user_id }, apiObservation(exec));
        if (j.code !== 0) return apiFailure(j);
        return { ok: true, active: j.data?.status === "Active" };
      },
    });

    // ═══ Page layer (8; CDP attach to an already-started profile; connect, never launch) ═══
    reg({
      name: "adspower_page_navigate",
      description: "Navigate the existing tab of a profile to a URL (goto). Throttle 3s.",
      parameters: { type: "object", required: ["user_id", "url"], properties: { user_id: { type: "string" }, url: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, title: { type: "string" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try {
          const page = await getPage(ctx, args.user_id, apiObservation(exec));
          const resp = await page.goto(args.url, { timeout: 45000, waitUntil: "domcontentloaded" });
          const result = { ok: true, title: await page.title(), status: resp ? resp.status() : null };
          if (target.enabled()) result.target = await target.targetMeta(page);
          return result;
        } catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_text",
      description: "Read visible page text (body innerText, truncated). Read-only observation. Throttle 3s.",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string" }, max_chars: { type: "number", description: "Truncation limit (default 4000)" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, text: { type: "string" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try {
          const page = await getPage(ctx, args.user_id, apiObservation(exec));
          const withTarget = target.enabled(), before = page.url();
          // The read surface only emits controlled codes; raw page message/code/cause/stack
          // never enter the result or render.
          // meta=true: the body was read successfully but target metadata failed — that is
          // not a read failure; return a distinct code. Closed/navigated page still wins.
          const readFailure = (e, meta = false) => {
            const code = page.isClosed() ? "TARGET_PAGE_CLOSED" : page.url() !== before ? "TARGET_URL_CHANGED"
              : meta ? "TARGET_META_FAILED" : e?.name === "TimeoutError" ? "READ_TIMEOUT" : "READ_FAILED";
            return { ok: false, error: code, code };
          };
          let txt, scope;
          try {
            txt = await page.innerText("body", { timeout: 15000 });
            // When target mode is off, no extra probing: zero chars only describes this body read.
            scope = withTarget ? await target.pageScope(page) : { scope: "partial", scope_reasons: ["body_only_unassessed"] };
          } catch (e) { return readFailure(e); }
          if (page.isClosed() || page.url() !== before) return readFailure();
          // Target mode keeps the strict limit validation; off mode keeps the legacy max_chars handling.
          const max = withTarget ? (args?.max_chars === undefined ? 4000 : args.max_chars) : (args?.max_chars || 4000);
          if (withTarget && (!Number.isSafeInteger(max) || max < 1 || max > 100000)) { const e = new Error("INVALID_ARGUMENT:max_chars"); e.code = "INVALID_ARGUMENT"; throw e; }
          const result = { ok: true, text: textHead(txt, max), status: txt.length ? "content" : scope.scope === "complete" ? "empty" : "partial_scope",
            truncated: txt.length > max, full_length: txt.length, ...scope };
          if (withTarget) {
            // If page identity cannot be verified, do not hand over the body (it might be
            // the wrong page's text); report TARGET_META_FAILED honestly, not READ_FAILED.
            try { result.target = await target.targetMeta(page); }
            catch (e) { return readFailure(e, true); }
            if (page.isClosed() || page.url() !== before) return readFailure();
          }
          return result;
        } catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_screenshot",
      description: "Screenshot the current viewport (not full page); saves a PNG and returns the path. Read-only. Throttle 3s.",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string" }, path: { type: "string", description: "Output file path (default /tmp/adspower_shot_<ts>.png)" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, path: { type: "string" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try {
          const page = await getPage(ctx, args.user_id, apiObservation(exec));
          const p = args?.path || "/tmp/adspower_shot_" + Date.now() + ".png";
          await page.screenshot({ path: p, fullPage: false, timeout: 30000 });
          const result = { ok: true, path: p, scope: "viewport", full_page: false };
          if (target.enabled()) result.target = await target.targetMeta(page);
          return result;
        } catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_click",
      description: "Click an element by CSS selector. Raw action without human-like pacing; intended for low-risk interactions on sites you control. Throttle 3s.",
      parameters: { type: "object", required: ["user_id", "selector"], properties: { user_id: { type: "string" }, selector: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try { const page = await getPage(ctx, args.user_id, apiObservation(exec)); await page.click(args.selector, { timeout: 20000 }); return { ok: true }; }
        catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_fill",
      description: "Fill an input (selector + value). Raw fill without typing rhythm; intended for low-risk fields on sites you control. Throttle 3s.",
      parameters: { type: "object", required: ["user_id", "selector", "value"], properties: { user_id: { type: "string" }, selector: { type: "string" }, value: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try { const page = await getPage(ctx, args.user_id, apiObservation(exec)); await page.fill(args.selector, args.value, { timeout: 20000 }); return { ok: true }; }
        catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_select",
      description: "Select a dropdown option (selector + value). Throttle 3s.",
      parameters: { type: "object", required: ["user_id", "selector", "value"], properties: { user_id: { type: "string" }, selector: { type: "string" }, value: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try { const page = await getPage(ctx, args.user_id, apiObservation(exec)); await page.selectOption(args.selector, args.value, { timeout: 20000 }); return { ok: true }; }
        catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_scroll",
      description: "Scroll the page by a pixel distance. Throttle 3s.",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string" }, distance: { type: "number", description: "Pixels (default 600)" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, error: { type: "string" } }, required: ["ok"] } },
      execute: async (args, exec) => {
        const t = th("page", pageThMs); if (t.throttled) return throttled(t.waitMs + "ms");
        try { const page = await getPage(ctx, args.user_id, apiObservation(exec)); await page.mouse.wheel(0, args?.distance || 600); return { ok: true }; }
        catch (e) { return pageFail(e); }
      },
    });

    reg({
      name: "adspower_page_close",
      description: "Disconnect the page session (clears this plugin's CDP connection pool only; does not stop the profile — use adspower_env_stop for that).",
      parameters: { type: "object", required: ["user_id"], properties: { user_id: { type: "string" } } },
      output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" } }, required: ["ok"] } },
      execute: async (args) => { pages.delete(args?.user_id); killTunnel(args?.user_id); return { ok: true }; },
    });

    // The restricted tools use their own temporary attach; they share the page throttle
    // and do not change the legacy tools' target-page semantics.
    restricted.register({ ctx, reg, chromium, spawn,
      checkPageThrottle: () => th("page", Math.max(3000, Number.isFinite(pageThMs) ? pageThMs : 3000)),
      getConfig: () => m1 ? m1.route : ({ baseUrl: BASE, sshHost: SSH_HOST, tunnel: TUNNEL_ENABLED, tunnelProbeMs: TUNNEL_PROBE_MS }), // shared tunnel probe config (non-M1 injection; M1 uses m1.route; env overrides apply on both paths)
      legacyPorts: () => new Set(tunnels.keys()),
      getDispatch: (exec) => m1?.dispatchOf(exec) });
    if (m1) m1.install(reg);

    // Default mode keeps the legacy cleanup; M1 cleans up only its own apply's connections
    // and tunnels inside its runtime.
    if (!m1) ctx.effect(() => () => {
      for (const [uid, e] of pages) { try { e.page.context().browser()?.close(); } catch {} }
      pages.clear();
      killTunnel(); // unload: tear down all tunnels (no orphaned ssh -N processes)
    });
  },
};
