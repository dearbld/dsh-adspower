"use strict";
// adspower_page_wait — conditional wait tool.
// A READ-ONLY wait node: never starts a profile, never creates pages/contexts, never
// clicks/fills/presses, and accepts no arbitrary JS (same fixed-function principle as readNode).
// Default off: when DSH_ADSPOWER_PAGE_WAIT !== "1" this tool is NOT registered, so the tool
// surface is unchanged (same precedent as DSH_ADSPOWER_PAGE_TARGET_V1).
// Reuses the trusted primitives activeEndpoint / temporaryTunnel injected by
// restricted-page-tools.cjs (avoids a circular require): this module makes no extra LocalAPI
// calls, starts no extra ssh, and never borrows the legacy getPage pool (no implicit start).
// When strict bound mode (m1) is on, m1-runtime's LEGACY_READ path wraps this tool in
// coordinator.run({readOnly:true}): read-only, no barrier writes, shared global throttle.
//
// Three layers stay separate: step success (condition_met) != business success. Every
// result carries phase:"tool_return" and businessVerification:"not_assessed"; a timeout is
// an explicit status:"timeout", never swallowed into a fake success.
// Self-declared boundary: selector_visible means "has size and computed display/visibility
// is not hidden", NOT "inside the viewport"; iframes and child shadow-roots are not walked;
// text_contains only reads body.innerText; not-seen / timeout does not prove site-wide absence.
// Re-checked every poll: signal / browser connection liveness / page closed / (except for
// url_matches) page.url() still equals expected_url. browser_generation is derived from the
// ws browser-id at attach time and returned with the result; it is NOT re-queried via
// browser/active on every poll (that would add a throttled LocalAPI call per poll) — if the
// profile restarts, the CDP connection drops and isConnected() yields WAIT_REF_INVALID.
// Under m1, coordinator leases and private service refs additionally govern revocation.
const targetMeta = require("./target-meta.cjs");

const ENV = "DSH_ADSPOWER_PAGE_WAIT";
const enabled = () => process.env[ENV] === "1";
const CONDITIONS = Object.freeze(["selector_visible", "selector_hidden", "text_contains", "url_matches"]);
const UID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SCOPE = "Read-only wait: no click/fill/press, no profile start, no page creation; iframes and child shadow-roots are not walked; condition_met is step success only, not business verification";

function fail(code) { const e = new Error(code); e.code = code; throw e; }
function check(signal) { if (signal.aborted) throw signal.reason || new Error("ABORTED"); }
function stringArg(v, key, max) {
	if (typeof v !== "string" || !v.trim() || v.length > max || /[\u0000-\u001f]/.test(v)) fail("INVALID_ARGUMENT:" + key);
	return v;
}
// CSS only; no Playwright engine chains, XPath, JS or user functions (same as restricted-page-tools selector).
function selectorArg(v, key) {
	const s = stringArg(v, key, 1024);
	if (s.includes(">>") || /^\s*(?:xpath=|\/|css=|text=|javascript:)/i.test(s)) fail("INVALID_ARGUMENT:" + key);
	return s;
}
function intArg(v, dflt, min, max, key) {
	if (v === undefined) return dflt;
	if (!Number.isSafeInteger(v) || v < min || v > max) fail("INVALID_ARGUMENT:" + key);
	return v;
}
function httpUrl(v, key) {
	const s = stringArg(v, key, 2048);
	let u; try { u = new URL(s); } catch { fail("INVALID_ARGUMENT:" + key); }
	if (!["http:", "https:"].includes(u.protocol) || u.username || u.password) fail("INVALID_ARGUMENT:" + key);
	return u.href;
}

function validate(args) {
	if (!args || typeof args !== "object" || Array.isArray(args)) fail("INVALID_ARGUMENT:object");
	const fields = ["user_id", "expected_url", "condition", "selector", "text", "match_url", "timeout_ms", "poll_ms"];
	for (const k of Object.keys(args)) if (!fields.includes(k)) fail("INVALID_ARGUMENT:unknown_field");
	const a = { ...args };
	if (!UID_RE.test(stringArg(a.user_id, "user_id", 64))) fail("INVALID_ARGUMENT:user_id");
	a.expected_url = httpUrl(a.expected_url, "expected_url");
	if (!CONDITIONS.includes(a.condition)) fail("INVALID_ARGUMENT:condition");
	a.timeout_ms = intArg(a.timeout_ms, 15000, 1, 30000, "timeout_ms");
	a.poll_ms = intArg(a.poll_ms, 500, 1, 5000, "poll_ms");
	if (a.condition === "selector_visible" || a.condition === "selector_hidden") {
		a.selector = selectorArg(a.selector, "selector");
		if (a.text !== undefined || a.match_url !== undefined) fail("INVALID_ARGUMENT:condition_fields");
	} else if (a.condition === "text_contains") {
		a.text = stringArg(a.text, "text", 4096);
		if (a.selector !== undefined || a.match_url !== undefined) fail("INVALID_ARGUMENT:condition_fields");
	} else {
		a.match_url = httpUrl(a.match_url, "match_url");
		if (a.selector !== undefined || a.text !== undefined) fail("INVALID_ARGUMENT:condition_fields");
	}
	return a;
}

// ── Fixed, synchronous, bounded condition probe. Users supply data only (CSS / literal text /
// full URLs), never expressions or functions. Runs in the page's main world; returns only
// booleans and controlled reason codes (no page text is carried into the result).
function probeCondition(opts) {
	const doc = document;
	const href = doc.location.href;
	if (opts.condition === "url_matches") return { met: href === opts.matchUrl, urlChanged: false };
	if (href !== opts.expectedUrl) return { met: false, urlChanged: true };
	if (opts.condition === "text_contains") {
		const t = doc.body ? doc.body.innerText : "";
		return { met: typeof t === "string" && t.indexOf(opts.text) >= 0, urlChanged: false };
	}
	let nodes;
	try { nodes = doc.querySelectorAll(opts.selector); } catch { return { met: false, urlChanged: false, badSelector: true }; }
	const visible = (n) => {
		let rect; try { rect = n.getBoundingClientRect(); } catch { return false; }
		if (!rect || rect.width <= 0 || rect.height <= 0) return false;
		let cs; try { cs = getComputedStyle(n); } catch { return false; }
		return cs.display !== "none" && cs.visibility !== "hidden" && cs.visibility !== "collapse";
	};
	const cap = Math.min(nodes.length, 256); // bounded: at most 256 matched nodes
	if (opts.condition === "selector_visible") {
		for (let i = 0; i < cap; i++) if (visible(nodes[i])) return { met: true, urlChanged: false, matched: nodes.length };
		return { met: false, urlChanged: false, matched: nodes.length };
	}
	for (let i = 0; i < cap; i++) if (visible(nodes[i])) return { met: false, urlChanged: false, matched: nodes.length };
	return { met: true, urlChanged: false, matched: nodes.length };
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

function register({ ctx, reg, chromium, spawn, checkPageThrottle, getConfig, legacyPorts, getDispatch, activeEndpoint, temporaryTunnel, tunnelDiagnosticSymbol }) {
	if (!enabled()) return; // default off: no registration, no listeners, no objects
	const scope = new AbortController(), running = new Set();
	let busy = false;
	async function execute(args, exec) {
		let a;
		try { a = validate(args); } catch (e) { return { ok: false, error: e.code || "INVALID_ARGUMENT", status: "error", phase: "tool_return", businessVerification: "not_assessed" }; }
		// The deadline uses a controller with a MARKED reason, not AbortSignal.timeout:
		// the latter's reason mixes with caller cancellation in the single bound.aborted
		// exit and would swallow a timeout into ABORTED. A timeout must be status:timeout.
		const deadlineCtl = new AbortController();
		const deadlineTimer = setTimeout(() => deadlineCtl.abort(Object.assign(new Error("WAIT_TIMEOUT"), { code: "WAIT_TIMEOUT" })), a.timeout_ms);
		const signal = AbortSignal.any([scope.signal, ...(exec?.signal ? [exec.signal] : []), deadlineCtl.signal]);
		if (signal.aborted) { clearTimeout(deadlineTimer); return { ok: false, error: "ABORTED_BEFORE_DISPATCH", status: "error", phase: "tool_return", businessVerification: "not_assessed" }; }
		if (busy) return { ok: false, error: "PAGE_BUSY:page_wait", status: "error", phase: "tool_return", businessVerification: "not_assessed" };
		const rate = checkPageThrottle();
		if (rate.throttled) return { ok: false, error: "THROTTLED " + rate.waitMs + "ms", status: "error", phase: "tool_return", businessVerification: "not_assessed" };
		busy = true;
		const startedAt = Date.now();
		const task = (async () => {
			let browser, browserClosePromise, tunnel, page, closeHandler;
			const binding = new AbortController();
			const bound = AbortSignal.any([signal, binding.signal]);
			const closeOwnedBrowser = () => {
				if (!browser) return Promise.resolve();
				if (!browserClosePromise) browserClosePromise = Promise.resolve().then(() => browser.close());
				return browserClosePromise;
			};
			const abortBrowser = () => { void closeOwnedBrowser().catch(() => {}); };
			bound.addEventListener("abort", abortBrowser, { once: true });
			let polls = 0, generation = null;
			const out = (status, extra = {}) => ({
				ok: status === "condition_met", status, elapsed_ms: Date.now() - startedAt, polls,
				condition: a.condition, phase: "tool_return", businessVerification: "not_assessed", scope: SCOPE, ...extra,
			});
			try {
				const config = getConfig();
				const ws = await activeEndpoint(ctx, config.baseUrl, a.user_id, bound, getDispatch?.(exec));
				check(bound);
				tunnel = await temporaryTunnel(ws, config, spawn, legacyPorts, bound);
				check(bound);
				browser = await chromium.connectOverCDP(tunnel.endpoint, { timeout: a.timeout_ms, noDefaults: true });
				check(bound);
				generation = targetMeta.browserGenerationFromWs(ws);
				const matching = browser.contexts().flatMap((c) => c.pages()).filter((p) => !p.isClosed() && p.url() === a.expected_url);
				if (matching.length !== 1) fail(matching.length ? "TARGET_PAGE_NOT_UNIQUE" : "TARGET_PAGE_NOT_FOUND");
				page = matching[0];
				closeHandler = () => binding.abort(new Error("TARGET_PAGE_CLOSED"));
				page.on("close", closeHandler);
				// url_matches waits for the URL to become match_url, so no framenavigated abort is installed; the other three conditions bind expected_url and invalidate on navigation.
				let navHandler = null;
				if (a.condition !== "url_matches") {
					navHandler = (frame) => { if (frame === page.mainFrame()) binding.abort(new Error("TARGET_URL_CHANGED")); };
					page.on("framenavigated", navHandler);
				}
				const deadline = startedAt + a.timeout_ms;
				for (;;) {
					check(bound);
					if (browser.isConnected?.() === false) fail("WAIT_REF_INVALID");
					if (page.isClosed()) fail("TARGET_PAGE_CLOSED");
					if (a.condition !== "url_matches" && page.url() !== a.expected_url) fail("TARGET_URL_CHANGED");
					polls += 1;
					const r = await page.evaluate(probeCondition, {
						condition: a.condition, selector: a.selector ?? null, text: a.text ?? null,
						matchUrl: a.match_url ?? null, expectedUrl: a.expected_url,
					});
					check(bound);
					if (r?.badSelector) fail("INVALID_ARGUMENT:selector");
					if (r?.urlChanged) fail("TARGET_URL_CHANGED");
					if (r?.met === true) {
						return out("condition_met", { browser_generation: generation, matched_nodes: r.matched ?? null });
					}
					if (Date.now() >= deadline) return out("timeout", { browser_generation: generation, error: "WAIT_TIMEOUT" });
					const left = deadline - Date.now();
					await pause(Math.min(a.poll_ms, Math.max(1, left)), bound);
				}
			} catch (e) {
				if (bound.aborted) {
					const boundCode = binding.signal.reason?.code || binding.signal.reason?.message;
					if (["TARGET_URL_CHANGED", "TARGET_PAGE_CLOSED"].includes(boundCode)) return out("error", { error: boundCode, browser_generation: generation });
					// deadline expiry (self-marked) = explicit timeout, never mixed with caller cancellation
					if (deadlineCtl.signal.aborted) return out("timeout", { error: "WAIT_TIMEOUT", browser_generation: generation });
					// read-only wait: no action was dispatched, so cancellation is always NOT_DISPATCHED (never UNKNOWN, never "may have run")
					return out("error", { error: "ABORTED", cancelled: "NOT_DISPATCHED", browser_generation: generation });
				}
				return out("error", { error: e.code || (e.message === "TARGET_URL_CHANGED" ? e.message : "WAIT_FAILED"), browser_generation: generation,
					...(tunnelDiagnosticSymbol && e[tunnelDiagnosticSymbol] ? { tunnelDiagnostic: e[tunnelDiagnosticSymbol] } : {}) }); // extra field only when a tunnel forensic ledger exists (result otherwise unchanged)
			} finally {
				clearTimeout(deadlineTimer);
				bound.removeEventListener("abort", abortBrowser);
				if (page && closeHandler) page.off("close", closeHandler);
				let cleanupError;
				try { await tunnel?.release(); } catch (e) { cleanupError = e; }
				try { await closeOwnedBrowser(); } catch (e) { cleanupError = e; }
				if (cleanupError) throw cleanupError;
			}
		})();
		running.add(task);
		try { return await task; }
		catch { return { ok: false, error: "CLEANUP_FAILED", status: "error", elapsed_ms: Date.now() - startedAt, condition: a.condition, phase: "tool_return", businessVerification: "not_assessed" }; }
		finally { running.delete(task); busy = false; }
	}
	reg({
		name: "adspower_page_wait",
		description: "Read-only conditional wait: attach to the unique expected_url page of an already-started profile and poll a restricted enum condition (selector_visible/selector_hidden/text_contains/url_matches); no arbitrary JS. No click/fill/press, no profile start. Timeout is an explicit status=timeout; condition_met is step success only, not business verification. Shares the 3s page throttle. Not registered by default (set DSH_ADSPOWER_PAGE_WAIT=1 to enable).",
		parameters: {
			type: "object", additionalProperties: false, required: ["user_id", "expected_url", "condition"],
			properties: {
				user_id: { type: "string", description: "AdsPower profile id" },
				expected_url: { type: "string", description: "Full HTTP(S) URL of the unique existing tab; exact match" },
				condition: { type: "string", enum: [...CONDITIONS] },
				selector: { type: "string", description: "Required for selector_visible/selector_hidden; unique CSS, no JS/XPath/engine chains" },
				text: { type: "string", description: "Required for text_contains; literal text (not a regex)" },
				match_url: { type: "string", description: "Required for url_matches; full HTTP(S) URL, exact equality (not a regex)" },
				timeout_ms: { type: "integer", minimum: 1, maximum: 30000, description: "1..30000, default 15000" },
				poll_ms: { type: "integer", minimum: 1, maximum: 5000, description: "1..5000, default 500" },
			},
		},
		output: { schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, status: { type: "string", enum: ["condition_met", "timeout", "error"] }, error: { type: "string" }, elapsed_ms: { type: "number" }, polls: { type: "number" }, phase: { type: "string", const: "tool_return" }, businessVerification: { type: "string", const: "not_assessed" } }, required: ["ok", "status"] } },
		execute: (args, exec) => execute(args, exec),
	});
	ctx.effect(() => async () => { scope.abort(new Error("PLUGIN_UNLOADED")); await Promise.allSettled([...running]); });
}

module.exports = { ENV, enabled, register, CONDITIONS, validate, probeCondition, SCOPE };
