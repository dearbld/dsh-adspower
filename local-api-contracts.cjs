"use strict";
const crypto = require("node:crypto");
// AdsPower Local API endpoint contracts, centralized in one file
// (command -> {method, path, params, bodyShape}). This module only centralizes
// contracts and dispatches by contract; it does not wire new commands or switch to v2.
//
// Provenance layers (do not mix):
//   source: "public-v2"  = entries mirroring AdsPower's published Local API contract
//                          definitions (v2 lifecycle / v2 list / /status / v1 local-active).
//   source: "legacy-v1"  = the four v1 legacy endpoints this plugin actually calls.
//                          AdsPower's current published contracts no longer list these four:
//                          open-browser/close-browser/get-browser-active/get-browser-list
//                          have moved to v2, and v2 parameter names (profile_id/profile_no)
//                          differ from this plugin's user_id. The method/path/parameter
//                          locations of these four are pinned from this plugin's own call
//                          sites (all GET, all query). The user_id <-> profile_id mapping
//                          has no code-level proof here, so v2 is not switched on.
//
// /status fingerprint: PINNED from read-only live probes against a local AdsPower client.
//   Semantics = shape contract + success sentinel, NOT a version generation:
//   the real /status response carries no version field (no version/build/revision/api_version
//   in the body, no version header), so different client versions with the same shape and
//   sentinel produce identical fingerprints (a known blind spot, listed in META.blindSpots).
//   Baseline computed from real responses: two independent probe runs, three samples each,
//   all identical (26 bytes, {"code":0,"msg":"success"}); the canonical string equals the
//   raw bytes byte-for-byte.
//   The probe is off by default (no extra request, no behavior change). If enabled while
//   unpinned (pinned=null) it fails closed; "probe answered" is never treated as
//   "fingerprint matches".

// ParamLocation is body|query only; method is GET|POST only.
const METHODS = Object.freeze(["GET", "POST"]);
const LOCATIONS = Object.freeze(["body", "query"]);

const p = (apiName, location, dflt) => Object.freeze({
	apiName, location, ...(dflt === undefined ? {} : { default: dflt }),
});

// ── Contract table. Keys are command names; legacy v1 entries carry a v1- prefix.
const CONTRACTS = Object.freeze({
	// ① health probe (probe only; never treated as business success)
	"check-status": Object.freeze({ method: "GET", path: "/status", params: Object.freeze({}), source: "public-v2" }),
	// ② v2 lifecycle and list (mirrored for reference, NOT wired; wiring requires a verified
	//    user_id <-> profile_id mapping first)
	"open-browser": Object.freeze({
		method: "POST", path: "/api/v2/browser-profile/start", source: "public-v2",
		params: Object.freeze({
			profile_id: p("profile_id", "body"), profile_no: p("profile_no", "body"), ip_tab: p("ip_tab", "body"),
			launch_args: p("launch_args", "body"), headless: p("headless", "body"), last_opened_tabs: p("last_opened_tabs", "body"),
			proxy_detection: p("proxy_detection", "body"), password_filling: p("password_filling", "body"),
			password_saving: p("password_saving", "body"), cdp_mask: p("cdp_mask", "body"),
			delete_cache: p("delete_cache", "body"), device_scale: p("device_scale", "body"),
		}),
	}),
	"close-browser": Object.freeze({
		method: "POST", path: "/api/v2/browser-profile/stop", source: "public-v2",
		params: Object.freeze({ profile_id: p("profile_id", "body"), profile_no: p("profile_no", "body") }),
	}),
	"get-browser-active": Object.freeze({
		method: "GET", path: "/api/v2/browser-profile/active", source: "public-v2",
		params: Object.freeze({ profile_id: p("profile_id", "query"), profile_no: p("profile_no", "query") }),
	}),
	"get-browser-list": Object.freeze({
		method: "POST", path: "/api/v2/browser-profile/list", source: "public-v2",
		params: Object.freeze({
			group_id: p("group_id", "body"), limit: p("limit", "body", 200), page: p("page", "body", 1),
			profile_id: p("profile_id", "body"), profile_no: p("profile_no", "body"),
			sort_type: p("sort_type", "body"), sort_order: p("sort_order", "body"),
			tag_ids: p("tag_ids", "body"), tags_filter: p("tags_filter", "body"),
			name: p("name", "body"), name_filter: p("name_filter", "body"),
		}),
	}),
	// ③ locally opened browsers (mirrored, not wired)
	"get-opened-browser": Object.freeze({ method: "GET", path: "/api/v1/browser/local-active", params: Object.freeze({}), source: "public-v2" }),

	// ④ legacy-v1: the four endpoints this plugin actually calls. All GET, all query —
	//    identical behavior to the original call sites.
	"v1-browser-active": Object.freeze({
		method: "GET", path: "/api/v1/browser/active", source: "legacy-v1",
		params: Object.freeze({ user_id: p("user_id", "query") }),
	}),
	"v1-browser-start": Object.freeze({
		method: "GET", path: "/api/v1/browser/start", source: "legacy-v1",
		params: Object.freeze({ user_id: p("user_id", "query") }),
	}),
	"v1-browser-stop": Object.freeze({
		method: "GET", path: "/api/v1/browser/stop", source: "legacy-v1",
		params: Object.freeze({ user_id: p("user_id", "query") }),
	}),
	"v1-user-list": Object.freeze({
		method: "GET", path: "/api/v1/user/list", source: "legacy-v1",
		params: Object.freeze({ page: p("page", "query"), page_size: p("page_size", "query") }),
	}),
});

// Commands actually wired (narrow surface). Other mirrored entries throw INVALID_COMMAND.
const WIRED = Object.freeze(["v1-browser-active", "v1-browser-start", "v1-browser-stop", "v1-user-list"]);

// ── /status runtime fingerprint: PINNED (shape contract + success sentinel, not a version
// generation). Strict key set pinned from real responses; extra/missing keys or wrong
// types fail closed. Stable vs volatile: code/msg were identical across all samples
// (stable, included); the Date response header changes per request (volatile, excluded);
// Content-Length is derived (excluded). If new keys appear later, strictKeySet detects
// the shape drift and forces a re-pin.
const STATUS_SHAPE = Object.freeze({
	keys: Object.freeze(["code", "msg"]),          // fixed lexicographic order
	types: Object.freeze({ code: "integer", msg: "string" }),
	strictKeySet: true,
});
const STATUS_FINGERPRINT = "dbd237496257d386dd7f9d97d870774d06f1fe2d02373460a509185732f07591";
const STATUS_FINGERPRINT_META = Object.freeze({
	state: "PINNED",
	command: "check-status",
	method: "GET",
	path: "/status",
	semantics: "shape+success-sentinel",            // NOT version-generation (the response has no version field)
	versionFieldPresent: false,
	pinnedFrom: "Read-only live probes against a local AdsPower client (2026-11-14; two independent runs, three samples each, all identical; GET /status without parameters)",
	samples: Object.freeze([
		Object.freeze({ ts: "2026-11-14T10:56:01+08:00", http: 200, bytes: 26 }),
		Object.freeze({ ts: "2026-11-14T10:58:10+08:00", http: 200, bytes: 26 }),
	]),
	rawSha256: "dbd237496257d386dd7f9d97d870774d06f1fe2d02373460a509185732f07591",
	canonicalEqualsRawBytes: true,
	algorithm: "strictKeySet{code,msg} + type gate -> lexicographic projection -> JSON.stringify (no whitespace) -> sha256 hex",
	blindSpots: Object.freeze([
		"The response carries no version field, so client version generations cannot be distinguished (same shape + sentinel => identical fingerprint across versions)",
		"JSON numbers 0 and 0.0 parse to the same value and cannot be distinguished (Number.isInteger is true for both)",
		"Only the healthy shape is pinned; error responses (non-zero code / non-success msg) were not sampled",
		"Endpoints other than /status were not probed",
	]),
});

function contractError(code, detail) {
	const e = new Error(code + (detail ? ": " + detail : ""));
	e.code = code;
	return e;
}

/** Resolve a contract; unknown or unwired commands throw INVALID_COMMAND (no silent v1 fallback). */
function resolve(command) {
	if (typeof command !== "string" || !Object.hasOwn(CONTRACTS, command)) throw contractError("INVALID_COMMAND", String(command));
	return CONTRACTS[command];
}
function resolveWired(command) {
	const c = resolve(command);
	if (!WIRED.includes(command)) throw contractError("INVALID_COMMAND", command + " (contract mirrored but not wired)");
	return c;
}

/**
 * Build a request from a contract (pure function; sends nothing).
 * Three rules keep legacy v1 behavior byte-identical:
 *   ① parameters are iterated in the CALLER object's insertion order (not contract key
 *      order), so the query string order matches the original call sites;
 *   ② undefined values are skipped;
 *   ③ for GET without a body, init contains only {headers, signal} — no extra method or
 *      body key (the fetch init shape matches the original call sites).
 * Unknown parameter keys throw UNKNOWN_PARAM (fail closed; never silently dropped or
 * silently placed in the query).
 */
function buildRequest(command, params, baseUrl, headers, signal, { wired = true } = {}) {
	const c = wired ? resolveWired(command) : resolve(command);
	const url = new URL(c.path, baseUrl);
	const body = {};
	let hasBody = false;
	const src = params && typeof params === "object" ? params : {};
	for (const [k, v] of Object.entries(src)) {
		if (v === undefined) continue;
		const spec = Object.hasOwn(c.params, k) ? c.params[k] : null;
		if (!spec) throw contractError("UNKNOWN_PARAM", command + "." + k);
		if (spec.location === "query") url.searchParams.set(String(spec.apiName), String(v));
		else { body[spec.apiName] = v; hasBody = true; }
	}
	const init = { headers, signal };
	if (c.method !== "GET") init.method = c.method;
	if (hasBody) {
		if (c.method === "GET") throw contractError("CONTRACT_MISMATCH", command + ": a GET contract must not carry body parameters");
		init.body = JSON.stringify(c.bodyShape === "array" ? [] : body);
	}
	return { url, init, contract: c };
}

/**
 * /status probe judgment (pure function). Off by default (this function is not called).
 * Enabled but unpinned => fail closed (NOT_PINNED); probe failure => PROBE_FAILED;
 * fingerprint mismatch => FINGERPRINT_MISMATCH. "Got a response" is never treated as
 * "fingerprint matches" — before pinning, no value can prove a match.
 */
function judgeStatusProbe(body, pinned = STATUS_FINGERPRINT) {
	if (pinned === null || pinned === undefined) return { ok: false, code: "STATUS_FINGERPRINT_NOT_PINNED" };
	if (!body || typeof body !== "object") return { ok: false, code: "STATUS_PROBE_FAILED" };
	const actual = fingerprintStatus(body);
	if (actual === null) return { ok: false, code: "STATUS_PROBE_FAILED" };
	return actual === pinned ? { ok: true, code: null, fingerprint: actual } : { ok: false, code: "STATUS_FINGERPRINT_MISMATCH", fingerprint: actual };
}
// Response shape gate (pure function): not a plain object / key set not exactly {code,msg} /
// wrong types => null (fail closed). Keys are rebuilt in fixed lexicographic order (does not
// depend on response key order); only stable whitelisted keys enter the fingerprint.
function statusProjection(body) {
	if (body === null || typeof body !== "object" || Array.isArray(body)) return null;
	const ks = Object.keys(body).sort();
	if (ks.length !== STATUS_SHAPE.keys.length) return null;
	for (let i = 0; i < ks.length; i++) if (ks[i] !== STATUS_SHAPE.keys[i]) return null;
	if (!Number.isInteger(body.code)) return null;
	if (typeof body.msg !== "string") return null;
	return { code: body.code, msg: body.msg };
}
// Fingerprint = canonical serialization (no whitespace, UTF-8) -> sha256 lowercase hex.
// Shape mismatch => null (judgeStatusProbe reports PROBE_FAILED).
function fingerprintStatus(body) {
	const proj = statusProjection(body);
	if (proj === null) return null;
	return crypto.createHash("sha256").update(JSON.stringify(proj), "utf8").digest("hex");
}

module.exports = Object.freeze({
	CONTRACTS, WIRED, METHODS, LOCATIONS,
	STATUS_SHAPE, STATUS_FINGERPRINT, STATUS_FINGERPRINT_META,
	resolve, resolveWired, buildRequest, judgeStatusProbe, statusProjection, fingerprintStatus, contractError,
});
