"use strict";

const crypto = require("node:crypto");

const ENV = "DSH_ADSPOWER_PAGE_TARGET_V1";
const QUERY_ALLOW = new Set(["page", "tab", "lang", "locale", "sku", "product_id", "variant_id", "order_id", "pin_id", "id"]);
const SENSITIVE_ROUTE = new Set(["auth", "oauth", "login", "signin", "reset", "password", "verify", "verification", "token", "ticket", "otp", "magic", "invite"]);
const sha256 = (value) => crypto.createHash("sha256").update(String(value)).digest("hex");
const enabled = () => process.env[ENV] === "1";

function browserGenerationFromWs(ws) {
  const pathname = typeof ws === "string" ? new URL(ws).pathname : ws.pathname;
  const match = /^\/devtools\/browser\/([A-Za-z0-9-]+)$/.exec(pathname);
  if (!match) throw new Error("INVALID_ACTIVE_WS");
  return "bg_" + sha256(match[1]).slice(0, 24);
}

function normalizeExpectedHost(value) {
  if (typeof value !== "string" || !value || value.length > 253 || /[/?#@\\\s]/.test(value)) return null;
  try {
    const host = new URL("https://" + value).hostname.toLowerCase().replace(/\.$/, "");
    return host && host === value.toLowerCase().replace(/\.$/, "") ? host : null;
  } catch { return null; }
}

function tokenLikeSegment(raw, sensitiveParent = false, allowNumericId = true) {
  let segment = String(raw || "");
  try { segment = decodeURIComponent(segment); } catch { return true; }
  return tokenLikeDecodedSegment(segment, sensitiveParent, allowNumericId);
}

function tokenLikeDecodedSegment(segment, sensitiveParent = false, allowNumericId = true) {
  if (!segment) return false;
  if (sensitiveParent) return true;
  if (allowNumericId && /^\d+$/.test(segment)) return false;
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(segment)) return true;
  if (/^[0-9a-f]{32,}$/i.test(segment)) return true;
  if (/^[A-Za-z0-9_-]{24,}$/.test(segment) && /[A-Za-z]/.test(segment) && /\d/.test(segment)) return true;
  if (/^[A-Za-z0-9+/=_-]{24,}={0,2}$/.test(segment) && /[A-Za-z]/.test(segment) && /\d/.test(segment)) return true;
  return false;
}

function redactUrl(raw) {
  let url;
  try { url = new URL(String(raw)); } catch { return { actual_url: null, url_redacted: true, url_fingerprint: null }; }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return { actual_url: null, url_redacted: true, url_fingerprint: null };
  let redacted = false, sensitivePath = false;
  const parts = url.pathname.split("/").map((segment) => {
    if (!segment) return segment; // keep empty separators; the sensitive state is not cleared by them.
    let decoded;
    try { decoded = decodeURIComponent(segment); }
    catch { redacted = true; sensitivePath = true; return "***"; }
    // decode each path segment once; encoded separators and semicolon params are sliced conservatively.
    const slices = decoded.split(/[\/\\;]/);
    const sensitiveRoute = slices.some((part) => SENSITIVE_ROUTE.has(part.toLowerCase()));
    // slicing is an additional criterion; whole-segment hits are retained so short slices / tail padding cannot bypass the original protection.
    const hidden = tokenLikeDecodedSegment(decoded) || sensitivePath || sensitiveRoute || slices.some((part) =>
      part.split("=").some((value) => tokenLikeDecodedSegment(value)));
    if (sensitiveRoute) sensitivePath = true;
    if (hidden) { redacted = true; return "***"; }
    return segment;
  });
  const query = [];
  for (const [key, value] of url.searchParams) {
    const knownKey = QUERY_ALLOW.has(key.toLowerCase());
    // non-whitelisted key names do not carry numeric business IDs; the numeric exemption for paths/values does not apply.
    const hiddenKey = !knownKey && (key.length > 64 || tokenLikeSegment(key, false, false));
    const allowed = knownKey && value.length <= 128 && !/[\u0000-\u001f\s]/.test(value) && !tokenLikeSegment(value, false);
    if (hiddenKey || !allowed) redacted = true;
    query.push(encodeURIComponent(hiddenKey ? "***" : key) + "=" + (allowed ? encodeURIComponent(value) : "***"));
  }
  if (url.hash) { redacted = true; url.hash = ""; }
  const search = query.length ? "?" + query.join("&") : "";
  const actual = url.origin + parts.join("/") + search;
  return { actual_url: actual, url_redacted: redacted, url_fingerprint: "sha256:" + sha256(actual) };
}

async function targetIdOf(page) {
  const session = await page.context().newCDPSession(page);
  try {
    const result = await session.send("Target.getTargetInfo");
    const id = result?.targetInfo?.targetId;
    if (typeof id !== "string" || !id) throw new Error("TARGET_METADATA_FAILED");
    return id;
  } finally {
    try { await session.detach(); } catch (error) { const e = new Error("TARGET_METADATA_CLEANUP_FAILED"); e.cause = error; throw e; }
  }
}

function metaFromInfo(info, generation, observedAt) {
  // Playwright may return a Loading pending URL; inspect 201 chars, output stays capped at 200; this is not a general body DLP.
  const head = String(info.title || "").slice(0, 201).replace(/[\u0000-\u001f\u007f]/g, " ");
  const boundedTitle = head.slice(0, 200);
  const title = boundedTitle.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s<>"']+/gi, (raw, at) => {
    // if the cut point is still inside the URI, redact the whole span; a truncated token or userinfo missing its @ must not be re-admitted as a normal path/host.
    if (head.length > 200 && at + raw.length === boundedTitle.length && !/[\s<>"']/.test(head[200])) return "[URL_REDACTED]";
    return redactUrl(raw).actual_url || "[URL_REDACTED]";
  }).slice(0, 200);
  return {
    target_id: info.targetId,
    browser_generation: generation,
    ...redactUrl(info.url),
    title,
    observed_at: observedAt || new Date().toISOString(),
  };
}

async function targetMeta(page, generation) {
  const targetId = await targetIdOf(page);
  return metaFromInfo({ targetId, url: page.url(), title: await page.title() }, generation || page.__adspowerBrowserGeneration);
}

async function pageScope(page, cap = 10000) {
  const reasons = [];
  const probe = await page.evaluate((limit) => {
    let visited = 0, openShadowRoots = 0, capped = false;
    function walk(root) {
      const walker = (root.ownerDocument || document).createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      for (let el = walker.nextNode(); el; el = walker.nextNode()) {
        visited += 1;
        if (visited > limit) { capped = true; return true; }
        if (el.shadowRoot) { openShadowRoots += 1; if (walk(el.shadowRoot)) return true; }
      }
      return false;
    }
    walk(document);
    return { readyState: document.readyState, visited, openShadowRoots, capped };
  }, cap);
  if (probe.readyState !== "complete") reasons.push("not_loaded");
  if (page.frames().length > 1) reasons.push("iframe");
  if (probe.openShadowRoots > 0) reasons.push("shadow_root");
  if (probe.capped) reasons.push("node_cap");
  return { scope: reasons.length ? "partial" : "complete", scope_reasons: reasons, open_shadow_roots: probe.openShadowRoots, visited_nodes: probe.visited };
}

module.exports = { ENV, enabled, browserGenerationFromWs, normalizeExpectedHost, redactUrl, targetIdOf, metaFromInfo, targetMeta, pageScope };
