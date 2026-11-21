"use strict";
// M1 candidate only. No transport/HTTP/launch/getPage fallback. The parent owns sessions,
// business enforcement and the shared coordinator. A tool receipt is not business proof.
const { randomBytes, createHash } = require("node:crypto");
const { normalizeExpectedHost } = require("./target-meta.cjs");
const { tunnelDiagnosticSymbol } = require("./restricted-page-tools.cjs"); // consume restricted's tunnel diagnostic symbol (same Symbol instance; no cycle: restricted does not require this module); adds the extra result field only when a tunnel forensic ledger exists
const NAMES = Object.freeze({
  adspower_page_observe: "observe", adspower_page_act: "act", adspower_operation_status: "status",
});
const ACTIONS = Object.freeze(["focus", "set_value", "select_value", "activate"]);
const REF_RE = /^br1_[a-f0-9]{32}_[a-f0-9]{32}$/;
const OP_RE = /^op_[a-f0-9]{32}$/;
const UID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const SECRET = /password|passwd|passcode|token|secret|csrf|credential|authorization|cookie|session|api[-_]?key|one[-_]?time|\botp\b/i;
const SAFE_CODES = new Set([
  "INVALID_ARGUMENT", "BOUND_CALLER_REQUIRED", "BOUND_PERMISSION_REQUIRED", "BOUND_PERMISSION_MISMATCH",
  "BOUND_PERMISSION_USED", "M1_PERMISSION_CHANGED", "BOUND_DISPOSED", "BOUND_CONFIG_INVALID", "BOUND_REF_INVALID", "BOUND_REF_EXPIRED",
  "BOUND_REF_OWNER_MISMATCH", "BOUND_REF_INVALIDATED", "BOUND_BROWSER_CHANGED", "BOUND_BROWSER_DISCONNECTED",
  "BOUND_ACTION_UNSUPPORTED", "BOUND_SENSITIVE_VALUE", "BOUND_SCOPE_UNSUPPORTED", "BOUND_DOCUMENT_CHANGED",
  "BOUND_NODE_DETACHED", "BOUND_NODE_CHANGED", "BOUND_BUSINESS_KEY_CHANGED", "BUSINESS_BINDING_UNAVAILABLE",
  "BOUND_SENSITIVE_NODE", "BOUND_NODE_DISABLED", "BOUND_NODE_READONLY", "BOUND_OPTION_UNAVAILABLE",
  "BOUND_TARGET_NOT_FOUND", "BOUND_TARGET_AMBIGUOUS", "BOUND_TARGET_CHANGED", "BOUND_CDP_FAILED",
  "BOUND_READ_FAILED", "BOUND_OUTCOME_UNKNOWN", "BOUND_ACTIVATION_UNVERIFIED", "BOUND_ABORTED", "BOUND_CLEANUP_FAILED",
  "BOUND_TIMEOUT", "BOUND_REFERENCE_LIMIT", "SELECTOR_NOT_FOUND_IN_SCOPE", "SELECTOR_NOT_UNIQUE",
  "ENV_NOT_ACTIVE", "ENV_NOT_STARTED", "INVALID_ACTIVE_WS", "ENV_ACTIVE_QUERY_FAILED",
  "RESOURCE_BUSY", "RESOURCE_UNKNOWN", "OPERATION_CONFLICT", "OPERATION_ARGUMENT_CONFLICT",
  "M2_INVALID_CONFIG", "M2_PLATFORM_UNSUPPORTED", "M2_AUTHORITY_REQUIRED", "M2_ADAPTER_REQUIRED", "M2_CALLER_MISMATCH",
  "M2_HOST_MISMATCH", "M2_HOST_UNVERIFIED", "M2_BINDING_MISMATCH", "M2_APPROVAL_REQUIRED", "M2_APPROVAL_REVOKED", "M2_APPROVAL_USED",
  "M2_EFFECT_UNAPPROVED", "M2_PATH_REJECTED", "M2_SOURCE_REJECTED", "M2_SOURCE_CHANGED", "M2_ROOT_CHANGED", "M2_HASH_MISMATCH",
  "M2_BUDGET_EXCEEDED", "M2_STORE_FULL", "M2_ENVELOPE_EXCEEDED", "M2_TYPE_REJECTED", "M2_DISPOSED", "M2_REF_INVALID",
  "M2_FILE_SCOPE_UNSUPPORTED", "M2_PAYLOAD_REJECTED", "M2_PREVIEW_MISMATCH", "M2_PREVIEW_UNVERIFIED", "M2_CALL_ID_REQUIRED",
]);
class BoundError extends Error { constructor(code) { super(code); this.code = code; } }
const fail = (code) => { throw new BoundError(code); };
// Only fixed stage labels and monotonic durations leave the M1 observe scope.
const OBSERVE_STAGES = new Set(["prepare", "active_endpoint", "tunnel", "browser_connect", "target", "cdp_attach", "cdp_read"]);
function observeTrace(deadline, signal) {
  const start = process.hrtime.bigint();
  let stageStart = start, stage = "prepare";
  const ms = (span) => Math.min(600000, Number(span / 1000000n));
  return {
    mark(next) {
      if (!OBSERVE_STAGES.has(next)) return;
      stage = next; stageStart = process.hrtime.bigint();
    },
    failure() {
      const end = process.hrtime.bigint();
      return { kind: "adspower-m1-observe/v1", stage, stageMs: ms(end - stageStart),
        elapsedMs: ms(end - start), deadlineExpired: deadline.aborted, signalAborted: signal.aborted };
    },
  };
}
const safeCode = (e, fallback = "BOUND_CDP_FAILED") => e instanceof BoundError && SAFE_CODES.has(e.code) ? e.code : fallback;
function record(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("INVALID_ARGUMENT");
  const proto = Object.getPrototypeOf(value);
  if (proto && Object.getPrototypeOf(proto) !== null) fail("INVALID_ARGUMENT");
  for (const key of Reflect.ownKeys(value)) {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== "string" || !Object.hasOwn(d, "value") || !d.enumerable) fail("INVALID_ARGUMENT");
  }
  return value;
}
function text(value, max, re) {
  if (typeof value !== "string" || !value.length || value.length > max || (re && !re.test(value))) fail("INVALID_ARGUMENT");
  return value;
}
function integer(value, def, max) {
  if (value === undefined) return def;
  if (!Number.isSafeInteger(value) || value < 1 || value > max) fail("INVALID_ARGUMENT");
  return value;
}
function httpUrl(value) {
  text(value, 4096);
  if (/[\u0000-\u0020\u007f]/.test(value)) fail("INVALID_ARGUMENT");
  let u; try { u = new URL(value); } catch { fail("INVALID_ARGUMENT"); }
  if (!["http:", "https:"].includes(u.protocol) || u.username || u.password) fail("INVALID_ARGUMENT");
  return value;
}
function css(value) {
  text(value, 1024);
  if (/[\u0000-\u001f\u007f]/.test(value) || value.includes(">>") || value.includes("=>") ||
      /^(?:\s*\/|\s*(?:css|xpath|text|role|id|react|vue|internal:[^=]*)\s*=)/i.test(value) ||
      /(?:javascript\s*:|xpath\s*:)/i.test(value)) fail("INVALID_ARGUMENT");
  return value;
}
function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
}
const digest = (value) => createHash("sha256").update(canonical(value)).digest("hex");
function validate(name, args, withMaterial = false) {
  const kind = typeof name === "string" && Object.hasOwn(NAMES, name) ? NAMES[name] : null; if (!kind) fail("INVALID_ARGUMENT");
  record(args);
  const allowed = kind === "observe" ? ["user_id", "expected_url", "selector", "target_id", "browser_generation", "expected_host", "timeout_ms", "max_chars", "max_nodes"] :
    kind === "act" ? ["user_id", "observation_ref", "operation_id", "action", "value", "allow_interaction", "ack_submit_risk", ...(withMaterial ? ["material_ref"] : [])] : ["user_id", "operation_id"];
  if (Object.keys(args).some((k) => !allowed.includes(k))) fail("INVALID_ARGUMENT");
  const required = kind === "observe" ? ["user_id", "selector"] : kind === "act" ? ["user_id", "observation_ref", "operation_id", "action", "allow_interaction"] : ["user_id", "operation_id"];
  if (required.some((k) => !Object.hasOwn(args, k))) fail("INVALID_ARGUMENT");
  const a = { user_id: text(args.user_id, 64, UID_RE) };
  if (kind === "observe") {
    a.selector = css(args.selector);
    if (Object.hasOwn(args, "expected_url")) {
      if (["target_id", "browser_generation", "expected_host"].some((k) => Object.hasOwn(args, k))) fail("INVALID_ARGUMENT");
      a.expected_url = httpUrl(args.expected_url);
    } else {
      if (["target_id", "browser_generation", "expected_host"].some((k) => !Object.hasOwn(args, k))) fail("INVALID_ARGUMENT");
      a.target_id = text(args.target_id, 128, /^[A-Za-z0-9_-]+$/);
      a.browser_generation = text(args.browser_generation, 27, /^bg_[0-9a-f]{24}$/);
      a.expected_host = normalizeExpectedHost(args.expected_host);
      if (!a.expected_host) fail("INVALID_ARGUMENT");
    }
    for (const k of ["timeout_ms", "max_chars", "max_nodes"]) if (Object.hasOwn(args, k) && args[k] === undefined) fail("INVALID_ARGUMENT");
    a.timeout_ms = integer(args.timeout_ms, 15000, 30000);
    a.max_chars = integer(args.max_chars, 4000, 16384); a.max_nodes = integer(args.max_nodes, 100, 256);
  } else {
    a.operation_id = text(args.operation_id, 35, OP_RE);
    if (kind === "act") {
      a.observation_ref = text(args.observation_ref, 69, REF_RE);
      if (args.allow_interaction !== true) fail("INVALID_ARGUMENT");
      if (typeof args.action !== "string" || !(ACTIONS.includes(args.action) || withMaterial && args.action === "attach_material")) fail("BOUND_ACTION_UNSUPPORTED");
      a.action = args.action; a.allow_interaction = true;
      if (a.action === "attach_material") {
        a.material_ref = text(args.material_ref, 69, /^mr2_[a-f0-9]{32}_[a-f0-9]{32}$/);
        if (Object.hasOwn(args, "ack_submit_risk")) fail("INVALID_ARGUMENT");
      } else if (Object.hasOwn(args, "material_ref")) fail("INVALID_ARGUMENT");
      if (Object.hasOwn(args, "ack_submit_risk")) {
        if (args.ack_submit_risk !== true) fail("INVALID_ARGUMENT"); a.ack_submit_risk = true;
      }
      if (a.action === "activate" && a.ack_submit_risk !== true) fail("INVALID_ARGUMENT");
      if (["set_value", "select_value"].includes(a.action)) {
        if (typeof args.value !== "string" || args.value.length > 16384 || args.value.includes("\u0000")) fail("INVALID_ARGUMENT");
        if (/Bearer\s+\S+|\b(?:sk-|ghp_|npm_)[A-Za-z0-9_-]{8,}|\beyJ[\w-]+\.[\w-]+\.[\w-]+/i.test(args.value)) fail("BOUND_SENSITIVE_VALUE");
        a.value = args.value;
      } else if (Object.hasOwn(args, "value")) fail("INVALID_ARGUMENT");
    }
  }
  return { kind, a };
}

// Fixed isolated-world source. Never invoked in the page's main JS world. Native DOM
// getters/calls prevent named properties and main-world prototype patches from selecting
// a replacement object. No selector is consulted here or during the final action.
function fixedSensitive(node) {
  "use strict";
  const tag = Object.getOwnPropertyDescriptor(Element.prototype, "localName").get.call(node).toLowerCase();
  const attr = (name) => Element.prototype.getAttribute.call(node, name);
  const type = (attr("type") || "").toLowerCase();
  const secret = /password|passwd|passcode|token|secret|csrf|credential|authorization|cookie|session|api[-_]?key|one[-_]?time|(?:^|[^a-z0-9])otp(?:$|[^a-z0-9])/i;
  return ["script", "style", "noscript", "template"].includes(tag) || ["password", "hidden", "file"].includes(type) ||
    Element.prototype.hasAttribute.call(node, "hidden") || secret.test([attr("name"), attr("id"), attr("autocomplete"), attr("aria-label")].join(" "));
}
function fixedInspect(node, doc, spec) {
  "use strict";
  const no = (code) => ({ ok: false, code });
  const get = (proto, key, receiver) => Object.getOwnPropertyDescriptor(proto, key).get.call(receiver);
  if (doc !== document || window !== window.top || get(Node.prototype, "nodeType", doc) !== 9 ||
      get(Document.prototype, "URL", doc) !== spec.expected_url) return no("BOUND_DOCUMENT_CHANGED");
  if (get(Node.prototype, "nodeType", node) !== 1 || get(Node.prototype, "ownerDocument", node) !== doc ||
      !get(Node.prototype, "isConnected", node) || Node.prototype.getRootNode.call(node, { composed: false }) !== doc) return no("BOUND_NODE_DETACHED");
  const attr = (name) => Element.prototype.getAttribute.call(node, name);
  const tag = get(Element.prototype, "localName", node).toLowerCase();
  const type = (attr("type") || (tag === "input" ? "text" : tag === "button" ? "submit" : "")).toLowerCase();
  if (["iframe", "frame", "object", "embed", "slot"].includes(tag)) return no("BOUND_SCOPE_UNSUPPORTED");
  if (fixedSensitive(node)) return no("BOUND_SENSITIVE_NODE");
  const attrs = {};
  for (const k of ["type", "name", "id", "role", "tabindex", "contenteditable", "form", "formaction", "formmethod", "formtarget", "href", "target", "download", "disabled", "readonly", "multiple", "min", "max", "step", "pattern", "maxlength"])
    attrs[k] = attr(k);
  const business = {};
  for (const k of spec.businessKeyAttributes) {
    const v = attr(k);
    // Excessively long keys are not evidence and are never copied to output.
    business[k] = typeof v === "string" && v.length <= 1024 && v.trim().length ? v : null;
  }
  let disabled = false, readOnly = false, multiple = false, form = null;
  const proto = tag === "input" ? HTMLInputElement.prototype : tag === "textarea" ? HTMLTextAreaElement.prototype :
    tag === "select" ? HTMLSelectElement.prototype : tag === "button" ? HTMLButtonElement.prototype : null;
  if (proto) {
    disabled = get(proto, "disabled", node);
    if (tag === "input" || tag === "textarea") readOnly = get(proto, "readOnly", node);
    if (tag === "select") multiple = get(proto, "multiple", node);
    const f = get(proto, "form", node);
    if (f) {
      form = {};
      for (const k of ["id", "action", "method", "target", "enctype"])
        form[k] = Element.prototype.getAttribute.call(f, k);
      // Also cover default/base-URL-resolved destinations. These values stay private.
      form.resolved_action = get(HTMLFormElement.prototype, "action", f);
    }
  }
  const binding = { tag, type, attrs, business, disabled, readOnly, multiple, form };
  if (spec.binding) {
    if (!Object.values(spec.binding.business).some((v) => typeof v === "string" && v.trim())) return no("BUSINESS_BINDING_UNAVAILABLE");
    for (const k of spec.businessKeyAttributes) if (binding.business[k] !== spec.binding.business[k]) return no("BOUND_BUSINESS_KEY_CHANGED");
    const stable = (x) => JSON.stringify([x.tag, x.type, x.attrs, x.disabled, x.readOnly, x.multiple, x.form]);
    if (stable(binding) !== stable(spec.binding)) return no("BOUND_NODE_CHANGED");
  }
  return { ok: true, binding };
}
function fixedAct(doc, spec) {
  "use strict";
  // BOUND_FIXED_ACT_V1 -- substituted once with trusted fixedInspect, never model code.
  const inspect = fixedInspect;
  const action = spec.action;
  const precondition = () => {
    const checked = inspect(this, doc, spec);
    const no = (code) => ({ ok: false, code });
    if (!checked.ok) return checked;
    const b = checked.binding;
    const get = (proto, key) => Object.getOwnPropertyDescriptor(proto, key).get.call(this);
    if (b.disabled || Element.prototype.matches.call(this, ":disabled")) return no("BOUND_NODE_DISABLED");
    if (["set_value", "select_value"].includes(action) && b.readOnly) return no("BOUND_NODE_READONLY");
    if (action === "set_value") {
      if (!(b.tag === "textarea" || b.tag === "input" && ["text", "search", "tel", "url", "email", "number", "date", "datetime-local", "month", "time", "week"].includes(b.type))) return no("BOUND_ACTION_UNSUPPORTED");
    } else if (action === "select_value") {
      if (b.tag !== "select" || b.multiple) return no("BOUND_ACTION_UNSUPPORTED");
      const options = get(HTMLSelectElement.prototype, "options");
      if (options.length > 1000) return no("BOUND_SCOPE_UNSUPPORTED");
      let matches = 0, enabled = false;
      for (let i = 0; i < options.length; i++) {
        const o = options.item(i);
        const value = Object.getOwnPropertyDescriptor(HTMLOptionElement.prototype, "value").get.call(o);
        if (value === spec.value) { matches++; enabled = !Element.prototype.matches.call(o, ":disabled"); }
      }
      // A native value setter chooses the first equal value; do not silently choose a
      // disabled duplicate when an enabled equal-valued option also exists.
      if (matches !== 1 || !enabled) return no("BOUND_OPTION_UNAVAILABLE");
    } else if (action === "focus") {
      if (!["input", "textarea", "select", "button", "a"].includes(b.tag) && b.attrs.tabindex === null) return no("BOUND_ACTION_UNSUPPORTED");
    } else if (action === "activate") {
      if (!(b.tag === "button" || b.tag === "a" || b.tag === "input" && ["button", "submit", "reset", "checkbox", "radio"].includes(b.type))) return no("BOUND_ACTION_UNSUPPORTED");
    } else return no("BOUND_ACTION_UNSUPPORTED");
    return checked;
  };
  const checked = precondition();
  // Only this pre-effect return can be certified as not applied by the send promise.
  if (!checked.ok) return { marker: "bound-not-applied-v1", applied: false, code: checked.code };
  const recheck = () => {
    // A setter or event may already have applied. Never turn a later refusal into
    // applied:false: throw through the real send promise to retain UNKNOWN.
    if (!precondition().ok) throw new Error("BOUND_OUTCOME_UNKNOWN");
  };
  if (action === "focus") HTMLElement.prototype.focus.call(this, { preventScroll: true });
  else if (action === "activate") HTMLElement.prototype.click.call(this);
  else {
    const proto = action === "select_value" ? HTMLSelectElement.prototype : checked.binding.tag === "input" ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(this, spec.value);
    recheck();
    EventTarget.prototype.dispatchEvent.call(this, new Event("input", { bubbles: true, composed: true }));
    recheck();
    EventTarget.prototype.dispatchEvent.call(this, new Event("change", { bubbles: true, composed: false }));
  }
  return { marker: "bound-applied-v1", applied: true };
}
const SENSITIVE_SOURCE = Function.prototype.toString.call(fixedSensitive);
const INSPECT_SOURCE = Function.prototype.toString.call(fixedInspect);
const INSPECT_DECL_SOURCE = "const fixedSensitive=" + SENSITIVE_SOURCE + ";const inspect=" + INSPECT_SOURCE + ";";
const VERIFY_SOURCE = "function(doc,spec){'use strict'; /* BOUND_FIXED_VERIFY_V1 */ " + INSPECT_DECL_SOURCE + "return {marker:'bound-check-v1',...inspect(this,doc,spec)};}";
const ACT_SOURCE = Function.prototype.toString.call(fixedAct).replace("const inspect = fixedInspect;", INSPECT_DECL_SOURCE);

// File-only inspector. The legacy fixedSensitive/fixedInspect and readNode remain
// unchanged: only a private, policy-gated capture/act selects this fixed source.
function fixedFileInspect(node, doc, spec, originalForm) {
  "use strict";
  const no = code => ({ ok: false, code });
  const get = (proto, key, receiver) => Object.getOwnPropertyDescriptor(proto, key).get.call(receiver);
  if (doc !== document || window !== window.top || get(Node.prototype, "nodeType", doc) !== 9 || get(Document.prototype, "URL", doc) !== spec.expected_url) return no("BOUND_DOCUMENT_CHANGED");
  if (get(Node.prototype, "nodeType", node) !== 1 || get(Node.prototype, "ownerDocument", node) !== doc || !get(Node.prototype, "isConnected", node) ||
      Node.prototype.getRootNode.call(node, { composed: false }) !== doc) return no("BOUND_NODE_DETACHED");
  const attr = k => Element.prototype.getAttribute.call(node, k);
  if (get(Element.prototype, "localName", node) !== "input" || (attr("type") || "").toLowerCase() !== "file") return no("BOUND_NODE_CHANGED");
  const secret = /password|passwd|passcode|token|secret|csrf|credential|authorization|cookie|session|api[-_]?key|one[-_]?time|(?:^|[^a-z0-9])otp(?:$|[^a-z0-9])/i;
  let ancestor = node, visited = 0;
  while (ancestor) {
    if (++visited > 128) return no("BOUND_SCOPE_UNSUPPORTED");
    const a = k => Element.prototype.getAttribute.call(ancestor, k);
    if (Element.prototype.hasAttribute.call(ancestor, "hidden") || Element.prototype.hasAttribute.call(ancestor, "inert") || a("aria-hidden") === "true" ||
        ["password", "hidden"].includes((a("type") || "").toLowerCase()) || secret.test([a("name"), a("id"), a("autocomplete"), a("aria-label")].join(" "))) return no("BOUND_SENSITIVE_NODE");
    ancestor = get(Node.prototype, "parentElement", ancestor);
  }
  const proto = HTMLInputElement.prototype;
  const disabled = get(proto, "disabled", node), readOnly = get(proto, "readOnly", node), multiple = get(proto, "multiple", node);
  if (disabled || Element.prototype.matches.call(node, ":disabled")) return no("BOUND_NODE_DISABLED");
  if (readOnly) return no("BOUND_NODE_READONLY");
  if (multiple || get(proto, "webkitdirectory", node) || Element.prototype.hasAttribute.call(node, "webkitdirectory") || Element.prototype.hasAttribute.call(node, "directory")) return no("M2_FILE_SCOPE_UNSUPPORTED");
  const attrs = {};
  for (const k of ["type", "name", "id", "role", "tabindex", "form", "formaction", "formmethod", "formtarget", "disabled", "readonly", "multiple", "accept", "capture", "webkitdirectory", "directory"])
    attrs[k] = attr(k);
  const keys = {};
  for (const k of spec.businessKeyAttributes) { const v = attr(k); keys[k] = typeof v === "string" && v.trim() && v.length <= 1024 ? v : null; }
  const f = get(proto, "form", node);
  if (originalForm !== undefined && f !== originalForm) return no("BOUND_NODE_CHANGED");
  let form = null;
  if (f) {
    if (get(Node.prototype, "ownerDocument", f) !== doc || !get(Node.prototype, "isConnected", f) || Node.prototype.getRootNode.call(f, { composed: false }) !== doc) return no("BOUND_NODE_CHANGED");
    form = {};
    for (const k of ["id", "action", "method", "target", "enctype"]) form[k] = Element.prototype.getAttribute.call(f, k);
    form.resolved_action = get(HTMLFormElement.prototype, "action", f);
  }
  const binding = { tag: "input", type: "file", attrs, business: keys, disabled, readOnly, multiple, form, accept: get(proto, "accept", node) };
  if (spec.binding) {
    if (!Object.values(spec.binding.business).some(v => typeof v === "string" && v.trim())) return no("BUSINESS_BINDING_UNAVAILABLE");
    for (const k of spec.businessKeyAttributes) if (keys[k] !== spec.binding.business[k]) return no("BOUND_BUSINESS_KEY_CHANGED");
    const stable = b => JSON.stringify([b.tag, b.type, b.attrs, b.disabled, b.readOnly, b.multiple, b.form, b.accept]);
    if (stable(binding) !== stable(spec.binding)) return no("BOUND_NODE_CHANGED");
  }
  return { ok: true, binding };
}
function fixedAttachMaterial(doc, spec, payload, originalForm) {
  "use strict";
  // BOUND_FIXED_MATERIAL_ACT_V1 -- only trusted static declarations are substituted.
  const inspect = fixedFileInspect;
  const pre = () => inspect(this, doc, spec, originalForm);
  const checked = pre();
  if (!checked.ok) return { marker: "bound-material-not-applied-v1", applied: false, code: checked.code };
  const get = (proto, key, receiver) => Object.getOwnPropertyDescriptor(proto, key).get.call(receiver);
  let transfer, expectedFile, list;
  try {
    if (!payload || typeof payload.base64 !== "string" || !payload.base64.length || typeof payload.fileName !== "string" || typeof payload.mime !== "string" ||
        !Number.isSafeInteger(payload.bytes) || payload.bytes < 1) throw new Error("M2_PAYLOAD_REJECTED");
    const decode = Object.getOwnPropertyDescriptor(globalThis, "atob").value;
    const FileCtor = Object.getOwnPropertyDescriptor(globalThis, "File").value;
    const TransferCtor = Object.getOwnPropertyDescriptor(globalThis, "DataTransfer").value;
    const raw = decode.call(globalThis, payload.base64), bytes = new Uint8Array(raw.length);
    if (raw.length !== payload.bytes) throw new Error("M2_PAYLOAD_REJECTED");
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    const file = new FileCtor([bytes], payload.fileName, { type: payload.mime, lastModified: 0 });
    transfer = new TransferCtor();
    const items = get(DataTransfer.prototype, "items", transfer);
    DataTransferItemList.prototype.add.call(items, file);
    list = get(DataTransfer.prototype, "files", transfer);
    if (get(FileList.prototype, "length", list) !== 1) throw new Error("M2_PAYLOAD_REJECTED");
    expectedFile = FileList.prototype.item.call(list, 0);
    if (get(File.prototype, "name", expectedFile) !== payload.fileName || get(Blob.prototype, "size", expectedFile) !== payload.bytes || get(Blob.prototype, "type", expectedFile) !== payload.mime) throw new Error("M2_PAYLOAD_REJECTED");
  } catch { return { marker: "bound-material-not-applied-v1", applied: false, code: "M2_PAYLOAD_REJECTED" }; }
  // Native construction is not authorization: recheck immediately before the setter.
  const before = pre();
  if (!before.ok) return { marker: "bound-material-not-applied-v1", applied: false, code: before.code };
  const recheck = () => {
    if (!pre().ok) throw new Error("BOUND_OUTCOME_UNKNOWN");
    const actual = get(HTMLInputElement.prototype, "files", this);
    if (get(FileList.prototype, "length", actual) !== 1 || FileList.prototype.item.call(actual, 0) !== expectedFile) throw new Error("BOUND_OUTCOME_UNKNOWN");
  };
  // From this line onward every error is UNKNOWN, even when the native setter throws.
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "files").set.call(this, list);
  recheck();
  EventTarget.prototype.dispatchEvent.call(this, new Event("input", { bubbles: true, composed: true }));
  recheck();
  EventTarget.prototype.dispatchEvent.call(this, new Event("change", { bubbles: true, composed: false }));
  recheck();
  return { marker: "bound-material-applied-v1", applied: true, count: 1 };
}
const FILE_INSPECT_DECL = "const inspect=" + Function.prototype.toString.call(fixedFileInspect) + ";";
const FILE_ACT_SOURCE = Function.prototype.toString.call(fixedAttachMaterial).replace("const inspect = fixedFileInspect;", FILE_INSPECT_DECL);
const FILE_VERIFY_SOURCE = "function(doc,spec,form){'use strict'; /* BOUND_FIXED_MATERIAL_VERIFY_V1 */ " + FILE_INSPECT_DECL + "return {marker:'bound-check-v1',...inspect(this,doc,spec,form)};}";
const FILE_FORM_SOURCE = "function(){'use strict'; /* BOUND_FIXED_MATERIAL_FORM_V1 */ return Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'form').get.call(this);}";

function register({ ctx, reg, coordinator, getSession, readNode, onCleanupFault, config = {}, materialStore }) {
  if (!ctx || typeof reg !== "function" || typeof getSession !== "function" || typeof readNode !== "function" ||
      !coordinator || typeof coordinator.run !== "function" || typeof coordinator.operationStatus !== "function") fail("BOUND_CONFIG_INVALID");
  const withMaterial = config.m2?.enabled === true;
  const materials = withMaterial ? require("./m2-materials.cjs") : null;
  if (withMaterial ? !materials.isMaterialStore(materialStore) : materialStore !== undefined) fail("M2_AUTHORITY_REQUIRED");
  const actionNames = withMaterial ? [...ACTIONS, "attach_material"] : ACTIONS;
  const materialTry = fn => { try { return fn(); } catch (e) { if (materials && e instanceof materials.MaterialError && SAFE_CODES.has(e.code)) fail(e.code); throw e; } };
  const materialSummary = identity => Object.freeze(Object.fromEntries(["materialVersion", "sha256", "bytes", "mime", "policyId", "policyVersion", "adapterId", "adapterVersion", "route"].map(k => [k, identity[k]])));
  const attrNames = config.businessKeyAttributes === undefined ? [] : config.businessKeyAttributes;
  const allowed = config.allowedActions === undefined ? [] : config.allowedActions;
  if (!Array.isArray(attrNames) || attrNames.length > 16 || attrNames.some((v) => typeof v !== "string" || !/^[a-zA-Z_][a-zA-Z0-9_:.-]{0,63}$/.test(v) ||
      SECRET.test(v) || /^on/i.test(v) || ["value", "style", "srcdoc", "href", "src"].includes(v.toLowerCase())) ||
      new Set(attrNames).size !== attrNames.length || !Array.isArray(allowed) || allowed.some((v) => !actionNames.includes(v))) fail("BOUND_CONFIG_INVALID");
  let ttl, maxRefs;
  try { ttl = integer(config.refTtlMs, 60000, 120000); maxRefs = integer(config.maxRefs, 128, 256); } catch { fail("BOUND_CONFIG_INVALID"); }
  const businessKeyAttributes = Object.freeze([...attrNames]), allowedActions = new Set(allowed);
  const nonce = randomBytes(16).toString("hex"), prefix = "br1_" + nonce + "_", worldName = "dsh-bound-" + nonce;
  // readNode is the parent's original self-contained function. Only this fixed source is
  // embedded; no string supplied by args, a page, a reference dictionary or config is code.
  const CAPTURE_SOURCE = "function(doc,spec,options){'use strict'; /* BOUND_FIXED_CAPTURE_V1 */ " + INSPECT_DECL_SOURCE +
    "const checked=inspect(this,doc,spec);if(!checked.ok)return {marker:'bound-capture-v1',ok:false,code:checked.code};const read=" +
    Function.prototype.toString.call(readNode) + ";return {marker:'bound-capture-v1',ok:true,binding:checked.binding,data:read(this,options,fixedSensitive)};}";
  const MATERIAL_CAPTURE_SOURCE = withMaterial ? "function(doc,spec,options){'use strict'; /* BOUND_FIXED_MATERIAL_CAPTURE_V1 */ " +
    "const get=(p,k,n)=>Object.getOwnPropertyDescriptor(p,k).get.call(n);" +
    "if(spec.allowFile===true&&get(Element.prototype,'localName',this)==='input'&&(Element.prototype.getAttribute.call(this,'type')||'').toLowerCase()==='file'){" + FILE_INSPECT_DECL +
    "const checked=inspect(this,doc,spec);if(!checked.ok)return {marker:'bound-capture-v1',ok:false,code:checked.code};" +
    "return {marker:'bound-capture-v1',ok:true,file:true,binding:checked.binding,data:{node:{tag:'input',attributes:{type:'file'},redacted:true},fields:[],text:'',visited_nodes:1,truncated:false,complete:true}};}" +
    "return (" + CAPTURE_SOURCE + ").call(this,doc,spec,options);}" : null;
  const refs = new Map(), permits = new Map(), activePermits = new Map(), usedTokens = new WeakSet(), running = new Set(), releases = new Set(), failedReleases = new Set();
  const scope = new AbortController(); let disposed = false, cleanupFailed = false;
  function cleanupFault() { cleanupFailed = true; try { onCleanupFault?.(); } catch {} }
  function caller(exec) {
    // These are runtime-owned fields, not similarly named raw arguments. The parent
    // must not reconstruct an exec from model agent_id/session_id/approved fields.
    const agent = exec?.agent, sessionId = agent?.session?.header?.id;
    if (!agent || typeof agent.id !== "string" || !agent.id.length || agent.id.length > 256 ||
        typeof sessionId !== "string" || !sessionId.length || sessionId.length > 256) fail("BOUND_CALLER_REQUIRED");
    return { agentId: agent.id, sessionId, ctx: agent.ctx };
  }
  const sameCaller = (x, y) => x.agentId === y.agentId && x.sessionId === y.sessionId && x.ctx === y.ctx;
  function localRef(token, uid, owner) {
    if (disposed) fail("BOUND_DISPOSED");
    if (typeof token !== "string" || !REF_RE.test(token) || !token.startsWith(prefix)) fail("BOUND_REF_INVALID");
    const ref = refs.get(token); if (!ref || ref.uid !== uid) fail("BOUND_REF_INVALID");
    if (!sameCaller(ref.owner, owner)) fail("BOUND_REF_OWNER_MISMATCH");
    if (ref.invalid) fail(ref.invalid);
    if (Date.now() >= ref.expiresAt) fail("BOUND_REF_EXPIRED");
    if (ref.page.isClosed()) fail("BOUND_TARGET_CHANGED");
    if (!ref.browser.isConnected()) fail("BOUND_BROWSER_DISCONNECTED");
    return ref;
  }
  function materialRoute(read) {
    try {
      if (typeof read !== "function") fail("M2_HOST_UNVERIFIED");
      const route = read(); record(route);
      if (Object.keys(route).length !== 3 || !["route", "route_digest", "browser_generation"].every(key => Object.hasOwn(route, key)) || route.route !== "bound-cdp-bytes/v1" ||
          typeof route.route_digest !== "string" || !/^[a-f0-9]{64}$/.test(route.route_digest) || typeof route.browser_generation !== "string" || !/^bg_[a-f0-9]{24}$/.test(route.browser_generation)) fail("M2_HOST_UNVERIFIED");
      return Object.freeze({ route: route.route, route_digest: route.route_digest, browser_generation: route.browser_generation });
    } catch { fail("M2_HOST_UNVERIFIED"); }
  }
  function materialBinding(a, ref) {
    const fresh = materialRoute(ref.readMaterialRoute);
    if (canonical(fresh) !== canonical(ref.materialRoute) || fresh.browser_generation !== ref.browserGeneration) fail("M2_HOST_MISMATCH");
    return { user_id: a.user_id, observation_ref: a.observation_ref, operation_id: a.operation_id,
      business: ref.binding.business, url: ref.url, instance_generation: nonce,
      transport: Object.freeze({ ...fresh, target_id: ref.targetId }) };
  }
  async function prepareMaterial(nativeAgent, args, approvalHandle) {
    if (!withMaterial) fail("BOUND_ACTION_UNSUPPORTED");
    record(args);
    if (Object.keys(args).length !== 3 || !["user_id", "observation_ref", "operation_id"].every(k => Object.hasOwn(args, k))) fail("INVALID_ARGUMENT");
    const a = { user_id: text(args.user_id, 64, UID_RE), observation_ref: text(args.observation_ref, 69, REF_RE), operation_id: text(args.operation_id, 35, OP_RE) };
    const who = caller({ agent: nativeAgent }), ref = localRef(a.observation_ref, a.user_id, who);
    if (!ref.file || !allowedActions.has("attach_material")) fail("BOUND_ACTION_UNSUPPORTED");
    ref.inFlight++;
    const task = (async () => {
      try {
        const prepared = await materialStore.prepare(nativeAgent, materialBinding(a, ref), approvalHandle);
        localRef(a.observation_ref, a.user_id, who);
        materialTry(() => materialStore.check(prepared.material_ref, nativeAgent, materialBinding(a, ref)));
        return prepared;
      } catch (e) { return materialTry(() => { throw e; }); }
      finally { ref.inFlight--; if (ref.invalid) await queueRelease(ref); }
    })();
    running.add(task);
    try { return await task; } finally { running.delete(task); }
  }
  function describeRequest(exec) {
    if (disposed) fail("BOUND_DISPOSED");
    const { kind, a } = validate(exec?.name, exec?.arguments, withMaterial), owner = caller(exec);
    if (cleanupFailed && kind !== "status") fail("BOUND_CLEANUP_FAILED");
    let expected_url, material;
    if (kind === "observe") expected_url = a.expected_url;
    if (kind === "act") {
      if (!allowedActions.has(a.action)) fail("BOUND_ACTION_UNSUPPORTED");
      const ref = localRef(a.observation_ref, a.user_id, owner); expected_url = ref.url;
      if (!Object.values(ref.binding.business).some((v) => typeof v === "string" && v.trim())) fail("BUSINESS_BINDING_UNAVAILABLE");
      if (ref.file ? a.action !== "attach_material" : a.action === "attach_material") fail("BOUND_ACTION_UNSUPPORTED");
      if (a.action === "attach_material") material = materialSummary(materialTry(() => materialStore.check(a.material_ref, exec.agent, materialBinding(a, ref))));
    }
    return Object.freeze({ kind, user_id: a.user_id, ...(expected_url ? { expected_url } : {}),
      ...(kind === "observe" && a.expected_host ? { expected_host: a.expected_host } : {}),
      op: kind === "act" ? ({ focus: "focus", set_value: "fill", select_value: "select", activate: "press", attach_material: "upload" })[a.action] : "read", maySubmit: kind === "act" && a.action === "activate",
      ...(a.operation_id ? { operation_id: a.operation_id } : {}), ...(material ? { material } : {}) });
  }
  function grant(exec, recheck) {
    const description = describeRequest(exec);
    if (typeof exec.token !== "symbol" || typeof recheck !== "function") fail("BOUND_PERMISSION_REQUIRED");
    if (usedTokens.has(exec.token)) fail("BOUND_PERMISSION_USED");
    // Bound outstanding permits, never lifetime call count. Spent native Symbols
    // stay weakly tracked so a long-lived preset does not lock itself after 8192 calls.
    if (permits.size + activePermits.size >= 8192) fail("BOUND_REFERENCE_LIMIT");
    const owner = caller(exec), originalDigest = digest(exec.arguments);
    const prior = permits.get(exec.token);
    if (prior && (prior.exec !== exec || prior.name !== exec.name || prior.digest !== originalDigest || !sameCaller(prior.owner, owner))) fail("BOUND_PERMISSION_MISMATCH");
    permits.set(exec.token, { exec, name: exec.name, digest: originalDigest, owner, recheck });
    return description;
  }
  const permissionCurrent = (recheck) => { try { return recheck() === true; } catch { return false; } };
  function revoke(exec) {
    if (typeof exec?.token === "symbol") {
      const permit = permits.get(exec.token) || activePermits.get(exec.token); if (permit) permit.revoked = true;
      permits.delete(exec.token); usedTokens.add(exec.token);
    }
  }
  function consume(name, args, exec) {
    if (disposed) fail("BOUND_DISPOSED");
    const { kind, a } = validate(name, args, withMaterial), owner = caller(exec);
    if (exec?.name !== name || typeof exec.token !== "symbol") fail("BOUND_PERMISSION_REQUIRED");
    const permit = permits.get(exec.token);
    // Consume before reporting any mismatch; a failed attempt cannot reuse its permit.
    permits.delete(exec.token); usedTokens.add(exec.token);
    if (!permit) fail("BOUND_PERMISSION_REQUIRED");
    if (permit.exec !== exec || permit.name !== name || !sameCaller(permit.owner, owner) || permit.digest !== digest(args) || permit.digest !== digest(exec.arguments)) fail("BOUND_PERMISSION_MISMATCH");
    describeRequest(exec);
    const recheck = () => !permit.revoked && permissionCurrent(permit.recheck);
    if (!recheck()) fail("M1_PERMISSION_CHANGED");
    activePermits.set(exec.token, permit);
    return { kind, a, owner, recheck };
  }
  function rejection(code) { return { ok: false, error: code, code, phase: "REJECTED", localDrain: "settled", businessVerification: "not_assessed" }; }
  function check(signal) {
    if (disposed) fail("BOUND_DISPOSED");
    if (signal.aborted) fail(scope.signal.aborted ? "BOUND_DISPOSED" : signal.reason?.name === "TimeoutError" ? "BOUND_TIMEOUT" : "BOUND_ABORTED");
  }
  function invalidate(ref, reason = "BOUND_REF_INVALIDATED") { if (!ref.invalid) ref.invalid = reason; }
  function watch(ref) {
    const navigated = (frame) => { if (frame === ref.page.mainFrame()) invalidate(ref, "BOUND_DOCUMENT_CHANGED"); };
    const closed = () => invalidate(ref, "BOUND_TARGET_CHANGED");
    const contextGone = (event) => {
      if (!event || event.executionContextId === undefined || event.executionContextId === ref.contextId) invalidate(ref, "BOUND_DOCUMENT_CHANGED");
    };
    const cleared = () => invalidate(ref, "BOUND_DOCUMENT_CHANGED");
    const frameNavigated = (event) => { if (event?.frame?.id === ref.frameId) invalidate(ref, "BOUND_DOCUMENT_CHANGED"); };
    ref.page.on("framenavigated", navigated); ref.page.on("close", closed);
    ref.cdp.on("Runtime.executionContextDestroyed", contextGone); ref.cdp.on("Runtime.executionContextsCleared", cleared);
    ref.cdp.on("Page.frameNavigated", frameNavigated); ref.cdp.on("Disconnected", closed);
    ref.unwatch = () => {
      ref.page.removeListener("framenavigated", navigated); ref.page.removeListener("close", closed);
      ref.cdp.removeListener("Runtime.executionContextDestroyed", contextGone); ref.cdp.removeListener("Runtime.executionContextsCleared", cleared);
      ref.cdp.removeListener("Page.frameNavigated", frameNavigated); ref.cdp.removeListener("Disconnected", closed);
    };
  }
  async function release(ref) {
    if (ref.released || ref.inFlight) return;
    if (ref.releasePromise) return ref.releasePromise;
    // A successful detach (or independently known closed target/connection) ends
    // this session's ownership even if individual obsolete object releases failed.
    // Never close the parent's Browser/tunnel, and never infer 'gone' from text.
    const task = (async () => {
      for (const objectId of [ref.nodeObject, ref.documentObject, ref.formObject]) if (objectId) {
        try { await ref.cdp.send("Runtime.releaseObject", { objectId }); } catch { /* detach must still prove cleanup */ }
      }
      let detached = false;
      try { await ref.cdp.detach(); detached = true; }
      catch { detached = ref.browser?.isConnected?.() === false || ref.page?.isClosed?.() === true; }
      if (!detached) { failedReleases.add(ref); cleanupFault(); fail("BOUND_CLEANUP_FAILED"); }
      ref.released = true; failedReleases.delete(ref); if (ref.unwatch) ref.unwatch();
    })();
    ref.releasePromise = task;
    task.then(() => { ref.releasePromise = undefined; }, () => { ref.releasePromise = undefined; });
    return task;
  }
  function queueRelease(ref) {
    const p = release(ref); releases.add(p);
    p.then(() => releases.delete(p), () => releases.delete(p)); return p;
  }
  async function room() {
    for (const [key, ref] of refs) if (ref.invalid || Date.now() >= ref.expiresAt) {
      if (!ref.inFlight) { refs.delete(key); await queueRelease(ref); }
    }
    while (refs.size >= maxRefs) {
      const entry = [...refs].find(([, r]) => !r.inFlight); if (!entry) fail("BOUND_REFERENCE_LIMIT");
      const [key, ref] = entry; invalidate(ref); refs.delete(key); await queueRelease(ref);
    }
  }
  function connected(browser) {
    if (!browser || typeof browser.isConnected !== "function" || !browser.isConnected()) fail("BOUND_BROWSER_DISCONNECTED");
  }
  function ownership(signal) {
    const cleanups = [], closing = new Set(), attached = new Set();
    return {
      attach(s) {
        if (attached.has(s.browser)) return; attached.add(s.browser);
        if (typeof s.closeOwned !== "function") fail("BOUND_CONFIG_INVALID");
        let closePromise;
        const abort = () => {
          for (const ref of refs.values()) if (ref.browser === s.browser) invalidate(ref, "BOUND_BROWSER_DISCONNECTED");
          if (!closePromise) {
            try { closePromise = Promise.resolve(s.closeOwned()); } catch { closePromise = Promise.reject(new BoundError("BOUND_CLEANUP_FAILED")); }
            // Parent closeOwned owns browser + tunnel cleanup. Await its actual drain,
            // but do not reinterpret that disconnect as remote rollback.
            closing.add(closePromise); void closePromise.catch(() => {});
          }
        };
        signal.addEventListener("abort", abort, { once: true });
        cleanups.push(() => signal.removeEventListener("abort", abort));
        if (signal.aborted) abort();
      },
      async drain() {
        for (const fn of cleanups) fn();
        const settled = await Promise.allSettled([...closing]);
        if (settled.some(result => result.status === "rejected")) { cleanupFault(); fail("BOUND_CLEANUP_FAILED"); }
      },
    };
  }
  async function session(uid, exec, lease, prior, signal, owned, markObserveStage) {
    // Only a signal view for the parent's session transport; permission consumption
    // above still compares the original runtime exec object and Symbol exactly.
    const s = await getSession(uid, { ...exec, signal }, lease, markObserveStage);
    if (!s?.browser) fail("BOUND_BROWSER_DISCONNECTED");
    owned.attach(s); connected(s.browser);
    if (typeof s.browserGeneration !== "string" || !/^[A-Za-z0-9:_-]{1,128}$/.test(s.browserGeneration)) fail("BOUND_BROWSER_CHANGED");
    if (prior && (s.browser !== prior.browser || s.browserGeneration !== prior.browserGeneration)) {
      invalidate(prior, "BOUND_BROWSER_CHANGED"); fail("BOUND_BROWSER_CHANGED");
    }
    return s;
  }
  async function frame(ref, signal) {
    check(signal); connected(ref.browser);
    if (ref.invalid) fail(ref.invalid);
    if (ref.page.isClosed() || ref.page.url() !== ref.url) fail("BOUND_TARGET_CHANGED");
    const info = (await ref.cdp.send("Target.getTargetInfo")).targetInfo;
    check(signal);
    if (!info || info.type !== "page" || info.targetId !== ref.targetId || info.url !== ref.url) fail("BOUND_TARGET_CHANGED");
    const tree = (await ref.cdp.send("Page.getFrameTree")).frameTree, f = tree?.frame;
    check(signal);
    if (!f || f.parentId || f.id !== ref.frameId || f.loaderId !== ref.loaderId || f.url !== ref.url) fail("BOUND_DOCUMENT_CHANGED");
    if (ref.invalid) fail(ref.invalid);
    return tree;
  }
  function returned(response, marker) {
    if (response?.exceptionDetails || !response?.result || response.result.type !== "object" || !response.result.value || response.result.value.marker !== marker) fail("BOUND_CDP_FAILED");
    return response.result.value;
  }
  function scrubData(data, maxChars, maxNodes) {
    let remaining = maxChars;
    const clean = (value, depth = 0) => {
      if (depth > 8) return null;
      if (typeof value === "string") {
        const str = value.slice(0, Math.max(0, remaining)).replace(/Bearer\s+[^\s<>"']+/gi, "[REDACTED]")
          .replace(/\b(?:sk-|ghp_|npm_)[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
          .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[REDACTED]")
          .replace(/wss?:\/\/[^\s<>"']+/gi, "[REDACTED-WS]")
          .replace(/https?:\/\/[^\s<>"']+/gi, (raw) => { try { return new URL(raw).origin + "/[REDACTED-URL]"; } catch { return "[REDACTED-URL]"; } })
          .slice(0, Math.max(0, remaining));
        remaining -= str.length; return str;
      }
      if (value === null || typeof value === "boolean") return value;
      if (typeof value === "number") return Number.isFinite(value) ? value : null;
      if (Array.isArray(value)) return value.slice(0, maxNodes).map((v) => clean(v, depth + 1));
      if (value && typeof value === "object") {
        const out = {};
        for (const k of ["node", "fields", "text", "visited_nodes", "truncated", "complete", "tag", "attributes", "redacted", "disabled", "read_only", "content_editable", "live_value"])
          if (Object.hasOwn(value, k)) out[k] = k === "attributes" ? Object.fromEntries(Object.entries(value[k] || {}).slice(0, 24).map(([a, v]) => [a, clean(v, depth + 1)])) : clean(value[k], depth + 1);
        return out;
      }
      return null;
    };
    const out = clean(data);
    if (remaining === 0) { out.truncated = true; out.complete = false; }
    return out;
  }
  const publicMeta = (ref) => ({ target_id: ref.targetId, browser_generation: ref.browserGeneration, origin: new URL(ref.url).origin, url_redacted: true });
  async function observe(a, owner, exec, lease, signal, owned, trace) {
    const startedAt = Date.now(); check(signal); await room();
    const s = await session(a.user_id, exec, lease, null, signal, owned, trace.mark); check(signal);
    trace.mark("target");
    if (a.browser_generation && a.browser_generation !== s.browserGeneration) fail("BOUND_BROWSER_CHANGED");
    const candidates = [], seen = new Set();
    for (const context of s.browser.contexts()) for (const page of context.pages()) {
      if (seen.has(page) || page.isClosed()) continue; seen.add(page);
      const url = page.url();
      let matches = url === a.expected_url;
      if (!a.expected_url) {
        try { const u = new URL(url); matches = ["http:", "https:"].includes(u.protocol) && !u.username && !u.password && u.hostname.toLowerCase().replace(/\.$/, "") === a.expected_host; }
        catch { matches = false; }
      }
      if (matches) candidates.push(page);
    }
    if (!candidates.length) fail("BOUND_TARGET_NOT_FOUND");
    if (a.expected_url && candidates.length !== 1) fail("BOUND_TARGET_AMBIGUOUS");
    // target mode retains the actual URL privately. No model echo of a secret query,
    // no legacy getPage, and no target outside the approved generation/host.
    let chosen;
    try {
      for (const page of candidates) {
        trace.mark("cdp_attach");
        const cdp = await page.context().newCDPSession(page); let keep = false;
        trace.mark("cdp_read");
        try {
          check(signal);
          const info = (await cdp.send("Target.getTargetInfo")).targetInfo; check(signal);
          if (!info || info.type !== "page" || info.url !== page.url() || !/^[A-Za-z0-9_-]{1,128}$/.test(info.targetId)) fail("BOUND_TARGET_CHANGED");
          if (a.target_id && info.targetId !== a.target_id) continue;
          if (a.expected_url && info.url !== a.expected_url) fail("BOUND_TARGET_CHANGED");
          httpUrl(info.url);
          if (a.expected_host && new URL(info.url).hostname.toLowerCase().replace(/\.$/, "") !== a.expected_host) fail("BOUND_TARGET_CHANGED");
          if (chosen) fail("BOUND_TARGET_AMBIGUOUS");
          chosen = { uid: a.user_id, owner, browser: s.browser, browserGeneration: s.browserGeneration, page, cdp,
            url: info.url, targetId: info.targetId, inFlight: 1, invalid: null };
          keep = true;
        } finally { if (!keep) {
          try { await cdp.detach(); }
          catch {
            if (s.browser.isConnected?.() !== false && !page.isClosed()) {
              failedReleases.add({ browser: s.browser, page, cdp, inFlight: 0, invalid: "BOUND_CLEANUP_FAILED" });
              cleanupFault(); fail("BOUND_CLEANUP_FAILED");
            }
          }
        } }
      }
    } catch (e) { if (chosen) { chosen.inFlight = 0; invalidate(chosen); await queueRelease(chosen); } throw e; }
    if (!chosen) fail("BOUND_TARGET_NOT_FOUND");
    const ref = chosen;
    try {
      check(signal);
      await ref.cdp.send("Page.enable"); await ref.cdp.send("Runtime.enable"); check(signal);
      const tree = (await ref.cdp.send("Page.getFrameTree")).frameTree, f = tree?.frame;
      if (!f || f.parentId || !f.id || !f.loaderId || f.url !== ref.url) fail("BOUND_DOCUMENT_CHANGED");
      ref.frameId = f.id; ref.loaderId = f.loaderId; watch(ref); check(signal);
      const documentResult = await ref.cdp.send("DOM.getDocument", { depth: 0, pierce: false }); check(signal);
      if (documentResult?.root?.nodeType !== 9 || !documentResult.root.nodeId || documentResult.root.documentURL !== ref.url) fail("BOUND_DOCUMENT_CHANGED");
      const world = await ref.cdp.send("Page.createIsolatedWorld", { frameId: ref.frameId, worldName, grantUniveralAccess: false });
      check(signal);
      if (!Number.isSafeInteger(world?.executionContextId) || world.executionContextId < 1) fail("BOUND_CDP_FAILED");
      ref.contextId = world.executionContextId;
      const matches = await ref.cdp.send("DOM.querySelectorAll", { nodeId: documentResult.root.nodeId, selector: a.selector }); check(signal);
      if (!Array.isArray(matches?.nodeIds) || !matches.nodeIds.length) fail("SELECTOR_NOT_FOUND_IN_SCOPE");
      if (matches.nodeIds.length !== 1) fail("SELECTOR_NOT_UNIQUE");
      const documentObject = await ref.cdp.send("DOM.resolveNode", { nodeId: documentResult.root.nodeId, executionContextId: ref.contextId }); check(signal);
      ref.documentObject = documentObject?.object?.objectId;
      const nodeObject = await ref.cdp.send("DOM.resolveNode", { nodeId: matches.nodeIds[0], executionContextId: ref.contextId }); check(signal);
      ref.nodeObject = nodeObject?.object?.objectId;
      if (!ref.documentObject || !ref.nodeObject) fail("BOUND_CDP_FAILED");
      await frame(ref, signal);
      const allowFile = withMaterial && materialStore.allowFileObservation(exec.agent, { user_id: a.user_id, url: ref.url });
      const capture = returned(await ref.cdp.send("Runtime.callFunctionOn", { objectId: ref.nodeObject, functionDeclaration: allowFile ? MATERIAL_CAPTURE_SOURCE : CAPTURE_SOURCE,
        arguments: [{ objectId: ref.documentObject }, { value: { expected_url: ref.url, businessKeyAttributes, ...(allowFile ? { allowFile: true } : {}) } },
          { value: { expected_url: ref.url, max_chars: a.max_chars, max_nodes: a.max_nodes, mode: "node" } }],
        returnByValue: true, awaitPromise: false, silent: true, userGesture: false }), "bound-capture-v1");
      check(signal);
      if (!capture.ok) fail(SAFE_CODES.has(capture.code) ? capture.code : "BOUND_READ_FAILED");
      await frame(ref, signal); check(signal);
      ref.binding = capture.binding;
      if (!ref.binding || typeof ref.binding.business !== "object") fail("BOUND_READ_FAILED");
      if (allowFile && capture.file === true) {
        ref.file = true;
        if (typeof s.readMaterialRoute !== "function") fail("M2_HOST_UNVERIFIED");
        ref.readMaterialRoute = s.readMaterialRoute.bind(s);
        ref.materialRoute = materialRoute(ref.readMaterialRoute);
        if (ref.materialRoute.browser_generation !== ref.browserGeneration) fail("M2_HOST_MISMATCH");
        const form = await ref.cdp.send("Runtime.callFunctionOn", { objectId: ref.nodeObject, functionDeclaration: FILE_FORM_SOURCE,
          returnByValue: false, awaitPromise: false, silent: true, userGesture: false });
        check(signal);
        if (form?.exceptionDetails || form?.result?.type !== "object") fail("BOUND_CDP_FAILED");
        if (form.result.subtype === "null" && form.result.value === null) ref.formObject = null;
        else if (typeof form.result.objectId === "string" && form.result.objectId.length) ref.formObject = form.result.objectId;
        else fail("BOUND_CDP_FAILED");
        const verified = returned(await ref.cdp.send("Runtime.callFunctionOn", { objectId: ref.nodeObject, functionDeclaration: FILE_VERIFY_SOURCE,
          arguments: [{ objectId: ref.documentObject }, { value: { expected_url: ref.url, businessKeyAttributes, binding: ref.binding } }, ref.formObject ? { objectId: ref.formObject } : { value: null }],
          returnByValue: true, awaitPromise: false, silent: true, userGesture: false }), "bound-check-v1");
        if (!verified.ok) fail(SAFE_CODES.has(verified.code) ? verified.code : "BOUND_READ_FAILED");
        await frame(ref, signal);
      }
      const data = scrubData(capture.data, a.max_chars, a.max_nodes);
      // An observation window, not a cross-RPC/whole-page atomic snapshot. No lifetime
      // extension on act or status; these remote objects, not the digest, prove identity.
      ref.createdAt = Date.now(); ref.expiresAt = ref.createdAt + ttl;
      // Other approved resources may observe concurrently; this last synchronous cap
      // cannot be bypassed by two earlier room() calls interleaving across awaits.
      if (refs.size >= maxRefs) fail("BOUND_REFERENCE_LIMIT");
      const token = prefix + randomBytes(16).toString("hex"); refs.set(token, ref);
      return { ok: true, observation_ref: token, meta: publicMeta(ref), data, fingerprint: digest(data),
        observation_window: { started_at: startedAt, ended_at: Date.now(), atomic: false, expires_at: ref.expiresAt },
        scope: { kind: "main-frame-light-dom", whole_page: false, iframe: "excluded", shadow: "excluded", max_chars: a.max_chars, max_nodes: a.max_nodes },
        business_binding: Object.values(ref.binding.business).some((v) => typeof v === "string" && v.trim()) ? "configured_attributes_present" : "unavailable" };
    } catch (e) { invalidate(ref); throw e; }
    finally { ref.inFlight--; if (ref.invalid) await queueRelease(ref); }
  }
  async function attachMaterial(a, owner, exec, lease, signal, owned, recheck, prepared) {
    const ref = localRef(a.observation_ref, a.user_id, owner), nativeAgent = exec.agent;
    if (!ref.file || !prepared || typeof lease.updateMaterial !== "function") fail("BOUND_CONFIG_INVALID");
    ref.inFlight++;
    let dispatched = false, certified, preSendFailure, stage = "prepared";
    const note = (next, evidenceId = null, reason = null) => { lease.updateMaterial({ stage: next, evidenceId, reason }); stage = next; };
    const hostReason = error => error instanceof BoundError && ["M2_HOST_UNVERIFIED", "M2_HOST_MISMATCH"].includes(error.code) ? error.code : null;
    const current = () => {
      // Native exec recheck calls describeRequest and can flatten a failing host
      // proof into false. Preserve the owned proof's precise safe cause first;
      // a false permission still ALWAYS denies before any dispatch/read.
      const permitted = permissionCurrent(recheck);
      check(signal); localRef(a.observation_ref, a.user_id, owner);
      if (exec.agent !== nativeAgent || !sameCaller(owner, caller(exec))) fail("BOUND_REF_OWNER_MISMATCH");
      if (materialTry(() => materialStore.check(a.material_ref, nativeAgent, materialBinding(a, ref))) !== prepared.identity) fail("M2_BINDING_MISMATCH");
      if (!permitted) fail("M1_PERMISSION_CHANGED");
      if (ref.page.url() !== ref.url) fail("BOUND_TARGET_CHANGED");
      return true;
    };
    try {
      current();
      await session(a.user_id, exec, lease, ref, signal, owned); current(); await frame(ref, signal);
      const spec = { expected_url: ref.url, businessKeyAttributes, binding: ref.binding };
      const payload = prepared.payload;
      const params = { objectId: ref.nodeObject, functionDeclaration: FILE_ACT_SOURCE,
        arguments: [{ objectId: ref.documentObject }, { value: spec }, { value: payload }, ref.formObject ? { objectId: ref.formObject } : { value: null }],
        returnByValue: true, awaitPromise: false, silent: true, userGesture: false };
      // Budget includes base64, fixed source, spec, remote ids and RPC/session framing.
      // 1024 is a protocol framing reserve, NOT a business/default file-size threshold.
      if (Buffer.byteLength(JSON.stringify({ method: "Runtime.callFunctionOn", params })) + 1024 > prepared.maxEnvelopeBytes) fail("M2_ENVELOPE_EXCEEDED");
      const result = await lease.dispatch(() => {
        dispatched = true;
        return ref.cdp.send("Runtime.callFunctionOn", params).then(response => {
          if (response?.exceptionDetails || response?.result?.type !== "object") fail("BOUND_OUTCOME_UNKNOWN");
          const value = response.result.value;
          record(value);
          if (value.marker === "bound-material-not-applied-v1" && value.applied === false && Object.keys(value).length === 3 && SAFE_CODES.has(value.code)) {
            invalidate(ref);
            if (typeof lease.certifyNotApplied !== "function") fail("BOUND_OUTCOME_UNKNOWN");
            certified = lease.certifyNotApplied(rejection(value.code)); return certified;
          }
          if (value.marker !== "bound-material-applied-v1" || value.applied !== true || value.count !== 1 || Object.keys(value).length !== 3) fail("BOUND_OUTCOME_UNKNOWN");
          return { ok: true, applied: true };
        });
      }, { mutating: true, beforeSend() { try { return current(); } catch (e) { preSendFailure = e; return false; } } });
      if (certified && result === certified) return result;
      if (result?.applied !== true) fail("BOUND_OUTCOME_UNKNOWN");
      note("input_selected");
      current(); await frame(ref, signal);
      const verifyOriginal = async () => {
        current(); await frame(ref, signal);
        const after = returned(await ref.cdp.send("Runtime.callFunctionOn", { objectId: ref.nodeObject, functionDeclaration: FILE_VERIFY_SOURCE,
          arguments: [{ objectId: ref.documentObject }, { value: spec }, ref.formObject ? { objectId: ref.formObject } : { value: null }],
          returnByValue: true, awaitPromise: false, silent: true, userGesture: false }), "bound-check-v1");
        if (after.ok !== true) fail("BOUND_OUTCOME_UNKNOWN");
        current(); await frame(ref, signal);
      };
      await verifyOriginal();
      note("processing");
      const reads = []; let acceptingReads = true, receipt, previewError;
      const dispatchRead = send => {
        if (!acceptingReads || typeof send !== "function") fail("M2_PREVIEW_UNVERIFIED");
        current();
        let actual;
        try { actual = lease.dispatch(send, { mutating: false, beforeSend: current }); }
        catch (error) { actual = Promise.reject(error); }
        const tracked = Promise.resolve(actual); reads.push(tracked); void tracked.catch(() => {}); return tracked;
      };
      try {
        // Only these four safe capabilities reach a trusted server adapter. No path,
        // bytes, Page, CDP handle, model callback, selector or eval surface is passed.
        receipt = await prepared.adapter.verifyPreview(Object.freeze({ material: prepared.summary, business: prepared.business, signal, dispatchRead }));
      } catch (error) { previewError = error; }
      finally { acceptingReads = false; }
      const drained = await Promise.allSettled(reads);
      if (previewError || drained.some(r => r.status === "rejected")) {
        const reason = hostReason(previewError) || drained.filter(r => r.status === "rejected").map(r => hostReason(r.reason)).find(Boolean) || "M2_PREVIEW_UNVERIFIED";
        note("unverified", null, reason); fail(reason);
      }
      current(); await verifyOriginal();
      let valid = false;
      try {
        record(receipt); record(receipt.material); record(receipt.business);
        valid = Object.keys(receipt).length === 6 && ["v", "unique", "evidenceId", "material", "business", "businessVersion"].every(k => Object.hasOwn(receipt, k)) &&
          receipt.v === 1 && receipt.unique === true && typeof receipt.evidenceId === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(receipt.evidenceId) && !receipt.evidenceId.includes("..") &&
          receipt.businessVersion === prepared.identity.businessVersion && canonical(receipt.material) === canonical(prepared.summary) && canonical(receipt.business) === canonical(prepared.business);
      } catch { valid = false; }
      if (!valid) { note("preview_mismatch", null, "M2_PREVIEW_MISMATCH"); fail("M2_PREVIEW_MISMATCH"); }
      note("preview_verified", receipt.evidenceId, null);
      return { ok: true, action: a.action, effect: "native_single_file_bytes_input_change_not_submit", meta: publicMeta(ref), businessVerification: "not_assessed" };
    } catch (e) {
      if (dispatched) {
        invalidate(ref);
        if (!["preview_verified", "preview_mismatch", "unverified"].includes(stage)) {
          const reason = hostReason(e) || "M2_PREVIEW_UNVERIFIED";
          try { note("unverified", null, reason); } catch { /* coordinator retains its persistence failure/UNKNOWN */ }
        }
        throw new BoundError("BOUND_OUTCOME_UNKNOWN");
      }
      throw preSendFailure || e;
    } finally { ref.inFlight--; if (ref.invalid) await queueRelease(ref); }
  }
  async function act(a, owner, exec, lease, signal, owned, recheck, prepared) {
    if (a.action === "attach_material") return attachMaterial(a, owner, exec, lease, signal, owned, recheck, prepared);
    const ref = localRef(a.observation_ref, a.user_id, owner); ref.inFlight++;
    let dispatched = false, certified, preSendFailure;
    try {
      check(signal);
      await session(a.user_id, exec, lease, ref, signal, owned); check(signal);
      localRef(a.observation_ref, a.user_id, owner); await frame(ref, signal);
      const spec = { expected_url: ref.url, businessKeyAttributes, binding: ref.binding, action: a.action, ...(Object.hasOwn(a, "value") ? { value: a.value } : {}) };
      const result = await lease.dispatch(() => {
        dispatched = true;
        // cdp.send starts synchronously inside the coordinator's short global slot.
        // Only fixed, validated decoding is chained; no network is started after await.
        return ref.cdp.send("Runtime.callFunctionOn", { objectId: ref.nodeObject, functionDeclaration: ACT_SOURCE,
          arguments: [{ objectId: ref.documentObject }, { value: spec }],
          returnByValue: true, awaitPromise: false, silent: true, userGesture: false }).then((response) => {
          const fixed = returned(response, response?.result?.value?.applied === false ? "bound-not-applied-v1" : "bound-applied-v1");
          if (fixed.applied === false && SAFE_CODES.has(fixed.code)) {
            invalidate(ref);
            // The fixed callback has settled and explicitly took a pre-effect return.
            // Authenticate inside this send promise; preserve that exact private result
            // object through dispatch AND the body. A JSON flag is never a certificate.
            if (typeof lease.certifyNotApplied !== "function") fail("BOUND_OUTCOME_UNKNOWN");
            certified = lease.certifyNotApplied(rejection(fixed.code)); return certified;
          }
          if (fixed.applied !== true) fail("BOUND_OUTCOME_UNKNOWN");
          return { ok: true, applied: true };
        });
      }, { mutating: true, beforeSend() {
        // The coordinator owns the final short slot, before it records a send.
        // Refusal here is not a fixed-callback no-effect certificate.
        try {
          if (!permissionCurrent(recheck)) fail("M1_PERMISSION_CHANGED");
          check(signal); localRef(a.observation_ref, a.user_id, owner);
          if (ref.page.url() !== ref.url) fail("BOUND_TARGET_CHANGED");
          return true;
        } catch (error) { preSendFailure = error; return false; }
      } });
      if (certified && result === certified) return result;
      if (result.applied !== true) fail("BOUND_OUTCOME_UNKNOWN");
      check(signal);
      await frame(ref, signal);
      const after = returned(await ref.cdp.send("Runtime.callFunctionOn", { objectId: ref.nodeObject, functionDeclaration: VERIFY_SOURCE,
        arguments: [{ objectId: ref.documentObject }, { value: spec }], returnByValue: true, awaitPromise: false, silent: true, userGesture: false }), "bound-check-v1");
      check(signal); if (!after.ok) fail("BOUND_OUTCOME_UNKNOWN");
      await frame(ref, signal);
      if (a.action === "activate") { invalidate(ref); fail("BOUND_ACTIVATION_UNVERIFIED"); }
      return { ok: true, action: a.action, effect: a.action === "set_value" ? "native_dom_assignment_input_change_not_typing" :
        a.action === "select_value" ? "native_option_value_input_change" : "native_dom_focus_not_physical_input",
        meta: publicMeta(ref), businessVerification: "not_assessed" };
    } catch (e) {
      if (dispatched) { invalidate(ref); throw new BoundError("BOUND_OUTCOME_UNKNOWN"); }
      throw preSendFailure || e;
    } finally { ref.inFlight--; if (ref.invalid) await queueRelease(ref); }
  }
  function adapt(envelope) {
    if (!envelope || typeof envelope !== "object") return rejection("BOUND_CDP_FAILED");
    const { result: body, ...operation } = envelope;
    if (operation.material !== undefined) {
      const safe = summary(envelope, operation.operation_id);
      if (!safe.material) return rejection("BOUND_CDP_FAILED");
      operation.material = safe.material;
    }
    // Coordinator owns operation phase and local drain. Never replace those with a
    // synthetic business-success marker, even when the fixed callback rejected.
    // Flatten once: do not duplicate the bounded DOM strings under a second result.
    return { ...(body && typeof body === "object" ? body : {}), ...operation,
      ...(body?.ok === false ? { ok: false, error: body.error, action_code: body.code } : {}), businessVerification: "not_assessed" };
  }
  function summary(raw, operationId) {
    const out = { ok: raw?.ok !== false, operation_id: operationId, read_only: true, businessVerification: "not_assessed", ...(cleanupFailed ? { cleanup: "failed" } : {}) };
    for (const k of ["code", "phase", "localDrain"]) if (typeof raw?.[k] === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(raw[k])) out[k] = raw[k];
    for (const k of ["mayHaveApplied", "replayed"]) if (typeof raw?.[k] === "boolean") out[k] = raw[k];
    // Local ledger summary only: no stored input, result, URL, owner, remote IDs or
    // interpretation of a platform response. Absence is not proof of non-application.
    if (raw?.material !== undefined) {
      const m = raw.material;
      try {
        record(m);
        const keys = ["v", "materialVersion", "sha256", "bytes", "mime", "policyId", "policyVersion", "adapterId", "adapterVersion", "route", "callerHash", "nativeCallId", "stage", "evidenceId", "reason"];
        if (Object.keys(m).length !== keys.length || keys.some(k => !Object.hasOwn(m, k)) || m.v !== 1 || m.route !== "bound-cdp-bytes/v1" ||
            !["prepared", "input_selected", "transfer_pending", "processing", "preview_verified", "preview_mismatch", "unverified"].includes(m.stage) ||
            !/^[a-f0-9]{64}$/.test(m.sha256) || !/^[a-f0-9]{64}$/.test(m.callerHash) || !Number.isSafeInteger(m.bytes) || m.bytes < 1 ||
            typeof m.mime !== "string" || m.mime.length > 127 || !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/.test(m.mime) ||
            ["materialVersion", "policyId", "policyVersion", "adapterId", "adapterVersion"].some(k => typeof m[k] !== "string" || (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(m[k]) || m[k].includes(".."))) ||
            typeof m.nativeCallId !== "string" || !/^[A-Za-z0-9_.:-]{1,256}$/.test(m.nativeCallId) ||
            [m.evidenceId, m.reason].some(v => v !== null && (typeof v !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(v) || v.includes("..")))) fail("BOUND_CDP_FAILED");
        out.material = Object.fromEntries(keys.map(k => [k, m[k]]));
      } catch { return rejection("BOUND_CDP_FAILED"); }
    }
    return out;
  }
  async function execute(name, args, exec) {
    let parsed;
    try { parsed = consume(name, args, exec); } catch (e) { return rejection(safeCode(e, "INVALID_ARGUMENT")); }
    const { kind, a, owner, recheck } = parsed;
    if (kind === "status") {
      try { return summary(await coordinator.operationStatus("adspower:" + a.user_id, a.operation_id), a.operation_id); }
      catch { return rejection("BOUND_CDP_FAILED"); }
      finally { activePermits.delete(exec.token); }
    }
    const deadline = AbortSignal.timeout(kind === "observe" ? a.timeout_ms : 30000);
    const signal = AbortSignal.any([scope.signal, ...(exec.signal ? [exec.signal] : []), deadline]);
    const task = (async () => {
      let prepared, material;
      try {
        check(signal);
        if (a.action === "attach_material") {
          if (typeof exec.callId !== "string" || !/^[A-Za-z0-9_.:-]{1,256}$/.test(exec.callId)) fail("M2_CALL_ID_REQUIRED");
          const ref = localRef(a.observation_ref, a.user_id, owner);
          prepared = materialTry(() => materialStore.resolve(a.material_ref, exec.agent, materialBinding(a, ref)));
          material = { v: 1, ...prepared.summary, callerHash: digest({ agentId: owner.agentId, sessionId: owner.sessionId, instance: nonce }),
            nativeCallId: exec.callId, stage: "prepared", evidenceId: null, reason: null };
        }
        const owned = ownership(signal);
        const envelope = await coordinator.run({ resourceId: "adspower:" + a.user_id, ...(kind === "act" ? {
          operationId: a.operation_id, argumentDigest: digest({ name, args, owner: { agentId: owner.agentId, sessionId: owner.sessionId }, instance: nonce,
            ...(prepared ? { material: prepared.identity } : {}) }) } : {}), readOnly: kind === "observe", signal, ...(material ? { material } : {}) },
          async (lease) => {
            const trace = kind === "observe" ? observeTrace(deadline, signal) : null;
            try { return await (trace ? observe(a, owner, exec, lease, signal, owned, trace) : act(a, owner, exec, lease, signal, owned, recheck, prepared)); }
            catch (error) {
              const code = safeCode(error), tunnel = error && error[tunnelDiagnosticSymbol];
              return { ...rejection(code), ...(tunnel ? { tunnelDiagnostic: tunnel } :
                trace && code === "BOUND_CDP_FAILED" ? { observeDiagnostic: trace.failure() } : {}) };
            }
            finally { await owned.drain(); }
          });
        const outcome = adapt(envelope);
        return cleanupFailed ? { ...outcome, ok: false, error: "BOUND_CLEANUP_FAILED", cleanup: "failed" } : outcome;
      } catch (e) { return { ...rejection(safeCode(e)), ...(e && e[tunnelDiagnosticSymbol] ? { tunnelDiagnostic: e[tunnelDiagnosticSymbol] } : {}) }; } // safeCode mask unchanged; extra field only when a tunnel forensic ledger exists (result otherwise unchanged)
    })();
    running.add(task);
    try { return await task; } finally { running.delete(task); activePermits.delete(exec.token); }
  }
  const uidSchema = { type: "string", pattern: UID_RE.source, maxLength: 64 };
  const opSchema = { type: "string", pattern: OP_RE.source, minLength: 35, maxLength: 35 };
  const output = { schema: { type: "object", additionalProperties: true, required: ["ok"], properties: { ok: { type: "boolean" } } },
    render: (_args, value) => [{ type: "text", text: JSON.stringify(value) }] };
  reg({ name: "adspower_page_observe", description: "Bound observation (strict mode): main-frame light-DOM of an existing unique URL / real target only; isolated world retains the original document/node; bounded redaction, not a whole-page atomic snapshot; grants no business operation.",
    parameters: { type: "object", additionalProperties: false, required: ["user_id", "selector"], oneOf: [
      { required: ["expected_url"], not: { anyOf: ["target_id", "browser_generation", "expected_host"].map((k) => ({ required: [k] })) } },
      { required: ["target_id", "browser_generation", "expected_host"], not: { required: ["expected_url"] } }], properties: {
      user_id: uidSchema, expected_url: { type: "string", maxLength: 4096 }, selector: { type: "string", maxLength: 1024 }, target_id: { type: "string", maxLength: 128 },
      browser_generation: { type: "string", pattern: "^bg_[0-9a-f]{24}$" }, expected_host: { type: "string", maxLength: 253 },
      timeout_ms: { type: "integer", minimum: 1, maximum: 30000 }, max_chars: { type: "integer", minimum: 1, maximum: 16384 }, max_nodes: { type: "integer", minimum: 1, maximum: 256 } } },
    output, execute: (args, exec) => execute("adspower_page_observe", args, exec) });
  reg({ name: "adspower_page_act", description: "Bound original-object action (strict mode): focus; set_value is native DOM assignment + input/change, not typing; select_value is native option assignment/events; activate is native DOM activation, not a physical click, always requires submit-risk acknowledgment and retains UNKNOWN. Still requires the original exec/client approval." + (withMaterial ? " With the material extension (m2): attach_material + private material_ref uploads a single File's fixed bytes to the original object — not a submit/publish; the material stage is verified only after a unique private preview; no path/base64/model-approved input is accepted." : ""),
    parameters: { type: "object", additionalProperties: false, required: ["user_id", "observation_ref", "operation_id", "action", "allow_interaction"], properties: {
      user_id: uidSchema, observation_ref: { type: "string", pattern: REF_RE.source, minLength: 69, maxLength: 69 }, operation_id: opSchema,
      action: { type: "string", enum: [...actionNames] }, value: { type: "string", maxLength: 16384 }, allow_interaction: { const: true, type: "boolean" }, ack_submit_risk: { const: true, type: "boolean" },
      ...(withMaterial ? { material_ref: { type: "string", pattern: "^mr2_[a-f0-9]{32}_[a-f0-9]{32}$", minLength: 69, maxLength: 69 } } : {}) } },
    output, execute: (args, exec) => execute("adspower_page_act", args, exec) });
  reg({ name: "adspower_operation_status", description: "Read-only local operation execution summary (not a platform/business verification); UNKNOWN must never be used to auto-resend or clear a fence.",
    parameters: { type: "object", additionalProperties: false, required: ["user_id", "operation_id"], properties: { user_id: uidSchema, operation_id: opSchema } },
    output, execute: (args, exec) => execute("adspower_operation_status", args, exec) });
  return Object.freeze({ describeRequest, grant, revoke, ...(withMaterial ? { prepareMaterial } : {}),
    invalidateUser(uid) { if (typeof uid === "string") for (const ref of refs.values()) if (ref.uid === uid) invalidate(ref); },
    async dispose() {
      if (!disposed) { disposed = true; scope.abort(); permits.clear(); for (const ref of refs.values()) invalidate(ref); }
      // Never Promise.race a pending CDP action; parent resource ownership lasts until
      // its actual Promise settles. No forced Browser close and no UNKNOWN clearance.
      await Promise.allSettled([...running]);
      await Promise.allSettled([...new Set([...refs.values(), ...failedReleases])].map((ref) => queueRelease(ref)));
      await Promise.allSettled([...releases]); activePermits.clear();
      materialStore?.dispose();
      if (cleanupFailed || failedReleases.size) fail("BOUND_CLEANUP_FAILED");
      refs.clear();
    } });
}
module.exports = { register };
