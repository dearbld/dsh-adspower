'use strict';
// Server-only M2 admission. Nothing in this module registers a tool or mints an exec
// permission. JSON, Symbols, copied authority objects and copied handles are not authority.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createHash, randomBytes } = require('node:crypto');
const { isPromise } = require('node:util').types;
const intrinsicPromiseThen = Promise.prototype.then, intrinsicApply = Reflect.apply;
const discardAsyncFacts = () => undefined;
const ROUTE = 'bound-cdp-bytes/v1';
const PROTOCOL = 'adspower-m2/v1';
const MATERIAL_RE = /^mr2_[a-f0-9]{32}_[a-f0-9]{32}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const authorities = new WeakSet(), authorityRecords = new WeakMap(), hostReaders = new WeakMap(), approvals = new WeakMap(), stores = new WeakSet();
class MaterialError extends Error { constructor(code) { super(code); this.code = code; } }
const deny = code => { throw new MaterialError(code); };
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const canonical = v => v === null || typeof v !== 'object' ? JSON.stringify(v) : Array.isArray(v) ? '[' + v.map(canonical).join(',') + ']' :
  '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
function exact(value, keys, code = 'M2_INVALID_CONFIG') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) deny(code);
  const proto = Object.getPrototypeOf(value);
  if (proto && Object.getPrototypeOf(proto) !== null) deny(code);
  if (Reflect.ownKeys(value).length !== keys.length || keys.some(k => !Object.hasOwn(value, k))) deny(code);
  for (const key of Reflect.ownKeys(value)) {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== 'string' || !keys.includes(key) || !d.enumerable || !Object.hasOwn(d, 'value')) deny(code);
  }
  return value;
}
function id(v) { if (typeof v !== 'string' || !ID_RE.test(v) || v.includes('..')) deny('M2_INVALID_CONFIG'); return v; }
function positive(v) { if (!Number.isSafeInteger(v) || v < 1) deny('M2_INVALID_CONFIG'); return v; }
function owner(agent) {
  if (!agent || typeof agent.id !== 'string' || !agent.id.length || agent.id.length > 256 ||
      typeof agent.session?.header?.id !== 'string' || !agent.session.header.id.length || agent.session.header.id.length > 256 ||
      !agent.ctx || typeof agent.ctx !== 'object') deny('M2_CALLER_MISMATCH');
  return { agentId: agent.id, sessionId: agent.session.header.id, ctx: agent.ctx };
}
const sameOwner = (a, b) => a.agentId === b.agentId && a.sessionId === b.sessionId && a.ctx === b.ctx;
function business(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) deny('M2_BINDING_MISMATCH');
  const keys = Reflect.ownKeys(value);
  if (!keys.length || keys.length > 16) deny('M2_BINDING_MISMATCH');
  const copy = {};
  for (const k of keys) {
    const d = Object.getOwnPropertyDescriptor(value, k);
    if (typeof k !== 'string' || !/^[a-zA-Z_][a-zA-Z0-9_:.-]{0,63}$/.test(k) || !d.enumerable || !Object.hasOwn(d, 'value') ||
        typeof d.value !== 'string' || !d.value.trim() || d.value.length > 1024) deny('M2_BINDING_MISMATCH');
    Object.defineProperty(copy, k, { value: d.value, enumerable: true });
  }
  return Object.freeze(copy);
}
function baseBinding(value) {
  exact(value, ['user_id', 'observation_ref', 'operation_id'], 'M2_BINDING_MISMATCH');
  if (typeof value.user_id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value.user_id) ||
      typeof value.observation_ref !== 'string' || !/^br1_[a-f0-9]{32}_[a-f0-9]{32}$/.test(value.observation_ref) ||
      typeof value.operation_id !== 'string' || !/^op_[a-f0-9]{32}$/.test(value.operation_id)) deny('M2_BINDING_MISMATCH');
  return Object.freeze({ ...value });
}
function fullBinding(value) {
  exact(value, ['user_id', 'observation_ref', 'operation_id', 'business', 'url', 'instance_generation', 'transport'], 'M2_BINDING_MISMATCH');
  const base = baseBinding({ user_id: value.user_id, observation_ref: value.observation_ref, operation_id: value.operation_id });
  let url; try { url = new URL(value.url); } catch { deny('M2_BINDING_MISMATCH'); }
  if (typeof value.url !== 'string' || value.url.length > 4096 || !['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      typeof value.instance_generation !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(value.instance_generation)) deny('M2_BINDING_MISMATCH');
  exact(value.transport, ['route', 'route_digest', 'browser_generation', 'target_id'], 'M2_HOST_UNVERIFIED');
  const transport = value.transport;
  if (transport.route !== ROUTE || typeof transport.route_digest !== 'string' || !/^[a-f0-9]{64}$/.test(transport.route_digest) ||
      typeof transport.browser_generation !== 'string' || !/^bg_[a-f0-9]{24}$/.test(transport.browser_generation) ||
      typeof transport.target_id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(transport.target_id)) deny('M2_HOST_UNVERIFIED');
  return Object.freeze({ ...base, business: business(value.business), url: value.url, instance_generation: value.instance_generation,
    transport: Object.freeze({ ...transport }) });
}
function host(value) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}$/.test(value)) deny('M2_INVALID_CONFIG');
  return value;
}
function approvedPolicy(input) {
  exact(input, ['id', 'version', 'canonicalRoot', 'rootIdentity', 'hostId', 'sourceHostId', 'executorHostId', 'browserHostId', 'consumerHostId',
    'route', 'urlHosts', 'userId', 'caller', 'business', 'adapterId', 'adapterVersion', 'allowedTypes', 'maxFileBytes', 'maxTotalBytes', 'maxCount',
    'maxEffect', 'noSubmit', 'effectEvidenceId', 'validUntil', 'materials']);
  const p = { ...input, id: id(input.id), version: id(input.version) };
  if (!['darwin', 'linux'].includes(process.platform) || typeof fs.constants.O_NOFOLLOW !== 'number' || typeof fs.constants.O_DIRECTORY !== 'number') deny('M2_PLATFORM_UNSUPPORTED');
  if (typeof p.canonicalRoot !== 'string' || p.canonicalRoot.length > 4096 || !path.isAbsolute(p.canonicalRoot) || p.canonicalRoot === path.parse(p.canonicalRoot).root ||
      path.resolve(p.canonicalRoot) !== p.canonicalRoot || /[\\\x00-\x1f:]/.test(p.canonicalRoot)) deny('M2_INVALID_CONFIG');
  exact(p.rootIdentity, ['dev', 'ino']);
  if (!Number.isSafeInteger(p.rootIdentity.dev) || p.rootIdentity.dev < 0 || !Number.isSafeInteger(p.rootIdentity.ino) || p.rootIdentity.ino < 1) deny('M2_INVALID_CONFIG');
  p.rootIdentity = Object.freeze({ ...p.rootIdentity });
  for (const k of ['hostId', 'sourceHostId', 'executorHostId', 'browserHostId', 'consumerHostId']) p[k] = host(p[k]);
  if (p.hostId !== p.executorHostId || p.sourceHostId !== p.executorHostId || p.route !== ROUTE) deny('M2_HOST_MISMATCH');
  if (!Array.isArray(p.urlHosts) || !p.urlHosts.length || p.urlHosts.length > 32 || p.urlHosts.some(h => typeof h !== 'string' ||
      !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(h) || h.endsWith('.') || new URL('https://' + h).hostname !== h) || new Set(p.urlHosts).size !== p.urlHosts.length) deny('M2_INVALID_CONFIG');
  p.urlHosts = Object.freeze([...p.urlHosts]);
  if (typeof p.userId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(p.userId)) deny('M2_INVALID_CONFIG');
  exact(p.caller, ['agentId', 'sessionId']);
  for (const k of ['agentId', 'sessionId']) if (typeof p.caller[k] !== 'string' || !p.caller[k].length || p.caller[k].length > 256) deny('M2_INVALID_CONFIG');
  p.caller = Object.freeze({ ...p.caller });
  exact(p.business, ['version', 'keys']);
  p.business = Object.freeze({ version: id(p.business.version), keys: business(p.business.keys) });
  p.adapterId = id(p.adapterId); p.adapterVersion = id(p.adapterVersion);
  if (!Array.isArray(p.allowedTypes) || !p.allowedTypes.length || p.allowedTypes.length > 16 ||
      p.allowedTypes.some(v => typeof v !== 'string' || !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/.test(v) || v.length > 127) || new Set(p.allowedTypes).size !== p.allowedTypes.length) deny('M2_INVALID_CONFIG');
  p.allowedTypes = Object.freeze([...p.allowedTypes]);
  p.maxFileBytes = positive(p.maxFileBytes); p.maxTotalBytes = positive(p.maxTotalBytes); p.maxCount = positive(p.maxCount);
  if (p.maxCount !== 1 || p.maxTotalBytes < p.maxFileBytes || p.maxEffect !== 'upload' || p.noSubmit !== true) deny('M2_EFFECT_UNAPPROVED');
  p.effectEvidenceId = id(p.effectEvidenceId); p.validUntil = positive(p.validUntil);
  if (!Array.isArray(p.materials) || !p.materials.length || p.materials.length > 256) deny('M2_INVALID_CONFIG');
  const ids = new Set();
  p.materials = Object.freeze(p.materials.map(m => {
    exact(m, ['id', 'version', 'relativePath', 'fileName', 'sha256']);
    const v = { id: id(m.id), version: id(m.version), relativePath: m.relativePath, fileName: m.fileName, sha256: m.sha256 };
    if (ids.has(v.id)) deny('M2_INVALID_CONFIG'); ids.add(v.id);
    if (typeof v.relativePath !== 'string' || v.relativePath.length > 2048 || v.relativePath.split('/').some(s => !/^[A-Za-z0-9_-][A-Za-z0-9_. -]{0,127}$/.test(s) ||
        /[. ]$/.test(s) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s)) || path.posix.normalize(v.relativePath) !== v.relativePath ||
        typeof v.fileName !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(v.fileName) ||
        typeof v.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(v.sha256)) deny('M2_INVALID_CONFIG');
    return Object.freeze(v);
  }));
  return Object.freeze(p);
}
function createMaterialAuthority(policies, nativeOptions) {
  if (!Array.isArray(policies) || !policies.length || policies.length > 256) deny('M2_INVALID_CONFIG');
  let readHostFacts;
  if (nativeOptions !== undefined) {
    exact(nativeOptions, ['readHostFacts']);
    if (typeof nativeOptions.readHostFacts !== 'function') deny('M2_INVALID_CONFIG');
    readHostFacts = nativeOptions.readHostFacts;
  }
  const map = new Map();
  for (const input of policies) { const p = approvedPolicy(input); if (map.has(p.id)) deny('M2_INVALID_CONFIG'); map.set(p.id, p); }
  const authority = Object.freeze({
    issue(nativeAgent, binding, policyId, materialId) {
      const who = owner(nativeAgent), base = baseBinding(binding), p = map.get(policyId);
      const m = p?.materials.find(m => m.id === materialId);
      if (!p || !m || Date.now() >= p.validUntil || who.agentId !== p.caller.agentId || who.sessionId !== p.caller.sessionId || base.user_id !== p.userId) deny('M2_APPROVAL_REQUIRED');
      const handle = Object.freeze(Object.create(null));
      approvals.set(handle, { authority, owner: who, base, policy: p, material: m, revoked: false });
      return handle;
    },
    revoke(handle) { const r = approvals.get(handle); if (!r || r.authority !== authority) deny('M2_APPROVAL_REQUIRED'); r.revoked = true; },
  });
  authorities.add(authority); authorityRecords.set(authority, map); hostReaders.set(authority, readHostFacts);
  return authority;
}
const sameIdentity = (a, b) => a.dev === b.dev && a.ino === b.ino;
const stableFile = (a, b) => sameIdentity(a, b) && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs && a.nlink === b.nlink;
function readSnapshot(p, m, reserve) {
  const dirs = []; let fd, bytes;
  try {
    // Hold O_NOFOLLOW directory fds, and recheck both path and fd identities before
    // and after the bounded leaf read. No realpath result is used as a new read path.
    const leaf = path.join(p.canonicalRoot, ...m.relativePath.split('/'));
    if (!leaf.startsWith(p.canonicalRoot + path.sep)) deny('M2_PATH_REJECTED');
    const segments = path.dirname(leaf).split(path.sep).filter(Boolean);
    let current = path.parse(leaf).root;
    for (const segment of ['', ...segments]) {
      if (segment) current = path.join(current, segment);
      const before = fs.lstatSync(current);
      if (!before.isDirectory() || before.isSymbolicLink()) deny('M2_PATH_REJECTED');
      const dir = fs.openSync(current, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      dirs.push({ path: current, fd: dir, before });
      if (!sameIdentity(before, fs.fstatSync(dir)) || !sameIdentity(before, fs.lstatSync(current))) deny('M2_SOURCE_CHANGED');
      if (current === p.canonicalRoot && !sameIdentity(before, p.rootIdentity)) deny('M2_ROOT_CHANGED');
    }
    const recheckDirs = () => { for (const d of dirs) {
      const now = fs.lstatSync(d.path);
      if (now.isSymbolicLink() || !now.isDirectory() || !sameIdentity(d.before, now) || !sameIdentity(d.before, fs.fstatSync(d.fd))) deny('M2_SOURCE_CHANGED');
    } };
    if (fs.realpathSync(p.canonicalRoot) !== p.canonicalRoot || fs.realpathSync(leaf) !== leaf) deny('M2_PATH_REJECTED');
    const before = fs.lstatSync(leaf);
    if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1 || !Number.isSafeInteger(before.size) || before.size < 1) deny('M2_PATH_REJECTED');
    if (before.size > p.maxFileBytes || before.size > p.maxTotalBytes) deny('M2_BUDGET_EXCEEDED');
    reserve(before.size); // includes private bytes, detector copy and envelope workspace
    fd = fs.openSync(leaf, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK || 0));
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || !stableFile(before, opened)) deny('M2_SOURCE_CHANGED');
    recheckDirs();
    bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const n = fs.readSync(fd, bytes, offset, Math.min(65536, bytes.length - offset), offset);
      if (!n) deny('M2_SOURCE_CHANGED'); offset += n;
    }
    const extra = Buffer.alloc(1);
    if (fs.readSync(fd, extra, 0, 1, bytes.length) !== 0) deny('M2_SOURCE_CHANGED');
    const after = fs.fstatSync(fd), named = fs.lstatSync(leaf);
    if (!stableFile(opened, after) || !stableFile(opened, named) || !named.isFile() || named.isSymbolicLink() || fs.realpathSync(leaf) !== leaf) deny('M2_SOURCE_CHANGED');
    recheckDirs();
    if (hash(bytes) !== m.sha256) deny('M2_HASH_MISMATCH');
    return bytes;
  } catch (e) {
    bytes?.fill(0);
    if (e instanceof MaterialError) throw e;
    deny('M2_SOURCE_REJECTED'); // never expose fs messages/path/host
  } finally {
    let failed = false;
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { failed = true; } }
    for (const d of dirs.reverse()) { try { fs.closeSync(d.fd); } catch { failed = true; } }
    if (failed) { bytes?.fill(0); deny('M2_SOURCE_REJECTED'); }
  }
}
function createMaterialStore(options) {
  exact(options, ['authority', 'adapter', 'hostId', 'maxStoreBytes', 'maxMaterials', 'maxEnvelopeBytes']);
  const authority = options.authority;
  if (!authorities.has(authority)) deny('M2_AUTHORITY_REQUIRED');
  exact(options.adapter, ['id', 'version', 'detectType', 'verifyPreview']);
  const adapter = Object.freeze({ id: id(options.adapter.id), version: id(options.adapter.version), detectType: options.adapter.detectType, verifyPreview: options.adapter.verifyPreview });
  if (typeof adapter.detectType !== 'function' || typeof adapter.verifyPreview !== 'function') deny('M2_ADAPTER_REQUIRED');
  const hostId = host(options.hostId);
  if (hostId !== os.hostname()) deny('M2_HOST_MISMATCH');
  const maxStoreBytes = positive(options.maxStoreBytes), maxMaterials = positive(options.maxMaterials), maxEnvelopeBytes = positive(options.maxEnvelopeBytes);
  const prefix = 'mr2_' + randomBytes(16).toString('hex') + '_', records = new Map();
  let disposed = false, reserved = 0, pending = 0;
  const maps = authorityRecords.get(authority), readHostFacts = hostReaders.get(authority);
  function requireHostReader() { if (typeof readHostFacts !== 'function') deny('M2_HOST_UNVERIFIED'); }
  function hostBindingHash(p, binding) {
    requireHostReader();
    const t = binding.transport;
    const subject = Object.freeze({ user_id: binding.user_id, route: t.route, route_digest: t.route_digest,
      browser_generation: t.browser_generation, target_id: t.target_id });
    let receipt;
    try {
      receipt = readHostFacts(subject); // trusted, synchronous memory lookup; no I/O capability is supplied
      if (isPromise(receipt)) {
        // Observe ordinary native/cross-realm rejection without reading instance
        // then/catch, assimilating thenables, forwarding payloads, or waiting for it.
        // Intrinsic then still consults constructor/@@species: exotic hostile host
        // constructors are not a zero-getter/guaranteed-observation boundary.
        intrinsicApply(intrinsicPromiseThen, receipt, [discardAsyncFacts, discardAsyncFacts]);
        deny('M2_HOST_UNVERIFIED'); // observing rejection NEVER admits async facts
      }
      exact(receipt, ['v', 'user_id', 'route', 'route_digest', 'browser_generation', 'target_id', 'browserHostId', 'consumerHostId',
        'evidence_id', 'evidence_version', 'observed_at', 'valid_until'], 'M2_HOST_UNVERIFIED');
      if ('then' in receipt || receipt.v !== 1 || typeof receipt.user_id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(receipt.user_id) ||
          typeof receipt.route !== 'string' || !receipt.route.length || receipt.route.length > 64 || /[\x00-\x20\x7f]/.test(receipt.route) ||
          typeof receipt.route_digest !== 'string' || !/^[a-f0-9]{64}$/.test(receipt.route_digest) ||
          typeof receipt.browser_generation !== 'string' || !/^bg_[a-f0-9]{24}$/.test(receipt.browser_generation) ||
          typeof receipt.target_id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(receipt.target_id)) deny('M2_HOST_UNVERIFIED');
      host(receipt.browserHostId); host(receipt.consumerHostId); id(receipt.evidence_id); id(receipt.evidence_version);
      const observed = positive(receipt.observed_at), until = positive(receipt.valid_until), now = Date.now();
      if (!(observed <= now && now < until && observed < until)) deny('M2_HOST_UNVERIFIED');
    } catch { deny('M2_HOST_UNVERIFIED'); }
    if (Object.keys(subject).some(key => receipt[key] !== subject[key]) || receipt.browserHostId !== p.browserHostId || receipt.consumerHostId !== p.consumerHostId) deny('M2_HOST_MISMATCH');
    // All twelve scalar fields, including evidence identity and its original lifetime,
    // are sealed. Reissued/extended evidence cannot silently renew this material ref.
    return hash(canonical(Object.freeze({ ...receipt })));
  }
  function current(r, who, binding) {
    if (disposed) deny('M2_DISPOSED');
    if (os.hostname() !== hostId) deny('M2_HOST_MISMATCH');
    const approval = approvals.get(r.handle);
    if (!approval || approval.authority !== authority || approval.revoked || Date.now() >= approval.policy.validUntil) deny('M2_APPROVAL_REVOKED');
    if (!sameOwner(r.owner, who)) deny('M2_BINDING_MISMATCH');
    if (hostBindingHash(approval.policy, binding) !== r.identity.host_binding_hash) deny('M2_HOST_MISMATCH');
    if (canonical(r.binding) !== canonical(binding)) deny('M2_BINDING_MISMATCH');
    if (hash(r.bytes) !== r.identity.sha256) deny('M2_HASH_MISMATCH');
    return r;
  }
  function lookup(ref, nativeAgent, value) {
    requireHostReader();
    if (typeof ref !== 'string' || !MATERIAL_RE.test(ref) || !ref.startsWith(prefix) || !records.has(ref)) deny('M2_REF_INVALID');
    return current(records.get(ref), owner(nativeAgent), fullBinding(value));
  }
  const store = Object.freeze({
    allowFileObservation(nativeAgent, value) {
      if (disposed || os.hostname() !== hostId) return false;
      try {
        exact(value, ['user_id', 'url'], 'M2_BINDING_MISMATCH'); const who = owner(nativeAgent), u = new URL(value.url);
        return [...maps.values()].some(p => p.hostId === hostId && p.adapterId === adapter.id && p.adapterVersion === adapter.version && Date.now() < p.validUntil &&
          p.userId === value.user_id && p.caller.agentId === who.agentId && p.caller.sessionId === who.sessionId && p.urlHosts.includes(u.hostname));
      } catch { return false; }
    },
    async prepare(nativeAgent, value, handle) {
      if (disposed) deny('M2_DISPOSED');
      requireHostReader(); // exact legacy no-reader counterexample fails here, before new binding fields or any file I/O
      const who = owner(nativeAgent), binding = fullBinding(value), approval = approvals.get(handle);
      if (!approval || approval.authority !== authority || approval.revoked || !sameOwner(approval.owner, who)) deny('M2_APPROVAL_REQUIRED');
      const p = approval.policy, m = approval.material;
      if (Date.now() >= p.validUntil || canonical(approval.base) !== canonical({ user_id: binding.user_id, observation_ref: binding.observation_ref, operation_id: binding.operation_id }) ||
          p.userId !== binding.user_id || canonical(p.business.keys) !== canonical(binding.business) || !p.urlHosts.includes(new URL(binding.url).hostname)) deny('M2_BINDING_MISMATCH');
      if (os.hostname() !== hostId || p.hostId !== hostId || p.executorHostId !== hostId || p.sourceHostId !== hostId) deny('M2_HOST_MISMATCH');
      if (p.adapterId !== adapter.id || p.adapterVersion !== adapter.version) deny('M2_ADAPTER_REQUIRED');
      const host_binding_hash = hostBindingHash(p, binding);
      if (records.size + pending >= maxMaterials) deny('M2_STORE_FULL');
      // A handle can prepare only once, including after a successful first prepare.
      if (approval.preparing || approval.prepared) deny('M2_APPROVAL_USED');
      approval.preparing = true; pending++;
      let bytes, detectedCopy, amount = 0, retained = false;
      try {
        bytes = readSnapshot(p, m, size => {
          // Worst-case UTF-16 base64/RPC envelope + snapshot + detector/work copy.
          const minimumEnvelope = 4 * Math.ceil(size / 3) + Buffer.byteLength(JSON.stringify({ fileName: m.fileName, mime: p.allowedTypes[0] })) + 1024;
          if (!Number.isSafeInteger(minimumEnvelope) || minimumEnvelope > maxEnvelopeBytes) deny('M2_ENVELOPE_EXCEEDED');
          const needed = size * 2 + maxEnvelopeBytes * 4;
          if (!Number.isSafeInteger(needed) || needed > maxStoreBytes - reserved) deny('M2_STORE_FULL');
          amount = needed; reserved += amount;
        });
        detectedCopy = Buffer.from(bytes);
        let detected;
        try { detected = await adapter.detectType(detectedCopy); } catch { deny('M2_TYPE_REJECTED'); }
        detectedCopy.fill(0); detectedCopy = undefined;
        if (typeof detected !== 'string' || !p.allowedTypes.includes(detected)) deny('M2_TYPE_REJECTED');
        if (disposed || approval.revoked || Date.now() >= p.validUntil) deny('M2_APPROVAL_REVOKED');
        if (hostBindingHash(p, binding) !== host_binding_hash) deny('M2_HOST_MISMATCH');
        const summary = Object.freeze({ materialVersion: m.version, sha256: hash(bytes), bytes: bytes.length, mime: detected,
          policyId: p.id, policyVersion: p.version, adapterId: adapter.id, adapterVersion: adapter.version, route: ROUTE });
        const identity = Object.freeze({ ...summary, materialId: m.id, businessVersion: p.business.version, policyDigest: hash(canonical(p)),
          bindingDigest: hash(canonical(binding)), host_binding_hash });
        const ref = prefix + randomBytes(16).toString('hex');
        const payload = Object.freeze({ base64: bytes.toString('base64'), fileName: m.fileName, mime: detected, bytes: bytes.length });
        records.set(ref, { owner: who, binding, handle, bytes, payload, amount, identity, summary });
        approval.prepared = true; retained = true;
        return Object.freeze({ material_ref: ref });
      } finally {
        pending--; approval.preparing = false; detectedCopy?.fill(0);
        if (!retained) { bytes?.fill(0); reserved -= amount; }
      }
    },
    resolve(ref, nativeAgent, binding) {
      const r = lookup(ref, nativeAgent, binding);
      // Immutable encoded bytes are shared internally: concurrent rejected calls must
      // not allocate an unbounded sequence of Buffer copies before the original lease.
      return Object.freeze({ identity: r.identity, summary: r.summary, business: r.binding.business,
        payload: r.payload, adapter, maxEnvelopeBytes });
    },
    check(ref, nativeAgent, binding) { return lookup(ref, nativeAgent, binding).identity; },
    dispose() { disposed = true; for (const r of records.values()) r.bytes.fill(0); records.clear(); reserved = 0; },
  });
  stores.add(store); return store;
}
module.exports = { createMaterialAuthority, createMaterialStore, isMaterialStore: value => stores.has(value), MaterialError, MATERIAL_RE, ROUTE, PROTOCOL };
