'use strict';
// M1 opt-in glue only.  The default M0 path never loads this module.
// No broker, browser launch, implicit start, or alternate Web API is introduced.
const { createHash, randomUUID } = require('node:crypto');
const { createCoordinator } = require('./m1-coordination.cjs');
const boundTools = require('./bound-page-tools.cjs');
const FAMILY = new Set(['adspower_page_observe', 'adspower_page_act', 'adspower_operation_status']);
const LEGACY_READ = new Set(['adspower_env_list', 'adspower_env_active', 'adspower_page_target', 'adspower_page_wait']);
// Parameter whitelist for the conditional wait tool (the read-only path goes through
// coordinator.run with readOnly:true and never writes a barrier). When the wait flag is
// off the tool is not registered, so this set and its whitelist branch are never reached.
const WAIT_ARGS = new Set(['user_id', 'expected_url', 'condition', 'selector', 'text', 'match_url', 'timeout_ms', 'poll_ms']);
const error = code => Object.assign(new Error(code), { code });
const hash = value => createHash('sha256').update(value).digest('hex');
const canonical = value => value === null || typeof value !== 'object' ? JSON.stringify(value) : Array.isArray(value) ? '[' + value.map(canonical).join(',') + ']' :
  '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';

function create({ ctx, config, chromium, spawn, restricted, target, legacyPorts }) {
  const settings = config.m1;
  if (!settings || settings.enabled !== true) throw error('M1_INVALID_CONFIG');
  const route = Object.freeze({
    baseUrl: config.baseUrl ? String(config.baseUrl) : 'http://local.adspower.net:50325',
    sshHost: config.sshHost ? String(config.sshHost) : '',
    tunnel: Boolean(config.sshHost) && config.tunnel !== false,
  });
  const base = new URL(route.baseUrl);
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash) throw error('M1_INVALID_CONFIG');
  const hostId = settings.hostId || 'm1_' + randomUUID();
  // Preset entries are structuredClone'd by the existing SDK. Only a JSON marker
  // crosses that boundary; actual authority/functions stay in a native ctx service.
  // No M2 module/provider/default is loaded on the original absent/false path.
  let materialStore;
  if (settings.m2 !== undefined && settings.m2 !== false) {
    const data = value => {
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw error('M2_INVALID_CONFIG');
      const proto = Object.getPrototypeOf(value);
      if (proto && Object.getPrototypeOf(proto) !== null) throw error('M2_INVALID_CONFIG');
      for (const key of Reflect.ownKeys(value)) {
        const d = Object.getOwnPropertyDescriptor(value, key);
        if (typeof key !== 'string' || !d.enumerable || !Object.hasOwn(d, 'value')) throw error('M2_INVALID_CONFIG');
      }
      return value;
    };
    let m2 = data(settings.m2);
    if (Object.hasOwn(m2, 'bootstrapId') || Object.hasOwn(m2, 'resourceRootHash')) {
      if (Object.keys(m2).length !== 3 || m2.enabled !== true || typeof m2.bootstrapId !== 'string' || !/^m2b_[a-f0-9]{32}$/.test(m2.bootstrapId) ||
          typeof m2.resourceRootHash !== 'string' || !/^[a-f0-9]{64}$/.test(m2.resourceRootHash) || typeof settings.rootDir !== 'string' || m2.resourceRootHash !== hash(settings.rootDir)) throw error('M2_BOOTSTRAP_MISMATCH');
      // Capture only in the marker path, before invoking the native source.
      const { isPromise } = require('node:util').types;
      const intrinsicThen = Promise.prototype.then, intrinsicApply = Reflect.apply, discard = () => undefined;
      let source, resolve;
      try {
        source = typeof ctx.get === 'function' ? ctx.get('adspowerM2Bootstrap') : undefined;
        data(source);
        const protocol = Object.getOwnPropertyDescriptor(source, 'protocol'), resolver = Object.getOwnPropertyDescriptor(source, 'resolve');
        if (protocol?.value !== 'adspower-m2-bootstrap/v1' || typeof resolver?.value !== 'function') throw error('M2_BOOTSTRAP_REQUIRED');
        resolve = resolver.value;
      } catch { throw error('M2_BOOTSTRAP_REQUIRED'); }
      try {
        const actual = intrinsicApply(resolve, source, [m2.bootstrapId, m2.resourceRootHash]);
        if (isPromise(actual)) {
          // Ordinary native/cross-realm rejected Promises are observed, not awaited
          // or admitted. Intrinsic then still reads constructor/@@species; hostile
          // host constructors are outside a zero-getter/observation guarantee.
          intrinsicApply(intrinsicThen, actual, [discard, discard]);
          throw error('M2_BOOTSTRAP_MISMATCH');
        }
        // Descriptor validation must precede any unknown actual property read.
        // Neither then/catch accessors nor arbitrary thenables are called/adopted.
        m2 = data(actual);
        if ('then' in m2 || !Object.hasOwn(m2, 'enabled') || m2.enabled !== true || Object.hasOwn(m2, 'bootstrapId') || Object.hasOwn(m2, 'resourceRootHash')) throw error('M2_BOOTSTRAP_MISMATCH');
      } catch { throw error('M2_BOOTSTRAP_MISMATCH'); }
    }
    if (typeof m2.enabled !== 'boolean' ||
        Object.keys(m2).some(k => !(m2.enabled ? ['enabled', 'authority', 'adapter', 'hostId', 'maxStoreBytes', 'maxMaterials', 'maxEnvelopeBytes'] : ['enabled']).includes(k))) throw error('M2_INVALID_CONFIG');
    if (m2.enabled) {
      const { enabled, ...options } = m2;
      materialStore = require('./m2-materials.cjs').createMaterialStore(options);
    }
  }
  // Explicit existing root; coordinator validates canonical path, ancestors and files.
  const coordinator = createCoordinator({ rootDir: settings.rootDir, hostId,
    minGapMs: Math.max(3000, Number.isSafeInteger(settings.minGapMs) ? settings.minGapMs : 3000) });
  const info = Object.freeze({ protocol: 'adspower-m1/v1', instance_generation: 'm1_' + randomUUID(),
    host_id: hostId, resource_root_hash: hash(settings.rootDir), ...(materialStore ? { material_protocol: 'adspower-m2/v1' } : {}) });
  const leaseKey = Symbol('adspower.m1.owned-lease');
  const scope = new AbortController();
  const sessions = new Map();
  const closing = new Set();
  let service, disposed = false, cleanupFailed = false;

  function dispatchOf(exec) {
    const lease = exec?.[leaseKey];
    return lease ? send => lease.dispatch(send, { mutating: false }) : undefined;
  }
  function observation(exec) {
    return { baseUrl: route.baseUrl, dispatch: dispatchOf(exec) };
  }
  async function getSession(userId, exec, lease, markObserveStage) {
    if (disposed) throw error('M1_DISPOSED');
    if (cleanupFailed) throw error('M1_CLEANUP_FAILED');
    const timeout = Math.min(30000, Math.max(1, Number(exec?.arguments?.timeout_ms) || 15000));
    const signal = AbortSignal.any([scope.signal, ...(exec?.signal ? [exec.signal] : []), AbortSignal.timeout(timeout)]);
    signal.throwIfAborted();
    // This is an active-only query. The callback starts fetch inside the shared
    // dispatch gate; the environment lease outlives headers AND body consumption.
    markObserveStage?.("active_endpoint");
    const ws = await restricted.forM1.activeEndpoint(ctx, route.baseUrl, userId, signal,
      send => lease.dispatch(send, { mutating: false }));
    signal.throwIfAborted();
    const generation = target.browserGenerationFromWs(ws);
    const old = sessions.get(userId);
    if (old && old.browserGeneration === generation && old.ws === ws.href && old.browser.isConnected?.() !== false && !old.closing) return old;
    if (old) {
      await old.closeOwned();
      await service?.invalidateUser(userId);
    }
    const controller = new AbortController();
    const setupAbort = () => controller.abort(signal.reason);
    const scopeAbort = () => controller.abort(scope.signal.reason);
    signal.addEventListener('abort', setupAbort, { once: true });
    scope.signal.addEventListener('abort', scopeAbort, { once: true });
    if (signal.aborted) setupAbort();
    let tunnel, browser, entry, closePromise, finishSetup;
    const setupDrained = new Promise(resolve => { finishSetup = resolve; });
    const closeOwned = () => {
      if (closePromise) return closePromise;
      if (entry) entry.closing = true;
      // Assign before abort: abort listeners may reenter closeOwned synchronously.
      closePromise = Promise.resolve().then(async () => {
        controller.abort(error('M1_CONNECTION_CLOSED'));
        let failed = false, closedBrowser;
        const closeKnown = async () => {
          if (browser && browser !== closedBrowser) {
            closedBrowser = browser;
            try { await browser.close(); } catch { failed = true; }
          }
          try { if (tunnel) await tunnel.release(); } catch { failed = true; }
        };
        await closeKnown();
        // connectOverCDP cannot take a signal. Keep ownership until its actual
        // promise settles, then close a late-arriving browser as well.
        await setupDrained;
        await closeKnown();
        scope.signal.removeEventListener('abort', scopeAbort);
        if (sessions.get(userId) === entry) sessions.delete(userId);
        if (failed) { cleanupFailed = true; throw error('M1_CLEANUP_FAILED'); }
      });
      closing.add(closePromise);
      closePromise.finally(() => closing.delete(closePromise)).catch(() => {});
      return closePromise;
    };
    const abortOwned = () => { void closeOwned().catch(() => {}); };
    controller.signal.addEventListener('abort', abortOwned, { once: true });
    try {
      // Temporary tunnel implementation already reserves ports against old paths,
      // checks browser UUID and waits for owned process exit on release.
      markObserveStage?.("tunnel");
      tunnel = await restricted.forM1.temporaryTunnel(ws, route, spawn, legacyPorts, controller.signal);
      signal.throwIfAborted();
      markObserveStage?.("browser_connect");
      browser = await chromium.connectOverCDP(tunnel.endpoint, { timeout, noDefaults: true });
      signal.throwIfAborted();
      // Do not create a context or a page, and never borrow the old getPage pool.
      entry = { browser, browserGeneration: generation, ws: ws.href, closeOwned, closing: false };
      if (materialStore) {
        const captured = Object.freeze({ route: 'bound-cdp-bytes/v1', browser_generation: generation,
          route_digest: hash(canonical({ v: 1, route: 'bound-cdp-bytes/v1', baseUrl: route.baseUrl, sshHost: route.sshHost, tunnel: route.tunnel,
            activeWs: ws.href, cdpEndpoint: tunnel.endpoint })) });
        entry.readMaterialRoute = () => {
          if (sessions.get(userId) !== entry || entry.closing || browser.isConnected?.() !== true) throw error('M2_HOST_UNVERIFIED');
          return captured;
        };
      }
      sessions.set(userId, entry);
      browser.on?.('disconnected', () => {
        void Promise.resolve(service?.invalidateUser(userId)).catch(() => {});
        void closeOwned().catch(() => {});
      });
      return entry;
    } catch (failure) {
      finishSetup();
      await closeOwned();
      throw failure;
    } finally {
      finishSetup();
      // A per-call deadline must not silently expire a surviving connection/ref.
      signal.removeEventListener('abort', setupAbort);
    }
  }
  async function execute(definition, args, exec) {
    if (disposed) return { ok: false, error: 'M1_DISPOSED' };
    if (cleanupFailed && definition.name !== 'adspower_operation_status') return { ok: false, error: 'M1_CLEANUP_FAILED' };
    if (FAMILY.has(definition.name)) return definition.execute(args, exec);
    // Explicit initial supported surface, not a fallback to an unbound Page.
    if (!LEGACY_READ.has(definition.name)) return { ok: false, error: 'M1_BOUND_REQUIRED' };
    const allowed = definition.name === 'adspower_env_list' ? new Set(['page', 'page_size']) : definition.name === 'adspower_env_active' ? new Set(['user_id']) : definition.name === 'adspower_page_wait' ? WAIT_ARGS : new Set(['user_id', 'timeout_ms']);
    if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).some(key => !allowed.has(key))) return { ok: false, error: 'INVALID_ARGUMENT' };
    const uid = args.user_id;
    if (definition.name !== 'adspower_env_list' && (typeof uid !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(uid))) return { ok: false, error: 'INVALID_ARGUMENT' };
    if (definition.name === 'adspower_env_list' && [['page', 1000000], ['page_size', 100]].some(([key, max]) => args[key] !== undefined && (!Number.isSafeInteger(args[key]) || args[key] < 1 || args[key] > max))) return { ok: false, error: 'INVALID_ARGUMENT' };
    const result = await coordinator.run({ resourceId: uid ? 'adspower:' + uid : 'adspower:catalog', readOnly: true, signal: exec?.signal },
      lease => definition.execute(args, { ...exec, [leaseKey]: lease }));
    if (result.result && typeof result.result === 'object') return { ...result.result,
      coordination: { phase: result.phase, localDrain: result.localDrain, businessVerification: 'not_assessed' } };
    return { ok: false, error: result.code || 'M1_COORDINATION_FAILED',
      coordination: { phase: result.phase, localDrain: result.localDrain, businessVerification: 'not_assessed' } };
  }
  function install(reg) {
    if (service || disposed) throw error('M1_INVALID_LIFECYCLE');
    const bound = boundTools.register({ ctx, reg, coordinator, getSession, readNode: restricted.forM1.readNode,
      onCleanupFault() { cleanupFailed = true; }, config: settings, materialStore });
    service = Object.freeze({ ...bound, info });
    ctx.provide('adspowerM1', service);
    ctx.on?.('tools/result', exec => { if (FAMILY.has(String(exec?.name))) service.revoke(exec); });
    ctx.effect(() => async () => {
      disposed = true;
      // Release bound CDP refs (service.dispose) while the connection is still alive,
      // BEFORE scope.abort/closeOwned closes the browser. Running browser.close in
      // parallel with an in-flight Runtime.releaseObject send leaves an orphaned
      // callback that playwright 1.63 never settles, hanging cordis teardown.
      try { await service.dispose(); } catch { cleanupFailed = true; }
      scope.abort(error('M1_DISPOSED'));
      const work = [...sessions.values()].map(session => session.closeOwned());
      try { await coordinator.close(); } catch { cleanupFailed = true; }
      const settled = await Promise.allSettled([...work, ...closing]);
      if (settled.some(value => value.status === 'rejected')) cleanupFailed = true;
      if (cleanupFailed) throw error('M1_CLEANUP_FAILED');
      // Local drain is not proof of remote quiet; coordinator keeps UNKNOWN.
    });
  }
  return Object.freeze({ execute, observation, dispatchOf, install, route, info });
}
module.exports = { create, FAMILY };
