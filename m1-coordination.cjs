'use strict';

// Offline candidate only. This is a narrow mkdir/EEXIST coordinator, not a broker.
// All actual I/O must be synchronously started by the function passed to dispatch:
//   lease.dispatch(() => actualSend(), {mutating: true})
// A thunk that defers actualSend to an untracked timer/microtask is NOT this contract.
// COMPLETED / localDrain=settled describe local promises, never remote quiescence
// or business verification. No takeover, replay, TTL, PID, or UNKNOWN-clear API.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const NS = 'm1-coordination/v1';
const HEX = /^[a-f0-9]{64}$/;
const ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const MAX_RECORD = 8192;
const PHASES = ['PREPARED', 'INTENT', 'IN_FLIGHT', 'COMPLETED', 'NOT_DISPATCHED', 'UNKNOWN'];
const ACTIVE = new Set(['INTENT', 'IN_FLIGHT', 'UNKNOWN']);
const INTERNAL = Symbol('coordinator-error');
const NOFOLLOW = fs.constants.O_NOFOLLOW;
const DIRECTORY = fs.constants.O_DIRECTORY;

function fault(code) {
  const error = new Error(code);
  error.code = code;
  error[INTERNAL] = true;
  return error;
}
function codeOf(error, fallback = 'PERSISTENCE_FAILED') {
  return error && error[INTERNAL] === true ? error.code : fallback;
}
function validId(value) {
  return typeof value === 'string' && ID.test(value) && !value.includes('..');
}
function exact(object, keys) {
  if (!object || Object.getPrototypeOf(object) !== Object.prototype) return false;
  const own = Reflect.ownKeys(object);
  return own.length === keys.length && keys.every(key =>
    Object.prototype.hasOwnProperty.call(object, key) &&
    Object.getOwnPropertyDescriptor(object, key)?.get === undefined &&
    Object.getOwnPropertyDescriptor(object, key)?.set === undefined);
}

// Deterministic JSON (sorted own object keys; array order retained). No toJSON,
// getters, sparse arrays, non-JSON numbers, prototypes, or silently dropped data.
function canonical(value) {
  let nodes = 0;
  const seen = new Set();
  function visit(item, depth) {
    if (++nodes > 10000 || depth > 64) throw fault('INVALID_DIGEST_VALUE');
    if (item === null || typeof item === 'boolean') return JSON.stringify(item);
    if (typeof item === 'string') {
      if (item.length > 1048576) throw fault('INVALID_DIGEST_VALUE');
      return JSON.stringify(item);
    }
    if (typeof item === 'number' && Number.isFinite(item)) return JSON.stringify(item);
    if (typeof item !== 'object' || seen.has(item)) throw fault('INVALID_DIGEST_VALUE');
    const array = Array.isArray(item);
    if (!array && Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null) {
      throw fault('INVALID_DIGEST_VALUE');
    }
    const keys = Reflect.ownKeys(item);
    if (keys.some(key => typeof key !== 'string')) throw fault('INVALID_DIGEST_VALUE');
    for (const key of keys) {
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (descriptor.get || descriptor.set || (!descriptor.enumerable && !(array && key === 'length'))) {
        throw fault('INVALID_DIGEST_VALUE');
      }
    }
    seen.add(item);
    let text;
    if (array) {
      if (keys.length !== item.length + 1) throw fault('INVALID_DIGEST_VALUE');
      const parts = [];
      for (let index = 0; index < item.length; index++) {
        if (!Object.prototype.hasOwnProperty.call(item, index)) throw fault('INVALID_DIGEST_VALUE');
        parts.push(visit(item[index], depth + 1));
      }
      text = '[' + parts.join(',') + ']';
    } else {
      text = '{' + keys.sort().map(key => JSON.stringify(key) + ':' + visit(item[key], depth + 1)).join(',') + '}';
    }
    seen.delete(item);
    if (text.length > 1048576) throw fault('INVALID_DIGEST_VALUE');
    return text;
  }
  return visit(value, 0);
}
function digest(value) {
  try { return crypto.createHash('sha256').update(canonical(value), 'utf8').digest('hex'); }
  catch { throw fault('INVALID_DIGEST_VALUE'); }
}
function filename(kind, id, extension = 'json') {
  return digest([NS, kind, id]) + '.' + extension;
}
const OWNER_NAME = filename('owner', 'owner');

function sameInode(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}
// M2 extends ONLY an operation record. The namespace, mutex and resource fence
// remain v1, so an older reader fails closed on v2 rather than bypassing history.
const MATERIAL_KEYS = Object.freeze(['v', 'materialVersion', 'sha256', 'bytes', 'mime',
  'policyId', 'policyVersion', 'adapterId', 'adapterVersion', 'route', 'callerHash',
  'nativeCallId', 'stage', 'evidenceId', 'reason']);
const MATERIAL_ID_KEYS = Object.freeze(MATERIAL_KEYS.filter(key =>
  !['nativeCallId', 'stage', 'evidenceId', 'reason'].includes(key)));
const MATERIAL_STAGES = Object.freeze(['prepared', 'input_selected', 'transfer_pending',
  'processing', 'preview_verified', 'preview_mismatch', 'unverified']);
const MATERIAL_NEXT = Object.freeze({
  prepared: ['prepared', 'input_selected', 'unverified'],
  input_selected: ['input_selected', 'transfer_pending', 'processing', 'preview_verified', 'preview_mismatch', 'unverified'],
  transfer_pending: ['transfer_pending', 'processing', 'preview_verified', 'preview_mismatch', 'unverified'],
  processing: ['processing', 'preview_verified', 'preview_mismatch', 'unverified'],
  preview_verified: ['preview_verified'], preview_mismatch: ['preview_mismatch'], unverified: ['unverified'],
});
function validMaterial(value, initial = false) {
  if (!exact(value, MATERIAL_KEYS) ||
      MATERIAL_KEYS.some(key => !Object.getOwnPropertyDescriptor(value, key).enumerable) || value.v !== 1 ||
      !['materialVersion', 'policyId', 'policyVersion', 'adapterId', 'adapterVersion'].every(key => validId(value[key])) ||
      typeof value.sha256 !== 'string' || !HEX.test(value.sha256) ||
      typeof value.callerHash !== 'string' || !HEX.test(value.callerHash) ||
      !Number.isSafeInteger(value.bytes) || value.bytes < 1 ||
      typeof value.mime !== 'string' || value.mime.length > 127 || !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/.test(value.mime) ||
      value.route !== 'bound-cdp-bytes/v1' || typeof value.nativeCallId !== 'string' ||
      !/^[A-Za-z0-9_.:-]{1,256}$/.test(value.nativeCallId) || !MATERIAL_STAGES.includes(value.stage) ||
      !(value.evidenceId === null || validId(value.evidenceId)) ||
      !(value.reason === null || (typeof value.reason === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(value.reason)))) return false;
  if (initial && (value.stage !== 'prepared' || value.evidenceId !== null || value.reason !== null)) return false;
  if (value.stage === 'prepared' && (value.evidenceId !== null || value.reason !== null)) return false;
  if (value.stage === 'preview_verified' && (value.evidenceId === null || value.reason !== null)) return false;
  if (['preview_mismatch', 'unverified'].includes(value.stage) && value.reason === null) return false;
  return true;
}
const copyMaterial = value => Object.freeze({...value});
const sameMaterialIdentity = (left, right) => !!left === !!right &&
  (!left || MATERIAL_ID_KEYS.every(key => left[key] === right[key]));
function validateRecord(record, kind) {
  if (!record || record.kind !== kind ||
      !(record.v === 1 || (kind === 'operation' && record.v === 2))) return false;
  if (kind === 'owner') {
    return exact(record, ['v', 'kind', 'hostId', 'nonce', 'scope', 'keyHash']) &&
      validId(record.hostId) && HEX.test(record.nonce) && HEX.test(record.keyHash) &&
      ['resource', 'operation', 'global'].includes(record.scope);
  }
  if (kind === 'throttle') {
    return exact(record, ['v', 'kind', 'phase', 'lastStartMs', 'minGapMs']) &&
      ['READY', 'RESERVED'].includes(record.phase) && Number.isSafeInteger(record.lastStartMs) &&
      record.lastStartMs >= 0 && Number.isInteger(record.minGapMs) &&
      record.minGapMs >= 0 && record.minGapMs <= 60000;
  }
  const keys = ['v', 'kind', 'resourceId', 'operationId', 'argumentDigest', 'hostId',
    'phase', 'localDrain', 'businessVerification'];
  if (kind === 'operation') keys.push('readOnly');
  if (record.v === 2) keys.push('material');
  if (!['operation', 'barrier'].includes(kind) || !exact(record, keys) ||
      (record.v === 2 && (record.readOnly !== false || !validMaterial(record.material)))) return false;
  if (!validId(record.resourceId) || !validId(record.operationId) || !validId(record.hostId) ||
      !PHASES.includes(record.phase) || !['pending', 'settled'].includes(record.localDrain) ||
      record.businessVerification !== 'not_assessed') return false;
  if (['COMPLETED', 'NOT_DISPATCHED'].includes(record.phase) && record.localDrain !== 'settled') return false;
  if (['PREPARED', 'INTENT', 'IN_FLIGHT'].includes(record.phase) && record.localDrain !== 'pending') return false;
  if (kind === 'barrier') return HEX.test(record.argumentDigest) && record.phase !== 'PREPARED';
  return typeof record.readOnly === 'boolean' &&
    (HEX.test(record.argumentDigest) || (record.readOnly && record.argumentDigest === null));
}
function successKnown(value) {
  try {
    if (!value || typeof value !== 'object' || value.isError === true || value.error || value.ok === false) return false;
    const inner = value.value;
    if (inner && typeof inner === 'object' && (inner.ok === false || inner.error || inner.isError === true)) return false;
    return value.ok === true || !!(inner && typeof inner === 'object' && inner.ok === true);
  } catch { return false; }
}
function failure(code, extra = {}) {
  return {ok: false, code, ...extra, businessVerification: 'not_assessed'};
}
function summary(record, code = 'STATUS') {
  return {
    ok: record.phase !== 'UNKNOWN' && !['INTENT', 'IN_FLIGHT', 'PREPARED'].includes(record.phase),
    code, resourceId: record.resourceId, operationId: record.operationId,
    argumentDigest: record.argumentDigest, phase: record.phase,
    localDrain: record.localDrain, businessVerification: 'not_assessed',
    ...(record.v === 2 ? {material: copyMaterial(record.material)} : {})
  };
}
function delay(ms, signal) {
  return new Promise(resolve => {
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener('abort', done, {once: true});
    if (signal?.aborted) done();
  });
}

function createCoordinator(options) {
  if (!exact(options, ['rootDir', 'hostId']) && !exact(options, ['rootDir', 'hostId', 'minGapMs'])) {
    throw fault('INVALID_OPTIONS');
  }
  const {rootDir, hostId, minGapMs = 3000} = options;
  if (!validId(hostId) || !Number.isInteger(minGapMs) || minGapMs < 0 || minGapMs > 60000) {
    throw fault('INVALID_OPTIONS');
  }
  // Require an existing explicitly trusted canonical directory, never cwd or a
  // production default. On macOS callers must resolve the /var -> /private/var
  // tmp alias BEFORE giving the trusted root; symlink input is not accepted.
  if (typeof rootDir !== 'string' || rootDir.length > 4096 || rootDir.includes('\0') ||
      rootDir.includes('\\') || !path.isAbsolute(rootDir) || path.resolve(rootDir) !== rootDir ||
      rootDir === path.parse(rootDir).root || typeof NOFOLLOW !== 'number' || typeof DIRECTORY !== 'number') {
    throw fault('INVALID_ROOT');
  }
  function checkChain() {
    let current = path.parse(rootDir).root;
    for (const segment of rootDir.slice(current.length).split(path.sep)) {
      current = path.join(current, segment);
      const stat = fs.lstatSync(current);
      if (stat.isSymbolicLink() || !stat.isDirectory()) throw fault('UNSAFE_PATH');
    }
    if (fs.realpathSync(rootDir) !== rootDir) throw fault('UNSAFE_PATH');
    return fs.lstatSync(rootDir);
  }
  let rootIdentity;
  try { rootIdentity = checkChain(); } catch (error) { throw fault(codeOf(error, 'INVALID_ROOT')); }
  function assertRoot() {
    try {
      if (!sameInode(checkChain(), rootIdentity)) throw fault('UNSAFE_PATH');
    } catch (error) { throw fault(codeOf(error, 'UNSAFE_PATH')); }
  }
  function checked(full) {
    assertRoot();
    if (!path.isAbsolute(full) || path.resolve(full) !== full) throw fault('UNSAFE_PATH');
    const parts = path.relative(rootDir, full).split(path.sep);
    if (parts.length < 1 || parts.length > 2 ||
        !/^[a-f0-9]{64}\.(json|tmp|lock)$/.test(parts[parts.length - 1]) ||
        (parts.length === 2 && !/^[a-f0-9]{64}\.lock$/.test(parts[0]))) throw fault('UNSAFE_PATH');
    if (parts.length === 2) {
      const parent = path.dirname(full);
      const stat = fs.lstatSync(parent);
      if (!stat.isDirectory() || stat.isSymbolicLink() || fs.realpathSync(parent) !== parent) throw fault('UNSAFE_PATH');
    }
    return full;
  }
  function location(kind, id, extension) { return checked(path.join(rootDir, filename(kind, id, extension))); }
  function syncDirectory(directory) {
    assertRoot();
    if (directory !== rootDir) {
      checked(path.join(directory, OWNER_NAME));
    }
    const fd = fs.openSync(directory, fs.constants.O_RDONLY | NOFOLLOW | DIRECTORY);
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  }
  function readRecord(full, kind) {
    checked(full);
    let before;
    try { before = fs.lstatSync(full); } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw fault('PERSISTENCE_FAILED');
    }
    if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1) throw fault('UNSAFE_PATH');
    if (before.size < 3 || before.size > MAX_RECORD) throw fault('CORRUPT_STATE');
    let fd;
    try {
      fd = fs.openSync(full, fs.constants.O_RDONLY | NOFOLLOW);
      const opened = fs.fstatSync(fd);
      if (!sameInode(before, opened) || !opened.isFile() || opened.nlink !== 1 || opened.size !== before.size) {
        throw fault('UNSAFE_PATH');
      }
      const bytes = Buffer.alloc(before.size);
      let count = 0;
      while (count < bytes.length) {
        const got = fs.readSync(fd, bytes, count, bytes.length - count, count);
        if (!got) throw fault('CORRUPT_STATE');
        count += got;
      }
      const extra = Buffer.alloc(1);
      if (fs.readSync(fd, extra, 0, 1, bytes.length) !== 0) throw fault('CORRUPT_STATE');
      const after = fs.fstatSync(fd);
      if (!sameInode(after, opened) || after.size !== opened.size) throw fault('CORRUPT_STATE');
      const entry = fs.lstatSync(checked(full));
      if (entry.isSymbolicLink() || !sameInode(entry, opened) || entry.nlink !== 1) throw fault('UNSAFE_PATH');
      let record;
      try { record = JSON.parse(bytes.toString('utf8')); } catch { throw fault('CORRUPT_STATE'); }
      if (!validateRecord(record, kind) || !bytes.equals(Buffer.from(canonical(record) + '\n', 'utf8'))) {
        throw fault('CORRUPT_STATE');
      }
      return record;
    } catch (error) { throw fault(codeOf(error)); }
    finally { if (fd !== undefined) fs.closeSync(fd); }
  }
  function writeRecord(full, record) {
    checked(full);
    if (path.dirname(full) !== rootDir || !validateRecord(record, record.kind)) throw fault('CORRUPT_STATE');
    // Refuse, rather than overwrite, partial tails, wrong schemas or symlinks.
    readRecord(full, record.kind);
    const bytes = Buffer.from(canonical(record) + '\n', 'utf8');
    if (bytes.length > MAX_RECORD) throw fault('CORRUPT_STATE');
    const temporary = location('temporary', crypto.randomBytes(32).toString('hex'), 'tmp');
    let fd;
    try {
      fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | NOFOLLOW, 0o600);
      fs.writeFileSync(fd, bytes);
      fs.fsyncSync(fd);
      const identity = fs.fstatSync(fd);
      fs.closeSync(fd); fd = undefined;
      checked(full);
      readRecord(full, record.kind);
      const staged = fs.lstatSync(checked(temporary));
      if (!staged.isFile() || staged.isSymbolicLink() || staged.nlink !== 1 || !sameInode(staged, identity)) {
        throw fault('UNSAFE_PATH');
      }
      fs.renameSync(temporary, full);
      if (!sameInode(fs.lstatSync(full), identity)) throw fault('UNSAFE_PATH');
      syncDirectory(rootDir);
    } catch (error) {
      // Leave any incomplete, hash-named temp artifact. No speculative cleanup.
      throw fault(codeOf(error));
    } finally { if (fd !== undefined) fs.closeSync(fd); }
  }
  function acquire(scope, key) {
    const full = location('lock-' + scope, key, 'lock');
    try { fs.mkdirSync(full, {mode: 0o700}); } catch (error) {
      if (error.code !== 'EEXIST') throw fault('PERSISTENCE_FAILED');
      try {
        const existing = fs.lstatSync(checked(full));
        if (!existing.isDirectory() || existing.isSymbolicLink()) throw fault('UNSAFE_PATH');
      } catch (inspection) {
        if (inspection.code !== 'ENOENT') throw fault(codeOf(inspection));
      }
      throw fault('RESOURCE_BUSY'); // Never inspect age, PID, TTL, or retry.
    }
    const directoryIdentity = fs.lstatSync(checked(full));
    const ownerPath = checked(path.join(full, OWNER_NAME));
    const owner = {v: 1, kind: 'owner', hostId, nonce: crypto.randomBytes(32).toString('hex'),
      scope, keyHash: digest([NS, scope, key])};
    let fd;
    try {
      fd = fs.openSync(ownerPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | NOFOLLOW, 0o600);
      fs.writeFileSync(fd, canonical(owner) + '\n');
      fs.fsyncSync(fd);
      const ownerIdentity = fs.fstatSync(fd);
      fs.closeSync(fd); fd = undefined;
      syncDirectory(full);
      syncDirectory(rootDir);
      return {full, ownerPath, directoryIdentity, ownerIdentity, owner};
    } catch (error) {
      // Failed ownership setup remains busy; nobody may claim or erase it.
      throw fault(codeOf(error));
    } finally { if (fd !== undefined) fs.closeSync(fd); }
  }
  function assertOwned(lock) {
    try {
      checked(lock.full);
      const directory = fs.lstatSync(lock.full);
      if (!directory.isDirectory() || directory.isSymbolicLink() || !sameInode(directory, lock.directoryIdentity)) {
        throw fault('LOCK_OWNERSHIP_LOST');
      }
      const file = fs.lstatSync(checked(lock.ownerPath));
      if (!sameInode(file, lock.ownerIdentity)) throw fault('LOCK_OWNERSHIP_LOST');
      const owner = readRecord(lock.ownerPath, 'owner');
      if (!owner || owner.nonce !== lock.owner.nonce || owner.hostId !== hostId ||
          owner.scope !== lock.owner.scope || owner.keyHash !== lock.owner.keyHash) throw fault('LOCK_OWNERSHIP_LOST');
    } catch { throw fault('LOCK_OWNERSHIP_LOST'); }
  }
  function release(lock) {
    // Every deletion resolves inside this exact trusted root and expected hash
    // lock name. Never recursive rm: refuse extra entries, nonce/inode changes.
    assertOwned(lock);
    const names = fs.readdirSync(checked(lock.full));
    if (names.length !== 1 || names[0] !== OWNER_NAME) throw fault('LOCK_OWNERSHIP_LOST');
    assertOwned(lock);
    checked(lock.ownerPath);
    fs.unlinkSync(lock.ownerPath);
    checked(lock.full);
    const directory = fs.lstatSync(lock.full);
    if (!sameInode(directory, lock.directoryIdentity)) throw fault('LOCK_OWNERSHIP_LOST');
    fs.rmdirSync(lock.full);
    // The mutex is already physically removed. A final directory-sync failure
    // cannot authorize writing a different resource fence without its mutex.
    try { syncDirectory(rootDir); return {removed: true, synced: true}; }
    catch { return {removed: true, synced: false}; }
  }
  function metaOf(meta) {
    if (!meta || Object.getPrototypeOf(meta) !== Object.prototype ||
        Reflect.ownKeys(meta).some(key => typeof key !== 'string' ||
          !['resourceId', 'operationId', 'argumentDigest', 'readOnly', 'signal', 'material'].includes(key) ||
          Object.getOwnPropertyDescriptor(meta, key)?.get || Object.getOwnPropertyDescriptor(meta, key)?.set)) {
      throw fault('INVALID_META');
    }
    const {resourceId, operationId, argumentDigest, readOnly = false, signal} = meta;
    if (!validId(resourceId) || typeof readOnly !== 'boolean' ||
        (operationId !== undefined && !validId(operationId)) ||
        (argumentDigest !== undefined && (typeof argumentDigest !== 'string' || !/^[a-fA-F0-9]{64}$/.test(argumentDigest))) ||
        (!readOnly && (operationId === undefined || argumentDigest === undefined)) ||
        (signal !== undefined && !(signal instanceof AbortSignal))) throw fault('INVALID_META');
    const hasMaterial = Object.prototype.hasOwnProperty.call(meta, 'material');
    if (hasMaterial && (readOnly || !validMaterial(meta.material, true))) throw fault('INVALID_MATERIAL_META');
    return {resourceId, operationId, argumentDigest: argumentDigest?.toLowerCase() ?? null, readOnly, signal,
      ...(hasMaterial ? {material: copyMaterial(meta.material)} : {})};
  }

  const running = new Set();
  let closing = false;
  let closePromise;
  async function perform(input, body) {
    let meta;
    let envLock;
    let operationLock;
    let state;
    let output;
    try {
      meta = metaOf(input);
      if (typeof body !== 'function') throw fault('INVALID_BODY');
      assertRoot();
      if (meta.signal?.aborted) return failure('ABORTED_NOT_DISPATCHED', {phase: 'NOT_DISPATCHED', localDrain: 'settled'});
      const opPath = meta.operationId === undefined ? null : location('operation', meta.operationId);
      const barrierPath = location('barrier', meta.resourceId);
      const tickPath = location('throttle', 'global');
      const checkBinding = current => {
        if (!current) return;
        if (current.operationId !== meta.operationId) throw fault('CORRUPT_STATE');
        if (current.resourceId !== meta.resourceId) throw fault('OPERATION_RESOURCE_CONFLICT');
        if (current.argumentDigest !== meta.argumentDigest) throw fault('OPERATION_DIGEST_CONFLICT');
        if (current.readOnly !== meta.readOnly) throw fault('OPERATION_MODE_CONFLICT');
        if (!sameMaterialIdentity(current.material, meta.material)) throw fault('OPERATION_MATERIAL_CONFLICT');
      };
      const recordedSummary = prior => {
        const fence = readRecord(barrierPath, 'barrier');
        if (fence && fence.resourceId !== meta.resourceId) throw fault('CORRUPT_STATE');
        if (fence?.operationId === meta.operationId && fence.argumentDigest !== meta.argumentDigest) throw fault('CORRUPT_STATE');
        const effective = fence?.operationId === meta.operationId && ACTIVE.has(fence.phase) ?
          {...prior, phase: fence.phase, localDrain: fence.localDrain} : prior;
        return summary(effective, 'ALREADY_RECORDED');
      };
      let prior = opPath ? readRecord(opPath, 'operation') : null;
      checkBinding(prior); // Metadata-only duplicates do not need an execution lease.
      if (prior) return recordedSummary(prior);
      envLock = acquire('resource', meta.resourceId);
      if (opPath) {
        try { operationLock = acquire('operation', meta.operationId); }
        catch (error) {
          checkBinding(readRecord(opPath, 'operation'));
          throw error;
        }
        prior = readRecord(opPath, 'operation');
        checkBinding(prior);
      }
      if (prior) {
        output = recordedSummary(prior);
      } else {
        const previousBarrier = readRecord(barrierPath, 'barrier');
        if (previousBarrier && previousBarrier.resourceId !== meta.resourceId) throw fault('CORRUPT_STATE');
        if (!meta.readOnly && previousBarrier && ACTIVE.has(previousBarrier.phase)) throw fault('RESOURCE_UNKNOWN');
        state = {sent: 0, mutatingAttempts: 0, mutatingSent: 0, intent: false, unknown: false,
          faultCode: null, durabilityFault: false, certified: new WeakSet(), certifiedReturned: null,
          certifiedIssued: false, aborted: meta.signal?.aborted === true, closed: false,
          pending: new Set(), actual: new Set(), material: meta.material ?? null};
        // Read-only preparation is not a dispatched write. A failed active query
        // or cancellation before the first mutation must not poison this resource.
        state.possibleEffect = () => state.mutatingSent > 0 || (meta.readOnly && state.sent > 0);
        const certificationMark = Symbol('lease-local-not-applied');
        const certificationToken = Object.freeze({});
        const record = (kind, phase, localDrain) => ({v: kind === 'operation' && state.material ? 2 : 1, kind, resourceId: meta.resourceId,
          operationId: meta.operationId, argumentDigest: meta.argumentDigest, hostId, phase, localDrain,
          businessVerification: 'not_assessed', ...(kind === 'operation' ? {readOnly: meta.readOnly,
            ...(state.material ? {material: state.material} : {})} : {})});
        function saveOperation(phase, localDrain) {
          if (!opPath) return;
          const current = readRecord(opPath, 'operation');
          if (current && (current.resourceId !== meta.resourceId || current.operationId !== meta.operationId ||
              current.argumentDigest !== meta.argumentDigest || current.readOnly !== meta.readOnly ||
              !sameMaterialIdentity(current.material, state.material))) throw fault('CORRUPT_STATE');
          if (current?.phase === 'UNKNOWN') { phase = 'UNKNOWN'; state.unknown = true; }
          if (current?.phase === 'IN_FLIGHT' && phase === 'INTENT') phase = 'IN_FLIGHT';
          writeRecord(opPath, record('operation', phase, localDrain));
        }
        function saveBarrier(phase, localDrain) {
          if (meta.readOnly) return;
          const current = readRecord(barrierPath, 'barrier');
          if (current && (current.resourceId !== meta.resourceId ||
              (current.operationId !== meta.operationId && ACTIVE.has(current.phase)))) throw fault('RESOURCE_UNKNOWN');
          if (current?.operationId === meta.operationId && current.argumentDigest !== meta.argumentDigest) throw fault('CORRUPT_STATE');
          if (current?.phase === 'UNKNOWN') { phase = 'UNKNOWN'; state.unknown = true; }
          if (current?.operationId === meta.operationId && current.phase === 'IN_FLIGHT' && phase === 'INTENT') phase = 'IN_FLIGHT';
          writeRecord(barrierPath, record('barrier', phase, localDrain));
          state.intent = true;
        }
        function markUnknown(localDrain = 'pending') {
          state.unknown = true;
          // Resource fence first. If later persistence fails, old INTENT or
          // IN_FLIGHT also blocks writes. No bad/absent record is called clear.
          try {
            saveBarrier('UNKNOWN', localDrain);
            saveOperation('UNKNOWN', localDrain);
          } catch { state.durabilityFault = true; state.faultCode = 'PERSISTENCE_FAILED'; }
        }
        state.markUnknown = markUnknown;
        const noteFault = code => {
          state.faultCode ||= code;
          if (state.possibleEffect()) markUnknown();
        };
        const checkOwnership = () => {
          assertOwned(envLock);
          if (operationLock) assertOwned(operationLock);
        };
        const tickState = () => {
          const tick = readRecord(tickPath, 'throttle');
          if (tick?.phase === 'RESERVED') throw fault('THROTTLE_UNKNOWN');
          const gap = Math.max(minGapMs, tick?.minGapMs ?? 0);
          const remaining = tick ? tick.lastStartMs + gap - Date.now() : 0;
          if (remaining > 60000) throw fault('CLOCK_UNCERTAIN');
          return {gap, remaining: Math.max(0, remaining)};
        };
        async function dispatchOne(sendFn, options = {}) {
          if (typeof sendFn !== 'function' ||
              ![[], ['mutating'], ['beforeSend'], ['mutating', 'beforeSend']].some(keys => exact(options, keys)) ||
              (options.mutating !== undefined && typeof options.mutating !== 'boolean') ||
              (Object.prototype.hasOwnProperty.call(options, 'beforeSend') && typeof options.beforeSend !== 'function')) throw fault('INVALID_DISPATCH');
          const mutating = options.mutating === true;
          // Private synchronous precondition, captured before any throttle await.
          // Data/model options cannot supply a callable authorization capability.
          const beforeSend = options.beforeSend;
          if (meta.readOnly && mutating) throw fault('READ_ONLY_VIOLATION');
          if (state.material && state.durabilityFault) throw fault('PERSISTENCE_FAILED');
          if (state.aborted || meta.signal?.aborted) throw fault('ABORTED_NOT_DISPATCHED');
          checkOwnership();
          if (state.unknown) throw fault('RESOURCE_UNKNOWN');
          if (mutating && state.material) {
            // Reserve synchronously, before throttle awaits. Two concurrent
            // dispatch calls cannot both spend one material/preview identity.
            if (state.materialMutationReserved) {
              noteFault('MATERIAL_MUTATION_LIMIT'); throw fault('MATERIAL_MUTATION_LIMIT');
            }
            state.materialMutationReserved = true;
          }
          if (mutating) {
            state.mutatingAttempts++;
            saveBarrier('INTENT', 'pending');
            saveOperation('INTENT', 'pending');
          }
          const before = tickState();
          // Wait outside global lock. Acquisition is attempted ONCE, not retried.
          if (before.remaining > 0) await delay(before.remaining, meta.signal);
          if (state.aborted || meta.signal?.aborted) throw fault('ABORTED_NOT_DISPATCHED');
          const globalLock = acquire('global', 'global');
          let actual;
          let localError;
          let reserved = false;
          let invoked = false;
          let gap;
          try {
            checkOwnership();
            if (state.unknown) throw fault('RESOURCE_UNKNOWN');
            if (state.material && state.faultCode) throw fault(state.faultCode);
            if (state.aborted || meta.signal?.aborted) throw fault('ABORTED_NOT_DISPATCHED');
            const tick = tickState();
            gap = tick.gap;
            if (tick.remaining > 0) throw fault('THROTTLED');
            if (mutating) {
              saveBarrier('IN_FLIGHT', 'pending');
              saveOperation('IN_FLIGHT', 'pending');
            }
            writeRecord(tickPath, {v: 1, kind: 'throttle', phase: 'RESERVED', lastStartMs: Date.now(), minGapMs: gap});
            reserved = true;
            if (state.aborted || meta.signal?.aborted) throw fault('ABORTED_NOT_DISPATCHED');
            // Last private precondition is synchronous at the real slot, before
            // counting any send. A Promise/false/throw is never authorization.
            if (beforeSend) {
              let accepted;
              try { accepted = beforeSend(); } catch { throw fault('BEFORE_SEND_REJECTED'); }
              if (accepted !== true) {
                if (accepted instanceof Promise) accepted.catch(() => {});
                throw fault('BEFORE_SEND_REJECTED');
              }
              checkOwnership();
              if (state.unknown) throw fault('RESOURCE_UNKNOWN');
              if (state.aborted || meta.signal?.aborted) throw fault('ABORTED_NOT_DISPATCHED');
            }
            // No await/token hand-off here: this exact function starts inside
            // the short global section, with the environment still owned.
            invoked = true;
            state.sent++;
            if (mutating) state.mutatingSent++;
            try { actual = Promise.resolve(sendFn()); }
            catch { actual = Promise.reject(fault('DISPATCH_FAILED')); }
            state.actual.add(actual);
            actual.then(value => {
              state.actual.delete(actual);
              if (mutating && state.certified.has(value) && state.mutatingAttempts === 1 && state.mutatingSent === 1 &&
                  !state.aborted && !state.faultCode && !state.unknown) {
                state.certifiedReturned = value;
              } else if (!successKnown(value)) noteFault('RESULT_UNKNOWN');
            }, () => {
              state.actual.delete(actual);
              noteFault('DISPATCH_FAILED');
            });
            // Timestamp AFTER synchronous invocation: conservatively no earlier
            // than actual start. A RESERVED tick never authorizes a later send.
            writeRecord(tickPath, {v: 1, kind: 'throttle', phase: 'READY', lastStartMs: Date.now(), minGapMs: gap});
            reserved = false;
          } catch (error) {
            localError = fault(codeOf(error));
            if (reserved && !invoked) {
              try {
                writeRecord(tickPath, {v: 1, kind: 'throttle', phase: 'READY', lastStartMs: Date.now(), minGapMs: gap});
              } catch { localError = fault('PERSISTENCE_FAILED'); }
            }
          } finally {
            try { if (!release(globalLock).synced) localError = fault('PERSISTENCE_FAILED'); }
            catch { localError = fault('LOCK_OWNERSHIP_LOST'); }
          }
          // Persist post-start errors now, but still await the real promise.
          if (localError && invoked) noteFault(codeOf(localError));
          // Even errors AFTER invocation cannot skip the real local promise.
          let value;
          if (actual) {
            try { value = await actual; } catch { localError ||= fault('DISPATCH_FAILED'); }
          }
          if (localError) throw localError;
          return value;
        }
        const lease = {dispatch(sendFn, options) {
          if (state.closed) {
            const denied = Promise.reject(fault('LEASE_CLOSED'));
            denied.catch(() => {});
            return denied;
          }
          const task = dispatchOne(sendFn, options);
          state.pending.add(task);
          task.then(() => state.pending.delete(task), error => {
            state.pending.delete(task);
            noteFault(codeOf(error, 'DISPATCH_FAILED'));
          });
          return task;
        }};
        // Trusted server capability ONLY. The fixed final controlled function
        // must prove it did not apply an action, then return this exact value
        // through dispatch AND body. Not a model argument or UNKNOWN-clear API.
        // Its effect is evaluated only after all real local promises settle.
        Object.defineProperty(lease, 'certifyNotApplied', {enumerable: false, value(result) {
          const deny = () => {
            if (!state.closed) noteFault('CERTIFICATION_DENIED');
            throw fault('CERTIFICATION_DENIED');
          };
          if (state.closed || state.unknown || state.aborted || meta.signal?.aborted || meta.readOnly ||
              state.faultCode || state.durabilityFault || state.certifiedIssued ||
              state.mutatingAttempts !== 1 || state.mutatingSent !== 1 ||
              !result || Object.getPrototypeOf(result) !== Object.prototype) return deny();
          const keys = Reflect.ownKeys(result);
          if (keys.length > 64 || keys.some(key => typeof key !== 'string' ||
              Object.getOwnPropertyDescriptor(result, key)?.get || Object.getOwnPropertyDescriptor(result, key)?.set)) return deny();
          if (successKnown(result)) return deny();
          const tagged = {...result};
          Object.defineProperty(tagged, certificationMark, {value: certificationToken, enumerable: false});
          Object.freeze(tagged);
          state.certified.add(tagged);
          state.certifiedIssued = true;
          return tagged;
        }});
        if (state.material) Object.defineProperty(lease, 'updateMaterial', {enumerable: false, value(patch) {
          if (state.closed) throw fault('LEASE_CLOSED');
          if (state.aborted || meta.signal?.aborted) throw fault('ABORTED_NOT_DISPATCHED');
          if (state.unknown) throw fault('RESOURCE_UNKNOWN');
          if (state.durabilityFault) throw fault('PERSISTENCE_FAILED');
          if (!exact(patch, ['stage', 'evidenceId', 'reason']) ||
              ['stage', 'evidenceId', 'reason'].some(key => !Object.getOwnPropertyDescriptor(patch, key).enumerable) ||
              !MATERIAL_NEXT[state.material.stage]?.includes(patch.stage)) throw fault('INVALID_MATERIAL_TRANSITION');
          const next = copyMaterial({...state.material, ...patch});
          if (!validMaterial(next) ||
              (next.stage !== 'prepared' && next.stage !== 'unverified' && state.mutatingSent === 0) ||
              (['preview_verified', 'preview_mismatch', 'unverified'].includes(state.material.stage) &&
                canonical(next) !== canonical(state.material))) throw fault('INVALID_MATERIAL_TRANSITION');
          checkOwnership();
          const current = readRecord(opPath, 'operation');
          if (!current || current.v !== 2 || current.resourceId !== meta.resourceId ||
              current.operationId !== meta.operationId || current.argumentDigest !== meta.argumentDigest ||
              canonical(current.material) !== canonical(state.material)) throw fault('CORRUPT_STATE');
          if (current.phase === 'UNKNOWN') throw fault('RESOURCE_UNKNOWN');
          // Install the trusted observation before persistence: if fsync fails,
          // the original UNKNOWN fence may retain it, but can never clear itself.
          state.material = next;
          try { writeRecord(opPath, {...current, material: next}); }
          catch {
            state.durabilityFault = true; state.faultCode = 'PERSISTENCE_FAILED';
            if (state.possibleEffect()) markUnknown();
            throw fault('PERSISTENCE_FAILED');
          }
          return next;
        }});
        Object.freeze(lease);
        const onAbort = () => {
          state.aborted = true;
          if (state.possibleEffect()) markUnknown();
        };
        meta.signal?.addEventListener('abort', onAbort, {once: true});
        let bodyResult;
        try {
          saveOperation('PREPARED', 'pending');
          try { bodyResult = await body(lease); }
          catch { noteFault('BODY_FAILED'); }
          // Drain registered dispatch tasks AND their actual returned promises,
          // including children registered while a prior child is still pending.
          while (state.pending.size || state.actual.size) {
            await Promise.allSettled([...state.pending, ...state.actual]);
          }
          state.closed = true;
          state.aborted ||= meta.signal?.aborted === true;
          checkOwnership();
          const notApplied = state.certified.has(bodyResult) && state.certifiedReturned === bodyResult &&
            state.mutatingAttempts === 1 && state.mutatingSent === 1 &&
            !state.aborted && !state.faultCode && !state.unknown && !state.durabilityFault;
          const bodySuccessKnown = () => successKnown(bodyResult) &&
            (!state.material || state.material.stage === 'preview_verified');
          const uncertain = state.possibleEffect() && (state.aborted || state.faultCode || (!notApplied && !bodySuccessKnown()) ||
            (state.certifiedIssued && !notApplied));
          let phase;
          if (state.unknown || uncertain) {
            phase = 'UNKNOWN';
            markUnknown('settled');
          } else {
            phase = notApplied || !state.possibleEffect() ? 'NOT_DISPATCHED' : 'COMPLETED';
            if (state.intent) saveBarrier(phase, 'settled');
            saveOperation(phase, 'settled');
          }
          if (state.unknown) phase = 'UNKNOWN';
          const code = state.durabilityFault ? 'PERSISTENCE_FAILED' : state.unknown ? 'RESOURCE_UNKNOWN' :
            state.aborted ? 'ABORTED_NOT_DISPATCHED' : state.faultCode ||
            (notApplied ? 'NOT_APPLIED' : !bodySuccessKnown() ? (state.possibleEffect() ? 'RESULT_UNKNOWN' : 'NOT_DISPATCHED') : phase);
          const ok = !notApplied && !state.unknown && !state.durabilityFault && !state.aborted && !state.faultCode && bodySuccessKnown();
          // Preserve an explicit server rejection only when no write was started;
          // never re-emit a successful-looking body after a possibly run action.
          const rejectedBeforeWrite = state.mutatingSent === 0 && (meta.readOnly || !state.unknown) && !state.durabilityFault &&
            bodyResult && Object.getPrototypeOf(bodyResult) === Object.prototype && (!meta.readOnly || bodyResult.ok === false);
          output = {ok, code, phase, localDrain: 'settled', businessVerification: 'not_assessed',
            ...(ok || rejectedBeforeWrite || (notApplied && !state.unknown && !state.durabilityFault) ? {result: bodyResult} : {})};
        } catch (error) {
          // Setup/finalization failure also drains anything already registered.
          while (state.pending.size || state.actual.size) {
            await Promise.allSettled([...state.pending, ...state.actual]);
          }
          state.closed = true;
          if (state.possibleEffect() || state.unknown) markUnknown('settled');
          output = failure(codeOf(error), {phase: state.possibleEffect() || state.unknown ? 'UNKNOWN' : 'NOT_DISPATCHED', localDrain: 'settled'});
        } finally {
          meta.signal?.removeEventListener('abort', onAbort);
        }
      }
    } catch (error) {
      output = failure(codeOf(error));
    } finally {
      let lost = false, retainResource = false, cleanupSyncFailed = false;
      const fenceWhileOwned = () => {
        if (!state?.possibleEffect() || !envLock) return;
        try { assertOwned(envLock); state.markUnknown('settled'); } catch { /* existing active fence/foreign lock is never cleared */ }
      };
      if (operationLock) {
        try { if (!release(operationLock).synced) throw fault('PERSISTENCE_FAILED'); }
        catch {
          // Do not release the resource and only then discover an uncertain operation
          // lock. Fence while still owned, and retain its mutex on any such failure.
          lost = true; retainResource = true; fenceWhileOwned();
        }
      }
      if (envLock && !retainResource) {
        try { cleanupSyncFailed = !release(envLock).synced; }
        catch { lost = true; fenceWhileOwned(); }
      }
      if (lost) {
        output = failure('LOCK_OWNERSHIP_LOST', {phase: state?.possibleEffect() ? 'UNKNOWN' : 'NOT_DISPATCHED', localDrain: 'settled', resourceHeld: retainResource});
      } else if (cleanupSyncFailed) {
        // The final mutex removal is complete and the terminal record was already
        // persisted. Report cleanup durability failure without an unowned fence write
        // or rewriting a known local terminal phase as an invented persistent UNKNOWN.
        output = failure('PERSISTENCE_FAILED', {phase: output?.phase ?? 'NOT_DISPATCHED', localDrain: 'settled', cleanup: 'directory_sync_failed'});
      }
    }
    return state?.material && output ? {...output, material: copyMaterial(state.material)} : output;
  }
  function run(meta, body) {
    if (closing) return Promise.resolve(failure('COORDINATOR_CLOSED'));
    // Register before any user callback can re-enter close().
    const task = Promise.resolve().then(() => perform(meta, body)).catch(() => failure('INTERNAL_FAILURE'));
    running.add(task);
    task.then(() => running.delete(task), () => running.delete(task));
    return task;
  }
  function operationStatus(resourceId, operationId) {
    try {
      if (!validId(resourceId) || !validId(operationId)) throw fault('INVALID_META');
      const record = readRecord(location('operation', operationId), 'operation');
      if (!record) return {ok: true, code: 'NOT_FOUND', phase: 'NOT_FOUND', businessVerification: 'not_assessed'};
      if (record.operationId !== operationId) throw fault('CORRUPT_STATE');
      // Do not return the other resource, its digest, phase, or drain state.
      if (record.resourceId !== resourceId) throw fault('OPERATION_RESOURCE_CONFLICT');
      const barrier = readRecord(location('barrier', resourceId), 'barrier');
      if (barrier && barrier.resourceId !== resourceId) throw fault('CORRUPT_STATE');
      if (barrier?.operationId === operationId) {
        if (barrier.argumentDigest !== record.argumentDigest) throw fault('CORRUPT_STATE');
        if (ACTIVE.has(barrier.phase)) return summary({...record, phase: barrier.phase, localDrain: barrier.localDrain});
      }
      return summary(record);
    } catch (error) { return failure(codeOf(error)); }
  }
  function close() {
    if (!closePromise) {
      closing = true;
      closePromise = (async () => {
        while (running.size) await Promise.allSettled([...running]);
        return {ok: true, code: 'CLOSED', businessVerification: 'not_assessed'};
      })();
    }
    return closePromise;
  }
  return Object.freeze({run, operationStatus, close});
}

exports.createCoordinator = function createCoordinatorChecked(options) {
  try { return createCoordinator(options); }
  catch (error) { throw fault(codeOf(error, 'INVALID_OPTIONS')); }
};
exports.digest = digest;
