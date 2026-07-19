#!/usr/bin/env node
// art50.mjs — AI Act art.50 transparency toolkit (reference implementation)
// Repo: k0nsult-eu-shield · License: Apache-2.0 · art.50 applies 2.08.2026.
//
// Doctrine (non-negotiable, mirrored from k0nsult-ai-truth-core):
//   - claim <= proof        : every record is a verifiable sha256 over content.
//   - agents-not-people     : a record MUST NEVER carry a natural person's name/PII.
//                             any name/person/email/pesel-shaped field => validation FAILS.
//   - soulbound, NOT crypto : append-only hash-chained registry. No consensus, no token.
//   - No Password Custody   : this tool NEVER generates/holds a private key. It does NOT sign.
//                             records ship signature:null = DRAFT; signing is out of band (operator).
//   - engine hidden         : ZERO k0nsult.cloud engine code. Offline, deterministic, zero network.
//
// Dependencies: Node >=18 built-ins ONLY (crypto). No fs/path/network needed at runtime.
// Usage:
//   node art50.mjs --selftest
//   node art50.mjs --help

import { createHash, randomUUID } from 'node:crypto';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const MODES = Object.freeze(['ai-generated', 'ai-assisted', 'not-ai']);
const HEX64 = /^[0-9a-f]{64}$/;
const ISO8601 =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

// Fields whose PRESENCE in a record means it is carrying (or is shaped to carry)
// personal data. agents-not-people: their presence alone is a hard validation
// failure — we exclude free-text/identity by construction, we do NOT scrub it.
const FORBIDDEN_PII_KEYS = Object.freeze([
  'name', 'person', 'persons', 'people', 'author', 'author_name',
  'email', 'e-mail', 'mail', 'pesel', 'ssn', 'phone', 'address',
  'subject', 'subject_name', 'firstname', 'first_name', 'lastname',
  'last_name', 'surname', 'fullname', 'full_name', 'givenname', 'given_name',
]);

// The exact, closed set of keys a valid record may contain. Anything else is
// rejected — this is what makes PII-exclusion "by construction" rather than a
// best-effort scrub.
const ALLOWED_KEYS = Object.freeze([
  'id', 'content_sha256', 'mode', 'model_ref',
  'prev_record_sha256', 'timestamp', 'signature',
]);

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function toBuffer(content) {
  if (Buffer.isBuffer(content)) return content;
  if (content instanceof Uint8Array) return Buffer.from(content);
  if (typeof content === 'string') return Buffer.from(content, 'utf8');
  throw new ValidationError('content must be a Buffer, Uint8Array, or string');
}

// Deterministic, key-sorted serialisation used for hashing a record into the
// chain. Stable regardless of key insertion order.
function canonicalize(record) {
  const ordered = {};
  for (const k of ALLOWED_KEYS) {
    if (Object.prototype.hasOwnProperty.call(record, k)) ordered[k] = record[k];
  }
  return JSON.stringify(ordered);
}

// sha256 of a record (used as prev_record_sha256 for the next append).
export function recordHash(record) {
  return sha256Hex(Buffer.from(canonicalize(record), 'utf8'));
}

// ---------------------------------------------------------------------------
// PII / structural guard  (agents-not-people)
// ---------------------------------------------------------------------------

// Walks the ENTIRE record recursively. Any forbidden key anywhere (top level or
// nested) => FAIL. Also fails on unknown top-level keys. This is the hard
// negative test: a record with any name/person/email/pesel field FAILS.
export function assertNoPII(record) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    throw new ValidationError('record must be a plain object');
  }

  // 1. No unknown top-level keys (closed schema).
  for (const key of Object.keys(record)) {
    if (!ALLOWED_KEYS.includes(key)) {
      throw new ValidationError(
        `forbidden field "${key}": record schema is closed (agents-not-people)`
      );
    }
  }

  // 2. No forbidden PII key anywhere in the structure.
  const forbidden = new Set(FORBIDDEN_PII_KEYS.map((k) => k.toLowerCase()));
  const walk = (node, pathPrefix) => {
    if (node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      node.forEach((v, i) => walk(v, `${pathPrefix}[${i}]`));
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (forbidden.has(k.toLowerCase())) {
        throw new ValidationError(
          `PII field "${pathPrefix}${k}" is forbidden (agents-not-people)`
        );
      }
      walk(v, `${pathPrefix}${k}.`);
    }
  };
  walk(record, '');
}

// Full structural validation of a record.
export function validateRecord(record) {
  assertNoPII(record); // PII / closed-schema guard first.

  if (typeof record.id !== 'string' || record.id.length === 0) {
    throw new ValidationError('id must be a non-empty string');
  }
  if (typeof record.content_sha256 !== 'string' || !HEX64.test(record.content_sha256)) {
    throw new ValidationError('content_sha256 must be 64 lowercase hex chars');
  }
  if (!MODES.includes(record.mode)) {
    throw new ValidationError(`mode must be one of: ${MODES.join(', ')}`);
  }
  if (typeof record.model_ref !== 'string' || record.model_ref.length === 0) {
    throw new ValidationError('model_ref must be a non-empty string');
  }
  const prev = record.prev_record_sha256;
  if (prev !== null && !(typeof prev === 'string' && HEX64.test(prev))) {
    throw new ValidationError('prev_record_sha256 must be null or 64 hex chars');
  }
  if (typeof record.timestamp !== 'string' || !ISO8601.test(record.timestamp)) {
    throw new ValidationError('timestamp must be an ISO8601 string');
  }
  // No Password Custody: this tool never signs. A record it produces is DRAFT.
  if (record.signature !== null) {
    throw new ValidationError('signature must be null (No Password Custody: tool does not sign)');
  }
  return true;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * disclose(contentBuffer, mode, tsISO, opts?) => draft disclosure record.
 * The record is unsigned (signature:null) — signing is out of band (operator key).
 *
 * @param {Buffer|Uint8Array|string} contentBuffer  content to disclose
 * @param {string} mode                              one of MODES
 * @param {string} tsISO                             ISO8601 timestamp (caller-supplied => deterministic)
 * @param {{model_ref?:string, prev_record_sha256?:string|null, id?:string}} [opts]
 */
export function disclose(contentBuffer, mode, tsISO, opts = {}) {
  const buf = toBuffer(contentBuffer);
  if (!MODES.includes(mode)) {
    throw new ValidationError(`mode must be one of: ${MODES.join(', ')}`);
  }
  if (typeof tsISO !== 'string' || !ISO8601.test(tsISO)) {
    throw new ValidationError('tsISO must be an ISO8601 string');
  }
  const model_ref =
    opts.model_ref !== undefined ? opts.model_ref : 'did:k0nsult:unspecified:unspecified';
  const prev =
    opts.prev_record_sha256 !== undefined ? opts.prev_record_sha256 : null;
  if (prev !== null && !(typeof prev === 'string' && HEX64.test(prev))) {
    throw new ValidationError('opts.prev_record_sha256 must be null or 64 hex chars');
  }

  const record = {
    id: opts.id !== undefined ? opts.id : randomUUID(),
    content_sha256: sha256Hex(buf),
    mode,
    model_ref,
    prev_record_sha256: prev,
    timestamp: tsISO,
    signature: null, // No Password Custody — DRAFT until operator signs out of band.
  };

  validateRecord(record); // guarantees no PII escaped via opts.
  return record;
}

/**
 * verify(record, contentBuffer) => 'MATCH' | 'MISMATCH'
 * Recomputes content_sha256 and checks structure. Throws ValidationError if the
 * record is structurally invalid or carries PII (fail-closed).
 */
export function verify(record, contentBuffer) {
  validateRecord(record); // throws on PII / malformed => never silently MATCH.
  const buf = toBuffer(contentBuffer);
  return sha256Hex(buf) === record.content_sha256 ? 'MATCH' : 'MISMATCH';
}

// ---------------------------------------------------------------------------
// Append-only hash-chained registry (in-memory reference; no consensus, no token)
// ---------------------------------------------------------------------------

export class Registry {
  constructor() {
    this._records = [];
  }

  get length() {
    return this._records.length;
  }

  records() {
    return this._records.map((r) => ({ ...r }));
  }

  head() {
    return this._records.length ? recordHash(this._records[this._records.length - 1]) : null;
  }

  /**
   * Append content as a new disclosure. Chains prev_record_sha256 to the
   * current head automatically. Returns the appended record.
   */
  append(contentBuffer, mode, tsISO, opts = {}) {
    const record = disclose(contentBuffer, mode, tsISO, {
      ...opts,
      prev_record_sha256: this.head(),
    });
    this._records.push(record);
    return record;
  }

  /** Push a pre-built record (still validated + chain-checked). */
  appendRecord(record) {
    validateRecord(record);
    const expectedPrev = this.head();
    if (record.prev_record_sha256 !== expectedPrev) {
      throw new ValidationError(
        `broken chain: prev_record_sha256 must be ${expectedPrev} (got ${record.prev_record_sha256})`
      );
    }
    this._records.push({ ...record });
    return record;
  }

  /**
   * Verify the whole chain is intact (each record refs the prior record hash)
   * and, optionally, that each content matches. Returns 'MATCH'|'MISMATCH'.
   * @param {Buffer[]} [contents] parallel array of content buffers (optional)
   */
  verifyChain(contents) {
    let prev = null;
    for (let i = 0; i < this._records.length; i++) {
      const r = this._records[i];
      validateRecord(r);
      if (r.prev_record_sha256 !== prev) return 'MISMATCH';
      if (contents) {
        if (verify(r, contents[i]) !== 'MATCH') return 'MISMATCH';
      }
      prev = recordHash(r);
    }
    return 'MATCH';
  }
}

// ---------------------------------------------------------------------------
// Self-test — the proof of function. Built-in fixtures, zero external files.
// ---------------------------------------------------------------------------

function runSelftest() {
  const results = [];
  const ok = (name) => results.push({ name, pass: true });
  const fail = (name, detail) => results.push({ name, pass: false, detail });

  const ts = '2026-07-19T12:00:00Z';

  // --- POSITIVE 1: disclose + verify => MATCH -----------------------------
  try {
    const content = Buffer.from('AI-generated press note about art.50 transparency.', 'utf8');
    const rec = disclose(content, 'ai-generated', ts, {
      model_ref: 'did:k0nsult:example:model-x',
    });
    if (rec.signature !== null) throw new Error('signature must be null');
    if (!HEX64.test(rec.content_sha256)) throw new Error('bad content_sha256');
    if (verify(rec, content) !== 'MATCH') throw new Error('expected MATCH');
    ok('positive: disclose + verify => MATCH');
  } catch (e) {
    fail('positive: disclose + verify => MATCH', e.message);
  }

  // --- NEGATIVE 1: tampered content => MISMATCH ---------------------------
  try {
    const content = Buffer.from('original content', 'utf8');
    const rec = disclose(content, 'ai-assisted', ts);
    const tampered = Buffer.from('original content (edited)', 'utf8');
    if (verify(rec, tampered) !== 'MISMATCH') throw new Error('expected MISMATCH');
    ok('negative: tampered content => MISMATCH');
  } catch (e) {
    fail('negative: tampered content => MISMATCH', e.message);
  }

  // --- NEGATIVE 2: record with PII field => validation FAILS --------------
  // agents-not-people. Try several PII shapes; each MUST throw.
  const piiCases = [
    { field: 'name', value: 'Jan Kowalski' },
    { field: 'email', value: 'jan@example.com' },
    { field: 'pesel', value: 'TEST-SYNTETYK-NIE-PESEL' },
    { field: 'person', value: { name: 'nested' } },
    { field: 'author', value: 'A. Nony' },
  ];
  for (const { field, value } of piiCases) {
    try {
      const base = disclose(Buffer.from('x', 'utf8'), 'not-ai', ts);
      const poisoned = { ...base, [field]: value };
      let threw = false;
      try {
        validateRecord(poisoned);
      } catch (e) {
        threw = e instanceof ValidationError;
      }
      if (!threw) throw new Error(`PII field "${field}" was NOT rejected`);
      ok(`negative: record with PII "${field}" => FAIL`);
    } catch (e) {
      fail(`negative: record with PII "${field}" => FAIL`, e.message);
    }
  }

  // --- NEGATIVE 3: deeply nested PII => FAIL ------------------------------
  try {
    const base = disclose(Buffer.from('y', 'utf8'), 'not-ai', ts);
    // model_ref is an allowed key, but nest a PII object inside via a crafted
    // object record (simulating an implementer stuffing metadata).
    const poisoned = { ...base };
    // Inject a forbidden key at top level that is NOT in ALLOWED_KEYS.
    poisoned.metadata = { contact: { email: 'x@y.z' } };
    let threw = false;
    try {
      validateRecord(poisoned);
    } catch (e) {
      threw = e instanceof ValidationError;
    }
    if (!threw) throw new Error('unknown/nested PII key was NOT rejected');
    ok('negative: unknown key with nested PII => FAIL');
  } catch (e) {
    fail('negative: unknown key with nested PII => FAIL', e.message);
  }

  // --- NEGATIVE 4: signed record rejected (No Password Custody) -----------
  try {
    const base = disclose(Buffer.from('z', 'utf8'), 'ai-generated', ts);
    const signed = { ...base, signature: 'deadbeef' };
    let threw = false;
    try {
      validateRecord(signed);
    } catch (e) {
      threw = e instanceof ValidationError;
    }
    if (!threw) throw new Error('signed record was NOT rejected');
    ok('negative: non-null signature => FAIL (No Password Custody)');
  } catch (e) {
    fail('negative: non-null signature => FAIL (No Password Custody)', e.message);
  }

  // --- POSITIVE 2: append-only hash-chained registry ----------------------
  try {
    const reg = new Registry();
    const c0 = Buffer.from('first disclosure', 'utf8');
    const c1 = Buffer.from('second disclosure', 'utf8');
    const c2 = Buffer.from('third disclosure', 'utf8');
    const r0 = reg.append(c0, 'ai-generated', ts);
    const r1 = reg.append(c1, 'ai-assisted', ts);
    const r2 = reg.append(c2, 'not-ai', ts);
    if (r0.prev_record_sha256 !== null) throw new Error('genesis prev must be null');
    if (r1.prev_record_sha256 !== recordHash(r0)) throw new Error('r1 chain broken');
    if (r2.prev_record_sha256 !== recordHash(r1)) throw new Error('r2 chain broken');
    if (reg.verifyChain([c0, c1, c2]) !== 'MATCH') throw new Error('chain verify failed');
    ok('positive: append-only hash-chained registry => MATCH');
  } catch (e) {
    fail('positive: append-only hash-chained registry => MATCH', e.message);
  }

  // --- NEGATIVE 5: tampered registry chain => MISMATCH --------------------
  try {
    const reg = new Registry();
    const c0 = Buffer.from('a', 'utf8');
    const c1 = Buffer.from('b', 'utf8');
    reg.append(c0, 'ai-generated', ts);
    reg.append(c1, 'ai-assisted', ts);
    // Tamper the genesis content_sha256 directly => breaks chain link.
    reg._records[0].content_sha256 = sha256Hex(Buffer.from('forged', 'utf8'));
    if (reg.verifyChain([c0, c1]) !== 'MISMATCH') throw new Error('expected MISMATCH');
    ok('negative: tampered registry chain => MISMATCH');
  } catch (e) {
    fail('negative: tampered registry chain => MISMATCH', e.message);
  }

  // --- NEGATIVE 6: broken append (wrong prev) rejected --------------------
  try {
    const reg = new Registry();
    reg.append(Buffer.from('genesis', 'utf8'), 'not-ai', ts);
    const orphan = disclose(Buffer.from('orphan', 'utf8'), 'not-ai', ts, {
      prev_record_sha256: null, // wrong: head is non-null now
    });
    let threw = false;
    try {
      reg.appendRecord(orphan);
    } catch (e) {
      threw = e instanceof ValidationError;
    }
    if (!threw) throw new Error('orphan append was NOT rejected');
    ok('negative: append with wrong prev => FAIL');
  } catch (e) {
    fail('negative: append with wrong prev => FAIL', e.message);
  }

  // --- Report -------------------------------------------------------------
  const passed = results.filter((r) => r.pass).length;
  const total = results.length;
  for (const r of results) {
    const tag = r.pass ? 'PASS' : 'FAIL';
    process.stdout.write(`[${tag}] ${r.name}${r.pass ? '' : ' :: ' + r.detail}\n`);
  }
  process.stdout.write(`\nart50 selftest: ${passed}/${total} passed\n`);
  return passed === total ? 0 : 1;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const HELP = `art50.mjs — AI Act art.50 transparency toolkit (reference)

  node art50.mjs --selftest    run built-in positive + NEGATIVE tests (exit 0 all-pass, 1 otherwise)
  node art50.mjs --help        show this help

Library API (import): disclose, verify, Registry, validateRecord, recordHash, MODES.
Doctrine: agents-not-people (no PII), No Password Custody (signature:null, tool never signs),
soulbound hash-chain (no token), offline & deterministic.`;

function main(argv) {
  const args = argv.slice(2);
  if (args.includes('--selftest')) {
    process.exit(runSelftest());
  }
  if (args.includes('--help') || args.includes('-h') || args.length === 0) {
    process.stdout.write(HELP + '\n');
    process.exit(0);
  }
  process.stderr.write(`unknown argument(s): ${args.join(' ')}\n\n${HELP}\n`);
  process.exit(2);
}

// Run CLI only when invoked directly (not when imported).
const invokedDirectly =
  process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (invokedDirectly || (process.argv[1] && process.argv[1].endsWith('art50.mjs'))) {
  main(process.argv);
}
