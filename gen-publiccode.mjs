#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// gen-publiccode.mjs — publiccode.yml + index.json generator (reference implementation)
// Repo: k0nsult-eu-shield · License: Apache-2.0
// Implements: osor/PUBLICCODE-GENERATOR-SPEC.md  (publiccode.yml v0.4 + x-k0nsult namespace)
//
// Doctrine (non-negotiable, mirrored from the SPEC invariants §8):
//   - claim <= proof        : evidence_class=DOWOD REQUIRES manifest.hash AND sbom.hash. Else GAP.
//   - agents-not-people     : no output field may carry a natural person's name/PII.
//                             maintainer is a role/handle. PII in output => FAIL (exit 3).
//   - hidden engine         : ZERO k0nsult.cloud engine code/paths in output. Leak => FAIL (exit 3).
//   - chain = trust layer   : provenance_chain is a signed hash chain, NOT a blockchain/token.
//   - soulbound, NOT crypto : reputation (if present) is non-transferable, non-market.
//   - No Password Custody   : this tool NEVER generates/holds/logs a secret and NEVER signs.
//                             provenance chain links ship prev:null / unsigned; signing is out of band.
//
// Read-only wrt the input repo. Offline, deterministic, zero network.
// Dependencies: Node >=18 built-ins ONLY (fs, crypto, path). ZERO npm deps.
//
// Usage:
//   node gen-publiccode.mjs --root <repoDir> [--out publiccode.yml] [--index index.json]
//                           [--repo <name>] [--url <https url>] [--stdout]
//   node gen-publiccode.mjs --selftest     built-in fixture (positive + NEGATIVE), exit 0/1
//   node gen-publiccode.mjs --help

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const SPEC_REF = 'osor/PUBLICCODE-GENERATOR-SPEC.md';
const GENERATOR_VERSION = '0.1.0';
const OWNER = '0n40i4';
const GITHUB_BASE = `https://github.com/${OWNER}`;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const EVIDENCE_CLASSES = Object.freeze(['DOWOD', 'GAP', 'NARRACJA']);

// x-k0nsult.status — exposure/proof level (NOT code maturity, that's publiccode's
// developmentStatus). Canonical 12-value enum, operator-authoritative
// (02_ZASADY_ROJU.md SS R9). See osor/PUBLICCODE-GENERATOR-SPEC.md SS4.1.1.
// A missing value is NEVER defaulted — see InputError below (claim <= proof).
export const STATUS_CLASSES = Object.freeze([
  'REPO_ONLY', 'DEPLOYED_UNVERIFIED', 'CONTROLLED_TEST', 'CONTROLLED_POC',
  'CONTROLLED_RESEARCH', 'PUBLIC_TESTNET', 'PUBLIC_LIVE', 'GATED',
  'DEGRADED', 'UNAVAILABLE', 'ROADMAP', 'SUPERSEDED',
]);

// agents-not-people: presence of any of these keys anywhere in the OUTPUT is a
// hard failure. We exclude identity by construction, we do not scrub free text.
const FORBIDDEN_PII_KEYS = Object.freeze([
  'person', 'persons', 'people', 'author', 'author_name', 'authorname',
  'email', 'e-mail', 'mail', 'pesel', 'ssn', 'phone', 'firstname',
  'first_name', 'lastname', 'last_name', 'surname', 'fullname', 'full_name',
  'givenname', 'given_name', 'birthdate', 'birth_date', 'dob',
]);

// PII shaped values in any output string => FAIL (agents-not-people).
const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
// 11-digit national id as a STANDALONE token (not embedded in a hex hash/alnum).
const PESEL_RE = /(?<![0-9a-zA-Z])\d{11}(?![0-9a-zA-Z])/;
// Engine leak (hidden engine): the private domain WITH a path/route or a
// federation endpoint path. A bare mention ("the k0nsult.cloud engine") is fine;
// a URL/path into it is not.
const ENGINE_LEAK_RE = /k0nsult\.cloud\/\S/i;

// ---------------------------------------------------------------------------
// Errors — typed so callers/self-test can assert exactly why we failed.
// ---------------------------------------------------------------------------

export class ValidationError extends Error {
  constructor(message) { super(message); this.name = 'ValidationError'; }
}
export class DoctrineError extends Error { // V3/V4 — PII / engine leak
  constructor(message) { super(message); this.name = 'DoctrineError'; }
}
export class InputError extends Error {   // missing required input
  constructor(message) { super(message); this.name = 'InputError'; }
}

// ---------------------------------------------------------------------------
// Hashing (§5)
// ---------------------------------------------------------------------------

function sha256Hex(buf) { return createHash('sha256').update(buf).digest('hex'); }

// Recursive lexicographic key-sort → canonical JSON (no insignificant whitespace).
// Profile stand-in for RFC 8785 JCS (spec §5 step 3).
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

// Manifest hash: canonicalize the parsed manifest, then sha256 (§5 steps 2–5).
export function manifestHash(parsedManifest) {
  return 'sha256:' + sha256Hex(Buffer.from(canonicalJson(parsedManifest), 'utf8'));
}

// SBOM hash: raw bytes, NO canonicalization — its byte integrity is the claim (§5).
export function rawBytesHash(buf) {
  return 'sha256:' + sha256Hex(Buffer.isBuffer(buf) ? buf : Buffer.from(buf, 'utf8'));
}

// ---------------------------------------------------------------------------
// Input reading (read-only)
// ---------------------------------------------------------------------------

function readIfExists(p) {
  try { return fs.readFileSync(p); } catch { return null; }
}

function detectSpdx(licenseText) {
  if (!licenseText) return null;
  const t = licenseText.toString('utf8');
  if (/Apache License/.test(t) && /Version 2\.0/.test(t)) return 'Apache-2.0';
  if (/\bMIT License\b/.test(t)) return 'MIT';
  if (/GNU (?:GENERAL|AFFERO GENERAL) PUBLIC LICENSE/i.test(t)) return null; // out of scope here
  return null; // unrecognised → cannot claim DOWOD on license
}

function detectSbomFormat(sbom) {
  if (!sbom || typeof sbom !== 'object') return null;
  if (sbom.bomFormat === 'CycloneDX' && String(sbom.specVersion) === '1.5') return 'CycloneDX-1.5';
  if (typeof sbom.spdxVersion === 'string' && /2\.3$/.test(sbom.spdxVersion)) return 'SPDX-2.3';
  return null;
}

function extractDescription(readmeBuf, repo) {
  let short = '';
  if (readmeBuf) {
    const lines = readmeBuf.toString('utf8').split(/\r?\n/);
    const para = [];
    for (const raw of lines) {
      const t = raw.trim();
      const skip = !t || t.startsWith('#') || t.startsWith('>') || t.startsWith('|') || t.startsWith('```');
      if (para.length === 0) { if (skip) continue; para.push(t); }
      else { if (skip) break; para.push(t); } // stop at first blank/structural line after the paragraph
    }
    short = para.join(' ')
      .replace(/\*\*/g, '').replace(/[*_`]/g, '')
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1') // markdown link → text
      .replace(/\s+/g, ' ').trim();
  }
  if (!short) short = `${repo} — K0NSULT open commons transparency surface.`;
  if (short.length > 240) {
    const cut = short.slice(0, 240);
    const dot = cut.lastIndexOf('. ');
    short = (dot > 60 ? cut.slice(0, dot + 1) : cut.trimEnd()) + (dot > 60 ? '' : '…');
  }
  return short;
}

// Read the public metadata of a repo directory (§3). NEVER guesses.
export function readRepo(root) {
  if (!root || !fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new InputError(`--root must be an existing directory (got: ${root})`);
  }
  const licenseBuf = readIfExists(path.join(root, 'LICENSE'));
  const noticeBuf = readIfExists(path.join(root, 'NOTICE'));
  const readmeBuf = readIfExists(path.join(root, 'README.md')) || readIfExists(path.join(root, 'README'));
  const sbomBuf = readIfExists(path.join(root, 'sbom.json'));

  let sbom = null;
  if (sbomBuf) {
    try { sbom = JSON.parse(sbomBuf.toString('utf8')); }
    catch (e) { throw new InputError(`sbom.json is not valid JSON: ${e.message}`); }
  }

  return {
    license: detectSpdx(licenseBuf),
    hasNotice: noticeBuf !== null,
    description: extractDescription(readmeBuf, path.basename(path.resolve(root))),
    sbomBuf,
    sbom,
    sbomFormat: detectSbomFormat(sbom),
  };
}

// ---------------------------------------------------------------------------
// Evidence-class inference (§6). First match wins. NEVER upgrades without proof.
// ---------------------------------------------------------------------------

function inferEvidence({ mHash, sHash, license, hasReadme }) {
  if (mHash && sHash && license) {
    return { evidence_class: 'DOWOD', evidence_reason: 'manifest hash + SBOM + license verified' };
  }
  if (!sHash || !mHash) {
    const missing = [];
    if (!mHash) missing.push('manifest hash');
    if (!sHash) missing.push('SBOM');
    if (!license) missing.push('recognised SPDX license');
    return { evidence_class: 'GAP', evidence_reason: `missing: ${missing.join(', ')} — ROADMAP` };
  }
  return {
    evidence_class: hasReadme ? 'NARRACJA' : 'GAP',
    evidence_reason: 'description only, no verifiable license artifact',
  };
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

const DOCTRINE = Object.freeze({
  hidden_engine: true,
  agents_not_people: true,
  chain_is_trust_layer: true,
  password_custody: 'none',
});

/**
 * generate(inputs, opts) => { publiccode, entry }
 *  - inputs: result of readRepo() (or an equivalent object, for tests)
 *  - opts.repo (required), opts.url?, opts.releaseDate?, opts.version?
 */
export function generate(inputs, opts = {}) {
  const repo = opts.repo;
  if (typeof repo !== 'string' || repo.length === 0) {
    throw new InputError('opts.repo (repository name) is required');
  }
  // x-k0nsult.status: required, never defaulted (claim <= proof — see SPEC SS4.1.1).
  if (typeof opts.status !== 'string' || opts.status.length === 0) {
    throw new InputError(
      `--status is required (one of: ${STATUS_CLASSES.join('|')}) — a repo without ` +
      'a declared exposure/proof status must not silently claim one'
    );
  }
  if (!STATUS_CLASSES.includes(opts.status)) {
    throw new InputError(`--status "${opts.status}" is not a recognised value (one of: ${STATUS_CLASSES.join('|')})`);
  }
  const url = opts.url || `${GITHUB_BASE}/${repo}`;
  const branch = opts.branch || 'main';

  const mHash = inputs.sbom ? manifestHash(inputs.sbom) : null;
  const sHash = inputs.sbomBuf ? rawBytesHash(inputs.sbomBuf) : null;
  const license = inputs.license || null;
  const sbomFormat = inputs.sbomFormat || null;

  // A DOWOD claim needs BOTH hashes AND a recognised license AND a known SBOM
  // format. If format is unknown we cannot honestly say CycloneDX/SPDX → degrade.
  const provable = Boolean(mHash && sHash && license && sbomFormat);
  const ev = provable
    ? { evidence_class: 'DOWOD', evidence_reason: `manifest hash + ${sbomFormat} SBOM + ${license} verified` }
    : inferEvidence({ mHash: mHash && sbomFormat ? mHash : null, sHash: sHash && sbomFormat ? sHash : null, license, hasReadme: true });

  const releaseDate =
    opts.releaseDate ||
    (inputs.sbom && inputs.sbom.metadata && typeof inputs.sbom.metadata.timestamp === 'string'
      ? inputs.sbom.metadata.timestamp.slice(0, 10)
      : '1970-01-01');
  const recordedAt =
    (inputs.sbom && inputs.sbom.metadata && typeof inputs.sbom.metadata.timestamp === 'string'
      ? inputs.sbom.metadata.timestamp
      : `${releaseDate}T00:00:00Z`);
  const version =
    opts.version ||
    (inputs.sbom && inputs.sbom.metadata && inputs.sbom.metadata.component &&
      typeof inputs.sbom.metadata.component.version === 'string'
      ? inputs.sbom.metadata.component.version
      : '0.0.0');

  const sbomUrl = sbomFormat ? `${url}/blob/${branch}/sbom.json` : undefined;

  // --- publiccode.yml model (v0.4 core + x-k0nsult extension) ----------------
  const publiccode = {
    publiccodeYmlVersion: '0.4',
    name: repo,
    url,
    releaseDate,
    softwareVersion: version,
    developmentStatus: 'development',
    softwareType: 'standalone/other',
    categories: ['compliance-management', 'it-security'],
    platforms: ['web'],
    legal: {
      license: license || 'NOASSERTION',
      mainCopyrightOwner: 'K0NSULT open commons',
    },
    maintenance: {
      type: 'community',
      // agents-not-people: a role/handle, never a natural person.
      contacts: [{ name: 'maintainer-handle' }],
    },
    localisation: {
      localisationReady: true,
      availableLanguages: ['pl', 'en'],
    },
    description: {
      en: { shortDescription: inputs.description },
    },
    'x-k0nsult': {
      doctrine: { ...DOCTRINE },
      status: opts.status,
      evidence_class: ev.evidence_class,
      evidence_reason: ev.evidence_reason,
      manifest: {
        path: 'sbom.json',
        hash: mHash || 'ABSENT',
        hash_alg: 'sha256',
      },
      sbom: sbomFormat
        ? { format: sbomFormat, path: 'sbom.json', url: sbomUrl, hash: sHash }
        : { present: false },
      provenance_chain: [
        { manifest_hash: mHash || 'ABSENT', recorded_at: recordedAt, prev: null },
      ],
    },
  };

  // --- index.json entry (aggregated, §4.2 schema) ----------------------------
  const entry = {
    name: repo,
    url,
    publiccodeUrl: `${url}/blob/${branch}/publiccode.yml`,
    status: opts.status,
    evidenceClass: ev.evidence_class,
    evidenceReason: ev.evidence_reason,
    manifestHash: mHash || undefined,
    sbom: sbomFormat
      ? { present: true, format: sbomFormat, url: sbomUrl, hash: sHash }
      : { present: false },
    doctrine: {
      hiddenEngine: true,
      agentsNotPeople: true,
      chainIsTrustLayer: true,
      passwordCustody: 'none',
    },
  };

  validatePubliccode(publiccode);
  validateEntry(entry);
  assertNoDoctrineLeak(publiccode);
  assertNoDoctrineLeak(entry);

  return { publiccode, entry };
}

// ---------------------------------------------------------------------------
// Validation (§7). Violations throw → non-zero exit.
// ---------------------------------------------------------------------------

// V4 (agents-not-people) + V3 (hidden engine): walk the whole structure.
export function assertNoDoctrineLeak(node, prefix = '') {
  const forbidden = new Set(FORBIDDEN_PII_KEYS.map((k) => k.toLowerCase()));
  const walk = (n, p) => {
    if (n === null || n === undefined || typeof n === 'number' || typeof n === 'boolean') return;
    if (typeof n === 'string') {
      if (EMAIL_RE.test(n)) throw new DoctrineError(`PII (email) in output at "${p}" (agents-not-people)`);
      if (PESEL_RE.test(n)) throw new DoctrineError(`PII (11-digit id) in output at "${p}" (agents-not-people)`);
      if (ENGINE_LEAK_RE.test(n)) throw new DoctrineError(`hidden-engine leak at "${p}" (engine path/url)`);
      return;
    }
    if (Array.isArray(n)) { n.forEach((v, i) => walk(v, `${p}[${i}]`)); return; }
    for (const [k, v] of Object.entries(n)) {
      if (forbidden.has(k.toLowerCase())) {
        throw new DoctrineError(`forbidden PII key "${p}${k}" in output (agents-not-people)`);
      }
      walk(v, `${p}${k}.`);
    }
  };
  walk(node, prefix);
}

// V1 + V5: publiccode-level checks.
export function validatePubliccode(pc) {
  if (pc.publiccodeYmlVersion !== '0.4') throw new ValidationError('publiccodeYmlVersion must be "0.4"');
  if (typeof pc.name !== 'string' || !pc.name) throw new ValidationError('name required');
  if (typeof pc.url !== 'string' || !/^https:\/\//.test(pc.url)) throw new ValidationError('url must be https');
  if (!pc.legal || typeof pc.legal.license !== 'string' || !pc.legal.license) {
    throw new ValidationError('legal.license required');
  }
  if (!pc.description || !pc.description.en || typeof pc.description.en.shortDescription !== 'string') {
    throw new ValidationError('description.en.shortDescription required');
  }
  const x = pc['x-k0nsult'];
  if (!x || !EVIDENCE_CLASSES.includes(x.evidence_class)) {
    throw new ValidationError('x-k0nsult.evidence_class must be DOWOD|GAP|NARRACJA');
  }
  if (!x.status || !STATUS_CLASSES.includes(x.status)) {
    throw new ValidationError(`x-k0nsult.status must be one of: ${STATUS_CLASSES.join('|')}`);
  }
  // V5 hash format (only when a real hash is claimed, not the ABSENT sentinel).
  if (x.manifest && x.manifest.hash && x.manifest.hash !== 'ABSENT' && !HASH_RE.test(x.manifest.hash)) {
    throw new ValidationError(`manifest.hash bad format: ${x.manifest.hash}`);
  }
  if (x.sbom && x.sbom.hash && !HASH_RE.test(x.sbom.hash)) {
    throw new ValidationError(`sbom.hash bad format: ${x.sbom.hash}`);
  }
  // V1 claim <= proof.
  if (x.evidence_class === 'DOWOD') {
    if (!x.manifest || !HASH_RE.test(x.manifest.hash || '')) {
      throw new ValidationError('DOWOD requires a valid manifest.hash (claim <= proof)');
    }
    if (!x.sbom || x.sbom.present === false || !HASH_RE.test(x.sbom.hash || '')) {
      throw new ValidationError('DOWOD requires a valid sbom.hash (claim <= proof)');
    }
  }
  return true;
}

// V1 + V2 + V5: index-entry checks (mirrors the SPEC §4.2 schema constraints).
export function validateEntry(e) {
  for (const k of ['name', 'url', 'publiccodeUrl', 'evidenceClass', 'sbom']) {
    if (!(k in e)) throw new ValidationError(`index entry missing "${k}"`);
  }
  if (!EVIDENCE_CLASSES.includes(e.evidenceClass)) {
    throw new ValidationError(`evidenceClass must be DOWOD|GAP|NARRACJA (got ${e.evidenceClass})`);
  }
  if (!/^https:\/\//.test(e.url)) throw new ValidationError('entry.url must be https');
  if (e.manifestHash !== undefined && !HASH_RE.test(e.manifestHash)) {
    throw new ValidationError(`entry.manifestHash bad format: ${e.manifestHash}`);
  }
  if (typeof e.sbom.present !== 'boolean') throw new ValidationError('entry.sbom.present must be boolean');
  if (e.sbom.present && e.sbom.hash !== undefined && !HASH_RE.test(e.sbom.hash)) {
    throw new ValidationError(`entry.sbom.hash bad format: ${e.sbom.hash}`);
  }
  // V1 claim <= proof at index level.
  if (e.evidenceClass === 'DOWOD') {
    if (!HASH_RE.test(e.manifestHash || '')) throw new ValidationError('DOWOD entry requires manifestHash');
    if (e.sbom.present !== true || !HASH_RE.test(e.sbom.hash || '')) {
      throw new ValidationError('DOWOD entry requires sbom.present=true and sbom.hash');
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Serialisation
// ---------------------------------------------------------------------------

function yamlScalar(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return String(v);
  return "'" + String(v).replace(/'/g, "''") + "'"; // single-quoted: always valid YAML
}

function yamlLines(obj, indent) {
  const pad = '  '.repeat(indent);
  const out = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    if (v === null || typeof v !== 'object') {
      out.push(`${pad}${k}: ${yamlScalar(v)}`);
    } else if (Array.isArray(v)) {
      if (v.length === 0) { out.push(`${pad}${k}: []`); continue; }
      out.push(`${pad}${k}:`);
      for (const item of v) {
        if (item === null || typeof item !== 'object') {
          out.push(`${pad}  - ${yamlScalar(item)}`);
        } else {
          const sub = yamlLines(item, indent + 2);
          out.push(`${pad}  - ${sub[0].slice((indent + 2) * 2)}`);
          for (let i = 1; i < sub.length; i++) out.push(sub[i]);
        }
      }
    } else {
      out.push(`${pad}${k}:`);
      out.push(...yamlLines(v, indent + 1));
    }
  }
  return out;
}

export function toYaml(obj) {
  const header =
    '# publiccode.yml — generated by gen-publiccode.mjs (' + SPEC_REF + ')\n' +
    '# Doctrine: hidden engine · agents-not-people · claim<=proof · No Password Custody.\n';
  return header + yamlLines(obj, 0).join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// --verify (OSS-0-03): regenerate to memory from the SAME on-disk inputs and
// diff byte-for-byte against the committed publiccode.yml. Detects drift
// between the repo's actual state (LICENSE/README/sbom.json) and what was
// last committed, without ever writing to disk. Read-only, offline.
// ---------------------------------------------------------------------------

// name/url/x-k0nsult.status/branch are re-derived from the EXISTING file's own
// deterministic (single-quoted, 2-space-indent) YAML shape — see toYaml()/
// yamlLines() above. This tool stays zero-dependency (no YAML parser); the
// extraction only needs to be as general as the output this tool itself
// produces, never arbitrary hand-edited YAML.
export function extractVerifyParams(ymlText) {
  const name = /^name: '([^']*)'$/m.exec(ymlText)?.[1];
  const url = /^url: '([^']*)'$/m.exec(ymlText)?.[1];
  const status = /^ {2}status: '([^']*)'$/m.exec(ymlText)?.[1];
  const branch = /\/blob\/([^/]+)\/sbom\.json'$/m.exec(ymlText)?.[1] || 'main';
  return { name, url, status, branch };
}

/**
 * verifyPubliccode(root, outPath) => { ok: boolean, reason?: string, expected?: string, actual?: string }
 * Regenerates publiccode.yml from --root inputs using the params embedded in
 * the file already at outPath, and compares byte-for-byte.
 */
export function verifyPubliccode(root, outPath) {
  const existingBuf = readIfExists(outPath);
  if (!existingBuf) {
    return { ok: false, reason: `no existing file to verify at ${outPath} (nothing committed yet)` };
  }
  const existing = existingBuf.toString('utf8');
  const params = extractVerifyParams(existing);
  if (!params.name || !params.url || !params.status) {
    return { ok: false, reason: 'could not extract name/url/x-k0nsult.status from existing publiccode.yml — not in the expected generated shape' };
  }
  const inputs = readRepo(root);
  let regenerated;
  try {
    const { publiccode } = generate(inputs, { repo: params.name, url: params.url, branch: params.branch, status: params.status });
    regenerated = toYaml(publiccode);
  } catch (e) {
    return { ok: false, reason: `regeneration failed: ${e.name || 'Error'}: ${e.message}` };
  }
  if (regenerated !== existing) {
    return { ok: false, reason: 'regenerated publiccode.yml differs from the committed file (drift detected)', expected: existing, actual: regenerated };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// --config / --emit-index (OSS-0-10): iterate generator.config.yml (OSS-0-09)
// and emit ONE aggregated index.json (SPEC SS4.2). Read-only wrt every repo
// it visits — never writes publiccode.yml into a sibling repo, only reads
// LICENSE/README/sbom.json from it (same contract as --root elsewhere in
// this file). Offline, deterministic.
//
// generator.config.yml is a hand-authored config file (not this tool's own
// generated output), so it uses bare/unquoted scalars and trailing `#`
// comments — a different shape than the single-quoted, comment-free YAML
// this tool itself emits. parseConfigYaml() is scoped to that shape only.
// ---------------------------------------------------------------------------

function stripTrailingComment(line) {
  // A " #" (space then hash) outside of a quoted string starts a trailing
  // comment. This config's values never contain "#", so a plain search is
  // sufficient and avoids a false-positive on URLs (which use "://", not "#").
  const i = line.indexOf(' #');
  return i === -1 ? line : line.slice(0, i);
}

export function parseConfigYaml(text) {
  const raw = String(text).split(/\r?\n/);
  const lines = [];
  for (const rawLine of raw) {
    const noComment = /^\s*#/.test(rawLine) ? '' : stripTrailingComment(rawLine);
    if (noComment.trim() === '') continue;
    const indent = noComment.match(/^ */)[0].length;
    lines.push({ indent, text: noComment.slice(indent).trimEnd() });
  }
  let pos = 0;

  function parseScalar(s) {
    const t = s.trim();
    if (t === '' || t === 'null' || t === '~') return null;
    if (t === 'true') return true;
    if (t === 'false') return false;
    const q = /^'(.*)'$/.exec(t) || /^"(.*)"$/.exec(t);
    if (q) return q[1];
    return t; // bare scalar (URLs, names, enum values)
  }

  function parseKV(line) {
    const i = line.indexOf(':');
    if (i === -1) return null;
    return { key: line.slice(0, i).trim(), rest: line.slice(i + 1).trim() };
  }

  function parseValue(indent) {
    if (pos >= lines.length || lines[pos].indent < indent) return null;
    return lines[pos].text.startsWith('- ') ? parseList(indent) : parseMap(indent);
  }

  function parseMap(indent) {
    const obj = {};
    while (pos < lines.length && lines[pos].indent === indent && !lines[pos].text.startsWith('- ')) {
      const kv = parseKV(lines[pos].text);
      pos++;
      if (!kv) continue;
      obj[kv.key] = kv.rest === ''
        ? ((pos < lines.length && lines[pos].indent > indent) ? parseValue(lines[pos].indent) : null)
        : parseScalar(kv.rest);
    }
    return obj;
  }

  function parseList(indent) {
    const arr = [];
    while (pos < lines.length && lines[pos].indent === indent && lines[pos].text.startsWith('- ')) {
      const rest = lines[pos].text.slice(2);
      pos++;
      const kv = parseKV(rest);
      if (!kv) { arr.push(parseScalar(rest)); continue; }
      const item = {};
      item[kv.key] = kv.rest === ''
        ? ((pos < lines.length && lines[pos].indent > indent) ? parseValue(lines[pos].indent) : null)
        : parseScalar(kv.rest);
      while (pos < lines.length && lines[pos].indent === indent + 2 && !lines[pos].text.startsWith('- ')) {
        const kv2 = parseKV(lines[pos].text);
        pos++;
        if (!kv2) continue;
        item[kv2.key] = kv2.rest === ''
          ? ((pos < lines.length && lines[pos].indent > indent + 2) ? parseValue(lines[pos].indent) : null)
          : parseScalar(kv2.rest);
      }
      arr.push(item);
    }
    return arr;
  }

  return parseMap(0);
}

// Build one index.json entry for a repo listed in generator.config.yml.
// NEVER throws for an unprovable/undecided repo — degrades to an honest GAP
// entry instead, so one missing decision does not abort the whole run
// (claim <= proof applies to the AGGREGATOR too: an index that silently
// drops a repo it could not process would itself be an overclaim by omission).
export function buildConfigEntry(repoCfg, configDir) {
  const url = repoCfg.url;
  if (repoCfg.not_yet_published === true) {
    return {
      name: repoCfg.name,
      url,
      publiccodeUrl: undefined,
      status: 'REPO_ONLY',
      evidenceClass: 'GAP',
      evidenceReason: 'not yet published to GitHub — publication is human-gated (see OSS-1-14)',
      sbom: { present: false },
      not_published: true,
      doctrine: { hiddenEngine: true, agentsNotPeople: true, chainIsTrustLayer: true, passwordCustody: 'none' },
    };
  }
  if (!repoCfg.status) {
    return {
      name: repoCfg.name,
      url,
      publiccodeUrl: `${url}/blob/main/publiccode.yml`,
      status: undefined,
      evidenceClass: 'GAP',
      evidenceReason: 'x-k0nsult.status not yet decided by the operator (WYMAGA_ACK: TAK, see the matching Fala 1 task)',
      sbom: { present: false },
      doctrine: { hiddenEngine: true, agentsNotPeople: true, chainIsTrustLayer: true, passwordCustody: 'none' },
    };
  }
  const root = path.resolve(configDir, repoCfg.local_path || '.');
  const inputs = readRepo(root);
  const { entry } = generate(inputs, { repo: repoCfg.name, url, status: repoCfg.status });
  return entry;
}

export function emitIndex(configPath, outPath) {
  const configDir = path.dirname(path.resolve(configPath));
  const config = parseConfigYaml(fs.readFileSync(configPath, 'utf8'));
  const repos = Array.isArray(config.repos) ? config.repos : [];
  if (repos.length === 0) throw new InputError(`generator.config.yml at ${configPath} has no repos: [...] entries`);
  const entries = repos.map((r) => buildConfigEntry(r, configDir));
  const index = buildIndex(entries);
  fs.writeFileSync(outPath, JSON.stringify(index, null, 2) + '\n');
  return index;
}

// Build (or merge into) the aggregated index.json wrapper.
export function buildIndex(entries, generatedAt) {
  return {
    indexVersion: '1.0',
    generatedAt: generatedAt || new Date().toISOString(),
    generator: { name: 'publiccode-generator', version: GENERATOR_VERSION, specRef: SPEC_REF },
    repos: entries,
  };
}

function mergeIndex(indexPath, entry, generatedAt) {
  let existing = null;
  const buf = readIfExists(indexPath);
  if (buf) { try { existing = JSON.parse(buf.toString('utf8')); } catch { existing = null; } }
  const repos = existing && Array.isArray(existing.repos) ? existing.repos : [];
  const idx = repos.findIndex((r) => r && r.name === entry.name);
  if (idx >= 0) repos[idx] = entry; else repos.push(entry); // replace-by-name (append-only family)
  return buildIndex(repos, generatedAt);
}

// ---------------------------------------------------------------------------
// Self-test — the proof of function. Built-in fixtures, zero external files.
// ---------------------------------------------------------------------------

// Minimal but real Apache-2.0 header (enough for detectSpdx).
const FIXTURE_LICENSE =
  '                                 Apache License\n' +
  '                           Version 2.0, January 2004\n' +
  '                        http://www.apache.org/licenses/\n';

function fixtureSbom() {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: '2026-07-19T09:00:00.000Z',
      component: { type: 'application', name: 'fixture-repo', version: '0.1.0' },
    },
    components: [{ type: 'file', name: 'README.md', hashes: [{ alg: 'SHA-256', content: 'a'.repeat(64) }] }],
  };
}

function makeTmpDir() {
  const base = process.env.TMPDIR || process.env.TEMP || process.env.TMP || '.';
  return fs.mkdtempSync(path.join(base, 'genpc-selftest-'));
}

function runSelftest() {
  const results = [];
  const ok = (name) => results.push({ name, pass: true });
  const fail = (name, detail) => results.push({ name, pass: false, detail });
  const dirs = [];

  try {
    // --- POSITIVE 1: full fixture (LICENSE+sbom+README) => DOWOD, all fields --
    try {
      const dir = makeTmpDir(); dirs.push(dir);
      fs.writeFileSync(path.join(dir, 'LICENSE'), FIXTURE_LICENSE);
      fs.writeFileSync(path.join(dir, 'sbom.json'), JSON.stringify(fixtureSbom(), null, 2));
      fs.writeFileSync(path.join(dir, 'README.md'),
        '# fixture-repo\n\nEvidence-first EU transparency surface for the shield.\n');

      const inputs = readRepo(dir);
      const { publiccode, entry } = generate(inputs, { repo: 'k0nsult-eu-shield', status: 'REPO_ONLY' });

      // required publiccode fields
      if (publiccode.publiccodeYmlVersion !== '0.4') throw new Error('bad version');
      if (publiccode.name !== 'k0nsult-eu-shield') throw new Error('bad name');
      if (publiccode.url !== 'https://github.com/0n40i4/k0nsult-eu-shield') throw new Error('bad url');
      if (publiccode.legal.license !== 'Apache-2.0') throw new Error('license not Apache-2.0');
      if (!publiccode.description.en.shortDescription) throw new Error('missing description');
      const x = publiccode['x-k0nsult'];
      if (x.evidence_class !== 'DOWOD') throw new Error(`expected DOWOD, got ${x.evidence_class}`);
      if (x.status !== 'REPO_ONLY') throw new Error(`expected status REPO_ONLY, got ${x.status}`);
      if (!HASH_RE.test(x.manifest.hash)) throw new Error('bad manifest hash');
      if (!HASH_RE.test(x.sbom.hash)) throw new Error('bad sbom hash');
      if (!x.sbom.url || !/sbom\.json$/.test(x.sbom.url)) throw new Error('missing sbom-link');
      if (x.doctrine.password_custody !== 'none') throw new Error('doctrine password_custody');
      if (x.provenance_chain[0].prev !== null) throw new Error('genesis prev must be null');
      // required index entry fields
      if (entry.evidenceClass !== 'DOWOD') throw new Error('entry not DOWOD');
      if (entry.status !== 'REPO_ONLY') throw new Error('entry status');
      if (!HASH_RE.test(entry.manifestHash)) throw new Error('entry manifestHash');
      if (entry.sbom.present !== true || !HASH_RE.test(entry.sbom.hash)) throw new Error('entry sbom');
      // YAML round-trips to a non-empty string, no engine leak
      const yml = toYaml(publiccode);
      if (!/publiccodeYmlVersion: '0\.4'/.test(yml)) throw new Error('yaml malformed');
      ok('positive: full fixture => DOWOD with all required fields');
    } catch (e) { fail('positive: full fixture => DOWOD with all required fields', e.message); }

    // --- POSITIVE 2: deterministic manifest hash (order-independent) ----------
    try {
      const h1 = manifestHash({ b: 1, a: [3, { y: 2, x: 1 }] });
      const h2 = manifestHash({ a: [3, { x: 1, y: 2 }], b: 1 });
      if (h1 !== h2) throw new Error('manifest hash not order-independent');
      if (!HASH_RE.test(h1)) throw new Error('bad hash format');
      ok('positive: manifest hash is deterministic & canonical');
    } catch (e) { fail('positive: manifest hash is deterministic & canonical', e.message); }

    // --- NEGATIVE 1: no sbom.json => GAP, sbom.present=false, NOT DOWOD -------
    try {
      const dir = makeTmpDir(); dirs.push(dir);
      fs.writeFileSync(path.join(dir, 'LICENSE'), FIXTURE_LICENSE);
      fs.writeFileSync(path.join(dir, 'README.md'), '# r\n\nNo SBOM here yet.\n');
      const inputs = readRepo(dir);
      const { publiccode, entry } = generate(inputs, { repo: 'no-sbom-repo', status: 'ROADMAP' });
      if (publiccode['x-k0nsult'].evidence_class === 'DOWOD') throw new Error('must not claim DOWOD without SBOM');
      if (entry.evidenceClass !== 'GAP') throw new Error(`expected GAP, got ${entry.evidenceClass}`);
      if (entry.sbom.present !== false) throw new Error('sbom.present must be false');
      ok('negative: missing SBOM => GAP (claim <= proof, no false DOWOD)');
    } catch (e) { fail('negative: missing SBOM => GAP (claim <= proof, no false DOWOD)', e.message); }

    // --- NEGATIVE 2: unrecognised LICENSE + sbom => not DOWOD ------------------
    try {
      const dir = makeTmpDir(); dirs.push(dir);
      fs.writeFileSync(path.join(dir, 'LICENSE'), 'All rights reserved. Proprietary.\n');
      fs.writeFileSync(path.join(dir, 'sbom.json'), JSON.stringify(fixtureSbom()));
      const inputs = readRepo(dir);
      const { publiccode } = generate(inputs, { repo: 'proprietary-repo', status: 'REPO_ONLY' });
      if (publiccode['x-k0nsult'].evidence_class === 'DOWOD') {
        throw new Error('DOWOD claimed without a recognised SPDX license');
      }
      ok('negative: unrecognised license => not DOWOD');
    } catch (e) { fail('negative: unrecognised license => not DOWOD', e.message); }

    // --- NEGATIVE 3: forge DOWOD without sbom hash => validator FAILS (V1) -----
    try {
      const forged = {
        publiccodeYmlVersion: '0.4', name: 'x', url: 'https://github.com/0n40i4/x',
        legal: { license: 'Apache-2.0' },
        description: { en: { shortDescription: 'x' } },
        'x-k0nsult': {
          status: 'REPO_ONLY',
          evidence_class: 'DOWOD',
          manifest: { hash: 'sha256:' + 'a'.repeat(64) },
          sbom: { present: false },
        },
      };
      let threw = false;
      try { validatePubliccode(forged); } catch (e) { threw = e instanceof ValidationError; }
      if (!threw) throw new Error('forged DOWOD without sbom hash was NOT rejected');
      ok('negative: DOWOD without sbom.hash => FAIL (V1 claim <= proof)');
    } catch (e) { fail('negative: DOWOD without sbom.hash => FAIL (V1 claim <= proof)', e.message); }

    // --- NEGATIVE 3b: missing status => InputError (--status is required) -----
    try {
      let threw = false;
      try { generate({ sbom: null, sbomBuf: null, description: 'd' }, { repo: 'x' }); }
      catch (e) { threw = e instanceof InputError; }
      if (!threw) throw new Error('missing --status was NOT rejected');
      let threw2 = false;
      try { generate({ sbom: null, sbomBuf: null, description: 'd' }, { repo: 'x', status: 'NOT_A_REAL_STATUS' }); }
      catch (e) { threw2 = e instanceof InputError; }
      if (!threw2) throw new Error('unrecognised --status value was NOT rejected');
      ok('negative: missing/invalid --status => InputError (never defaulted)');
    } catch (e) { fail('negative: missing/invalid --status => InputError (never defaulted)', e.message); }

    // --- NEGATIVE 4: PII in output => DoctrineError (V4 agents-not-people) -----
    for (const [label, poison] of [
      ['email value', { legal: { mainCopyrightOwner: 'contact jan@example.com' } }],
      ['pesel value', { note: 'id 00000000000 leaked' }],
      ['person key', { maintenance: { contacts: [{ email: 'x@y.z' }] } }],
    ]) {
      try {
        let threw = false;
        try { assertNoDoctrineLeak(poison); } catch (e) { threw = e instanceof DoctrineError; }
        if (!threw) throw new Error(`PII (${label}) was NOT rejected`);
        ok(`negative: PII in output (${label}) => FAIL (agents-not-people)`);
      } catch (e) { fail(`negative: PII in output (${label}) => FAIL (agents-not-people)`, e.message); }
    }

    // --- NEGATIVE 5: hidden-engine leak => DoctrineError (V3) ------------------
    try {
      const leak = { description: { en: { shortDescription: 'see https://k0nsult.cloud/api/send' } } };
      let threw = false;
      try { assertNoDoctrineLeak(leak); } catch (e) { threw = e instanceof DoctrineError; }
      if (!threw) throw new Error('engine path leak was NOT rejected');
      // and a BARE domain mention must NOT trip the guard (no false positive)
      assertNoDoctrineLeak({ txt: 'the k0nsult.cloud engine is not included' });
      ok('negative: engine path/url leak => FAIL, bare mention OK (V3 hidden engine)');
    } catch (e) { fail('negative: engine path/url leak => FAIL, bare mention OK (V3 hidden engine)', e.message); }

    // --- NEGATIVE 6: bad hash format => validator FAILS (V5) -------------------
    try {
      const bad = {
        name: 'x', url: 'https://github.com/0n40i4/x', publiccodeUrl: 'https://github.com/0n40i4/x/y',
        evidenceClass: 'GAP', manifestHash: 'sha256:NOTHEX', sbom: { present: false },
      };
      let threw = false;
      try { validateEntry(bad); } catch (e) { threw = e instanceof ValidationError; }
      if (!threw) throw new Error('bad hash format was NOT rejected');
      ok('negative: malformed hash => FAIL (V5 hash format)');
    } catch (e) { fail('negative: malformed hash => FAIL (V5 hash format)', e.message); }

    // --- POSITIVE 3: --verify => ok=true on an unmodified generated file ------
    try {
      const dir = makeTmpDir(); dirs.push(dir);
      fs.writeFileSync(path.join(dir, 'LICENSE'), FIXTURE_LICENSE);
      fs.writeFileSync(path.join(dir, 'sbom.json'), JSON.stringify(fixtureSbom(), null, 2));
      fs.writeFileSync(path.join(dir, 'README.md'), '# fixture-repo\n\nVerify-mode fixture.\n');
      const inputs = readRepo(dir);
      const { publiccode } = generate(inputs, { repo: 'verify-fixture', status: 'CONTROLLED_POC' });
      const outPath = path.join(dir, 'publiccode.yml');
      fs.writeFileSync(outPath, toYaml(publiccode));
      const result = verifyPubliccode(dir, outPath);
      if (result.ok !== true) throw new Error(`expected ok=true, got reason: ${result.reason}`);
      ok('positive: --verify matches an unmodified generated publiccode.yml');
    } catch (e) { fail('positive: --verify matches an unmodified generated publiccode.yml', e.message); }

    // --- NEGATIVE 3c: --verify detects drift when repo content changes but
    // publiccode.yml was not regenerated (the actual failure mode this closes:
    // "publiccode.yml can drift from the real repo state undetected") ---------
    try {
      const dir = makeTmpDir(); dirs.push(dir);
      fs.writeFileSync(path.join(dir, 'LICENSE'), FIXTURE_LICENSE);
      fs.writeFileSync(path.join(dir, 'sbom.json'), JSON.stringify(fixtureSbom(), null, 2));
      fs.writeFileSync(path.join(dir, 'README.md'), '# fixture-repo\n\nVerify-mode fixture.\n');
      const inputs = readRepo(dir);
      const { publiccode } = generate(inputs, { repo: 'verify-fixture', status: 'CONTROLLED_POC' });
      const outPath = path.join(dir, 'publiccode.yml');
      fs.writeFileSync(outPath, toYaml(publiccode));
      // Repo content changes (new SBOM component => new manifest hash) but
      // publiccode.yml is NOT regenerated — this is the real drift scenario.
      const changedSbom = fixtureSbom();
      changedSbom.components.push({ type: 'file', name: 'CHANGELOG.md', hashes: [{ alg: 'SHA-256', content: 'b'.repeat(64) }] });
      fs.writeFileSync(path.join(dir, 'sbom.json'), JSON.stringify(changedSbom, null, 2));
      const result = verifyPubliccode(dir, outPath);
      if (result.ok !== false) throw new Error('drift was NOT detected after sbom.json changed underneath a stale publiccode.yml');
      ok('negative: --verify detects drift when repo content changes but publiccode.yml is stale');
    } catch (e) { fail('negative: --verify detects drift when repo content changes but publiccode.yml is stale', e.message); }

    // --- NEGATIVE 3d: --verify with no existing file => ok=false, no throw ----
    try {
      const dir = makeTmpDir(); dirs.push(dir);
      const result = verifyPubliccode(dir, path.join(dir, 'publiccode.yml'));
      if (result.ok !== false) throw new Error('missing file should not verify as ok');
      if (!/no existing file/.test(result.reason || '')) throw new Error(`unexpected reason: ${result.reason}`);
      ok('negative: --verify with no existing publiccode.yml => ok=false, clear reason');
    } catch (e) { fail('negative: --verify with no existing publiccode.yml => ok=false, clear reason', e.message); }

    // --- POSITIVE 4: parseConfigYaml handles bare scalars + trailing comments -
    try {
      const cfgText = [
        'repos:',
        '  - name: repo-a',
        '    url: https://github.com/0n40i4/repo-a',
        '    local_path: .',
        '    status: GATED   # trailing comment, must be stripped',
        '    not_yet_published: true',
        '  - name: repo-b',
        '    url: https://github.com/0n40i4/repo-b',
        '    local_path: ../repo-b',
        '    status: null',
      ].join('\n');
      const cfg = parseConfigYaml(cfgText);
      if (!Array.isArray(cfg.repos) || cfg.repos.length !== 2) throw new Error('expected 2 repo entries');
      if (cfg.repos[0].status !== 'GATED') throw new Error(`trailing comment not stripped: got status=${JSON.stringify(cfg.repos[0].status)}`);
      if (cfg.repos[0].not_yet_published !== true) throw new Error('bare boolean "true" not parsed');
      if (cfg.repos[1].status !== null) throw new Error('bare "null" not parsed as null');
      if (cfg.repos[1].url !== 'https://github.com/0n40i4/repo-b') throw new Error('bare URL scalar mangled');
      ok('positive: parseConfigYaml strips trailing comments and parses bare scalars');
    } catch (e) { fail('positive: parseConfigYaml strips trailing comments and parses bare scalars', e.message); }

    // --- POSITIVE 5: emitIndex end-to-end over a 3-repo fixture config --------
    // (1 normal DOWOD-capable repo, 1 not_yet_published, 1 status:null) proves
    // the aggregator degrades gracefully instead of aborting on one bad repo.
    try {
      const base = makeTmpDir(); dirs.push(base);
      const repoDir = path.join(base, 'repo-ok');
      fs.mkdirSync(repoDir);
      fs.writeFileSync(path.join(repoDir, 'LICENSE'), FIXTURE_LICENSE);
      fs.writeFileSync(path.join(repoDir, 'sbom.json'), JSON.stringify(fixtureSbom(), null, 2));
      fs.writeFileSync(path.join(repoDir, 'README.md'), '# repo-ok\n\nFixture.\n');

      const cfgPath = path.join(base, 'generator.config.yml');
      fs.writeFileSync(cfgPath, [
        'repos:',
        '  - name: repo-ok',
        '    url: https://github.com/0n40i4/repo-ok',
        '    local_path: repo-ok',
        '    status: CONTROLLED_POC',
        '  - name: repo-unpublished',
        '    url: https://github.com/0n40i4/repo-unpublished',
        '    local_path: does-not-exist',
        '    status: RESEARCH_LAYER',
        '    not_yet_published: true',
        '  - name: repo-undecided',
        '    url: https://github.com/0n40i4/repo-undecided',
        '    local_path: does-not-exist',
        '    status: null',
      ].join('\n'));

      const outPath = path.join(base, 'index.json');
      const index = emitIndex(cfgPath, outPath);
      if (index.repos.length !== 3) throw new Error(`expected 3 entries, got ${index.repos.length}`);
      if (index.repos[0].evidenceClass !== 'DOWOD') throw new Error('repo-ok should be DOWOD');
      if (index.repos[1].evidenceClass !== 'GAP' || index.repos[1].not_published !== true) throw new Error('repo-unpublished should be GAP + not_published:true');
      if (index.repos[2].evidenceClass !== 'GAP') throw new Error('repo-undecided (status:null) should be GAP');
      const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      if (!Array.isArray(written.repos) || written.repos.length !== 3) throw new Error('index.json on disk does not match in-memory result');
      if (written.indexVersion !== '1.0') throw new Error('indexVersion missing/wrong on disk');
      ok('positive: emitIndex aggregates 3 repos (1 DOWOD, 2 honest GAP), writes valid index.json');
    } catch (e) { fail('positive: emitIndex aggregates 3 repos (1 DOWOD, 2 honest GAP), writes valid index.json', e.message); }

    // --- NEGATIVE 8: --emit-index with an empty repos: list => InputError -----
    try {
      const base = makeTmpDir(); dirs.push(base);
      const cfgPath = path.join(base, 'generator.config.yml');
      fs.writeFileSync(cfgPath, 'repos: []\n');
      let threw = false;
      try { emitIndex(cfgPath, path.join(base, 'index.json')); }
      catch (e) { threw = e instanceof InputError; }
      if (!threw) throw new Error('empty repos: list was NOT rejected');
      ok('negative: emitIndex with an empty repos: list => InputError');
    } catch (e) { fail('negative: emitIndex with an empty repos: list => InputError', e.message); }

    // --- NEGATIVE 7: missing --root / repo => InputError ----------------------
    try {
      let threw = false;
      try { readRepo(path.join(makeTmpDir(), 'does-not-exist')); }
      catch (e) { threw = e instanceof InputError; }
      if (!threw) throw new Error('missing dir was NOT rejected');
      let threw2 = false;
      try { generate({ sbom: null, sbomBuf: null, description: 'd' }, {}); }
      catch (e) { threw2 = e instanceof InputError; }
      if (!threw2) throw new Error('missing repo name was NOT rejected');
      ok('negative: missing root/repo => InputError');
    } catch (e) { fail('negative: missing root/repo => InputError', e.message); }
  } finally {
    for (const d of dirs) { try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* ignore */ } }
  }

  const passed = results.filter((r) => r.pass).length;
  const total = results.length;
  for (const r of results) {
    process.stdout.write(`[${r.pass ? 'PASS' : 'FAIL'}] ${r.name}${r.pass ? '' : ' :: ' + r.detail}\n`);
  }
  process.stdout.write(`\ngen-publiccode selftest: ${passed}/${total} passed\n`);
  return passed === total ? 0 : 1;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const HELP = `gen-publiccode.mjs — publiccode.yml + index.json generator (${SPEC_REF})

  node gen-publiccode.mjs --root <repoDir> --status <${STATUS_CLASSES.join('|')}>
                          [--out publiccode.yml] [--index index.json]
                          [--repo <name>] [--url <https url>] [--stdout]
  node gen-publiccode.mjs --root <repoDir> --verify [--out publiccode.yml]
                          regenerate in-memory from --root and diff byte-for-byte
                          against the existing file; exit 1 on drift, no write.
  node gen-publiccode.mjs --config generator.config.yml --emit-index --out index.json
                          iterate every repo in the config (OSS-0-09) and emit ONE
                          aggregated index.json (SPEC SS4.2). Read-only wrt every
                          repo visited. Undecided/unpublished repos degrade to an
                          honest GAP entry instead of aborting the whole run.
  node gen-publiccode.mjs --selftest    built-in fixture (positive + NEGATIVE), exit 0/1
  node gen-publiccode.mjs --help

Reads LICENSE / NOTICE / README / sbom.json from --root; emits publiccode.yml (v0.4 +
x-k0nsult) and an index.json entry. --status is REQUIRED and never defaulted (claim
<= proof — SPEC SS4.1.1); a missing/unrecognised value is a hard InputError (exit 2).
Doctrine: hidden engine, agents-not-people, claim<=proof, No Password Custody (this
tool NEVER signs). Read-only, offline.
Exit: 0 ok · 1 validation/drift · 2 missing input · 3 doctrine leak (PII / engine).`;

function parseArgs(args) {
  const o = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--stdout' || a === '--verify' || a === '--emit-index') o[a.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = true;
    else if (a.startsWith('--')) { o[a.slice(2)] = args[i + 1]; i++; }
  }
  return o;
}

function main(argv) {
  const args = argv.slice(2);
  if (args.includes('--selftest')) process.exit(runSelftest());
  if (args.includes('--help') || args.includes('-h') || args.length === 0) {
    process.stdout.write(HELP + '\n');
    process.exit(0);
  }

  const o = parseArgs(args);
  try {
    if (o.emitIndex) {
      if (!o.config) throw new InputError('--config <generator.config.yml> is required with --emit-index');
      const outPath = o.out || 'index.json';
      const index = emitIndex(o.config, outPath);
      process.stdout.write(`wrote ${outPath} (${index.repos.length} repo(s))\n`);
      process.exit(0);
    }

    if (!o.root) throw new InputError('--root <repoDir> is required');

    if (o.verify) {
      const outPath = o.out || path.join(o.root, 'publiccode.yml');
      const result = verifyPubliccode(o.root, outPath);
      if (result.ok) {
        process.stdout.write(`OK — ${outPath} matches regeneration from current repo state.\n`);
        process.exit(0);
      } else {
        process.stderr.write(`DRIFT — ${outPath}: ${result.reason}\n`);
        process.exit(1);
      }
    }

    const repo = o.repo || path.basename(path.resolve(o.root));
    const inputs = readRepo(o.root);
    const { publiccode, entry } = generate(inputs, { repo, url: o.url, branch: o.branch, status: o.status });
    const yml = toYaml(publiccode);

    if (o.stdout) {
      process.stdout.write(yml);
      process.stdout.write('\n' + JSON.stringify(entry, null, 2) + '\n');
    } else {
      const outPath = o.out || path.join(o.root, 'publiccode.yml');
      fs.writeFileSync(outPath, yml);
      process.stdout.write(`wrote ${outPath} (evidence_class=${entry.evidenceClass})\n`);
      if (o.index) {
        const idx = mergeIndex(o.index, entry, inputs.sbom && inputs.sbom.metadata && inputs.sbom.metadata.timestamp);
        fs.writeFileSync(o.index, JSON.stringify(idx, null, 2) + '\n');
        process.stdout.write(`wrote ${o.index} (${idx.repos.length} repo(s))\n`);
      }
    }
    process.exit(0);
  } catch (e) {
    process.stderr.write(`${e.name || 'Error'}: ${e.message}\n`);
    if (e instanceof DoctrineError) process.exit(3);
    if (e instanceof InputError) process.exit(2);
    process.exit(1);
  }
}

const invokedDirectly =
  process.argv[1] && (import.meta.url === new URL(`file://${process.argv[1]}`).href ||
    process.argv[1].endsWith('gen-publiccode.mjs'));
if (invokedDirectly) main(process.argv);
