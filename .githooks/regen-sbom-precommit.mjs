#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// regen-sbom-precommit.mjs — K0NSULT EU-SHIELD
//
// Logika wywolywana przez .githooks/pre-commit. Powod istnienia: sbom.json
// wyszedl z synchronizacji z drzewem plikow (NIEZGODNE>0 w `sbom.mjs --verify`)
// wielokrotnie w ekosystemie K0NSULT, bo regen jest recznym krokiem latwym do
// pominiecia miedzy "zmien plik" a "git commit". Ten hook zamyka luke LOKALNIE,
// zanim CI (.github/workflows/verify.yml) w ogole zobaczy push.
//
// Doktryna:
//   - Silnik ukryty: ZERO kodu k0nsult.cloud, ZERO sekretow, ZERO PII.
//   - Nigdy nie blokuje commita z powodu braku sasiedniego klonu k0nsult-tools —
//     tylko ostrzega. CI i tak zlapie rozjazd (`verify.yml`), wiec brak lokalnego
//     narzedzia degraduje do GAP (widoczny), nie do false-negative (ukryty).
//   - Node >=18, ZERO zaleznosci zewnetrznych, offline, deterministyczne.
//
// Kontrakt z CONTRIBUTING.md ("Supply chain (SBOM)"):
//   node ../k0nsult-tools/sbom.mjs --root . --out sbom.json

import { existsSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

function repoRoot() {
  const r = spawnSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' });
  if (r.status !== 0) {
    console.error('[sbom-precommit] nie mozna ustalic korzenia repo (git rev-parse) — pomijam.');
    process.exit(0);
  }
  return r.stdout.trim();
}

const ROOT = repoRoot();
const GENERATOR = path.join(ROOT, '..', 'k0nsult-tools', 'sbom.mjs');
const SBOM = path.join(ROOT, 'sbom.json');

if (!existsSync(GENERATOR)) {
  console.warn(
    '[sbom-precommit] brak ../k0nsult-tools/sbom.mjs (sasiedni klon) — SBOM NIE zostal ' +
    'przeliczony lokalnie. Sklonuj: git clone https://github.com/0n40i4/k0nsult-tools ' +
    '../k0nsult-tools -- CI (.github/workflows/verify.yml) i tak zweryfikuje zgodnosc przy pushu.'
  );
  process.exit(0);
}

const before = existsSync(SBOM) ? readFileSync(SBOM) : null;

const run = spawnSync('node', [GENERATOR, '--root', ROOT, '--out', SBOM], { encoding: 'utf8' });
if (run.status !== 0) {
  console.error('[sbom-precommit] regen sbom.mjs zwrocil blad — commit przerwany:');
  console.error(run.stdout || '');
  console.error(run.stderr || '');
  process.exit(1);
}

const after = readFileSync(SBOM);
if (!before || Buffer.compare(before, after) !== 0) {
  const add = spawnSync('git', ['add', SBOM], { encoding: 'utf8' });
  if (add.status !== 0) {
    console.error('[sbom-precommit] regen ok, ale `git add sbom.json` sie nie udal:', add.stderr || '');
    process.exit(1);
  }
  console.log('[sbom-precommit] sbom.json przeliczony i dolaczony do commita (zmienil sie).');
} else {
  console.log('[sbom-precommit] sbom.json juz aktualny (recompute -> exact match).');
}

process.exit(0);
