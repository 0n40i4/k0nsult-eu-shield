#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// a11y-check.mjs — K0NSULT EU-SHIELD
// Walidator dostepnosci etykiety art.50 AI Act (subset of WCAG 2.0 Level A (NOT full WCAG 2.2 AA — see KNOWN-LIMITATIONS.md)).
//
// Doktryna:
//   - Silnik ukryty: ZERO kodu k0nsult.cloud, ZERO sekretow, ZERO PII.
//   - claim <= proof: kazda naruszona regula = konkretny, sprawdzalny finding.
//   - No Password Custody: narzedzie nie generuje/nie przechowuje/nie prosi o klucz.
//   - Node >=18, ZERO zaleznosci zewnetrznych, offline, deterministyczne.
//
// API:
//   check(widgetMeta) => { ok: boolean, violations: Array<{rule, message, wcag, severity}> }
//
// widgetMeta (opis etykiety "to jest AI", NIE kod silnika):
//   {
//     aria_role:          string  // rola ARIA, np. "note" / "status" / "region"
//     aria_label:         string  // tekst dla czytnika ekranu (niepusty)
//     keyboard_focusable: boolean // element osiagalny z klawiatury (true)
//     non_colour_only:    boolean // etykieta NIE polega tylko na kolorze (true)
//     text_alternative:   string  // alternatywa tekstowa (niepusta)
//   }

const RULES = Object.freeze({
  ARIA_ROLE: {
    rule: 'aria_role',
    wcag: 'WCAG 2.2 - 4.1.2 Name, Role, Value / EN 301 549 9.4.1.2',
    message: 'Brak aria_role — element etykiety art.50 musi eksponowac role ARIA czytnikom ekranu.'
  },
  ARIA_LABEL: {
    rule: 'aria_label',
    wcag: 'WCAG 2.2 - 1.1.1 / 4.1.2 / EN 301 549 9.1.1.1',
    message: 'Brak aria_label — czytnik ekranu nie ma dostepnej nazwy dla etykiety "to jest AI".'
  },
  KEYBOARD_FOCUSABLE: {
    rule: 'keyboard_focusable',
    wcag: 'WCAG 2.2 - 2.1.1 Keyboard / EN 301 549 9.2.1.1',
    message: 'keyboard_focusable=false — etykieta nieosiagalna z klawiatury (bariera dla nawigacji bez myszy).'
  },
  NON_COLOUR_ONLY: {
    rule: 'non_colour_only',
    wcag: 'WCAG 2.2 - 1.4.1 Use of Color / EN 301 549 9.1.4.1',
    message: 'non_colour_only=false — etykieta polega WYLACZNIE na kolorze; niedostepna dla daltonistow/czytnikow.'
  },
  TEXT_ALTERNATIVE: {
    rule: 'text_alternative',
    wcag: 'WCAG 2.2 - 1.1.1 Non-text Content / EN 301 549 9.1.1.1',
    message: 'Brak text_alternative — brak alternatywy tekstowej dla oznaczenia AI.'
  },
  SHAPE: {
    rule: 'input',
    wcag: 'N/A',
    message: 'widgetMeta musi byc obiektem (nie null/tablica/prymityw).'
  }
});

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// H9: roles that REMOVE the element from the accessibility tree — never valid for a visible
// art.50 disclosure label (a screen reader would not announce it).
const HIDING_ROLES = new Set(['presentation', 'none']);
// Pragmatic allowlist of ARIA roles usable for a visible AI-disclosure label. A garbage role
// (e.g. "banana") is not a real role and is not exposed meaningfully → reject.
const USABLE_ROLES = new Set([
  'status', 'note', 'alert', 'region', 'img', 'complementary', 'contentinfo',
  'mark', 'tooltip', 'group', 'definition', 'term', 'log', 'timer', 'article',
  'banner', 'heading', 'caption',
]);
function isUsableAriaRole(v) {
  const r = String(v).trim().toLowerCase();
  if (HIDING_ROLES.has(r)) return false;
  return USABLE_ROLES.has(r);
}

/**
 * Waliduje metadane etykiety art.50 wg subset of WCAG 2.0 Level A (NOT full WCAG 2.2 AA — see KNOWN-LIMITATIONS.md).
 * @param {object} widgetMeta
 * @returns {{ok: boolean, violations: Array<{rule:string,message:string,wcag:string,severity:string}>}}
 */
export function check(widgetMeta) {
  const violations = [];

  if (widgetMeta === null || typeof widgetMeta !== 'object' || Array.isArray(widgetMeta)) {
    violations.push({ ...RULES.SHAPE, severity: 'error' });
    return { ok: false, violations };
  }

  if (!isNonEmptyString(widgetMeta.aria_role)) {
    violations.push({ ...RULES.ARIA_ROLE, severity: 'error' });
  } else if (!isUsableAriaRole(widgetMeta.aria_role)) {
    violations.push({
      rule: 'aria_role',
      wcag: 'WCAG 2.2 - 4.1.2 Name, Role, Value / EN 301 549 9.4.1.2',
      message: `aria_role "${widgetMeta.aria_role}" nie eksponuje elementu czytnikowi: rola ukrywajaca (presentation/none) lub nieznana (H9).`,
      severity: 'error',
    });
  }
  if (!isNonEmptyString(widgetMeta.aria_label)) {
    violations.push({ ...RULES.ARIA_LABEL, severity: 'error' });
  }
  if (widgetMeta.keyboard_focusable !== true) {
    violations.push({ ...RULES.KEYBOARD_FOCUSABLE, severity: 'error' });
  }
  if (widgetMeta.non_colour_only !== true) {
    violations.push({ ...RULES.NON_COLOUR_ONLY, severity: 'error' });
  }
  if (!isNonEmptyString(widgetMeta.text_alternative)) {
    violations.push({ ...RULES.TEXT_ALTERNATIVE, severity: 'error' });
  }

  return { ok: violations.length === 0, violations };
}

// ---------------------------------------------------------------------------
// SELFTEST — samowystarczalny, wbudowane fixtures (pozytywne I NEGATYWNE).
// ---------------------------------------------------------------------------

function runSelftest() {
  const FULL = Object.freeze({
    aria_role: 'note',
    aria_label: 'Ta tresc zostala wygenerowana przez system sztucznej inteligencji (art. 50 AI Act).',
    keyboard_focusable: true,
    non_colour_only: true,
    text_alternative: 'Oznaczenie AI: tresc generowana automatycznie.'
  });

  const cases = [
    // --- POZYTYWNE ---
    {
      name: 'pelny widget => ok',
      input: FULL,
      expectOk: true,
      expectRules: []
    },
    // --- NEGATYWNE ---
    {
      name: 'brak aria_label => violation',
      input: { ...FULL, aria_label: '' },
      expectOk: false,
      expectRules: ['aria_label']
    },
    {
      name: 'colour_only (non_colour_only=false) => violation',
      input: { ...FULL, non_colour_only: false },
      expectOk: false,
      expectRules: ['non_colour_only']
    },
    {
      name: 'keyboard_focusable=false => violation',
      input: { ...FULL, keyboard_focusable: false },
      expectOk: false,
      expectRules: ['keyboard_focusable']
    },
    // --- NEGATYWNE dodatkowe (brzegowe) ---
    {
      name: 'brak aria_role => violation',
      input: { ...FULL, aria_role: '   ' },
      expectOk: false,
      expectRules: ['aria_role']
    },
    {
      name: 'brak text_alternative => violation',
      input: { ...FULL, text_alternative: undefined },
      expectOk: false,
      expectRules: ['text_alternative']
    },
    {
      name: 'wszystko zle => 5 violations',
      input: { aria_role: '', aria_label: '', keyboard_focusable: false, non_colour_only: false, text_alternative: '' },
      expectOk: false,
      expectRules: ['aria_role', 'aria_label', 'keyboard_focusable', 'non_colour_only', 'text_alternative']
    },
    {
      name: 'null => shape violation, ok=false',
      input: null,
      expectOk: false,
      expectRules: ['input']
    },
    {
      name: 'tablica => shape violation, ok=false',
      input: [],
      expectOk: false,
      expectRules: ['input']
    },
    {
      name: 'keyboard_focusable "true" (string) NIE spelnia (musi byc boolean true)',
      input: { ...FULL, keyboard_focusable: 'true' },
      expectOk: false,
      expectRules: ['keyboard_focusable']
    }
  ];

  let passed = 0;
  let failed = 0;

  for (const c of cases) {
    const res = check(c.input);
    const gotRules = res.violations.map(v => v.rule).sort();
    const wantRules = [...c.expectRules].sort();
    const okMatch = res.ok === c.expectOk;
    const rulesMatch = JSON.stringify(gotRules) === JSON.stringify(wantRules);

    if (okMatch && rulesMatch) {
      passed++;
      console.log(`  PASS: ${c.name}`);
    } else {
      failed++;
      console.log(`  FAIL: ${c.name}`);
      console.log(`        expect ok=${c.expectOk} rules=${JSON.stringify(wantRules)}`);
      console.log(`        got    ok=${res.ok} rules=${JSON.stringify(gotRules)}`);
    }
  }

  console.log(`\n  selftest: ${passed} passed, ${failed} failed (of ${cases.length})`);
  return failed === 0;
}

// CLI entrypoint (ESM): odpal selftest gdy uruchomiono z flaga --selftest.
const invokedDirectly = (() => {
  try {
    return import.meta.url === `file://${process.argv[1]}` ||
           import.meta.url.endsWith(process.argv[1]?.replace(/\\/g, '/') ?? ' ');
  } catch {
    return false;
  }
})();

if (process.argv.includes('--selftest')) {
  const ok = runSelftest();
  process.exit(ok ? 0 : 1);
} else if (invokedDirectly) {
  console.log('a11y-check.mjs — walidator etykiety art.50 (subset of WCAG 2.0 Level A (NOT full WCAG 2.2 AA — see KNOWN-LIMITATIONS.md))');
  console.log('Uzycie: node a11y-check.mjs --selftest');
  console.log('API:    import { check } from "./a11y-check.mjs"; check(widgetMeta)');
  process.exit(0);
}
