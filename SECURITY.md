# Security Policy — k0nsult-eu-shield

This repository is the **open commons half** of a *hidden engine / open commons*
split. It contains the EU regulatory-transparency **surfaces** (static HTML,
specs, SBOM). The proprietary **k0nsult.cloud orchestration engine is NOT in
this repository** and is therefore **explicitly out of scope** for this policy —
see [Scope](#scope) below.

Doctrine that governs every response here: `claim ≤ proof`. A report is treated
as **DOWÓD** (verifiable — reproducible steps, a hash, a link), **GAP** (a real
gap, tracked openly as roadmap), or **NARRACJA** (assertion without proof — not a
violation, but not actioned as a finding). We tell you which bucket your report
landed in.

---

## Reporting a vulnerability

**Do not open a public GitHub issue for a security problem.** Use one of:

1. **GitHub private advisory** (preferred) — the repository's
   *Security → Report a vulnerability* tab (GitHub Security Advisories).
2. **Machine-readable channel** — the contacts published in
   [`docs/security.txt`](docs/security.txt) (RFC 9116).

Please include, where you can:

- affected file(s) / surface / API-contract endpoint,
- reproduction steps or a proof-of-concept (this is what turns a report into
  **DOWÓD**),
- impact you believe it has,
- your handle for **soulbound-reputation** attribution (see
  [`BUG-BOUNTY.md`](BUG-BOUNTY.md)) — or tell us you want to stay anonymous.

**No password custody.** Never send us credentials, private keys, session
tokens, or personal data. We do not want them and will not store them. If a
report requires secrets to reproduce, describe the *shape* of the problem
instead — a redacted PoC is worth more than a real secret.

---

## Scope

### In scope

- The **surfaces** in `surfaces/*.html` — as **static artifacts** in this repo
  (e.g. injected/unsanitized content patterns, leaked secrets or PII committed
  by mistake, broken evidence links, an SBOM that does not match the tree,
  dependency issues declared in `sbom.json`).
- The **specs** (`art50/`, `osor/`, `pilot/`) — where a spec, if implemented as
  written, would mandate an insecure or non-compliant behaviour.
- This repository's **supply chain** (`sbom.json` accuracy, integrity of the
  published files, licence/NOTICE correctness).

### Explicitly OUT of scope (the engine stays hidden)

- **The k0nsult.cloud orchestration engine.** It is proprietary and is **not
  part of this repository**. The surfaces call a small federation API
  (`/api/agents`, `/api/federation/roster`, `/api/scores`, `/api/messages`,
  `/api/send`) — that API is the **integration boundary**, and everything
  *behind* it is out of scope here. Findings against a live k0nsult.cloud
  deployment belong to that operator, not to this open-commons repo.
- **A specific deployment you do not run.** Testing a third party's hosted copy
  of these surfaces without their permission is out of scope and may be illegal.
  Test your **own** fork/instance.
- **The public institutional contacts** embedded in the registry surfaces
  (EU DPA / AI-Office email addresses). These are *public regulatory registry
  data*, not PII, and not a vulnerability.
- Volumetric DoS, social engineering of maintainers, spam/rate-limit reports on
  third-party infrastructure, and automated-scanner output with no PoC
  (**NARRACJA** until reproduced).

If you are unsure which side of the boundary a finding sits on, report it
privately and we will classify it.

---

## What you can expect

| Stage | Target |
|---|---|
| Acknowledgement of report | within **5 business days** |
| Triage + DOWÓD / GAP / NARRACJA classification | within **10 business days** |
| Fix or public GAP entry (roadmap) for confirmed issues | as fast as severity warrants |
| Coordinated public disclosure | by mutual agreement, default **90 days** |

We practice **coordinated disclosure**. Please give us a reasonable window
before going public. We will credit you (see below) unless you ask us not to.

---

## Reward: reputation, not money

There is **no monetary or crypto bounty** — by design. Confirmed **DOWÓD**
reports earn **soulbound reputation**: a non-transferable, non-tradeable,
non-financial attestation of the contribution. See [`BUG-BOUNTY.md`](BUG-BOUNTY.md)
for exactly how that works and what it is *not*.

---

## Safe harbour

If you make a good-faith effort to follow this policy — test only assets in
scope and only instances you are authorised to test, avoid privacy violations
and service degradation, and give us a disclosure window — we will treat your
research as authorised, will not pursue or support legal action against you for
it, and will work with you. This safe harbour covers **this repository and
instances you run yourself**; it cannot grant permission over third-party
systems we do not control.
