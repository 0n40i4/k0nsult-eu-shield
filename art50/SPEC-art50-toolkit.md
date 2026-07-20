# SPEC — AI Act art.50 transparency toolkit

**Version:** 0.1 (SPEC) · **License:** Apache-2.0 · **Deadline relevance:** art.50 applies **2.08.2026**.

A self-hostable, accessible reference toolkit for **art.50 AI Act** transparency (labelling
AI-generated/AI-assisted content) plus an append-only disclosure registry. Answers
COM(2026)503 need #21. This is a **SPEC** (evidence class: GAP) — the contract an
implementer codes against; the runtime is roadmap.

## Components

### 1. Disclosure library + CLI (`disclose` / `verify`)
- `disclose(content_ref, mode)` → emits a signed-ready disclosure record:
  `{ id, content_sha256, mode: "ai-generated"|"ai-assisted"|"not-ai", model_ref, timestamp, jsonld }`.
- `verify(record)` → recomputes `content_sha256`, checks structure, returns MATCH|MISMATCH|MISSING.
- Signing is **out of band** (operator key; No Password Custody). The record ships `signature: null` = DRAFT.

### 2. Embeddable banner widget (accessible by default)
- Renders a "this is AI-generated / AI-assisted" badge that is **perceivable to assistive
  technology**: ARIA `role`/`name`/`state`, screen-reader text, keyboard-reachable,
  **non-colour-dependent** (icon + text, not colour alone). Target: **EN 301 549 / WCAG 2.2 AA**.
- One component then **targets compliance with** the AI Act **and** the European Accessibility Act.
  Hosting/emitting this text is **not** a legal conformity assessment — the assessment is
  performed by the adopting body / deployer.

### 3. JSON-LD provenance
- Each disclosure carries a JSON-LD block (`@context` = k0nsult art.50 vocab) so crawlers and
  downstream verifiers read the same fact a human sees.

### 4. Append-only disclosure registry
- Records appended with `content_sha256`; the registry is **hash-chained** (each record refs the
  previous record hash) for tamper-evidence — **not** a blockchain, no consensus, no token.
- **Hard privacy rule (negative test):** a disclosure record **must never** contain a natural
  person's name or PII. The anonymisation test excludes free-text rather than scrubbing it:
  a record with any `name`/PII field **FAILS** validation. (agents-not-people.)

## Registry record schema (draft)
```
{ "id": "uuid", "content_sha256": "<64 hex>", "mode": "ai-generated|ai-assisted|not-ai",
  "model_ref": "did:k0nsult:<provider>:<model>", "prev_record_sha256": "<64 hex|null>",
  "timestamp": "ISO8601", "signature": null }
```
No `subject`, no `person`, no free-text author field — by construction.

## Evidence class
- **GAP** — this is the contract/spec; the library, widget, registry runtime are roadmap.
- The **accessibility requirement** and the **PII-exclusion negative test** are the
  non-negotiable acceptance criteria, mirrored from `k0nsult-ai-truth-core` doctrine.

## EU ask
Fund a shared, Apache-2.0 art.50 reference toolkit + a **Poland/ePUAP pilot** to harden it
before 2.08.2026, with WCAG 2.2 AA conformance as a funded acceptance criterion.
