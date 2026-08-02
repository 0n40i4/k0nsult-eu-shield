# CLAIMS.md — public claim register (k0nsult-eu-shield)

Generated from [`k0nsult-tools/docs/CLAIMS-TEMPLATE.md`](https://github.com/0n40i4/k0nsult-tools/blob/master/docs/CLAIMS-TEMPLATE.md)
(OSS-0-06).

| id | statement | class | proof_ref / roadmap_ref | repo_status_ref | verified_at |
|---|---|---|---|---|---|
| `clm-0001` | `gen-publiccode.mjs` (hosted in this repo) generates `publiccode.yml` + `index.json` and passes its own `--selftest` suite. | DOWOD | `node gen-publiccode.mjs --selftest` → `18/18 passed`, exit 0 | — | 2026-08-02 |
| `clm-0002` | `gen-publiccode.mjs --verify` detects drift between a repo's actual content and its committed `publiccode.yml`, without writing. | DOWOD | selftest cases "positive: --verify matches an unmodified generated publiccode.yml" / "negative: --verify detects drift when repo content changes but publiccode.yml is stale" | — | 2026-08-02 |
| `clm-0003` | `gen-publiccode.mjs --config generator.config.yml --emit-index` aggregates all 11 K0NSULT-OSS repos into one `index.json`. | DOWOD | `node gen-publiccode.mjs --config generator.config.yml --emit-index --out index.json` → `wrote index.json (11 repo(s))`; `index.json` present in this repo with `repos.length === 11` | — | 2026-08-02 |
| `clm-0004` | The Bug Bounty's soulbound-reputation issuance mechanism (attestation format + append-only ledger) is not yet fully live. | GAP | `BUG-BOUNTY.md`:2-8 — repo's own explicit self-classification: "**Status: GAP (roadmap, open by design).**" The disclosure process itself (via SECURITY.md) is stated as live, separately from the issuance mechanism. | — | 2026-08-02 |
| `clm-0005` | There is no monetary bounty and no crypto in this program, by design. | DOWOD | `BUG-BOUNTY.md` §"The deal" — a design/doctrine statement verifiable by reading the document itself (no external artefact needed to confirm a document says what it says) | — | 2026-08-02 |
| `clm-0006` | This layer is built to be forked by any Member State/authority and pointed at their own backend; the k0nsult.cloud engine is not included. | NARRACJA | — (design-intent + negative/scope claim; "built to be forked" is a stated intent, not something this repo's own files can independently prove was ever actually forked by a third party) | — | 2026-08-02 |
| `clm-0007` | This repo's own SPEC (`osor/PUBLICCODE-GENERATOR-SPEC.md`) previously described its own generator as not yet existing — that header was stale as of 2026-07-21/22 and has now been corrected. | DOWOD | `OSS-0-11` — `git log` shows `gen-publiccode.mjs` committed 2026-07-21/22, 32KB+, with a working `--selftest`; SPEC header corrected same-day as this CLAIMS.md (2026-08-02) | — | 2026-08-02 |
| `clm-0008` | `k0nsult-eu-shield/README.md:17` describes this repo as a "consultation showcase", supporting a proposed `x-k0nsult.status` of RESEARCH_LAYER-equivalent. | GAP | `OSS-1-05` proposes this status (`generator.config.yml` records `CONTROLLED_RESEARCH` as the nearest canonical substitute, since `RESEARCH_LAYER` itself is not in the canonical 12-value enum — see `OSS-0-01`); writing it into `publiccode.yml` is Fala 1, WYMAGA_ACK: TAK — not yet applied | `k0nsult-eu-shield#x-k0nsult.status` | 2026-08-02 |

## Placeholder row (copy for new claims)

| id | statement | class | proof_ref / roadmap_ref | repo_status_ref | verified_at |
|---|---|---|---|---|---|
| `clm-00NN` | *(exact claim text)* | *(DOWOD\|GAP\|NARRACJA)* | *(ref, or "—" if NARRACJA)* | *(optional, or "—")* | *(YYYY-MM-DD)* |
