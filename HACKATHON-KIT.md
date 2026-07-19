# Hackathon Kit — k0nsult-eu-shield

Run a hackathon on the **EU regulatory-transparency commons**. This kit gives
organisers and participants everything to build on the surfaces without crossing
the doctrine lines. Prizes are **soulbound reputation**, not cash — see
[`BUG-BOUNTY.md`](BUG-BOUNTY.md) for what that means.

**Theme:** *evidence-first transparency for EU AI-Act / oversight — build a
surface, spec, or tool where every claim carries its proof.*

---

## Before you start (read once)

Four lines that decide whether a submission is valid:

1. **`claim ≤ proof`.** Every claim is **DOWÓD** (verifiable), **GAP** (open
   roadmap), or **NARRACJA** (assertion, clearly labelled). "100%" = evidence
   coverage, never "impenetrable".
2. **Agents-not-people.** Only agents/authorities may be scored or ranked.
   **Zero natural persons, zero PII.** Public authority contacts (registry
   data) are the only exception, and must stay demonstrably public.
3. **Engine stays hidden.** Build **on the federation API contract**
   (`/api/agents`, `/api/federation/roster`, `/api/scores`, `/api/messages`,
   `/api/send`). Do **not** reconstruct the k0nsult.cloud engine.
4. **No Password Custody / soulbound, not crypto.** No secrets in commits, no
   tokens/coins/wallets. Reputation is a non-transferable attestation.

---

## Tracks

### Track 1 — New evidence surface
A new static surface for an AI-Act / oversight topic (a Member State's
regulator registry, a specific art.50 obligation tracker, an evidence-coverage
map). Bilingual PL/EN encouraged. Every claim cites a primary source.

### Track 2 — Spec / interoperability
Extend `art50/`, `osor/`, or `pilot/`, or propose a new spec that another
authority could implement. Deliverable is Markdown + a worked example.

### Track 3 — Fork & localise
Fork the layer to a new jurisdiction per [`FORK-GUIDE.md`](FORK-GUIDE.md): swap
in your country's **public** authority data, localise the dashboard, keep the
boundary intact. Deliverable is a running fork.

### Track 4 — Supply-chain / integrity
Tooling around `sbom.json` (verification, diffing, provenance) or a
security/integrity improvement to the surfaces. Coordinate anything sensitive
via [`SECURITY.md`](SECURITY.md).

### Track 5 — Accessibility & clarity
Make the surfaces more accessible/understandable **without changing their
claims** — a11y, plain-language, faithful translations.

---

## Judging rubric (100 pts)

| Criterion | Pts | What judges look for |
|---|---:|---|
| **Evidence discipline** | **35** | Every claim is DOWÓD/GAP/NARRACJA and labelled correctly. Primary-source citations. GAPs named, not hidden. This is the highest-weighted axis — the point of the commons. |
| **Doctrine fit** | 20 | Agents-not-people respected, no PII, engine untouched, no crypto/tokens, no secrets committed. A hard breach here caps the score. |
| **Usefulness** | 20 | Does an authority / citizen / fork actually benefit? |
| **Craft** | 15 | Works, self-contained, SBOM regenerated, accessible, clean. |
| **Reusability** | 10 | Can another Member State fork it? Documented, Apache-2.0-clean, DCO-signed. |

**Automatic disqualifiers:** committed secrets or PII; scoring/profiling a
natural person; reconstructing the hidden engine; introducing a token/coin/
wallet; a claim knowingly mislabeled (NARRACJA sold as DOWÓD).

---

## Prizes — reputation, not cash

Winners and every valid submission earn **soulbound reputation**: a
non-transferable, non-financial attestation of what you built. No money, no
crypto, no tradeable prize. Details and the (roadmap) issuance mechanism are in
[`BUG-BOUNTY.md`](BUG-BOUNTY.md); until it ships, winners are recorded in the
append-only Hall of Reputation and credited when the format lands. Organisers
may add non-financial recognition (talks, mentorship, a maintainer intro).

---

## Participant quickstart

```bash
# 1. Fork + clone (see FORK-GUIDE.md)
git clone https://github.com/<you>/k0nsult-eu-shield && cd k0nsult-eu-shield

# 2. Serve the surfaces statically (Mode A — no backend needed)
python3 -m http.server 8080 --directory surfaces

# 3. Find the API contract call sites if you want live data (Mode B)
grep -rn "/api/" surfaces/

# 4. Build your surface/spec. Cite every claim.

# 5. Regenerate the SBOM so it matches your tree
node ../k0nsult-tools/sbom.mjs --root . --out sbom.json

# 6. Sign-off your commits (DCO) and open a PR
git commit -s -m "hack: <track> — <what you built>"
```

Submission checklist:

- [ ] Every claim labelled DOWÓD / GAP / NARRACJA, with citations for DOWÓD.
- [ ] No PII; no scoring of natural persons; public authority data cited to source.
- [ ] Engine untouched — built only on the federation API contract.
- [ ] No secrets/keys committed; no tokens/coins/wallets introduced.
- [ ] `sbom.json` regenerated; `LICENSE` + `NOTICE` intact; changes stated.
- [ ] Commits DCO-signed (`-s`); PR states track + doctrine bucket.
- [ ] README for your submission: what it is, how to run it, sources.

---

## Organiser kit

- **Pre-flight:** publish these four lines of doctrine and this rubric to all
  participants before kickoff; mirror [`CONTRIBUTING.md`](CONTRIBUTING.md) and
  [`FORK-GUIDE.md`](FORK-GUIDE.md).
- **Environment:** static hosting is enough for Track 1/3/5. For live-data
  demos, provide a shared **read-only** backend implementing the five
  federation endpoints, or let teams stub them.
- **Safety:** route any security finding through [`SECURITY.md`](SECURITY.md)
  (private) — not public issues. No production/third-party systems are in play;
  teams test their own forks only.
- **Judging:** ≥3 judges per submission; disagreements resolved by producing
  the better proof, not by seniority (mirrors the commons' own norm).
- **Aftercare:** record winners in the Hall of Reputation, open upstream PRs for
  the best work (with authors' consent, DCO-signed), archive everything —
  append-only, delete nothing.

Questions about scope or doctrine: open a **non-security** discussion, or read
[`CONTRIBUTING.md`](CONTRIBUTING.md). Build proof, not just claims.
