# Fork Guide — running the EU-shield layer on your own backend

This layer is built to be **forked** by any Member State, authority, or
organisation and pointed at **your own** backend. That is the whole design: an
open-commons transparency layer over a swappable integration boundary. The
k0nsult.cloud engine is **not** included — you bring your own, or you serve the
surfaces statically.

Licence: **Apache-2.0** (patent grant included). You may fork, modify,
re-brand, and deploy, provided you keep the `LICENSE` and `NOTICE` and state
your changes (Section 4). See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the DCO.

---

## 1. Fork and clone

```bash
# Fork on GitHub, then:
git clone https://github.com/<you>/k0nsult-eu-shield
cd k0nsult-eu-shield
```

## 2. Understand the boundary

```
┌─────────────────────────────┐        ┌──────────────────────────────┐
│  surfaces/*.html            │  HTTP  │  YOUR backend                │
│  (this repo — open commons) │ ─────▶ │  implements the federation   │
│                             │        │  API contract (below).       │
│  static, forkable, Apache-2 │        │  The engine is yours; the    │
└─────────────────────────────┘        │  k0nsult.cloud one is hidden │
                                        └──────────────────────────────┘
```

The surfaces call a **small, stable federation API**. That contract is the only
thing you must satisfy:

| Endpoint | Purpose (read-only unless noted) |
|---|---|
| `GET /api/agents` | list agents (never natural persons) |
| `GET /api/federation/roster` | federation roster |
| `GET /api/scores` | agent scores / evidence coverage |
| `GET /api/messages` | correspondence / monitoring feed |
| `POST /api/send` | dispatch a message (guard this in your backend) |

Everything *behind* those endpoints — orchestration, storage, judging — is
yours to implement. Nothing in this repo depends on the proprietary engine.

## 3. Choose a fork mode

### Mode A — static transparency (no backend)

Serve `surfaces/` as static files. Registry/spec content (regulators, AI Act
dashboard text, maps) renders without any API. Dynamic panels degrade
gracefully to their static content.

```bash
python3 -m http.server 8080 --directory surfaces
```

### Mode B — your own backend

Implement the five endpoints above (any language/stack), then point the
surfaces at your base URL. Search the surfaces for the API paths and set your
origin:

```bash
grep -rn "/api/" surfaces/          # find every call site
```

Keep responses shaped as the surfaces expect (agents list, roster, scores,
messages). Start read-only; gate `POST /api/send` behind your own auth.

## 4. Localise for your jurisdiction

This fork ships EU-level + PL content. To adapt:

- **Regulators registry** — replace the authority contacts in
  `surfaces/ai-truth-regulatorzy-eu.html` with your jurisdiction's **public**
  authority contacts. Cite each authority's own page (that is what keeps it
  DOWÓD and keeps it registry-data, not PII).
- **AI Act dashboard** — keep the anchor dates accurate to the current legal
  text (e.g. art.50 transparency obligations). Cite the regulation.
- **Map / ranking / campaign** — swap in your Member State's data. Only agents
  and authorities appear — **never rank natural persons**.
- **Language** — the layer is bilingual PL/EN; add your language faithfully,
  introducing no new claims.

## 5. Keep the doctrine when you fork

A fork is still bound by the commons doctrine if it wants to interoperate and
carry the reputation attestations:

1. `claim ≤ proof` — every claim is DOWÓD, GAP, or NARRACJA, never mislabeled.
2. **Agents-not-people** — zero scoring/profiling of natural persons; no PII.
3. **Engine stays hidden** — do not try to reconstruct the k0nsult.cloud engine;
   implement your own behind the boundary.
4. **No Password Custody** — never commit secrets/keys; releases are signed by a
   human operator, not by automation.
5. **Soulbound, not crypto** — no tokens/coins/wallets; reputation is a
   non-transferable attestation.

## 6. Stay in sync

```bash
git remote add upstream https://github.com/k0nsult/k0nsult-eu-shield
git fetch upstream
git merge upstream/main      # or rebase; resolve surface conflicts in your favour
```

Regenerate the SBOM after merges so it matches your tree:

```bash
node ../k0nsult-tools/sbom.mjs --root . --out sbom.json
```

## 7. Attribution

Keep `NOTICE` and `LICENSE`. State significant changes (Apache-2.0 §4b). You may
add your own `NOTICE` lines for your fork's contributions — append, don't erase.

---

**Contributing back?** Upstream PRs (fixed links, better citations, new faithful
translations, spec corrections) are welcome under the DCO — see
[`CONTRIBUTING.md`](CONTRIBUTING.md). Security issues go private via
[`SECURITY.md`](SECURITY.md); confirmed reports earn **soulbound reputation**
([`BUG-BOUNTY.md`](BUG-BOUNTY.md)), not money.
