# Contributing to k0nsult-eu-shield

Thank you for helping the **open commons**. This repository is the public,
forkable half of a *hidden engine / open commons* split — the EU
regulatory-transparency surfaces, specs and SBOM. The k0nsult.cloud engine is
**not** here and contributions to it are not accepted through this repo.

By contributing you agree that your contribution is licensed under **Apache
License 2.0** (the repository licence, with its explicit patent grant in
Section 3) and that you have the right to submit it under the **Developer
Certificate of Origin** (below).

---

## The one rule that overrides all others: `claim ≤ proof`

Every statement a surface or spec makes must be backed at its stated level:

- **DOWÓD** — verifiable: a link, a hash, reproducible steps, a citation to a
  primary source (the regulation, the authority's own page).
- **GAP** — a real gap, stated openly as roadmap. Naming a GAP is *good*; hiding
  one is the violation.
- **NARRACJA** — assertion/interpretation without proof. Allowed, but it must
  **not be dressed up as fact**. On these pages "100%" always means *evidence
  coverage*, never "impenetrability".

PRs that upgrade a NARRACJA into a DOWÓD (add the citation, the hash, the link)
are the most welcome kind.

## Non-negotiable boundaries

1. **Engine stays hidden.** Do not add, reconstruct, or reverse-engineer
   k0nsult.cloud orchestration logic. Surfaces talk to the federation API
   (`/api/agents`, `/api/federation/roster`, `/api/scores`, `/api/messages`,
   `/api/send`) — that contract is the boundary; nothing behind it belongs here.
2. **Agents-not-people.** Only agents may be scored/ranked. **Zero scoring,
   profiling, or ranking of natural persons.** Do not add PII. The only personal-
   looking data allowed is **public institutional contacts** of authorities
   (registry data), and even those must stay demonstrably public.
3. **No Password Custody.** Never commit secrets, keys, tokens, `.env` files, or
   credentials. Signing and releasing is the operator's act, not an automated
   one. If you find a committed secret, report it privately (see
   [`SECURITY.md`](SECURITY.md)), do not open a public issue.
4. **Soulbound, not crypto.** Reputation in this commons is a non-transferable
   attestation. Do not introduce tokens, coins, wallets, or tradeable/financial
   mechanics.

---

## How to contribute

1. **Fork** the repository (see [`FORK-GUIDE.md`](FORK-GUIDE.md) for how the
   layer is meant to be forked and re-pointed at your own backend).
2. **Branch** from `main`: `git checkout -b fix/short-description`.
3. **Make the change.** Keep surfaces static and self-contained; keep specs in
   Markdown; if you touch files, regenerate the SBOM (below).
4. **Sign your commits** with a DCO sign-off (below).
5. **Open a PR** with: what changed, which doctrine bucket the claim sits in
   (DOWÓD/GAP/NARRACJA), and — for any factual claim — the primary-source link.

### Good first contributions

- Fix a broken or stale **evidence link** on a surface.
- Update a **public authority contact** in the regulators registry with a
  citation to the authority's own page.
- Add a **primary-source citation** to an existing claim (NARRACJA → DOWÓD).
- Improve **accessibility** / clarity of a surface without changing its claims.
- Translate a surface (PL ↔ EN) faithfully — no new claims introduced.

### Supply chain (SBOM)

If you add, remove, or change files, regenerate the inventory so `sbom.json`
matches the tree:

```bash
node ../k0nsult-tools/sbom.mjs --root . --out sbom.json
```

A PR whose `sbom.json` does not match its file tree will be asked to regenerate.

**Automate it locally.** This has been the cause of a failed `verify` run more
than once — regen is a manual step easy to forget between "edit a file" and
"git commit". A pre-commit hook closes that gap before it ever reaches CI:

```bash
git clone https://github.com/0n40i4/k0nsult-tools ../k0nsult-tools   # sibling clone, once
bash .githooks/install.sh                                            # activate the hook, once
```

After that, every `git commit` recomputes `sbom.json` and stages it
automatically if it changed. No sibling clone → the hook warns and steps
aside (it never blocks a commit); CI's `verify.yml` still catches a real
mismatch on push. See `.githooks/regen-sbom-precommit.mjs` for the logic.

---

## Developer Certificate of Origin (DCO)

We use the [DCO](https://developercertificate.org/) instead of a CLA. Every
commit must carry a `Signed-off-by` line asserting you wrote the patch or
otherwise have the right to submit it under Apache-2.0:

```
Signed-off-by: Your Name <your.email@example.com>
```

Add it automatically with:

```bash
git commit -s -m "fix: correct stale evidence link on ai-truth-tarcza"
```

The name/email must be real and match your commit author. This is your
assertion under the DCO — the full text:

> **Developer Certificate of Origin 1.1** — By making a contribution to this
> project, I certify that: (a) the contribution was created in whole or in part
> by me and I have the right to submit it under the open source licence
> indicated in the file; or (b) it is based upon previous work covered under an
> appropriate open source licence and I have the right under that licence to
> submit it; or (c) it was provided directly to me by some other person who
> certified (a), (b) or (c) and I have not modified it. (d) I understand and
> agree that this project and the contribution are public and that a record of
> the contribution (including all metadata and the sign-off) is maintained
> indefinitely and may be redistributed.

---

## Reporting security issues

**Do not** open a public issue for a vulnerability — follow
[`SECURITY.md`](SECURITY.md). Confirmed reports earn **soulbound reputation**,
not money — see [`BUG-BOUNTY.md`](BUG-BOUNTY.md).

## Code of conduct

Be evidence-first and respectful. Attack claims, never people. A disagreement is
settled by producing the better proof, not the louder assertion.
