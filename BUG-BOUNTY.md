# Bug Bounty — reputation, not money

> **Status: GAP (roadmap, open by design).** The disclosure process below is
> **live** — report security issues today via [`SECURITY.md`](SECURITY.md). The
> **soulbound-reputation issuance mechanism** (the attestation format and its
> append-only ledger) is **not yet fully live**; it is stated here openly as
> roadmap. Until it ships, confirmed reporters are recorded in the
> [Hall of Reputation](#hall-of-reputation) below and credited when the
> attestation format lands. We do not overstate this: `claim ≤ proof`.

## The deal

There is **no monetary bounty and no crypto**. On purpose. This is an
open-commons project; paying cash or tokens for findings would pull it toward
markets and speculation, which the doctrine rejects.

What a confirmed, verifiable (**DOWÓD**) security finding earns instead:

- a **soulbound reputation** attestation — **non-transferable, non-tradeable,
  non-financial**. It records *that you did this*, bound to your identity; it
  cannot be sold, gifted, or moved to another account.
- a public credit in the [Hall of Reputation](#hall-of-reputation) (unless you
  ask to stay anonymous).
- coordinated-disclosure co-authorship of any advisory that results.

### What soulbound reputation is NOT

- **Not a token, coin, NFT, or wallet balance.** Nothing on any blockchain,
  nothing tradeable, no market. "Chain" in K0NSULT means a *trust layer*, not a
  cryptocurrency.
- **Not money, not a voucher, not a discount.** No financial value, present or
  future, is promised or implied.
- **Not a claim on the project, its operator, or any legal entity.**
- **Not a score of a person.** It attests to a *contribution act*, consistent
  with agents-not-people; it is not a ranking of you as an individual and
  carries no profiling.

If you need cash, this is not the program for you — and that is a feature.

---

## How to earn it

1. Read [`SECURITY.md`](SECURITY.md) — especially **Scope**. The k0nsult.cloud
   **engine is out of scope**; the open-commons surfaces, specs, and supply
   chain are in scope.
2. Report **privately** (GitHub private advisory or the contacts in
   [`docs/security.txt`](docs/security.txt)). Public issues for security bugs
   are disqualified.
3. Make it **DOWÓD**: reproduction steps or a PoC, the affected file/endpoint,
   and the impact. A report we cannot reproduce is **NARRACJA** and is not
   awarded until it becomes reproducible.
4. Follow **coordinated disclosure** — default 90-day window.
5. Tell us the handle to attest to, or ask to remain anonymous.

### Severity → reputation weight (indicative)

| Tier | Examples (in-scope) | Weight |
|---|---|---|
| **Critical** | committed secret/key/PII; injected content that ships to all users of a surface | highest |
| **High** | a spec that, implemented as written, mandates an insecure/non-compliant behaviour; SBOM misrepresents the tree in a way that hides a real dependency risk | high |
| **Medium** | XSS-class pattern in a surface reachable via the documented API contract | medium |
| **Low / Info** | broken evidence link, stale authority contact, minor integrity nit | acknowledgement |

Duplicates: the **first reproducible** report earns the attestation; later
identical reports are acknowledged.

---

## Rules of engagement

- Test only **assets in scope** and only instances **you are authorised to
  test** (your own fork/instance). Never test a third party's live deployment
  without their permission.
- **No privacy violations, no data exfiltration, no service degradation.** Do
  not access, store, or send us PII, credentials, or keys — **No Password
  Custody** applies to reporters too.
- Give us the disclosure window before going public.
- Good-faith research under these rules is covered by the **safe harbour** in
  [`SECURITY.md`](SECURITY.md).

## Out of scope (no award)

- The **k0nsult.cloud engine** and anything behind the federation-API boundary.
- Someone else's hosted deployment you are not authorised to test.
- The **public institutional contacts** in the registry surfaces — public
  regulatory data, not PII, not a vulnerability.
- Volumetric DoS, mass-scanner output without a PoC, social engineering,
  self-XSS, missing best-practice headers with no demonstrated impact.

---

## Hall of Reputation

Confirmed **DOWÓD** reporters are recorded here (newest first). This list is
append-only — entries are archived, never deleted.

| Date | Handle | Finding (redacted) | Tier |
|---|---|---|---|
| _(none yet — be the first)_ | | | |

> When the soulbound-attestation format ships, each row here will link to its
> non-transferable attestation. Until then, this table **is** the record and is
> honoured as such.
