# ADOPTION KIT — k0nsult-eu-shield

> **evidence_class: GAP** — Pakiet adopcji opisuje powierzchnie (art.50 badge, read-only evidence endpoint, ścieżkę self-host), które administracja wdraża u siebie. Są to SPEC-i i kroki (jawny ROADMAP), nie działające usługi hostowane przez K0NSULT. Odwołania prawne (AI Act art.50) są weryfikowalne (DOWÓD).
>
> **This adoption kit describes surfaces (art.50 badge, read-only evidence endpoint, self-host path) that a public administration deploys on its own. These are SPECs and steps (explicit ROADMAP), not services hosted by K0NSULT. Legal references (AI Act art.50) are verifiable (PROOF).**
>
> **Doktryna / Doctrine:** silnik ukryty (hidden engine — zero production code shipped), agents-not-people (zero PII, no scoring of persons), claim ≤ proof, chain = warstwa zaufania NIE blockchain (chain = trust layer, not blockchain), reputacja soulbound (non-transferable), **No Password Custody** (the kit never asks for, stores, or transmits secrets).

---

## 0. Dla kogo / Audience

**PL:** Administracja publiczna, urzędy, jednostki samorządu i podmioty publiczne, które używają lub udostępniają system AI podlegający obowiązkowi przejrzystości z **art. 50 AI Act** (Rozporządzenie (UE) 2024/1689) i chcą to zadeklarować w sposób weryfikowalny, self-hosted, bez uzależnienia od dostawcy.

**EN:** Public administrations, agencies, local governments and public bodies that use or make available an AI system subject to the transparency obligation of **AI Act Article 50** (Regulation (EU) 2024/1689) and want to declare it in a verifiable, self-hosted, vendor-neutral way.

**Termin / Deadline:** obowiązek przejrzystości z art. 50 stosuje się od **2 sierpnia 2026** / the art.50 transparency obligation applies from **2 August 2026**.

---

## 1. Co zawiera pakiet / What the kit contains

| Komponent / Component | Plik/artefakt | Klasa / Class |
|---|---|---|
| Art.50 AI Act badge (PL/EN) | `badge/` (SPEC + wzory tekstu) | GAP |
| Read-only evidence endpoint SPEC | `§4` niniejszego dokumentu | GAP |
| Kroki self-host / Self-host steps | `§5` | GAP |
| Macierz odpowiedzialności / RACI | `§6` | NARRACJA |
| Checklist zgodności / Compliance checklist | `§7` | NARRACJA |
| Odniesienia prawne / Legal references | `§8` | DOWÓD |

---

## 2. Zasady wdrożenia (twarde) / Deployment principles (hard)

**PL:**
1. **Self-host domyślnie.** Administracja hostuje badge i evidence endpoint u siebie. K0NSULT nie hostuje danych urzędu.
2. **Zero PII na endpoint.** Evidence endpoint jest read-only i wystawia WYŁĄCZNIE metadane zgodności (klasy dowodu, hashe, wersje) — nigdy danych osób, wejść ani wyjść systemu AI (agents-not-people).
3. **No Password Custody.** Pakiet nie prosi o żadne hasła, klucze ani tokeny. Podpisywanie (jeśli stosowane) kluczem urzędu, poza pakietem.
4. **claim ≤ proof.** Każda deklaracja badge linkuje do dowodu (hash/endpoint) albo jest jawnie oznaczona jako GAP/ROADMAP.
5. **Silnik ukryty.** Pakiet nie zawiera kodu produkcyjnego K0NSULT — tylko specyfikacje i statyczne artefakty do self-hostu.

**EN:**
1. **Self-host by default.** The administration hosts the badge and evidence endpoint itself. K0NSULT does not host the body's data.
2. **Zero PII on the endpoint.** The evidence endpoint is read-only and exposes ONLY compliance metadata (evidence classes, hashes, versions) — never data of persons, nor inputs/outputs of the AI system (agents-not-people).
3. **No Password Custody.** The kit asks for no passwords, keys, or tokens. Signing (if used) is done with the body's own key, outside the kit.
4. **claim ≤ proof.** Every badge statement links to evidence (hash/endpoint) or is explicitly marked GAP/ROADMAP.
5. **Hidden engine.** The kit ships no K0NSULT production code — only specs and static artifacts for self-hosting.

---

## 3. Art.50 AI Act badge

### 3.1 Cel / Purpose

**PL:** Badge to statyczny, self-hosted znacznik informujący użytkownika, że wchodzi w interakcję z systemem AI (art. 50 ust. 1) lub że treść została wygenerowana/zmanipulowana przez AI (art. 50 ust. 4). Badge linkuje do evidence endpoint (§4), gdzie można zweryfikować deklarację.

**EN:** The badge is a static, self-hosted marker informing the user that they interact with an AI system (art. 50(1)) or that content was AI-generated/manipulated (art. 50(4)). The badge links to the evidence endpoint (§4) where the declaration can be verified.

### 3.2 Wzór treści / Content template

**PL (art. 50 ust. 1 — interakcja):**
> „Rozmawiasz z systemem AI. Deklaracja przejrzystości (art. 50 AI Act) i dowód: `/.well-known/ai-evidence.json`. Operator: <nazwa urzędu>. Nie przetwarzamy Twoich danych na tej warstwie transparentności."

**EN (art. 50(1) — interaction):**
> "You are interacting with an AI system. Transparency declaration (AI Act art. 50) and evidence: `/.well-known/ai-evidence.json`. Operator: <body name>. No personal data is processed on this transparency layer."

**PL (art. 50 ust. 4 — treść AI):**
> „Ta treść została wygenerowana lub zmodyfikowana z użyciem AI. Oznaczenie zgodne z art. 50 ust. 4 AI Act. Dowód: `/.well-known/ai-evidence.json`."

**EN (art. 50(4) — AI content):**
> "This content was generated or modified using AI. Marked pursuant to AI Act art. 50(4). Evidence: `/.well-known/ai-evidence.json`."

> **Uwaga / Note:** Powyższe to **szablon do samodzielnej oceny (self-assessment template)**, a **nie** zaświadczenie zgodności. Wystawienie/hosting tego oznaczenia **nie** jest oceną zgodności prawnej — ocenę zgodności z art. 50 AI Act / EAA przeprowadza podmiot wdrażający (adopter/deployer). Narzędzie *dąży do zgodności / targets compliance*; nie certyfikuje jej.

### 3.3 Zasady / Rules
- Badge jest **widoczny w sposób jasny i rozróżnialny**, najpóźniej w chwili pierwszej interakcji (wymóg art. 50 „w sposób jasny i wyraźny").
- Badge **nie zbiera danych** — brak analytics, brak cookies, brak śledzenia (agents-not-people).
- Badge jest **statyczny** (HTML/SVG) i hostowany przez urząd (self-host).
- Wersja PL i EN utrzymywane równolegle (localisationReady).

---

## 4. Read-only Evidence Endpoint — SPEC

> **evidence_class: GAP** — SPEC endpointu do wdrożenia przez urząd. K0NSULT go nie hostuje.

### 4.1 Kontrakt / Contract

- **Metoda:** `GET` wyłącznie. Endpoint jest **read-only** — żadnych `POST/PUT/PATCH/DELETE`.
- **Ścieżka rekomendowana:** `/.well-known/ai-evidence.json`
- **Auth:** brak. Endpoint jest publiczny i zawiera WYŁĄCZNIE metadane zgodności (No Password Custody — nie ma czego chronić hasłem; nie ma PII).
- **CORS:** `Access-Control-Allow-Methods: GET` tylko.
- **Cache:** dozwolony; treść jest deklaracją, nie danymi wrażliwymi.

### 4.2 Schemat odpowiedzi / Response schema (JSON Schema Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://example.gov/.well-known/ai-evidence.schema.json",
  "title": "AI Act art.50 evidence declaration",
  "type": "object",
  "required": ["schemaVersion", "operator", "aiSystems", "declaration"],
  "additionalProperties": false,
  "properties": {
    "schemaVersion": { "const": "1.0" },
    "operator": {
      "type": "object",
      "required": ["name", "role"],
      "additionalProperties": false,
      "properties": {
        "name": { "type": "string", "description": "Nazwa urzędu — podmiot, NIE osoba" },
        "role": { "type": "string", "enum": ["deployer", "provider"] },
        "contact": {
          "type": "string",
          "description": "Adres funkcyjny (np. ai-transparency@example.gov) — NIGDY osoba fizyczna"
        }
      }
    },
    "aiSystems": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["id", "art50Basis", "evidenceClass"],
        "additionalProperties": false,
        "properties": {
          "id": { "type": "string" },
          "purpose": { "type": "string" },
          "art50Basis": {
            "type": "string",
            "enum": ["50(1)-interaction", "50(2)-synthetic", "50(3)-emotion-biometric", "50(4)-deepfake-text"]
          },
          "evidenceClass": { "type": "string", "enum": ["DOWOD", "GAP", "NARRACJA"] },
          "evidenceReason": { "type": "string" },
          "manifestHash": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" }
        }
      }
    },
    "declaration": {
      "type": "object",
      "required": ["appliesFrom", "language", "noPersonalData"],
      "additionalProperties": false,
      "properties": {
        "appliesFrom": { "const": "2026-08-02" },
        "language": {
          "type": "array",
          "items": { "type": "string", "enum": ["pl", "en"] }
        },
        "noPersonalData": {
          "const": true,
          "description": "Endpoint nie zawiera PII (agents-not-people)"
        }
      }
    }
  }
}
```

### 4.3 Przykład odpowiedzi / Example response

```json
{
  "schemaVersion": "1.0",
  "operator": {
    "name": "Urząd Przykładowy",
    "role": "deployer",
    "contact": "ai-transparency@example.gov"
  },
  "aiSystems": [
    {
      "id": "chat-asystent-obywatela",
      "purpose": "Asystent informacyjny dla interesantów",
      "art50Basis": "50(1)-interaction",
      "evidenceClass": "DOWOD",
      "evidenceReason": "manifest podpisany, hash zweryfikowany",
      "manifestHash": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    }
  ],
  "declaration": {
    "appliesFrom": "2026-08-02",
    "language": ["pl", "en"],
    "noPersonalData": true
  }
}
```

> Hash `0000…` = placeholder ilustracyjny (NARRACJA). Wartość produkcyjna wg algorytmu z `osor/PUBLICCODE-GENERATOR-SPEC.md §5`.

### 4.4 Twarde inwarianty endpointu / Hard invariants
- **I1:** żadne pole nie zawiera PII ani danych wejść/wyjść systemu AI.
- **I2:** endpoint jest read-only (tylko `GET`).
- **I3:** `evidenceClass=DOWOD` wymaga `manifestHash` (claim ≤ proof).
- **I4:** `operator.name` i `operator.contact` to podmiot/adres funkcyjny, nigdy osoba fizyczna.
- **I5:** brak zależności od K0NSULT w runtime (self-host, silnik ukryty).

---

## 5. Kroki self-host / Self-host steps

> **evidence_class: GAP** — ścieżka wdrożeniowa; artefakty statyczne, bez kodu silnika.

**PL:**
1. **Sklonuj artefakty adopcji** (badge statyczny + szablon `ai-evidence.json`) do repo urzędu. Nie pobierasz żadnego kodu produkcyjnego K0NSULT (silnik ukryty).
2. **Wypełnij `ai-evidence.json`** danymi podmiotu: `operator.name`, `operator.role` (deployer/provider), adres funkcyjny. NIE wpisuj danych osobowych.
3. **Zadeklaruj systemy AI** w `aiSystems[]`: dla każdego wskaż podstawę z art. 50 i klasę dowodu. Bez dowodu → `evidenceClass: GAP` (jawny ROADMAP).
4. **Policz hash manifestu** każdego systemu wg algorytmu z `osor/PUBLICCODE-GENERATOR-SPEC.md §5` i wpisz w `manifestHash`.
5. **Wystaw endpoint** pod `/.well-known/ai-evidence.json` na własnej infrastrukturze (statyczny plik lub read-only route). Tylko `GET`.
6. **Osadź badge** (§3) w interfejsie systemu AI, z linkiem do endpointu. PL i EN równolegle.
7. **Podpisz (opcjonalnie)** deklarację kluczem urzędu — poza pakietem (No Password Custody: pakiet nie dotyka klucza).
8. **Zwaliduj** odpowiedź endpointu względem schematu §4.2 (V1–V5 z generator-spec).

**EN:**
1. **Clone the adoption artifacts** (static badge + `ai-evidence.json` template) into the body's repo. No K0NSULT production code is fetched (hidden engine).
2. **Fill `ai-evidence.json`** with the body's data: `operator.name`, `operator.role`, functional contact. Do NOT enter personal data.
3. **Declare AI systems** in `aiSystems[]`: for each, state the art.50 basis and evidence class. No evidence → `evidenceClass: GAP` (explicit ROADMAP).
4. **Compute the manifest hash** per `osor/PUBLICCODE-GENERATOR-SPEC.md §5` and set `manifestHash`.
5. **Serve the endpoint** at `/.well-known/ai-evidence.json` on your own infrastructure (static file or read-only route). `GET` only.
6. **Embed the badge** (§3) in the AI system UI, linking to the endpoint. PL and EN in parallel.
7. **Sign (optional)** the declaration with the body's own key — outside the kit (No Password Custody).
8. **Validate** the endpoint response against the §4.2 schema.

---

## 6. Macierz odpowiedzialności / RACI

> **evidence_class: NARRACJA** — model współpracy, nie roszczenie weryfikowalne.

| Zadanie / Task | Urząd / Body | K0NSULT commons |
|---|---|---|
| Hosting badge + endpoint | **R/A** | — |
| Treść deklaracji (dane podmiotu) | **R/A** | — |
| Przechowywanie kluczy podpisu | **R/A** | — (No Password Custody) |
| Utrzymanie SPEC + schematów | C | **R/A** |
| Aktualizacja wzorów badge PL/EN | C | **R/A** |
| Dane osobowe / PII | **R/A** (żadnych na endpoint) | — (nie dotyka) |

R = Responsible, A = Accountable, C = Consulted. K0NSULT nigdy nie jest Accountable za dane urzędu (self-host, silnik ukryty).

---

## 7. Checklist zgodności / Compliance checklist

> **evidence_class: NARRACJA** — lista kontrolna, nie dowód sam w sobie.

**PL:**
- [ ] Badge widoczny najpóźniej przy pierwszej interakcji (art. 50 „jasno i wyraźnie").
- [ ] Wersja PL i EN badge obecne.
- [ ] Endpoint `/.well-known/ai-evidence.json` wystawiony, tylko `GET`.
- [ ] `noPersonalData: true` — potwierdzone, że endpoint nie zawiera PII.
- [ ] Każdy system AI ma podstawę z art. 50 i `evidenceClass`.
- [ ] Systemy bez dowodu oznaczone `GAP` (nie udają DOWODU).
- [ ] `manifestHash` policzony dla każdego `DOWOD`.
- [ ] Odpowiedź waliduje się względem schematu §4.2.
- [ ] Klucze podpisu poza pakietem (No Password Custody).
- [ ] Zero kodu produkcyjnego K0NSULT w repo urzędu (silnik ukryty).

**EN:**
- [ ] Badge visible no later than first interaction.
- [ ] PL and EN badge versions present.
- [ ] `/.well-known/ai-evidence.json` served, `GET` only.
- [ ] `noPersonalData: true` — endpoint confirmed PII-free.
- [ ] Each AI system carries an art.50 basis and `evidenceClass`.
- [ ] Systems lacking evidence marked `GAP` (no fake PROOF).
- [ ] `manifestHash` computed for every `DOWOD`.
- [ ] Response validates against the §4.2 schema.
- [ ] Signing keys kept outside the kit (No Password Custody).
- [ ] Zero K0NSULT production code in the body's repo (hidden engine).

---

## 8. Odniesienia prawne / Legal references

> **evidence_class: DOWÓD** — źródła weryfikowalne.

- **AI Act — art. 50** (obowiązki przejrzystości): Rozporządzenie Parlamentu Europejskiego i Rady (UE) 2024/1689. Stosowanie art. 50 od **2 sierpnia 2026**.
- **`publiccode.yml`** v0.4 — Developers Italia / OSOR (Open Source Observatory, European Commission).
- **RODO / GDPR** — Rozporządzenie (UE) 2016/679 (uzasadnia zasadę „zero PII na endpoint").
- **`osor/PUBLICCODE-GENERATOR-SPEC.md`** — SPEC hashowania manifestu i indeksu dowodowego (repo-lokalne odniesienie).

---

## 9. Status pól / Field status

| Sekcja / Section | Klasa / Class | Uwaga / Note |
|---|---|---|
| Art.50 badge (SPEC + wzory) | GAP | do self-hostu przez urząd |
| Evidence endpoint SPEC + schemat | GAP (schemat: DOWÓD składniowo) | endpoint hostuje urząd |
| Kroki self-host | GAP | ROADMAP wdrożeniowy |
| RACI, checklist | NARRACJA | model/lista, nie dowód |
| Odniesienia prawne | DOWÓD | źródła weryfikowalne |
| Przykładowe hashe | NARRACJA | placeholdery ilustracyjne |
