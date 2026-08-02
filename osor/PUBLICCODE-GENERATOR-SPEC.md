# PUBLICCODE-GENERATOR-SPEC

> **evidence_class: mieszany (patrz §11)** — skorygowano 2026-08-02 (OSS-0-11): poprzednia wersja tego nagłówka twierdziła „Opisuje generator, którego jeszcze nie ma" — nieprawdziwe od commitów 2026-07-21/22. Generator (`gen-publiccode.mjs`, ten sam katalog nadrzędny) **działa i ma selftest**: `--root` (generacja `publiccode.yml`), `--verify` (regeneracja + diff bajt-w-bajt, OSS-0-03), `--config`/`--emit-index` (agregacja `index.json`, OSS-0-10) — wszystkie trzy tryby zielone (`node gen-publiccode.mjs --selftest` → 18/18, 2026-08-02). To, co NADAL jest `[GAP]`, jest oznaczone jako takie punktowo w treści poniżej (m.in. §9 — kontrakt CLI `publiccode-generator build/validate` nigdy nie został zaimplementowany pod tą nazwą; zaimplementowany interfejs to realne flagi `gen-publiccode.mjs` opisane w jego własnym `--help`, nie ten kontrakt). Format `publiccode.yml` v0.4 (Developers Italia / OSOR) pozostaje zewnętrznym standardem weryfikowalnym (DOWÓD).
>
> **Doktryna (inwarianty niepodlegające negocjacji):**
> - **silnik ukryty** — SPEC NIE zawiera i NIE opisuje kodu `k0nsult.cloud`; generator operuje wyłącznie na publicznych metadanych repo.
> - **agents-not-people** — zero scoringu osób, zero PII w jakimkolwiek polu wyjściowym. Maintainer to rola/handle, nie osoba fizyczna.
> - **claim ≤ proof** — każdy wpis w indeksie deklaruje `evidence_class` i musi nieść dowód (hash + link) albo być jawnie oznaczony `GAP`.
> - **chain = warstwa zaufania, NIE blockchain** — łańcuch pochodzenia (`provenance chain`) to podpisany łańcuch skrótów manifestów, nie rejestr rozproszony ani token.
> - **reputacja soulbound, NIE krypto** — pole `x-k0nsult.reputation` (jeśli obecne) jest nieprzenoszalne i nierynkowe.
> - **No Password Custody** — generator nie przyjmuje, nie przechowuje i nie loguje żadnych sekretów.

---

## 1. Cel

`publiccode-generator` produkuje dwa rodzaje artefaktów transparentności dla każdego repozytorium w rodzinie K0NSULT open commons:

1. **`publiccode.yml`** — jeden plik na repo, zgodny ze standardem `publiccode.yml` v0.4, rozszerzony o namespace `x-k0nsult` niosący klasę dowodu, wskaźnik SBOM i hash manifestu.
2. **`index.json`** — jeden zagregowany indeks na całą rodzinę repo, gdzie każdy wpis linkuje do `publiccode.yml` danego repo i powiela w formie znormalizowanej trzy pola dowodowe: **klasa dowodu**, **link SBOM**, **hash manifestu**.

Cel nadrzędny: dowolna administracja publiczna lub audytor może z jednego pliku `index.json` przejść (bez uruchamiania kodu silnika) do metadanych każdego repo, zweryfikować hash manifestu i pobrać SBOM — realizując zasadę „claim ≤ proof" na poziomie całej rodziny projektów.

---

## 2. Zakres

**W zakresie:**
- Odczyt publicznych metadanych repo (pliki manifestu, LICENSE, README, CHARTER, SBOM).
- Emisja `publiccode.yml` per-repo i zagregowanego `index.json`.
- Obliczenie i zapis hashy manifestów oraz łańcucha pochodzenia.

**Poza zakresem (twardo):**
- Jakikolwiek kod, konfiguracja lub sekrety `k0nsult.cloud` (silnik ukryty).
- Dane osobowe, telemetria użytkowników, scoring osób (agents-not-people).
- Publikacja do rejestru rozproszonego / mint tokenów (chain ≠ blockchain).
- Modyfikacja repo źródłowego — generator jest **read-only** wobec wejścia.

---

## 3. Wejścia

Generator przyjmuje deklaratywną konfigurację (`generator.config.yml`) opisującą listę repo do przetworzenia. Dla każdego repo oczekuje ścieżek do publicznych artefaktów:

| Wejście | Wymagane | Opis | Klasa gdy brak |
|---|---|---|---|
| `repo.url` | TAK | Publiczny URL repozytorium (https). | — |
| `repo.manifest_path` | TAK | Ścieżka do manifestu pakietu (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`…). | GAP |
| `repo.license_path` | TAK | Ścieżka do pliku LICENSE (SPDX). | GAP |
| `repo.sbom_path` | NIE | Ścieżka do SBOM (CycloneDX 1.5 JSON lub SPDX 2.3). | GAP |
| `repo.charter_path` | NIE | Ścieżka do CHARTER.md (governance). | NARRACJA |
| `repo.evidence_map` | NIE | Mapa `plik → evidence_class` nadpisująca domyślne wnioskowanie. | — |

**Zasada:** generator NIGDY nie zgaduje. Brak SBOM → wpis nie „udaje" DOWODU; pole `evidence_class` degraduje do `GAP` z jawnym powodem w `evidence_reason`.

---

## 4. Wyjścia

### 4.1 `publiccode.yml` (per-repo)

Bazowa zgodność: `publiccodeYmlVersion: '0.4'`. Pola standardowe (`name`, `url`, `releaseDate`, `softwareVersion`, `developmentStatus`, `softwareType`, `platforms`, `categories`, `maintenance`, `legal`, `localisation`, `description`) wypełniane z manifestu i LICENSE. Do tego rozszerzenie `x-k0nsult`:

```yaml
publiccodeYmlVersion: '0.4'
name: k0nsult-eu-shield
url: 'https://github.com/0n40i4/k0nsult-eu-shield'
releaseDate: '2026-07-19'
softwareVersion: '0.1.0'
developmentStatus: development
softwareType: standalone/other
categories:
  - compliance-management
  - it-security
platforms:
  - web
legal:
  license: Apache-2.0
  mainCopyrightOwner: K0NSULT open commons
maintenance:
  type: community
  contacts:
    - name: maintainer-handle          # rola/handle, NIE osoba (agents-not-people)
localisation:
  localisationReady: true
  availableLanguages:
    - pl
    - en
description:
  pl:
    shortDescription: >-
      Tarcza EU-shield: art.50 AI Act badge + read-only evidence endpoint.
    longDescription: >-
      Otwarta warstwa transparentności zgodności (silnik ukryty; publikowane
      wyłącznie specyfikacje, schematy i dowody, nie kod produkcyjny).
  en:
    shortDescription: >-
      EU-shield: AI Act art.50 badge + read-only evidence endpoint.
    longDescription: >-
      Open compliance-transparency layer (hidden engine; only specs, schemas
      and evidence are published, never production code).

# --- rozszerzenie K0NSULT (namespace x-*) ---
x-k0nsult:
  doctrine:
    hidden_engine: true               # ZERO kodu silnika w publikacji
    agents_not_people: true           # zero PII, zero scoringu osób
    chain_is_trust_layer: true        # łańcuch skrótów, NIE blockchain
    password_custody: none            # No Password Custody
  evidence_class: DOWOD               # DOWOD | GAP | NARRACJA
  evidence_reason: >-
    manifest hash + SBOM CycloneDX obecne i zweryfikowane
  manifest:
    path: package.json
    hash: 'sha256:<64-hex>'           # patrz §5 (algorytm)
    hash_alg: sha256
  sbom:
    format: CycloneDX-1.5
    path: sbom/cyclonedx.json
    url: 'https://github.com/0n40i4/k0nsult-eu-shield/blob/main/sbom/cyclonedx.json'
    hash: 'sha256:<64-hex>'
  provenance_chain:
    - manifest_hash: 'sha256:<64-hex>'
      recorded_at: '2026-07-19T00:00:00Z'
      prev: null                      # pierwszy ogniwo łańcucha
```

**Reguła kompletności:** jeśli `x-k0nsult.evidence_class` = `DOWOD`, to `manifest.hash` **oraz** `sbom.hash` MUSZĄ być obecne i niepuste. Naruszenie = błąd walidacji (§7), generator zawiesza wpis i degraduje do `GAP`.

### 4.1.1 Pole `x-k0nsult.status` (poziom ekspozycji/dowodu, NIE dojrzałość kodu)

Nowe wymagane pole obok `evidence_class`. Odróżnij je jawnie od `developmentStatus` standardu `publiccode.yml` (`concept|development|beta|stable|obsolete`) — `developmentStatus` opisuje **dojrzałość kodu**, `x-k0nsult.status` opisuje **poziom ekspozycji i dowodu produkcyjnego** (czy coś faktycznie działa publicznie, dla kogo, z jakim dowodem). Te dwie osie są niezależne: repo może być `developmentStatus: stable` i jednocześnie `x-k0nsult.status: ROADMAP` (kod dojrzały, zero wdrożenia).

**Zamknięta enumeracja** (kanoniczna, operator 2026-08-02 — `02_ZASADY_ROJU.md` §R9; nadrzędna wobec każdej innej listy statusów używanej w dokumentach roboczych tego repo):

| Wartość | Semantyka |
|---|---|
| `REPO_ONLY` | kod/dokument istnieje w repo, zero wdrożenia gdziekolwiek |
| `DEPLOYED_UNVERIFIED` | coś wdrożono, ale nikt niezależnie nie zweryfikował działania |
| `CONTROLLED_TEST` | działa w środowisku testowym pod kontrolą operatora |
| `CONTROLLED_POC` | proof-of-concept, dostęp kontrolowany, nie publiczny |
| `CONTROLLED_RESEARCH` | warstwa badawcza/metodologiczna, kontrolowany dostęp |
| `PUBLIC_TESTNET` | publicznie dostępne, ale jawnie oznaczone jako testnet/niestabilne |
| `PUBLIC_LIVE` | publicznie dostępne, produkcyjne, z niezależnym dowodem działania |
| `GATED` | dostęp/aktywacja zależy od zewnętrznego warunku (np. werdykt, ACK) |
| `DEGRADED` | wcześniej działające, obecnie ograniczone/częściowo niesprawne |
| `UNAVAILABLE` | wcześniej działające, obecnie niedostępne |
| `ROADMAP` | zaplanowane, nic nie działa dziś |
| `SUPERSEDED` | zastąpione przez inny moduł/wersję |

**Reguła:** brak pola `x-k0nsult.status` = **GAP**, nigdy wartość domyślna. Generator (§9, OSS-0-02) MUSI odmówić emisji `publiccode.yml` bez jawnie podanego statusu (`InputError`), tak samo jak już odmawia bez `evidence_class` ważnego.

**Nota o rozbieżności:** wcześniejsza wersja robocza tego zadania (S02_OSS_SATELITY.md, mikrotaski OSS-1-01..11) proponowała węższy, sześcioelementowy zestaw (`CONTROLLED_RESEARCH|PUBLIC_TESTNET|CONTROLLED_POC|RESEARCH_LAYER|ROADMAP|GATED`) zawierający wartość `RESEARCH_LAYER`, której NIE MA w kanonicznej enumeracji operatora. Ten SPEC przyjmuje wyłącznie 12-elementową enumerację `02_ZASADY_ROJU.md` §R9 jako wiążącą; `RESEARCH_LAYER` nie jest poprawną wartością i nie powinien się pojawić w żadnym `publiccode.yml`. Nadanie konkretnych wartości per-repo (Fala 1) pozostaje `WYMAGA_ACK: TAK` i nie jest przedmiotem tego SPEC-u.

### 4.2 `index.json` (zagregowany)

JSON Schema wyjścia (Draft 2020-12), składniowo poprawny:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://k0nsult.github.io/eu-shield/index.schema.json",
  "title": "K0NSULT publiccode index",
  "type": "object",
  "required": ["indexVersion", "generatedAt", "generator", "repos"],
  "additionalProperties": false,
  "properties": {
    "indexVersion": { "const": "1.0" },
    "generatedAt": { "type": "string", "format": "date-time" },
    "generator": {
      "type": "object",
      "required": ["name", "version", "specRef"],
      "additionalProperties": false,
      "properties": {
        "name": { "const": "publiccode-generator" },
        "version": { "type": "string" },
        "specRef": {
          "const": "osor/PUBLICCODE-GENERATOR-SPEC.md"
        }
      }
    },
    "repos": {
      "type": "array",
      "items": { "$ref": "#/$defs/entry" }
    }
  },
  "$defs": {
    "entry": {
      "type": "object",
      "required": [
        "name",
        "url",
        "publiccodeUrl",
        "evidenceClass",
        "manifestHash",
        "sbom"
      ],
      "additionalProperties": false,
      "properties": {
        "name": { "type": "string" },
        "url": { "type": "string", "format": "uri" },
        "publiccodeUrl": { "type": "string", "format": "uri" },
        "evidenceClass": {
          "type": "string",
          "enum": ["DOWOD", "GAP", "NARRACJA"]
        },
        "evidenceReason": { "type": "string" },
        "manifestHash": {
          "type": "string",
          "pattern": "^sha256:[0-9a-f]{64}$"
        },
        "sbom": {
          "type": "object",
          "required": ["present"],
          "additionalProperties": false,
          "properties": {
            "present": { "type": "boolean" },
            "format": {
              "type": "string",
              "enum": ["CycloneDX-1.5", "SPDX-2.3"]
            },
            "url": { "type": "string", "format": "uri" },
            "hash": {
              "type": "string",
              "pattern": "^sha256:[0-9a-f]{64}$"
            }
          }
        },
        "doctrine": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "hiddenEngine": { "type": "boolean" },
            "agentsNotPeople": { "type": "boolean" },
            "chainIsTrustLayer": { "type": "boolean" },
            "passwordCustody": { "const": "none" }
          }
        }
      },
      "allOf": [
        {
          "comment": "claim <= proof: DOWOD wymaga hasha manifestu i SBOM",
          "if": {
            "properties": {
              "evidenceClass": { "const": "DOWOD" }
            }
          },
          "then": {
            "properties": {
              "sbom": {
                "required": ["present", "hash"],
                "properties": {
                  "present": { "const": true }
                }
              }
            },
            "required": ["manifestHash"]
          }
        }
      ]
    }
  }
}
```

Przykładowa instancja `index.json`:

```json
{
  "indexVersion": "1.0",
  "generatedAt": "2026-07-19T00:00:00Z",
  "generator": {
    "name": "publiccode-generator",
    "version": "0.1.0",
    "specRef": "osor/PUBLICCODE-GENERATOR-SPEC.md"
  },
  "repos": [
    {
      "name": "k0nsult-eu-shield",
      "url": "https://github.com/0n40i4/k0nsult-eu-shield",
      "publiccodeUrl": "https://github.com/0n40i4/k0nsult-eu-shield/blob/main/publiccode.yml",
      "evidenceClass": "DOWOD",
      "evidenceReason": "manifest hash + CycloneDX SBOM zweryfikowane",
      "manifestHash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      "sbom": {
        "present": true,
        "format": "CycloneDX-1.5",
        "url": "https://github.com/0n40i4/k0nsult-eu-shield/blob/main/sbom/cyclonedx.json",
        "hash": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
      },
      "doctrine": {
        "hiddenEngine": true,
        "agentsNotPeople": true,
        "chainIsTrustLayer": true,
        "passwordCustody": "none"
      }
    },
    {
      "name": "ai-truth-core",
      "url": "https://github.com/0n40i4/k0nsult-ai-truth-core",
      "publiccodeUrl": "https://github.com/0n40i4/k0nsult-ai-truth-core/blob/main/publiccode.yml",
      "evidenceClass": "GAP",
      "evidenceReason": "SBOM jeszcze nie wygenerowany — jawny ROADMAP",
      "manifestHash": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
      "sbom": { "present": false }
    }
  ]
}
```

> Hashe w przykładach to placeholdery (`0000…`, `1111…`) — **NARRACJA**, wartości ilustracyjne. Wartości produkcyjne oblicza generator wg §5.

---

## 5. Algorytm hashowania manifestu (deterministyczny)

Cel: hash odporny na nieznaczące różnice (whitespace, kolejność kluczy), aby dwa identyczne semantycznie manifesty dawały ten sam skrót.

1. Wczytaj surowy bajtowy manifest z `manifest_path`.
2. Jeśli format to JSON/TOML/YAML → sparsuj do struktury i wykonaj **kanonizację**:
   - klucze sortowane leksykograficznie (rekurencyjnie),
   - separatory bez zbędnych spacji,
   - kodowanie UTF-8, końce linii LF,
   - liczby w formie znormalizowanej.
3. Serializuj do kanonicznego JSON (RFC 8785 JCS jako profil docelowy `[GAP]` — do czasu wdrożenia użyj sortowanego JSON bez whitespace).
4. Policz `SHA-256` po bajtach kanonicznej serializacji.
5. Zapisz jako `sha256:<64-hex-lowercase>`.

**SBOM hash:** liczony po **surowych bajtach** pliku SBOM (bez kanonizacji — SBOM jest artefaktem końcowym, jego bajtowa integralność jest tym, co weryfikujemy).

**Łańcuch pochodzenia (`provenance_chain`):** każde ogniwo = `{ manifest_hash, recorded_at, prev }`, gdzie `prev` to hash poprzedniego manifestu tego repo (append-only). To **warstwa zaufania oparta na skrótach**, nie blockchain: brak konsensusu, brak sieci, brak tokenów — czysty łańcuch skrótów podpisany kluczem maintainera poza zakresem generatora (No Password Custody: generator nie posiada klucza).

---

## 6. Wnioskowanie klasy dowodu (`evidence_class`)

Reguła decyzyjna (pierwsze dopasowanie wygrywa):

| Warunek | evidence_class | evidence_reason |
|---|---|---|
| `manifest.hash` obecny **AND** `sbom.hash` obecny **AND** LICENSE = ważny SPDX | `DOWOD` | „manifest + SBOM + licencja zweryfikowane" |
| brak SBOM **OR** brak hasha manifestu | `GAP` | „<brakujący artefakt> — ROADMAP" |
| plik jest opisem/wizją/README bez weryfikowalnego artefaktu | `NARRACJA` | „opis, nie roszczenie weryfikowalne" |

`evidence_map` (wejście §3) może **jawnie nadpisać** klasę per-plik — nigdy w górę bez dowodu. Nadpisanie w górę (np. GAP→DOWOD) bez obecnego hasha jest **zakazane** i odrzucane przez walidator (§7).

---

## 7. Walidacja (bramka jakości)

Generator uruchamia walidator PRZED emisją. Twarde reguły (naruszenie = niepowodzenie, wpis degradowany, kod wyjścia ≠ 0):

- **V1 (claim ≤ proof):** `evidenceClass = DOWOD` bez `manifestHash` lub bez `sbom.hash` → FAIL.
- **V2 (schema):** `index.json` musi walidować się względem schematu z §4.2.
- **V3 (silnik ukryty):** żadne pole wyjściowe nie może zawierać ścieżek/URLi wskazujących na kod `k0nsult.cloud`; wykryty wyciek → FAIL.
- **V4 (agents-not-people):** skan pól kontaktowych/opisowych pod kątem PII (e-mail osoby fizycznej, PESEL/NIP osoby, nazwisko jako identyfikator) → FAIL. Dozwolone są wyłącznie role/handle i adresy funkcyjne.
- **V5 (hash format):** każdy hash musi pasować do `^sha256:[0-9a-f]{64}$`.
- **V6 (append-only):** `provenance_chain` nie może usuwać ani modyfikować istniejących ogniw; dozwolone tylko dopisanie.

---

## 8. Inwarianty (kontrakt niezmienny)

1. Generator jest **read-only** wobec repo źródłowych.
2. Generator **nie przyjmuje sekretów** (No Password Custody). Podpisywanie łańcucha pochodzenia odbywa się poza generatorem, kluczem maintainera.
3. Wyjście **nie zawiera kodu silnika** ani odwołań do niego (silnik ukryty).
4. Wyjście **nie zawiera PII** ani scoringu osób (agents-not-people).
5. Każdy wpis niesie `evidence_class` i honoruje `claim ≤ proof`.
6. `chain` = łańcuch skrótów (warstwa zaufania), **nie** rejestr rozproszony.
7. Reputacja (jeśli reprezentowana) jest soulbound — nieprzenoszalna, nierynkowa.

---

## 9. Powierzchnia CLI (kontrakt oryginalny) i rzeczywisty interfejs (skorygowane 2026-08-02)

> `[GAP]` — poniższy blok `publiccode-generator build/validate` to oryginalny kontrakt interfejsu z pierwszej wersji tego SPEC-u. Nigdy nie został zaimplementowany pod tą nazwą/kształtem (brak podkomend `build`/`validate`, brak binarki `publiccode-generator`) — pozostaje tu jako historyczny zapis intencji, nie jako opis stanu.

```
publiccode-generator build \
  --config generator.config.yml \
  --out ./publiccode.yml \
  --index ./index.json

publiccode-generator validate \
  --index ./index.json \
  --schema ./index.schema.json      # egzekwuje V1–V6 (§7)
```

**Rzeczywisty interfejs (DOWÓD — zaimplementowany, `gen-publiccode.mjs`, ten sam katalog):**

```
node gen-publiccode.mjs --root <repoDir> --status <ENUM> [--out publiccode.yml] [--index index.json]
node gen-publiccode.mjs --root <repoDir> --verify [--out publiccode.yml]
node gen-publiccode.mjs --config generator.config.yml --emit-index --out index.json
node gen-publiccode.mjs --selftest
```

Różni się od kontraktu §9 oryginalnego celowo: jeden plik CLI zamiast podkomend `build`/`validate`, `--status` jest obowiązkowy (nigdy nie domyślny, §4.1.1), `--verify` (zamiast osobnej podkomendy `validate`) porównuje regenerację bajt-w-bajt zamiast walidować względem `index.schema.json` (ten plik schematu, §4.2, nie istnieje jako osobny artefakt — reguły V1–V6 są zaimplementowane bezpośrednio w `validatePubliccode()`/`validateEntry()` w kodzie).

Kody wyjścia (zaimplementowany interfejs, zweryfikowane w kodzie): `0` = OK; `1` = naruszenie walidacji / dryf `--verify`; `2` = brak wymaganego wejścia (w tym brak/nierozpoznana wartość `--status`); `3` = wykryty wyciek doktryny (V3/V4).

---

## 10. Odniesienia (weryfikowalne — DOWÓD)

- `publiccode.yml` standard v0.4 — Developers Italia / OSOR (Open Source Observatory, European Commission).
- CycloneDX 1.5 — OWASP (format SBOM).
- SPDX 2.3 — Linux Foundation (licencje + SBOM).
- RFC 8785 — JSON Canonicalization Scheme (JCS).
- FIPS 180-4 — SHA-256.

---

## 11. Status pól (skorygowane 2026-08-02, OSS-0-11)

| Sekcja | Klasa | Uwaga |
|---|---|---|
| Format publiccode.yml v0.4 | DOWÓD | zewnętrzny standard, weryfikowalny |
| Schemat `index.json` (§4.2) | DOWÓD | schemat składniowo poprawny; struktura zaimplementowana w `buildIndex()`, ale osobny plik `index.schema.json` (§9 oryginalne) nie istnieje — reguły V1–V6 żyją w kodzie walidatora, nie w osobnym artefakcie JSON Schema |
| Generator — `--root` (emisja `publiccode.yml`) | DOWÓD | zaimplementowany, `gen-publiccode.mjs`, selftest zielony |
| Generator — `--verify` (OSS-0-03) | DOWÓD | zaimplementowany; wykrywa dryf treści repo vs. plik zapisany, testowane na `k0nsult-chain` (dryf oczekiwany do czasu Fali 1 — brak `x-k0nsult.status`, WYMAGA_ACK) |
| Generator — `--config`/`--emit-index` (OSS-0-10) | DOWÓD | zaimplementowany; realny przebieg na 11 repo → `index.json` z 11 wpisami, zweryfikowane |
| Generator — kontrakt `build`/`validate` (§9 oryginalne) | GAP | nigdy niezaimplementowany pod tą nazwą; zaimplementowany interfejs ma inny kształt (patrz §9, sekcja „Rzeczywisty interfejs") |
| Rozszerzenie `x-k0nsult.evidence_class` | DOWÓD | zaimplementowany od początku (`gen-publiccode.mjs`) |
| Rozszerzenie `x-k0nsult.status` (§4.1.1, OSS-0-01/0-02) | DOWÓD | pole zaimplementowane i wymagane (nigdy niedomyślne); JSON Schema przenośny w `k0nsult-tools/schema/x-k0nsult.schema.json` (OSS-0-04) |
| Nadanie `x-k0nsult.status` per-repo (Fala 1, OSS-1-01..11) | GAP | propozycje z uzasadnieniem istnieją (`generator.config.yml`, OSS-0-09), ale WYMAGA_ACK: TAK — nic nie zostało zapisane do żadnego repo poza tym |
| Przykładowe hashe (w treści SPEC, §4.1/§4.2) | NARRACJA | placeholdery ilustracyjne w tym dokumencie; realne hashe patrz `index.json` wygenerowany przez `--emit-index` |
| Inwarianty doktryny | DOWÓD | kontrakt niezmienny, egzekwowany przez V3–V6 (`assertNoDoctrineLeak`, testowane negatywnie w selftest) |
