---
schema: bg-open-wallet.baseline.conformance-profile/v1
profile_id: pilot-candidate-2026-07-17
checked_at: 2026-07-17
approval_status: PENDING
assessment_status: NOT_ASSESSED
production_use: PROHIBITED
owner: PENDING
---

# Candidate conformance profile

[← Legal sources](legal-sources.md) · [Baseline index](README.md) · [Change watch →](change-watch.md)

> [!CAUTION]
> Това е **candidate pilot profile**. Няма одобрен production profile, избрана
> certification scheme или доказано съответствие. `PENDING` стойност не е
> implementation default и агент не може да я „довърши“ по собствена преценка.

## Profile gates

| Gate | Изисквано evidence | Статус |
|---|---|---|
| Applicable-law mapping | Clause-level mapping от [`legal-sources.md`](legal-sources.md) към controlled requirement/child-control IDs | `NOT_ASSESSED` |
| National actor model | Wallet/PID provider, registrar, CA, scheme owner, supervisor, controllers/processors | `PENDING` |
| Version selection | Approved release/tag/commit/digest в [`versions.lock`](versions.lock) | `PENDING` |
| Protocol profile | Exact protocol versions, options, metadata, error and downgrade behavior | `PENDING` |
| Cryptographic profile | Algorithms, curves, key sizes, suites, validity and rotation rules | `PENDING` |
| Privacy approval | Data inventory, lawful bases, DPIA, retention and controller map | `PENDING` |
| Certification profile | National scheme, CAB scope, target of evaluation and evidence format | `PENDING` |

До затваряне на всички gates само `WP-00` може да използва candidate стойности
за документация, contract/schema design и isolated synthetic fixtures. Те не
разрешават feature implementation, integration с real identities, enablement
или release claim.

## Source-of-norm rule

| Клас | Употреба в profile-а |
|---|---|
| `EU_REGULATION`, `EU_IMPLEMENTING_REGULATION`, `EU_DIRECTIVE`, `EU_IMPLEMENTING_DECISION`, `NATIONAL_LAW` | Правен източник; задължението се прилага само в определения actor, material и temporal scope; directive изисква проверка на националното транспониране, а implementing decision — на exact addressee и binding effect |
| `NATIONAL_DRAFT` | Watch input без сила на действащ закон; не е production source of norm |
| `STANDARD_INCORPORATED_BY_LAW` | Нормативен технически избор само в обхвата на включващия акт |
| `OFFICIAL_GUIDANCE` | ARF/EUDI guidance; изисква точен pin и не се представя като закон |
| `OFFICIAL_GUIDANCE_CANDIDATE` | Draft/moving item; не е production избор без pin, review и approval |
| `REFERENCE_IMPLEMENTATION` | Interoperability input и примерен код без самостоятелна нормативна сила |
| `PROJECT_POLICY` | По-строг или допълнителен проектен избор с owner, rationale и test |
| `PENDING` | Няма разрешение за production implementation |

При противоречие се отваря blocker; не се прави silent merge между версии.

## Formats incorporated by current EU acts

Таблицата записва какво посочват приетите актове. Тя **не твърди**, че
реализацията вече го поддържа.

| Profile item | Точна версия | Source of norm | Роля | Assessment |
|---|---|---|---|---|
| PID/EAA mdoc representation | ISO/IEC 18013-5:2021 | `LAW-EU-004`, Annex II | Format option; selective disclosure and status mapping still require tests | `NOT_ASSESSED` |
| PID/EAA W3C representation | W3C VC Data Model 1.1, Recommendation 03.03.2022 | `LAW-EU-004`, Annex II | Format option; proof format and SD-JWT mapping are not inferred | `NOT_ASSESSED` |
| Proximity/remote interface standards named by the act | ISO/IEC 18013-5:2021 and ISO/IEC TS 18013-7:2024 | `LAW-EU-007`, Annex | Protocol/interface baseline within Article 5 scope | `NOT_ASSESSED` |
| Mandatory signature/seal format | PAdES, ETSI EN 319 142-1 V1.1.1 (2016-04) | `LAW-EU-004`, Annex IV | Must not be replaced by an optional format | `NOT_ASSESSED` |
| Optional signature/seal formats | XAdES EN 319 132-1 V1.2.1; JAdES TS 119 182-1 V1.2.1; CAdES EN 319 122-1 V1.3.1; ASiC EN 319 162-1/-2 V1.1.1 | `LAW-EU-004`, Annex IV | Disabled until a use case and test profile are approved | `PENDING` |
| Remote signing API | Cloud Signature Consortium API v2.0, 20.04.2023 | `LAW-EU-004`, Annex IV | Candidate QTSP adapter baseline; exact provider profile is pending | `NOT_ASSESSED` |
| Pseudonym generation | WebAuthn Level 2, W3C Recommendation 08.04.2021 | `LAW-EU-004`, Annex V | RP-specific pseudonym conformance tests required | `NOT_ASSESSED` |
| Remote onboarding reference | ETSI TS 119 461 V2.1.1 (2025-02), selected clauses and adaptations | `LAW-EU-014`, Annex | Only the route described by Regulation 2026/798; actor/evidence mapping pending | `NOT_ASSESSED` |

## Protocol candidates requiring approval

| Profile item | Candidate | Source class | Pilot enabled | Release enabled | Статус / blocker |
|---|---|---|---|---|---|
| Credential issuance | OpenID4VCI exact version/options | `OFFICIAL_GUIDANCE` | `PENDING` | no | Pin from the approved ARF/RI compatibility set |
| PID data and encoding Rulebook | Observed PID Rulebook 1.6 at catalog commit `9b9bd9a…` | `OFFICIAL_GUIDANCE_CANDIDATE` | `PENDING` | no | Approve an immutable Rulebook release/commit and clause map; the ARF-repository pin does not pin the moved Rulebook |
| Remote presentation | OpenID4VP exact version/options and DCQL | `OFFICIAL_GUIDANCE` | `PENDING` | no | Pin request/response, client identification and signed-request profiles |
| High-assurance profile | OpenID4VC HAIP exact version | `OFFICIAL_GUIDANCE` | `PENDING` | no | Pin only after compatibility and source-of-norm review |
| SD-JWT VC | Exact IETF revision/profile | `OFFICIAL_GUIDANCE` candidate | `PENDING` | no | Must document its relation to the W3C VCDM 1.1 format named by `LAW-EU-004` |
| Proximity presentation | ISO/IEC 18013-5:2021 profile | `STANDARD_INCORPORATED_BY_LAW` | `PENDING` | no | Reader auth, device engagement, transport and negative cases not assessed |
| Remote mdoc presentation | ISO/IEC TS 18013-7:2024 profile | `STANDARD_INCORPORATED_BY_LAW` | `PENDING` | no | Exact flow and RI support not assessed |
| Wallet-to-wallet | Current EUDI TS plus ISO/IEC 18013-5 constraints | `OFFICIAL_GUIDANCE` candidate | `PENDING` | no | Pin accepted EUDI technical specification; do not infer from a moving `main` |
| RP registration API/certificates | Regulation 2025/848 plus accepted EUDI TS | `EU_IMPLEMENTING_REGULATION` + `OFFICIAL_GUIDANCE_CANDIDATE` | `PENDING` | no | Separate access certificate and optional registration certificate profiles |
| Status/trust | Exact EUDI/ETSI status and trust-list profiles | `PENDING` | `PENDING` | no | Exact sources, schemes, endpoints, privacy properties and freshness bounds are unresolved |
| rQES | CSC 2.0 plus QTSP-specific profile | `STANDARD_INCORPORATED_BY_LAW` + `PENDING` QTSP contract profile | `PENDING` | no | QTSP, certificate, evaluated SAD/SCAL authorization with direct SAM enforcement and free-QES entitlement decisions pending; legacy/project AER disposition is optional evidence and never production enforcement |

## Cryptographic profile

No production cipher suite is selected. Agents may not derive one from library
defaults.

| Control | Candidate rule | Status |
|---|---|---|
| Approved algorithms and key sizes | Pin the applicable ENISA/ECCG Agreed Cryptographic Mechanisms version plus act-specific constraints | `PENDING` |
| COSE/JWS algorithms | Exact allow-list by credential/protocol format; explicit reject list | `PENDING` |
| TLS | Exact minimum version, suites, certificate validation and mTLS use by interface | `PENDING` |
| Device-bound keys | Platform/secure-component classes, attestation validation, fallback and certification evidence | `PENDING` |
| Server signing keys | HSM boundary, algorithms, key ceremony, rotation, overlap and emergency revocation | `PENDING` |
| Randomness and nonce | Entropy source, sizes, uniqueness, expiry and replay cache | `PENDING` |
| Trusted time | Sources, maximum skew, failure behavior and signed/qualified timestamp use | `PENDING` |

## Capability gates

`pilot_state` is intentionally conservative. `disabled` тук означава без
feature implementation/enablement извън `WP-00` fixtures и без claim/release;
underlying legal obligation не изчезва.

| Capability | Pilot state | Release state | Blocker |
|---|---|---|---|
| PID issuance/activation/revocation | `PENDING` | disabled | Approved PID Rulebook pin, national provider, LoA-high evidence, orthogonal activation/unit-state mapping and lifecycle tests |
| Remote presentation | `PENDING` | disabled | Exact OpenID profile, RP authentication and transaction-log mapping |
| Proximity/offline presentation | `PENDING` | disabled | ISO profiles, reader authentication and device matrix |
| Wallet-to-wallet | disabled | disabled | `DEC-026`, accepted immutable EUDI TS9 profile, reciprocal roles and log/dashboard behavior |
| Migration Object | disabled | disabled | `DEC-027`: reconcile ARF Mig_03a metadata-only fallback with an exact immutable TS10 schema; no proprietary representation by default |
| Trust Mark display | `PENDING` | disabled | Official asset/interface and validation rules |
| Dashboard, erasure and DPA report | `PENDING` | disabled | Complete Article 5a / Regulations 2024/2979 and 2024/2982 mapping |
| RP registration and certificates | `PENDING` | disabled | National registrar/CA and Regulation 2025/848 profile |
| RP-specific pseudonyms | `PENDING` | disabled | WebAuthn Level 2 conformance and privacy review |
| QES for natural persons | `PENDING` | disabled | QTSP integration, entitlement/funding, certificate, valid evaluated SAD/SAM authorization contract and explicit optional legacy-evidence disposition |
| QEAA/public-source EAA | disabled | disabled | Explicit future release-profile decision and Regulation 2025/1569 mapping; not selected for the first pilot |
| WUA/WIA and device attestation | `PENDING` | disabled | Q-04 device matrix, LoA-High-certified WSCA/WSCD evidence, independent recovery authentication, per-keystore KA coverage, current ARF structure and certification boundary |
| Zero-knowledge proofs | disabled | disabled | Accepted normative profile, privacy/security analysis and interoperability tests |
| Transparency engine | research only | disabled | Project policy and privacy model; not a substitute for legal wallet logs or issuer status |

## Approval record

| Role | Reviewer | Decision | Date |
|---|---|---|---|
| Architecture owner | `PENDING` | `PENDING` | — |
| Security owner | `PENDING` | `PENDING` | — |
| Privacy/DPO | `PENDING` | `PENDING` | — |
| Legal owner | `PENDING` | `PENDING` | — |
| Certification lead/CAB liaison | `PENDING` | `PENDING` | — |
