---
schema: bg-open-wallet.baseline.conformance-profile/v1
profile_id: pilot-candidate-2026-07-17
checked_at: 2026-07-20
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
| Official-source currentness | Dated immutable OJ/ELI and guidance-pin review, change-watch disposition and impact diff before profile freeze, real data, RC and CAB handoff | `PENDING` |
| National actor model | Wallet/PID provider, registrar, CA, scheme owner, supervisor, controllers/processors | `PENDING` |
| Version selection | Approved release/tag/commit/digest в [`versions.lock`](versions.lock) | `PENDING` |
| Protocol profile | Exact protocol versions, options, metadata, error and downgrade behavior | `PENDING` |
| Cryptographic profile | Algorithms, curves, key sizes, suites, validity and rotation rules | `PENDING` |
| Processing roles and bases | Per-processing inventory, controller/joint-controller/processor allocation, Articles 6/9 bases, notices, rights route and Article 26/28 instruments | `PENDING` |
| DPIA and real-data authority | Approved DPIA, recorded independent DPO opinion, residual-risk/Article 36 disposition and written synthetic-to-real-data authorization | `PENDING` |
| Retention and deletion | Per-dataset purpose, duration/legal source, access, deletion/backup propagation, legal-hold rule and tested enforcement; registrar ten-year records remain separate | `PENDING` |
| Hosting, recipients and transfers | Data-location/subprocessor/support-access inventory, Chapter V disposition where applicable, controlled egress and tested provider exit | `PENDING` |
| RP request privacy | Registered intended use/attributes, identity-necessity decision, minimisation, pseudonym/alternative path and over-request negative evidence | `PENDING` |
| Unlinkability and observability | Cross-session/RP/collusion analysis, issuer/provider unobservability, privacy-preserving status and payload-free network evidence | `PENDING` |
| Telemetry and privacy statistics | Log/metric/trace/crash allowlists, tracker/SDK and egress evidence, aggregation/small-cell/query controls and approved privacy-statistics purpose | `PENDING` |
| Terminal and communications privacy | `LAW-EU-025`/`LAW-BG-001`–`LAW-BG-003` currentness plus exact information-society/electronic-communications actor, terminal storage/access, traffic/location metadata, notification and consent-or-necessity scope | `PENDING` |
| Accessibility scope | Combined `LAW-EU-021`/`LAW-EU-026` and Bulgarian-transposition mapping by public/private actor and mobile/web/self-care channel, with EN 301 549/WCAG profile and exercised assistive-technology evidence | `PENDING` |
| Cyber-product and trust-service scope | Actor/product classification for `LAW-EU-022`, `LAW-EU-027`, `LAW-EU-029` and `LAW-EU-042`, including vulnerability handling, incident clocks and allocation between project services and external trust providers | `PENDING` |
| Rights and breach operation | Exercised erasure/report flows plus separate GDPR Articles 33–34 and Regulation 2025/847 decision clocks and recipient evidence | `PENDING` |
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
Нито `OFFICIAL_GUIDANCE`, нито `OFFICIAL_GUIDANCE_CANDIDATE` може да запълни
липсващ actor, lawful basis, effective date или national-law decision.
По-строга техника, избрана от проекта за изпълнение на binding outcome, има
отделен `PROJECT_POLICY` provenance и собствен negative test.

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
| Public-sector recognition of signatures/seals | XAdES 1.3.1, CAdES 1.3.1, PAdES 1.2.1, JAdES 1.2.1 adaptation and ASiC containers as specified in Annex I | `LAW-EU-041`, Articles 1 and 3; Annexes I–II | Regulation in force 23.02.2026; Annex I recognition under Articles 1(1)/3(1) applies from 23.02.2027, while Articles 1(2)/3(2) preserve recognition of Annex II legacy-format artefacts created before the 23.02.2028 cutoff. Reconciliation with `LAW-EU-004` Annex IV and validator/QTSP output profiles is mandatory before selection. | `NOT_ASSESSED` |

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
| Wallet-to-wallet | Current EUDI TS plus ISO/IEC 18013-5 constraints | `OFFICIAL_GUIDANCE` candidate | disabled | no | Pin accepted EUDI technical specification; do not infer from a moving `main` |
| RP registration API/certificates | Regulation 2025/848 plus accepted EUDI TS | `EU_IMPLEMENTING_REGULATION` + `OFFICIAL_GUIDANCE_CANDIDATE` | `PENDING` | no | Separate access certificate and optional registration certificate profiles |
| Cross-border once-only evidence | SDG/OOTS Regulations 2018/1724 and 2022/1463 plus selected connector profile | `EU_REGULATION` + `EU_IMPLEMENTING_REGULATION` | `PENDING` | no | Actor, evidence request, preview, consent/choice, source connector and wallet-role boundaries are not assessed |
| Status/trust | Exact EUDI/ETSI status and trust-list profiles | `PENDING` | `PENDING` | no | Exact sources, schemes, endpoints, observer model, issuer/provider visibility, privacy properties and freshness bounds are unresolved |
| rQES | CSC 2.0 plus QTSP-specific profile | `STANDARD_INCORPORATED_BY_LAW` + `PENDING` QTSP contract profile | `PENDING` | no | QTSP, certificate, evaluated SAD/SCAL authorization with direct SAM enforcement and free-QES entitlement decisions pending; legacy/project AER disposition is optional evidence and never production enforcement |

## Privacy properties requiring approval

Тези редове са conformance gates, не избрани implementation defaults. Exact
technique остава `PENDING`, докато Q-14 и зависимите Q-01/Q-10/Q-25 решения,
source pins и независимите тестове не бъдат одобрени.

| Property | Minimum controlled decision and evidence | Source boundary | Status |
|---|---|---|---|
| Request minimisation | Versioned RP/use-case manifest, `identity_required`, registered/requested intersection, raw-versus-derived policy and over-request negative suite | Binding EU outcome + separately identified project strictness | `PENDING` |
| RP-specific pseudonymity | Same-RP selection/stability plus no shared value or protocol metadata across distinct RPs | Binding act/profile clauses; derivation details require exact pin | `PENDING` |
| Presentation unlinkability | Stable-wire-element inventory and cross-session, cross-RP and colluding-RP test for each credential/protocol format | Binding only in the exact actor/transaction/profile scope, including the conditional no-identification context; the all-format default and batch/per-RP/short-lived mechanics are separately identified `PROJECT_POLICY` until clause/profile review | `PENDING` |
| Issuer/provider unobservability | No presentation callback, provider/WUS event or issuer-readable use graph; payload-free network-denial evidence | Binding collection/observability limits apply only in their exact actor/service scope; blanket no-phone-home and the selected network architecture are stricter `PROJECT_POLICY` controls | `PENDING` |
| Privacy-preserving status | Observer model, no stable subject/enumeration oracle, retrieval decoupled from presentation, freshness/offline behavior and endpoint/log tests | Binding requirements are artefact- and actor-specific, including public PID status; other namespaces plus cache/list/index/no-phone-home mechanics require separate profile and `PROJECT_POLICY` approval | `PENDING` |
| Local history and rights | Local confidentiality/integrity, identifiers rather than values, no default sync/provider access, export/delete and accurate hand-off/receipt/action states | Binding EU/GDPR clauses; storage implementation is project control | `PENDING` |
| Telemetry and statistics | No payload or cross-RP usage graph; field/SDK/egress allowlists; purpose, aggregation, small-cell and retention controls | GDPR/eIDAS outcome + project policy | `PENDING` |
| Portability without privacy regression | User-triggered protected export, excluded non-exportable keys/config, no silent sync and tested delete/import boundaries | Binding EU outcome; exact TS10/migration representation remains disabled | `PENDING` |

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

Тази таблица е non-canonical summary; release truth остава в
[`docs/architecture/release-profiles.md`](../docs/architecture/release-profiles.md).
`Candidate/pilot design state` показва дали изобщо има допустима design работа,
а не активира release feature. `disabled` означава без feature
implementation/enablement извън `WP-00` fixtures и без claim/release;
underlying legal obligation не изчезва.

| Capability | Candidate/pilot design state | Release state | Blocker |
|---|---|---|---|
| PID issuance/activation/revocation | `PENDING` | disabled | Approved PID Rulebook pin, national provider, LoA-high evidence, orthogonal activation/unit-state mapping and lifecycle tests |
| Remote presentation | `PENDING` | disabled | Exact OpenID profile, RP authentication and transaction-log mapping |
| Proximity/offline presentation | `PENDING` | disabled | ISO profiles, reader authentication and device matrix |
| Wallet-to-wallet | disabled | disabled | `DEC-026`, accepted immutable EUDI TS9 profile, reciprocal roles and log/dashboard behavior |
| Migration Object | disabled | disabled | `DEC-027`: reconcile ARF Mig_03a metadata-only fallback with an exact immutable TS10 schema; no proprietary representation by default |
| Trust Mark display | `PENDING` | disabled | Official asset/interface and validation rules |
| Dashboard, erasure and DPA report | `PENDING` | disabled | Complete Article 5a / Regulations 2024/2979 and 2024/2982 mapping; local-only/default-deny provider access, values-versus-identifiers and hand-off semantics require evidence |
| RP registration and certificates | `PENDING` | disabled | National registrar/CA and Regulation 2025/848 profile |
| RP-specific pseudonyms | `PENDING` | disabled | WebAuthn Level 2 conformance, identity-necessity decision and cross-RP value/protocol-metadata privacy review |
| QES for natural persons | `PENDING` | disabled | QTSP integration, entitlement/funding, certificate, valid evaluated SAD/SAM authorization contract and explicit optional legacy-evidence disposition |
| QEAA/public-source EAA | disabled | disabled | Explicit future release-profile decision and Regulation 2025/1569 mapping; not selected for the first pilot |
| WUA/WIA and device attestation | `PENDING` | disabled | Q-04 device matrix, LoA-High-certified WSCA/WSCD evidence, independent recovery authentication, per-keystore KA coverage, current ARF structure and certification boundary |
| Zero-knowledge proofs | disabled | disabled | Accepted normative profile, privacy/security analysis and interoperability tests |
| Identity-transaction transparency (`CAP-050`) | research only | disabled | Q-08/Q-14/Q-17, DPIA, hiding/batching, retention and independent membership/linkability/observer tests; never substitutes for legal wallet logs or issuer status |
| Binary release transparency (`CAP-052`) | `PENDING` evidence implementation | enabled in active profile, claim still gated | Reproducible build, SBOM/provenance, exact-manifest inclusion/checkpoint, witness and supply-chain-response evidence |

## Approval record

| Role | Reviewer | Decision | Date |
|---|---|---|---|
| Architecture owner | `PENDING` | `PENDING` | — |
| Security owner | `PENDING` | `PENDING` | — |
| Data Governance and Privacy Owner | `PENDING` | `PENDING` | — |
| DPO (independent opinion and monitoring) | `PENDING` | `OPINION_PENDING` | — |
| Legal owner | `PENDING` | `PENDING` | — |
| Certification lead/CAB liaison | `PENDING` | `PENDING` | — |
