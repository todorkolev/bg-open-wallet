# План за поетапна имплементация на собствен QTSP

[← Изпълнение и assurance](README.md) ·
[Implementation work packages](work-packages.md) ·
[Signing release profiles](../architecture/release-profiles.md#signing-release-profile-overlay) ·
[Technology selection](../architecture/implementation-technology-stack.md) ·
[Controlled baseline](../../baseline/README.md)

> **Статус:** изпълним delivery plan; не е прието решение за component
> allocation, квалифициран статут, сертификация или production activation
>
> **Release profiles:** `V1-A SYNTHETIC_SIGNING_ONLY`, `V1-B EXTERNAL_QES`,
> `V2 OWN_QTSP_CANDIDATE`, `V3 OWN_QTSP_PRODUCTION`
>
> **Основен инвариант:** никой artefact, test environment, успешно подписване,
> CAB-preparation пакет или vendor certificate не разрешава квалифицирано
> твърдение преди приложимите formal gates, supervisory decision и trusted-list
> evidence да са затворени за exact service и exact configuration.

Тази страница описва последователността за преминаване от wallet без QES или с
външен QTSP към собствено оперирана qualified trust-service граница. Тя не
създава нови stable `SVC-*`, `CAP-*`, `ACC-*`, `CTR-*` или `WP-*` identifiers.
Имената на бъдещи модули по-долу са **описателни candidate boundaries**.
Каноничното им component/contract allocation е отделен `G0` governance gate.

Планът не е правно становище. Приложимите актове, стандарти, национални
процедури, certification scope и evidence expectations се потвърждават от
компетентните legal, security, privacy, CAB и supervisory роли преди всяко
преминаване на profile.

Canonical [signing release-profile overlay-ът](../architecture/release-profiles.md#signing-release-profile-overlay)
е authoritative за scope и claims. Таблицата по-долу добавя delivery
conditions и не може да разшири или override-не overlay-а.

## 1. Непроменими правила за claim и release

1. `V1-A SYNTHETIC_SIGNING_ONLY` е само synthetic PAdES Baseline B-B mechanics
   profile: няма external/own-QTSP dependency, УЕП/AdES/QC/QCP-n, timestamp,
   QES, qualified-service, legal-effect или production claim. Бъдещ
   device-AdES/QC profile изисква отделна release activation и не е вариант или
   sub-profile на V1-A.
2. `V1-B` може да показва QES само когато поне два exact външни
   QTSP provider/service profiles, приложимият qualified status, равните
   admission criteria, изричният user choice и independent final validation са
   доказани. Проектът остава integration client, не QTSP.
3. `V2` е candidate среда. Подписи, certificates, trust-list fixtures и CAB
   exercises са test/pre-production artefacts и никога не се представят като
   production QES или като предоставяна qualified trust service.
4. `V3` се активира само след всички `G0`–`G8` gates за exact legal entity,
   exact trust service, exact certified/notified remote-QSCD configuration,
   exact certificate/status/validation profiles и exact production topology.
5. Няма silent fallback между synthetic signing, future device-AdES и QES,
   между външен и собствен QTSP или между certified и uncertified
   configuration. Всяка смяна е нова typed transaction/enrollment граница с
   ясно user-facing обозначение.
6. Успешен crypto test доказва само конкретната операция. Той не доказва
   eIDAS qualification, QTSP status, wallet certification, QSCD notification,
   lawful processing или production readiness.
7. Изключване на ново подписване не изключва задължителните certificate-status,
   revocation, validation, evidence, incident и user-remediation функции.

## 2. Release profiles

| Profile | Разрешен release scope | Задължително disabled | Допустим claim | Promotion condition |
|---|---|---|---|---|
| `V1-A SYNTHETIC_SIGNING_ONLY` | Generated synthetic PDF → PAdES Baseline B-B с ECDSA P-256/SHA-256 и synthetic non-qualified X.509/CRL lifecycle по `CTR-044`. Signed manifest избира exactly one lane: physical hardware-backed non-exportable key + fresh OS authentication за всяка operation, или synthetic adapter с opaque non-exportable-through-contract test-key handle + deterministic fresh test authorization, `assurance_claim: NONE` и production reject; runtime fallback е забранен. | Всички external/own-QTSP, device-AdES/QC/QCP-n, timestamp, QES/qseal, legal-effect и production routes/credentials/entry points/claims; unsigned, multiple-lane или fallback configuration. | Само `SYNTHETIC TEST` PAdES Baseline B-B mechanics и typed validation result; никакъв УЕП/AdES/QC/QES/qualified/legal/production claim. | Exact lane-selection negatives; `CTR-044` 256-bit/5-minute `bgow-project-wire-v1` target-key compact JWS challenge proof bound към `domain+profile_id+raw-DER-csr_sha256+request_id+run_id+certificate_challenge`, 24-hour replay state, same-binding/same-result и conflicting-binding/reject tests; SPKI/certificate/CRL/final-validation gates и absence tests за всички disabled routes/claims. |
| `V1-B EXTERNAL_QES` | Бъдещ `V1-A` extension с отделен QES flow през поне двама независимо допуснати външни QTSP и текущата `ADP-QTSP`/`EXT-QTSP` граница. | Own CA, own certificate issuance, own SAM/rQSCD signing, own qualified-service claim и candidate administration в production. | QES само за независимо валидирана transaction от exact qualified external service, избрана изрично и неутрално от user-а; проектът не се представя като QTSP. | Поне два provider-specific contract/profile пакета, еднакви admission criteria, entitlement, trust-list/service status, independent validation, no-switch/no-downgrade, outage/replay tests и production operations са приети. |
| `V2 OWN_QTSP_CANDIDATE` | Isolated development, integration, pre-assessment и CAB witness environment за candidate trust-service stack; synthetic identities/keys по подразбиране и строго одобрени test ceremonies. | Public production enrollment/signing, production qualified certificates, trusted-list production discovery, automatic migration от външен QTSP и qualified claim. | „Candidate“, „test“ или „pre-assessment“; никога qualified production claim. | `G0`–`G4 PASS` отварят isolated V2 candidate environment; `G5 PASS` freeze-ва independently reviewed V2 assessment cut. `G6`–`G8` остават видимо pending. |
| `V3 OWN_QTSP_PRODUCTION` | Собствено оперирана exact qualified service граница за одобрения cohort, certificate policy, algorithms, formats и remote-QSCD configuration. | Всеки непинован algorithm/profile, uncertified firmware/configuration, unapproved admin/signing path, automatic synthetic/device-AdES/QES/provider fallback и capabilities извън notified/assessed scope. | Qualified claim само когато exact service status, certificate/QSCD evidence, transaction validation и current trusted-list state са валидни. | `G0`–`G8` са PASS, няма expired/conditional blocker, production evidence е independently verified и rollout approval е записано. |

`V1-A` и `V1-B` могат да бъдат release-нати независимо от собствената QTSP
писта. `V2` не променя production routing-а. `V3` е нов controlled release
profile, а не configuration toggle върху `V1-B`.

## 3. Candidate component boundaries преди G0

Следните имена служат само за планиране на work и evidence. G0 решава дали са
нови components, изолирани deployment profiles на съществуващи components или
външни certified-product boundaries:

- trust-service governance и policy control plane;
- subscriber registration, identity binding и certificate enrollment;
- candidate certificate authority и lifecycle, intended за бъдещ qualified
  certificate profile; V2 издава само ясно означени test/candidate
  certificates, а production QCP-n/QCP-n-qscd е допустим едва във V3;
- certificate-status publication чрез OCSP/CRL и reconciliation;
- remote-signing transaction coordinator;
- wallet-authorization verifier и evaluated SAM integration boundary;
- certified/notified remote-QSCD/HSM boundary;
- qualified timestamp dependency или отделно одобрена service boundary;
- signing evidence, audit и ceremony repository;
- independent signature/certificate/service-status validation boundary;
- restricted administration, monitoring, incident и continuity plane;
- external CAB, supervisory authority, trusted-list и certified-product
  interfaces.

До G0 тези boundaries нямат stable IDs, ownership в canonical component
catalog, production path или право да бъдат scaffold-нати като окончателна
архитектура. Spike code е допустим само в disposable candidate area с
synthetic keys/data, explicit expiry и no-production-route test.

## 4. Gate model

```mermaid
flowchart LR
    G0["G0 Scope and allocation"] --> G1["G1 Normative baseline"]
    G1 --> G2["G2 Security and privacy design"]
    G2 --> G3["G3 Certified product contract"]
    G3 --> G4["G4 Candidate implementation"]
    G4 --> G5["G5 Independent pre-assessment"]
    G5 --> G6["G6 Formal status and notification"]
    G6 --> G7["G7 Production readiness"]
    G7 --> G8["G8 Controlled activation"]

    V1B["V1-B external QTSP"] -. remains available .-> G8
    G4 --> V2["V2 candidate environment"]
    G5 --> V2R["V2 frozen assessment cut"]
    G8 --> V3["V3 own QTSP production"]
```

| Gate | Required decision/evidence | Blocking result |
|---|---|---|
| `G0` Scope and allocation | Named applicant/operator and accountable roles; exact trust services; own-versus-external boundaries; candidate component/contract/data/key ownership; release-scope and migration decision; approved budget/procurement path. | Няма own-QTSP implementation allocation, stable IDs или production credentials. |
| `G1` Normative baseline | Clause-level applicability; exact standards/algorithms/formats; certificate, validation, remote-QSCD and wallet interaction profiles; change watch; test oracles. | Допустими са research и synthetic fixtures, но не candidate conformance claim. |
| `G2` Security and privacy design | Approved threat model, data inventory/DPIA inputs, trust boundaries, malicious-backend model, key hierarchy, ceremonies, admin separation, retention, incident and recovery design. | Няма connection към real identities, production keys или shared production control plane. |
| `G3` Certified product contract | Exact SAM/HSM/rQSCD product, versions, firmware, evaluated configuration, certification/notification evidence, vendor guidance, support/patch/incident/exit terms and independent authenticity verification. | Generic HSM, lab simulator или vendor marketing не влиза в QES claim path. |
| `G4` Candidate implementation | Reproducible candidate build/deploy, locked contracts, end-to-end enrollment/sign/status/revoke/validate path, negative/security/resilience tests, SBOM/provenance and isolated evidence. | Profile остава `V1`; candidate routes са unreachable from production. |
| `G5` Independent pre-assessment | Independent technical/security review; CAB-agreed TOE/service scope and evidence plan; findings register; witnessed tests; no unresolved blocking finding. | `V2` може да продължи remediation, но няма production claim или activation. |
| `G6` Formal status and notification | Applicable CAB conformity-assessment result; supervisory submission/decision; exact qualified service status; applicable QSCD certification/notification and current trusted-list evidence; wallet-certification dependency disposition. | Няма `V3`, дори всички engineering tests да са зелени. |
| `G7` Production readiness | Production topology/accreditation, named 24/7 operation, key ceremonies, monitoring, incident contacts, capacity/SLO, backup/restore/DR, supplier continuity, penetration and recovery exercises. | Service remains candidate or administratively disabled. |
| `G8` Controlled activation | Signed release manifest, four-eyes activation, cohort and rate limits, live trust/status/validation probes, rollback rehearsal, user/support communication and final independent go/no-go record. | Own-QTSP routes remain deny-by-default; `V1-A`/`V1-B` behavior is unchanged. |

Gate evidence е immutable и сочи exact source, binary/configuration digest,
environment, service/profile, reviewer, validity window и supersession state.
„PASS“ без тези bindings е невалиден резултат.

## 5. Dependency model

```mermaid
flowchart TB
    T00["QTSP-00 Governance and allocation"] --> T10["QTSP-10 Normative and conformance baseline"]
    T00 --> T20["QTSP-20 Security, privacy and service design"]
    T10 --> T30["QTSP-30 Certified product and supplier qualification"]
    T20 --> T30
    T10 --> T40["QTSP-40 Candidate implementation"]
    T20 --> T40
    T30 --> T40
    T40 --> T50["QTSP-50 Verification and evidence"]
    T50 --> T60["QTSP-60 CAB, supervision and status"]
    T30 --> T70["QTSP-70 Production operations and continuity"]
    T50 --> T70
    T60 --> T80["QTSP-80 Rollout, migration and lifecycle"]
    T70 --> T80
```

Workstream-ите са delivery subtrack, не допълнение към stable `WP-00`–`WP-99`
catalog-а. Те подават резултати към съществуващите baseline, conditional QES,
assurance/operations и integrated-release packages според
[implementation-track mapping-а](work-packages.md#own-qtsp-implementation-track).

## 6. QTSP-00 — Governance, scope и component allocation

**Цел:** да превърне „собствен QTSP“ в bounded applicant/service/ownership
решение преди код или procurement да фиксира скрита архитектура.

### Entry criteria

- sponsor е посочил accountable decision owner;
- `V1-A` и `V1-B` границите са описани и могат да останат operationally
  независими;
- има initial legal, certification, security, privacy, operations и budget
  review roles;
- всички unknowns са записани като blockers, не като implementation defaults.

### Deliverables

| Deliverable | Конкретен резултат | Required evidence |
|---|---|---|
| Service scope charter | Legal entity/applicant, qualified services, certificate subjects, initial cohort, geographic/sector scope, exclusions и liability assumptions. | Named owner, dated counsel review, approved/superseded state. |
| Responsibility model | Applicant, trust-service operator, registration, CA, SAM/rQSCD, status, validation, timestamp, support, incident, CAB, CRC и supplier RACI. | Conflict/separation review; no `UNASSIGNED` production-critical role. |
| Candidate allocation map | Описателните boundaries са класифицирани като future component, deployment profile или external contract; data/key/contract owner е единствен. | Architecture/security/operations review; explicit statement, че stable IDs не се създават в този plan. |
| Release-profile decision | Allowed users/data/keys/routes/claims за `V1-A`, `V1-B`, `V2`, `V3`; transition и stop authority. | Signed profile matrix and user-facing naming review. |
| Procurement and cost envelope | Certified products/services, CAB, external reviewers, HSM/SAM/rQSCD hosting, support, ceremonies и DR са funded or explicitly blocked. | Budget owner and procurement/legal path. |

### Tests and review

- table-top test за conflicting roles и unavailable sole operator;
- mapping test: всяка signing/status/admin operation има exactly one owner;
- negative review: current `ADP-QTSP` не се представя като own-QTSP component;
- scope-diff review срещу всеки future release profile;
- decision expiry и re-review trigger за legal/entity/supplier/profile промяна.

### Exit criteria

`G0 PASS`: scope, accountable roles, candidate allocation, release profiles и
procurement authority са formally accepted. Изходът разрешава QTSP-10/20/30
preparation, но не създава qualified claim или production component.

## 7. QTSP-10 — Normative baseline и conformance contract

**Цел:** да създаде exact, testable source/profile baseline за service,
certificate, remote signing, wallet authorization и validation.

### Dependencies and entry

- `G0 PASS`;
- legal/technical reviewers са назначени;
- controlled source register и version-lock mechanism са налични;
- standard text, licence/access и reproducible test-fixture strategy са
  одобрени.

### Deliverables

| Deliverable | Конкретен резултат | Required evidence |
|---|---|---|
| Applicability matrix | Clause-level actor, service, effective date, material scope и accountable control owner. | Separate legal and technical reviews; unresolved clauses remain blocking. |
| Exact conformance profile | Algorithms, key sizes, certificate policy/QC statements, signature format, timestamp, OCSP/CRL, validation, SAD/SAM, remote-QSCD and wallet authorization profiles. | Exact source/version/checksum; no umbrella „ETSI/eIDAS compliant“. |
| Protocol contracts | Enrollment, credential listing, signing, status, revoke/suspend, validation, evidence and administration schemas/state machines. | Positive, negative, replay and compatibility fixtures. |
| Claim vocabulary | Exact Bulgarian/English UI, API and evidence labels for UEP, external QES, candidate own-QTSP and production own-QTSP states. | Legal/product/accessibility review and downgrade tests. |
| Change-watch policy | Trigger classes for law, standard, CAB guidance, certified product, firmware, trust-list, algorithm and vulnerability changes. | Named response owner, SLA, impact/requalification rule. |

### Required tests

- schema/meta-validation и generated-client compatibility;
- invalid/unknown algorithm, certificate policy, QC statement и service type;
- expired/revoked/unknown certificate or service status;
- signature-format/ByteRange/DTBS/R and timestamp mismatch;
- profile downgrade and ambiguous claim rejection;
- historical replay върху exact baseline snapshot.

### Exit criteria

`G1 PASS`: всеки enabled candidate path има exact norm/profile, deterministic
test oracle и change owner. Unknown profile остава disabled.

## 8. QTSP-20 — Security, privacy и trust-service design

**Цел:** да докаже, че application/backend compromise, ordinary administration
или operational shortcut не може да заобиколи wallet authorization и
remote-QSCD policy.

### Dependencies and entry

- accepted G0 scope и current QTSP-10 profile draft;
- candidate data flows and assets са enumerated;
- security, privacy, operations и independent reviewer roles са available.

### Deliverables

| Deliverable | Конкретен резултат | Required evidence |
|---|---|---|
| Trust-boundary model | Wallet, enrollment/RA, CA, authorization/SAM, rQSCD/HSM, status, timestamp, validation, audit, administration и external authority boundaries. | Data/key/identity flows with allowed and forbidden edges. |
| Malicious-backend threat model | Abuse cases за signing without user, DTBS/R substitution, replay, parallel certificate, admin bypass, batch signing, status suppression and evidence tampering. | Independent attack review and mapped mitigations/tests. |
| Key hierarchy and ceremony design | Offline/online CA, subscriber keys, authorization keys, service/TLS/audit keys, partitions, purpose, quorum, backup/recovery, rotation, destruction. | No shared/general-purpose key path; ceremony scripts and witness requirements. |
| Privacy/data design | Enrollment attributes, document/hash handling, identifiers, logs, evidence, lawful-basis/DPIA inputs, retention/deletion and data locations. | Field-level inventory; document/payload minimisation tests. |
| Administration model | JIT access, phishing-resistant MFA, PAM/session recording, four-eyes, break-glass, SoD, immutable audit and emergency stop. | Privilege matrix; no ordinary admin direct signing capability. |
| Failure and continuity model | Dependency outage, clock/trust/status uncertainty, partial signing, region/HSM loss, restore, supplier exit and safe degradation. | Explicit fail-closed state machines and recovery ordering. |

### Required tests

- backend/API/DB/authorization-server compromise cannot produce a new valid
  signature for an enrolled key;
- direct PKCS#11, HSM admin, batch, debug or maintenance signing is denied;
- wrong document/hash/key/user/RP/audience/count/nonce/expiry is denied;
- logs, traces, crash data and evidence reject document, credential, biometric
  and secret payload canaries;
- quorum bypass, stale role, break-glass expiry and session replay are denied;
- backup/restore preserves non-export, purpose and audit properties;
- clock, status, trust-list and validation uncertainty never becomes success.

### Exit criteria

`G2 PASS`: threat/data/key/admin/continuity models са independently reviewed,
blocking findings имат accepted remediation, а real identity/production key
access остава disabled до следващите gates.

## 9. QTSP-30 — Certified products, suppliers и exact configuration

**Цел:** да избере и договори exact certified/evaluated remote-QSCD stack,
без generic HSM да бъде представен като QSCD.

### Dependencies and entry

- G0 scope, G1 profile и G2 trust/key boundary са stable enough за vendor RFP;
- procurement, legal, security, CAB liaison и operations roles са active;
- product authenticity и certificate-status verification methods са определени.

### Deliverables

| Deliverable | Конкретен резултат | Required evidence |
|---|---|---|
| Product/configuration dossier | Exact HSM, SAM, remote-QSCD components, firmware/software, modes, algorithms, interfaces, topology and evaluated configuration. | Authentic certificates/reports, hashes, issuer/status verification and scope mapping. |
| Certification/notification fit map | Project profile срещу exact certified/notified scope, guidance, exclusions and validity. | Independent CAB/security review; no reliance on product family name alone. |
| Supplier contract | Support, security notification, patch/requalification, key ceremony, capacity, spares, HA/DR, evidence access, audit, subcontractors, data location and exit. | Signed testable clauses, contacts and breach/termination remedies. |
| Acceptance lab | Isolated hardware-backed lab with production-like topology, synthetic keys, controlled firmware and reproducible configuration manifest. | Inventory, tamper/chain-of-custody and clean rebuild evidence. |
| Lifecycle plan | Procurement-to-destruction process for appliance, firmware, licenses, credentials, backup media and replaced units. | Witness/quorum records and sanitisation/destruction evidence model. |

### Required tests

- certification scope/firmware/config mismatch blocks startup;
- unsupported algorithm/mode/key export/admin signing is rejected;
- device authenticity, tamper state and certificate revocation checks;
- capacity/latency, failover, split-brain and fenced recovery;
- firmware rollback/upgrade and requalification triggers;
- vendor outage/termination and spare-unit restore without plaintext key escape.

### Exit criteria

`G3 PASS`: exact product/configuration and contractual evidence cover the
candidate profile. Procurement delivery alone не разрешава `V2` или `V3`.

## 10. QTSP-40 — Candidate implementation и integration

**Цел:** да изгради isolated end-to-end candidate, който реализира approved
contracts без да променя production V1 routing.

### Dependencies and entry

- `G1`–`G3 PASS` за candidate scope;
- candidate allocation от G0 е материализирано чрез отделно approved
  architecture/component change преди permanent paths;
- synthetic identity, key and certificate fixtures са available;
- CI/build/evidence paths са reproducible и нямат production credentials.

### Implementation slices

| Slice | Конкретен резултат | Completion evidence |
|---|---|---|
| Enrollment and identity binding | Idempotent application, proofing result binding, terms acceptance and, only where the approved lawful-basis profile requires it, separately governed GDPR consent; key proof and explicit approved/rejected/remediation states. | Contract, replay, duplicate, ambiguity and recovery tests. |
| Certificate lifecycle | Test-only candidate certificates shaped against the intended future QC policy, плюс renewal, suspension, revocation, expiry and publication; няма production QCP-n/QCP-n-qscd issuance във V2. | Certificate lint, chain, policy, status and lifecycle fixtures with explicit candidate markers. |
| Wallet authorization | Fresh user action, document/hash/context binding, nonce/audience/expiry/count and candidate SAM-verifiable authorization. | Cross-platform signed fixtures and malicious-backend negatives. |
| Remote signing | Candidate coordinator invokes only the evaluated SAM/rQSCD path; request/result are idempotent and bound to one key/transaction. | Direct/bypass/batch/replay/hash/key mismatch tests. |
| Status and trust publication | OCSP/CRL and service/certificate projections are signed, versioned, freshness-bound and independently consumable. | Replacement/rollback/stale/unknown and cache tests. |
| Final validation | Signature, certificate, service status, QSCD indication, revocation, timestamp and format return a typed report before user success. | Independent-engine agreement/disagreement corpus. |
| Evidence and audit | Enrollment, ceremony, admin, signing-state and validation evidence are sequence/integrity protected without document/secret leakage. | Tamper, gap, access, retention and export tests. |
| Operations integration | Health/readiness, monitoring, incident, stop/resume, backup/restore, capacity and patch workflows. | Runbook execution and immutable results. |

### Build and isolation rules

- candidate code/config има distinct identities, DNS, network, databases,
  keys, HSM partitions, trust roots, artefact registry and evidence namespace;
- production wallet няма route или trust anchor към `V2`;
- test roots, demo credentials and candidate branding are statically absent
  from `V1-A`/`V1-B` artefacts;
- build, SBOM, provenance, configuration and test corpus са digest-bound;
- no-op/mock signing е допустимо само в explicitly labelled unit fixtures,
  никога в integrated candidate success path.

### Exit criteria

`G4 PASS`: candidate изпълнява end-to-end positive/negative/resilience suite,
има reproducible deployment and evidence и остава unreachable from production.
Това отваря `V2 candidate environment`, не independently accepted assessment
cut и не `V3`.

## 11. QTSP-50 — Independent verification и evidence closure

**Цел:** да превърне candidate резултатите в independently reviewable service,
TOE/configuration и operational evidence без certification overclaim.

### Dependencies and entry

- `V2` candidate digest/configuration е frozen;
- G1 test oracles и G2 threat model са current;
- CAB liaison е потвърдил evidence format и witness expectations;
- independent verifier няма implementation ownership върху проверявания cut.

### Evidence packages

| Package | Minimum content | Acceptance rule |
|---|---|---|
| Source/build | Source refs, dependency locks, SBOM/licences, provenance, reproducibility and release manifest. | Independent rebuild/verification or bounded documented exception. |
| Service/TOE | Scope, data flows, trust boundaries, exact modules/configuration, external dependencies and excluded paths. | Matches candidate binary/configuration and G0 scope. |
| Cryptographic/key | Algorithms, key hierarchy, generation, non-export, ceremonies, rotation, backup/restore, destruction and public material. | Witnessed tests and no unresolved export/bypass finding. |
| Functional/conformance | Enrollment, certificate, authorization, signing, status, validation and error corpus. | Exact profile coverage and independent result verification. |
| Security/privacy | Threat model, pentest, code/config review, vulnerability disposition, DPIA inputs, log/data/retention tests. | No unresolved Critical/High; lower findings have owner/expiry. |
| Operations/resilience | Capacity, monitoring, incident, HSM/DB/site failure, backup/restore, DR, supplier failure, patch/rollback. | Exercised runbooks and independently verified recovery state. |
| Governance/compliance | Roles, policies, training, audit, supplier controls, change/watch and CAB/supervisory correspondence. | Current owner, validity and supersession state. |

### Mandatory suites

- known-answer, property and malformed-input tests;
- cross-wallet and external validator interoperability;
- malicious PDF/document/hash/context fixtures;
- signing replay/concurrency/idempotency/crash-point matrix;
- certificate/status/time/trust-list replacement and rollback matrix;
- penetration tests of public, internal, admin and supplier interfaces;
- source-to-binary and configuration drift verification;
- two-person ceremony, restore and emergency-stop drills;
- 72-hour minimum soak plus approved peak/burst/capacity profile;
- independent evidence URI/digest/access verification.

### Exit criteria

`G5 PASS`: frozen candidate, evidence index, independent report and findings
register са complete за agreed CAB scope и образуват accepted `V2` assessment
cut. Това не е conformity certificate или qualified status.

## 12. QTSP-60 — CAB, supervisory и qualified-status path

**Цел:** да изпълни външните formal processes, които engineering екипът не може
да self-approve.

### Dependencies and entry

- `G0`–`G5 PASS` за exact candidate cut;
- applicant/operator legal authority и contracts са effective;
- CAB scope, timetable, witness access and change-handling са договорени;
- supervisory submission owner и КРС communication channel са named.

### Deliverables

| Deliverable | Конкретен резултат | Required evidence |
|---|---|---|
| CAB assessment package | Agreed service/TOE scope, evidence, witnessed tests, findings/remediation and final CAB output. | Authentic signed CAB artefacts with scope/version/validity. |
| Supervisory submission | Complete application/notification package, service policies, assessment results, contacts and requested qualified status. | Submission receipt, questions/responses and decision trail. |
| Remote-QSCD/QSCD evidence | Exact certified/notified configuration and applicable notification/status evidence bound to deployed profile. | Independent verification against official source; no product-family inference. |
| Trusted-list readiness | Correct service digital identity, certificate/service type, status, start date and publication/monitoring plan. | Staging verification plus official current production evidence when issued. |
| Wallet-certification dependency | Recorded decision how own-QTSP integration affects wallet TOE/profile, re-assessment and release. | Certification-owner/CAB disposition; no implicit reuse of QTSP assessment. |
| Finding/change closure | Every CAB/supervisory condition has owner, due date, release impact and retest evidence. | No unresolved condition that blocks the intended production claim. |

### Gate behavior

- pending submission, successful audit visit или draft report не е qualified
  status;
- certificate на product/component не е автоматично certificate на trust
  service;
- trusted-list test entry не е production qualified entry;
- service status се проверява operationally, не само при release cut;
- material code/config/product/role/topology change може да върне G2–G6.

### Exit criteria

`G6 PASS` само когато formal outputs за exact service/configuration са
authentic, current, independently verified и достатъчни за intended claim.
Неясно, conditional или expired evidence държи profile-а във `V2`.

## 13. QTSP-70 — Production operations, security и continuity

**Цел:** да подготви реалната operating organisation и инфраструктура, а не
само успешно deployed application.

### Dependencies and entry

- candidate implementation/evidence са stable;
- certified product/support contracts са active;
- G6 formal conditions са известни и отразени;
- production operator, security incident authority, privacy owner and on-call
  coverage са named.

### Deliverables

| Operational area | Required result | Exercise/evidence |
|---|---|---|
| Production topology | Approved zones/sites, network, HSM/SAM/rQSCD placement, DB/status/validation tiers, time, trust and dependency map. | Clean deployment and configuration attestation. |
| Key ceremonies | Initialisation, CA/subscriber/service key generation, activation, backup, restore, rotation, revocation and destruction. | Quorum/witness records and public-key reconciliation. |
| Access and SoD | JIT/PAM, four-eyes, role certification, break-glass, supplier access and session audit. | Denied single-person/bypass tests and periodic review. |
| Monitoring and detection | SLO, HSM/SAM/CA/status/time/trust-list health, audit gaps, signing anomalies and certificate expiry. | Alert-to-incident drills and coverage report. |
| Incident response | Compromise, mis-issuance, unauthorised signing attempt, status outage, key loss, vendor defect and regulatory notification paths. | Table-top plus technical containment exercise. |
| Backup/DR | Key-aware backup, offline material, database/evidence restore, secondary site, fencing and reconciliation. | Clean-room restore and declared RPO/RTO result. |
| Capacity and availability | Approved cohort, rate budget, latency, queue, overload, maintenance and scaling limits. | Load/soak/failure tests on production-equivalent profile. |
| Patch/change | Vulnerability intake, emergency patch, certified-product change, CAB/supervisory impact and rollback rules. | Rehearsed normal/emergency change with evidence. |
| User/support | Enrollment/signing/status UX, outage/incident communication, suspension/revocation and alternate channel. | Bilingual/accessibility and support drill. |

### Exit criteria

`G7 PASS`: production environment, people, ceremonies, runbooks, monitoring,
incident and continuity са independently exercised. Green candidate tests без
named sustained operation не минават gate-а.

## 14. QTSP-80 — Rollout, migration, rollback и lifecycle

**Цел:** да активира `V3` постепенно, без silent provider/key migration или
необратима загуба на revocation/validation duties.

### Dependencies and entry

- `G0`–`G7 PASS` и current evidence;
- signed production release and configuration manifest;
- approved cohort, support capacity, communication and rollback authority;
- V1 behavior и external-provider obligations са explicitly dispositioned.

### Rollout stages

| Stage | Scope | Promotion signal | Automatic stop signal |
|---|---|---|---|
| Dark deployment | Production topology, no public enrollment/sign route; synthetic health and official trust/status probes only. | Stable health, audit, time, trust/status, restore and no-route evidence. | Unexpected route, configuration drift, audit gap, stale status/trust or HSM/SAM mismatch. |
| Internal controlled cohort | Named authorised testers with separately issued production-profile credentials only when legally permitted. | Successful enrollment/sign/validate/revoke plus support and evidence review. | Any claim ambiguity, signing bypass, mis-issuance, validation disagreement or unresolved incident. |
| Limited citizen cohort | Small capped cohort, conservative rate limits, enhanced monitoring and manual daily review. | Error/security/SLO thresholds, zero unexplained signing, successful revocation and no blocking complaints/findings. | Threshold breach, qualified-status uncertainty, CAB/supervisory condition, key/service incident or rollback trigger. |
| Progressive expansion | Stepwise cohort/rate increase with immutable approval at each step. | Stable multi-window evidence and capacity/support readiness. | Regression, supplier/certificate/status/time degradation or evidence gap. |
| General approved scope | Само population/use cases в formally approved profile. | Continuous compliance/operations evidence and periodic reassessment. | Scope expansion without gate, expired evidence or material uncontrolled change. |

### Migration rules

- external-QTSP credentials/keys не се прехвърлят автоматично към own QTSP;
- own-QTSP enrollment е отделно user-visible действие с new certificate/key
  lifecycle и terms;
- future device-AdES key не се превръща в QES key или activation key по
  подразбиране;
- един pending transaction не сменя provider/profile след authorization;
- history показва точния provider, service, certificate/key reference и
  validation result без да смесва legal effects;
- external provider decommission започва само след contract, user,
  suspension/revocation, validation and evidence obligations са satisfied.

### Rollback levels

| Level | Действие | Какво задължително продължава |
|---|---|---|
| Feature stop | Спира нови own-QTSP enrollments; existing signing остава само ако incident scope го позволява. | Status, revocation, validation, evidence, monitoring and support. |
| Signing stop | Спира всички нови own-QTSP signing authorizations/operations fail-closed. | Certificate/status publication, revocation intake, validation, incident investigation and user notice. |
| Service suspension | Активира approved supervisory/incident procedure; UI/API престават да предлагат qualified success. | Formal status handling, evidence preservation, affected-user remediation and required notifications. |
| Release rollback | Връща само compatible approved software/configuration digest след state/schema/key compatibility check. | Current regulatory/service status and immutable audit; rollback не пренаписва вече настъпили събития. |
| Provider fallback | Предлага отделно enrollment/transaction към approved external QTSP или alternative channel. | Explicit user choice and new provider credential; няма silent retry на същата authorization. |

Rollback никога не export-ва private signing key от rQSCD, не превръща failed
QES в synthetic/lower-assurance или device-AdES result и не показва success
преди independent validation. Ако safe rollback
не е доказан, системата остава в controlled outage.

### Exit criteria

`G8 PASS`: dark/internal/limited rollout evidence, rollback rehearsal, current
formal status, final go/no-go и exact cohort limits са approved. Едва тогава
profile-ът е `V3 OWN_QTSP_PRODUCTION`.

## 15. Roles и solo-project assumptions

| Role | Минимална отговорност | Може ли да се слее при solo development? |
|---|---|---|
| Sponsor / applicant authority | Legal entity mandate, funding, risk acceptance and formal submissions. | Не се замества от implementation agent. |
| Delivery/technical owner | Plan, dependencies, implementation integration and evidence completeness. | Да, за candidate coordination, но не и за independent acceptance. |
| Legal/regulatory owner | Applicability, QTSP duties, contracts, claims and supervisory process. | Само чрез named qualified external/internal reviewer; agent research не е approval. |
| PKI/QSCD security architect | Key hierarchy, ceremonies, SAM/rQSCD, CA/status and threat model. | Може да проектира candidate, но production design изисква independent specialist review. |
| Privacy owner | Accountable decisions за lawful basis, DPIA disposition, minimisation, retention и data-subject handling. | Не се self-approves от implementer. |
| DPO (independent) | Timely advice, monitoring и независимо становище без инструкции или ownership върху controller decisions. | Не се слива с accountable privacy decision role и не дава approval. |
| Production/security operator | 24/7 operation, monitoring, incident, access and continuity. | Един човек може да bootstrap-не lab; production coverage и SoD не могат да са single-person assumption. |
| Key custodians/witnesses | Quorum ceremonies, backup/recovery and destruction. | Не; production ceremony изисква approved multi-person quorum/independent witness. |
| Independent verifier | Rebuild, tests, evidence and finding disposition. | Не върху собствен implementation cut. |
| CAB | Formal conformity assessment in accredited scope. | Външна независима роля. |
| КРС / supervisory authority | Qualified-status and national trusted-list functions в приложимия scope. | Външна компетентна роля. |
| Certified-product supplier | Exact product/configuration support, vulnerability and lifecycle evidence. | Външна договорна роля; не замества CAB/operator. |

За solo project един engineer може да поддържа plan, code, fixtures,
automation и candidate environment. Той не може да симулира legal mandate,
независимо DPO становище, independent review, CAB assessment, supervisory decision,
multi-person ceremony или 24/7 production organisation. Ако тези роли липсват,
честният terminal profile е `V1-A`, `V1-B` или `V2`, не `V3`.

## 16. Cross-profile test matrix

| Test family | `V1-A` | `V1-B` | `V2` | `V3` |
|---|---:|---:|---:|---:|
| Qualified routes/claims absent when disabled | mandatory | own-QTSP mandatory absent | production mandatory absent | not applicable; scope controls mandatory |
| Synthetic generated-PDF/PAdES Baseline B-B, exactly-one lane, authorization and `CTR-044` challenge binding | mandatory; physical lane = hardware-backed + fresh OS auth; synthetic adapter = opaque handle + deterministic fresh test authorization + `NONE`/production reject; no fallback | disabled-gate; synthetic path cannot substitute QES | isolation regression only | production-absence regression |
| External QTSP CSC/SAD/provider outage/replay | disabled-gate | mandatory | regression/reference | rollback/fallback only |
| Own enrollment/certificate lifecycle | absent | absent | synthetic/pre-assessment mandatory | production mandatory |
| SAM/rQSCD bypass and malicious-backend suite | absent | provider contract evidence | mandatory | mandatory continuous/release |
| Certificate/status/trust-list/time negatives | synthetic `CTR-044` certificate/CRL only; no timestamp/QC | external QES profile | candidate profile | production profile + live probes |
| Independent final validation | exact synthetic mechanics result; no legal/AdES claim | mandatory QES | mandatory candidate | mandatory QES |
| CAB/supervisory evidence | not a QES dependency | external-provider evidence | preparation/pending | mandatory current exact evidence |
| Production HA/DR/ceremonies | wallet scope | adapter/provider scope | candidate exercises | mandatory witnessed exercises |
| Rollout/stop/rollback | synthetic-only lane/CA kill switch | external QES | isolation kill switch | staged production and formal incident paths |

Всеки release manifest съдържа active profile, enabled/disabled routes,
service/provider identity, baseline digest, test-suite digest и evidence refs.
Profile ambiguity блокира promotion.

## 17. Evidence index и status language

За всеки gate evidence index-ът съдържа поне:

- gate/profile/workstream;
- exact source, build, configuration and environment digests;
- exact legal/service/product/certificate/QSCD scope;
- producer, owner, independent reviewer and review date;
- test command/corpus/result and immutable URI;
- finding/deviation, expiry and compensating control;
- validity, supersession and re-evaluation trigger;
- allowed claim: `NONE`, `UEP`, `EXTERNAL_QES_TEST`,
  `EXTERNAL_QES_PRODUCTION`, `OWN_QTSP_CANDIDATE` или
  `OWN_QTSP_PRODUCTION`.

Забранени са status phrases като „почти сертифициран“, „compliant by design“,
„HSM-backed therefore QES“, „CAB-ready therefore qualified“ или „trusted-list
compatible“. Използва се само доказуемият текущ gate/profile status.

## 18. Официални нормативни и supervisory references

Тези URL-и са review inputs, не автоматична applicability интерпретация:

- [Регламент (ЕС) 2024/1183 — European Digital Identity Framework](https://eur-lex.europa.eu/eli/reg/2024/1183/oj/eng) — изменената eIDAS рамка, trust-service/QTSP/QSCD и wallet контекст;
- [Регламент за изпълнение (ЕС) 2025/1567](https://eur-lex.europa.eu/eli/reg_impl/2025/1567/oj/eng) — review input за management на remote qualified electronic signature/seal creation devices;
- [Регламент за изпълнение (ЕС) 2025/2162](https://eur-lex.europa.eu/eli/reg_impl/2025/2162/oj/eng) — review input за QTSP conformity-assessment процеса и report requirements;
- [Регламент за изпълнение (ЕС) 2024/2981](https://eur-lex.europa.eu/eli/reg_impl/2024/2981/oj/eng) — wallet certification rules и dependency към wallet release/certification scope;
- [Регламент за изпълнение (ЕС) 2025/1943](https://eur-lex.europa.eu/eli/reg_impl/2025/1943/oj/eng) — review input за qualified certificate profile/reference standards;
- [Регламент за изпълнение (ЕС) 2025/1945](https://eur-lex.europa.eu/eli/reg_impl/2025/1945/oj/eng) — review input за qualified electronic signature validation/reference standards;
- [КРС — Електронни удостоверителни услуги](https://crc.bg/bg/rubriki/560/elektronni-udostoveritelni-uslugi) — национален supervisory/trusted-list контекст и официални процедури/връзки.

Преди G1/G6 legal reviewer-ът фиксира exact authentic text, clauses, actor,
effective date, transitional rules и връзката към приложимите стандарти. URL
или заглавие сами по себе си не затварят gate.

## 19. Следващо изпълнимо действие

1. Създава се `QTSP-00` review packet със scope charter, release-profile
   matrix, role map, candidate allocation alternatives и blocker register.
2. Human owner решава G0, без да добавя stable component IDs в този delivery
   документ.
3. След G0 `QTSP-10` и `QTSP-20` работят паралелно; `QTSP-30` започва след
   достатъчно stable profile/security inputs.
4. `V1-A`/`V1-B` delivery продължава независимо и пази own-QTSP routes
   fail-closed/absent.
5. Постоянна candidate implementation структура се създава едва чрез отделна
   approved canonical allocation промяна; до тогава са допустими само bounded
   synthetic spikes.
