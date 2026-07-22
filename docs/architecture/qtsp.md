# Собствен QTSP — target architecture и qualification път

[← Архитектура](README.md) · [Signing profiles](qes.md) ·
[Deployment](deployment.md) · [Security и privacy](security-and-privacy.md) ·
[Wiki начало](../README.md)

Тази страница определя подробната **TARGET** архитектура за project-operated
Qualified Trust Service Provider. Тя не твърди, че проектът вече е QTSP, че
описаните услуги са qualified, че remote QSCD configuration е certified или
notified, или че applicable authority е разрешил production activation.

Имената на елементите тук са descriptive candidate labels. Те не са нови
stable component IDs, controlled requirements или runtime contracts.
Компонентни IDs и `CTR-*` записи се добавят само чрез отделна атомарна промяна
на canonical catalogs след governing decisions. До тогава съществуващите
component, interface и release-profile регистри остават authoritative.

## Release relation и V1 non-dependency

Own-QTSP target следва signing-specific разрезите в
[QES/signing profile-а](qes.md#signing-release-slices):

[Signing overlay-ът](release-profiles.md#signing-release-profile-overlay) е
authoritative за release scope и допустими claims; таблицата тук показва само
own-QTSP runtime dependency и не го override-ва.

| Release label | Own-QTSP runtime dependency | Разрешено поведение |
|---|---|---|
| V1-A — `SYNTHETIC_SIGNING_ONLY` | Няма own-QTSP, external-QTSP, remote-QES или device-AdES/QC dependency. Единствената certificate граница е isolated `CTR-044` synthetic test CA, която не е trust service. | Own/external-QTSP endpoints, credentials, keys, jobs, AdES/QC и QES user entry points отсъстват или са executable-disabled; разрешени са само generated-PDF PAdES Baseline B-B mechanics с synthetic non-qualified test certificate и без legal/production claim. |
| V1-B — `EXTERNAL_QES` | Няма. | Бъдещото QES activation минава само през съществуващия provider-neutral external-QTSP boundary, поне два independently accepted provider profiles и изричен неутрален user choice. |
| V2 — `OWN_QTSP_CANDIDATE` | Да, само в isolated candidate/pre-production environment. | Conformance, adversarial, operational и assessment evidence; без qualified production claim. |
| V3 — `OWN_QTSP_PRODUCTION` | Да, за exact approved configuration. | Production activation само след applicable qualification, certification, notification, Trusted List и operational gates. |

V1 не чака изграждане, procurement или assessment на own-QTSP. Own-QTSP code,
infrastructure или test evidence не може да се използва като скрит signing
fallback във V1. Обратно, успешен V1-B external-provider flow не доказва
readiness на V2/V3 и не прехвърля provider certification към проекта.

Бъдещ device-held AdES/QC profile е отделна неактивна release промяна, не
sub-profile на V1-A. Негов евентуален external QCP-n issuer/status dependency
не влиза в active V1-A topology, routes, claims или evidence.

В active V1-A signed manifest избира точно една synthetic-signing lane без
runtime fallback: physical hardware-backed non-exportable key с fresh OS
authentication за всяка operation или synthetic-adapter opaque
non-exportable-through-contract test-key handle с deterministic fresh test
authorization, `assurance_claim: NONE` и production reject. `CTR-044` challenge
е one-time 256-bit, валиден пет минути, подписан като exact
`bgow-project-wire-v1` target-key compact JWS и bound към domain, `profile_id`,
raw-DER `csr_sha256`, `request_id`, `run_id`, `certificate_challenge`; replay state е
24 часа, same binding връща same result, а conflicting binding се отхвърля.

## Целева service архитектура

```mermaid
flowchart LR
    W["Wallet<br/>WYSIWYS + DTBS/R + one-time approval"]
    G["Candidate QTSP gateway<br/>CSC, enrollment and transaction API"]
    RA["Candidate registration authority<br/>identity and lifecycle approval"]
    CA["Candidate certificate authority<br/>QCP-n / QCP-n-qscd"]
    ST["Candidate status services<br/>OCSP / CRL"]
    TSA["Candidate timestamp service<br/>qualified only after V3 gates"]
    SO["Candidate signing orchestrator<br/>idempotency and evidence"]
    SAM["Exact evaluated SAM<br/>direct authorization enforcement"]
    RQ["Candidate rQSCD + HSM configuration<br/>intended to exact assessed scope"]
    VAL["Independent validation boundary"]
    AUD["Protected QTSP audit and evidence"]
    TRUST["EU/national trust and status infrastructure"]
    AUTH["CAB, certification body and supervisor"]
    VENDOR["Certified-component vendor<br/>support, patch and migration"]

    W -->|"typed enrollment / CSC transaction"| G
    G --> RA
    RA --> CA
    CA --> ST
    CA --> G
    G --> SO
    SO -->|"evaluated SAD inputs"| SAM
    SAM -->|"one permitted operation"| RQ
    RQ --> SO
    TSA --> SO
    SO --> G
    G --> W
    W --> VAL
    ST --> VAL
    TRUST --> VAL
    CA --> TRUST
    TSA --> TRUST
    RA --> AUD
    CA --> AUD
    ST --> AUD
    TSA --> AUD
    SO --> AUD
    SAM --> AUD
    RQ --> AUD
    AUTH -. "assesses / supervises" .-> RA
    AUTH -. "assesses / certifies" .-> CA
    AUTH -. "assesses / certifies" .-> RQ
    VENDOR -. "exact certified supply chain" .-> SAM
    VENDOR -. "exact certified supply chain" .-> RQ
```

Стрелките са target trust/data relations, не нови API contracts. Exact
interfaces, schemas, protocols, errors и evidence representations остават
blocked до controlled contract registration и approved conformance profile.

## Candidate functional boundaries

| Descriptive candidate | Отговорност | Изрична забрана |
|---|---|---|
| **QTSP gateway** | Provider metadata, CSC/API boundary, enrollment routing, authenticated transaction intake и normalized result. | Няма qualified private-key custody, не генерира SAD от backend assertion и не обявява success самостоятелно. |
| **Registration authority** | Candidate identity proofing по target qualified procedure, evidence review, subscriber agreement, approval, recovery/rebind и revocation authorization; във V2 работи само с ясно означени test/candidate records. | Не държи CA signing key, не подписва от името на user и няма едноличен recovery-to-sign path. |
| **Certificate authority** | Отделни candidate QCP-n и QCP-n-qscd profiles, lifecycle, key/certificate binding и CP/CPS enforcement; production qualified certificates се издават само във V3. | Не преименува device-held key като QSCD key, не издава production qualified certificate във V2 и не приема RA/backend label като qualification evidence. |
| **Status services** | Signed, available и historically reconstructable OCSP/CRL service state. | Няма per-validation usage graph, false-good response или silent stale fallback. |
| **Candidate timestamp service** | Target timestamp requests, policy enforcement, protected time/key source и verifiable response; qualified label/response се разрешава само във V3 exact scope. | Не получава document content, когато profile изисква само digest; не превръща candidate или ordinary application time в qualified time. |
| **Signing orchestrator** | Idempotency, transaction state, evaluated authorization hand-off, result reconciliation и bounded evidence references. | Няма direct citizen-key PKCS#11 handle, admin signing, batch bypass или reusable authorization. |
| **SAM/rQSCD/HSM configuration** | Direct verification на evaluated wallet-originated authorization и точно една permitted signature operation с non-exportable key. | Няма unevaluated firmware/configuration, direct operator path или fallback извън certified boundary. |
| **Independent validator** | Standard PAdES/X.509/service-status/revocation/time/profile validation и machine-readable findings. | Не е signing adapter, SAM, certification authority или източник на qualified status. |

Logical decomposition не налага всеки елемент да бъде отделен продукт или
физическа машина. Deployment може да групира non-conflicting workloads, но не
може да слее accountable roles, signing authority, privileged identities,
cryptographic partitions или audit ownership, когато това отслабва assessed
separation.

## Certificate и subscriber lifecycle

Бъдещият device-held AdES/QC profile и remote QES имат отделни lifecycle-и и
нито един от тях не е част от V1-A. Собствените RA/CA boundaries по-долу се
изпълняват като test/candidate във V2 и като qualified production services само
във V3:

1. Registration authority изпълнява candidate high-assurance procedure и
   събира само необходимото evidence; във V2 identities/records са test или
   изрично разрешени assessment fixtures, не production subscribers.
2. За отделния future device-AdES/QC profile wallet доказва possession на
   отделния device-held key; candidate CA упражнява QCP-n profile без QSCD
   indication. Реален QCP-n се издава от отделно одобрен external QTSP profile
   или от own QTSP едва във V3, никога през V1-A.
3. За QES candidate remote QSCD създава или държи отделния signing key; wallet създава
   отделен non-exportable activation key и approved procedure bind-ва двете.
4. Във V2 CA създава само ясно означени candidate/test QCP-n-qscd profile
   artefacts. Production QCP-n-qscd се издава във V3 само когато exact
   QSCD/service prerequisites и formal status са доказани; certificate label
   не създава този status.
5. Renewal, suspension, revocation, lost-device recovery и rebind имат отделни
   authority, evidence и negative paths. Backend-only recovery никога не
   активира qualified signing key.
6. Стар binding/key/certificate не се пренася към нов device. Applicable old
   binding се revoke-ва или terminates по approved lifecycle, а successor-ът
   получава ново cryptographic binding.

One-wallet, multiple-wallet и entitlement semantics остават governed profile
decision. Technical retry или второ устройство не създава автоматично втори
qualified key, free-use entitlement или parallel active binding.

## QES transaction path

1. Wallet получава document и verified RP/purpose context, извършва local
   parsing/WYSIWYS и формира exact DTBS/R.
2. Fresh user authentication разрешава еднократно wallet-originated approval,
   обвързано с DTBS/R, key/certificate, audience, purpose, nonce, expiry,
   signature profile и permitted count.
3. Gateway автентикира wallet/provider transaction и отхвърля unknown profile,
   stale/replayed request и inconsistent credential binding.
4. Signing orchestrator пренася само exact evaluated SAD inputs към SAM; custom
   AER, bearer token, OTP или backend JWT не е substitute.
5. SAM независимо проверява approval signature/binding, DTBS/R, nonce,
   freshness, audience, policy, key и replay state.
6. Само след PASS SAM разрешава една operation в exact rQSCD/HSM partition.
7. Signing result, приложим timestamp и bounded certificate/status evidence се
   връщат без разкриване на private key; qualified timestamp label е допустим
   само за V3 service в exact approved scope.
8. Wallet сглобява standard signature container и independent validation
   boundary проверява крайния artefact. Success се показва само при explicit
   valid result; outage/unknown/stale state не става false success.

Application backend, gateway и ordinary administrators нямат алтернативен
signing path. Compromise, ограничен до тях, не трябва да може да произведе нов
валиден QES с вече регистриран citizen key без fresh wallet participation.

## Trust и administration boundaries

Wallet Provider и own QTSP могат да са част от една programme governance, но са
отделни accountable service roles:

- отделни workforce/workload identity realms и privileged approval groups;
- отделни application, CA, TSA, SAM/rQSCD/HSM и audit cryptographic domains;
- no shared database и no shared universal administrator;
- four-eyes/quorum за CA, TSA, rQSCD, configuration, recovery и suspension
  operations според approved policies;
- production support няма право да създава signature, да bypass-ва SAM или да
  превръща recovery case в key activation;
- CAB, QSCD certification body, supervisory authority и applicable national/EU
  notification functions остават външни за implementation authority;
- certified-component vendor предоставя exact product evidence, operational
  guidance, patch/migration path и support, но не получава подразбиращ се
  production signing access.

General project `OPS-KEYS` може да пази ordinary service/release keys, но не е
rQSCD, не custody-ва citizen QES keys и не предоставя direct PKCS#11 route към
тях. QTSP cryptographic domains имат отделни inventories, ceremonies, backup
rules и recovery evidence.

## Data и privacy boundaries

| Data class | Допустимо място | Забранено |
|---|---|---|
| Document content и wallet transaction history | Device-local по подразбиране; transient processing само чрез approved explicit contract. | Central document archive, analytics copy или implicit server validation upload. |
| DTBS/R и hash | Transient gateway/orchestrator/SAM memory и protected minimal audit reference според policy. | Reuse за друг key/audience/purpose или indefinite transaction profiling. |
| Candidate test key във V2 / qualified signing key във V3 | Exact isolated candidate or approved production rQSCD/HSM partition според profile-а. | Export, application memory, generic backup, `OPS-KEYS`, support/admin access или qualified label във V2. |
| Wallet activation key | Device secure hardware. | QTSP/backend generation, export, escrow или reuse като future device-AdES/QC key. |
| Identity/enrollment evidence | RA protected store с approved minimisation и retention. | Wallet presentation history, unrelated credential payload или cross-RP profile. |
| Certificate/status data | CA/status stores и public trust/status artefacts според applicable profile. | False qualification label или stable public usage correlation handle. |
| QTSP transaction audit | Protected QTSP audit с key/certificate ref, DTBS/R hash, authorization/SAM decision ref, time, outcome и HSM operation ref. | Document body, biometric data или credential-presentation graph. |
| Public/system transparency | Release, certification report и approved aggregate/system artefacts. | Per-citizen signature ledger, identity hash или mandatory transaction commitment. |

Wallet presentation telemetry и QTSP signing audit не се join-ват за profiling.
Provider access до device-local history не се извежда от това, че същата
programme организация оперира own QTSP.

## Deployment и failure domains

V2/V3 deployment profile трябва да отдели поне:

- public/partner QTSP edge и rate-limited gateway;
- RA case/evidence zone;
- offline/root и restricted online CA partitions;
- OCSP/CRL publication zone без CA private-key exposure;
- candidate timestamp signing/time-source domain, qualified само във V3;
- signing-orchestration zone без direct citizen-key handle;
- SAM/rQSCD/HSM zone с exact evaluated network, software, firmware,
  configuration и administration path;
- independent validation workers;
- protected QTSP audit, monitoring и evidence stores;
- isolated backup/DR и clean-room recovery domain;
- separate non-production simulator/conformance environment without production
  roots, citizen keys или misleading qualified labels.

Gateway, SAM/rQSCD, CA, TSA, audit и validation трябва да имат отделно
документирани availability, overload, maintenance, upgrade, rollback,
RPO/RTO, key recovery и incident/suspension semantics. Failover не допуска
double signing, authorization replay, unknown final result или activation на
unsupported configuration.

## Architecture control groups и delivery-gate mapping

Единствената promotion-gate нумерация е `G0`–`G8` в
[implementation plan-а](../delivery/qtsp-implementation-plan.md#4-gate-model).
Групите `A0`–`A6` по-долу са architecture review checklist, не втори lifecycle:

| Architecture group | Delivery gate(s) |
|---|---|
| `A0` Governance/scope | `G0` |
| `A1` Profiles/design | `G1`–`G2` |
| `A2` Certified-product boundary | `G3` |
| `A3` Adversarial integration | `G4`–`G5` |
| `A4` Operational assurance | `G5` и `G7` |
| `A5` External assessment/status | `G6` |
| `A6` Production activation | `G8` |

### A0 — Governance и applicable scope

- named Wallet Provider/QTSP/scheme/supervisory/controller roles;
- accepted decisions за own-QTSP target, release applicability, free-QES,
  liability, certificate services, timestamp, remote-QSCD management и data;
- reviewed legal-source actor/effective-date mapping.

### A1 — Immutable profiles и accountable design

- approved CP/CPS, RA procedures, certificate profiles, revocation/status/time,
  algorithms/formats и subscriber agreements;
- exact CSC/ETSI/evaluated authorization contract;
- threat/data/deployment models, role matrix и component/contract ownership;
- no production dependency on custom AER, receipt, transparency log или
  server-generated bearer authorization.

### A2 — Exact certified component procurement

- valid certificate/report/notification evidence for exact SAM/rQSCD/HSM
  product, hardware, firmware, software and configuration identifiers;
- Security Target, operational guidance, SAM-to-HSM binding и supported
  wallet/SCA-to-SAD path;
- patch, support, certified migration, end-of-life и independent-test rights;
- evidence that citizen keys have no direct admin/PKCS#11/batch path.

### A3 — Adversarial integration

- replay, wrong DTBS/R, key, certificate, audience, purpose, policy, expiry и
  count mismatch fail before signing;
- backend/Authorization Server/admin compromise cannot sign without fresh
  wallet approval;
- ambiguous timeout/failover/recovery cannot create replay, double signature
  or false success;
- unsupported firmware/configuration is blocked;
- independent validators agree on expected standard result or produce explicit
  reviewed differences.

### A4 — Operational assurance

- key ceremonies, privileged-role assignment, audit reconciliation, monitoring,
  incident/suspension/revocation and unauthorized-signature dispute runbooks;
- exercised backup, clean restore, regional/failure-domain recovery and
  certified migration without key export or configuration drift;
- privacy, retention, DPIA, controller/processor and subject-rights evidence;
- no unresolved Critical/High finding.

### A5 — External assessment и status

- applicable CAB/QTSP conformity assessment completed for exact service scope;
- remote QSCD certification/notification confirmed for exact configuration;
- supervisory verification/qualified status and Trusted List procedures
  completed for each claimed certificate, timestamp and remote-QSCD-management
  service;
- wallet certification scope separately resolved; one assessment does not
  substitute for another.

### A6 — Production activation

- only assessed releases, configurations, keys, certificates, endpoints and
  legal labels are enabled;
- V1 external-provider credentials cannot route into own-QTSP partitions and
  V2 candidate credentials cannot reach production;
- independent validation, status/time, monitoring, audit and suspension paths
  are live and exercised;
- public claims match actual notification/Trusted List/certification status.

Architecture-group closure се основава на immutable test results, signed
evidence, independent review или formal authority decision според mapped
delivery gate-а. Narrative
assertion, working demo, vendor marketing claim или component certificate без
exact configuration mapping не затваря control group или delivery gate.

## Acceptance и evidence pack

Own-QTSP dossier трябва да разделя поне:

- wallet/QES authorization и malicious-backend evidence;
- future Article 26/device-held AdES assurance, отделно от V1-A и без да го представя като QSCD;
- RA/CA identity, issuance, certificate, recovery и revocation evidence;
- TSA time-source, signing-key и timestamp-conformance evidence;
- status publication, historical reconstruction и outage evidence;
- exact SAM/rQSCD/HSM certification, notification, configuration и negative
  bypass evidence;
- QTSP operational, audit, incident, DR, privacy и independent-review evidence;
- wallet certification evidence като отделен assessment domain;
- qualified-status/Trusted List/authority records като външно получени status
  artefacts, не project self-attestation.

V1-A evidence доказва exact synthetic PAdES Baseline B-B mechanics и че
device-AdES/QC, QES и всички QTSP routes/claims са disabled. V1-B evidence
доказва external provider contract/profile enforcement, но не own-QTSP readiness. V2 evidence
остава candidate/assessment evidence. Само V3 може да използва конкретните
qualified production claims, когато всички delivery gates `G0`–`G8` са PASS и
mapped `A0`–`A6` evidence е активно и непросрочено.

## Свързани canonical граници

- [Signing profiles, WYSIWYS и QES authorization](qes.md)
- [V1-B QTSP adapter component](../components/adp-qtsp.md)
- [V1-B external-QTSP boundary](../integrations/ext-qtsp.md)
- [Own-QTSP implementation plan](../delivery/qtsp-implementation-plan.md)
- [System context и trust boundaries](README.md#trust-boundaries)
- [Deployment architecture](deployment.md)
- [Data ownership и events](data-and-events.md)
- [Security и privacy](security-and-privacy.md)
- [Interfaces и contracts](interfaces.md)
- [Controlled baseline](../../baseline/conformance-profile.md)
- [Decision register](../governance/decision-register.md)
- [Evidence workspace](../evidence/README.md)

Тези страници продължават да са canonical за своя предмет. Own-QTSP target не
създава скрити requirements, component IDs, contracts или release enablement
чрез architecture prose.
