# Архитектура

[← Baseline](../foundation/baseline.md) · [Wiki начало](../README.md) · [Потоци →](journeys.md)

**В тази секция:** [Интерфейси и договори](interfaces.md) ·
[Потоци и жизнени цикли](journeys.md) · [QES](qes.md) ·
[Сигурност и поверителност](security-and-privacy.md) ·
[Transparency](transparency.md)

## System context

```mermaid
flowchart LR
    subgraph Device[Устройство на потребителя]
        Wallet[Android / iOS Wallet]
        Secure[WSCD / Secure hardware]
        History[Local transaction history]
        Wallet --- Secure
        Wallet --- History
    end

    subgraph National[Пилотна сървърна екосистема]
        WP[Wallet Provider Service]
        PID[PID Provider]
        RPREG[RP Registry]
        REGADP[Authentic Source Adapter]
        ACCESSADP[RP Access-CA Adapter]
        REGCERTADP[RP Registration-CA Adapter]
        QTSPADP[QTSP Adapter]
        NOTIFADP[Notification Adapter]
        INCNOTIFADP[Regulatory Incident Notification Adapter]
        SUPPORTADP[Support / Reporting Adapter]
        TRUST[Trust Publication]
        STATUS[Status Service]
        VAL[Validation Service]
    end

    subgraph Assurance[Напречна assurance инфраструктура]
        TLOG[Transparency Service]
        WIT[Witness / Gossip]
        CI[Build provenance / SBOM / Evidence]
    end

    subgraph External[Външни системи]
        IDPROOF[LoA High identification / delivery route]
        SRC[Автентични източници]
        RP[Relying Parties]
        ACCESSCA[RP Access-Certificate Provider]
        REGCERTCA[RP Registration-Certificate Provider]
        QTSP[QTSP / rQES]
        NOTIFY[Independent notification provider]
        CIRAS[CIRAS / Commission / national SPOC]
        SUPPORT[Support / incident handling systems]
        DPA[Competent DPA published channels]
        EU[EU trust / test ecosystem]
    end

    Wallet -->|lifecycle и attestations| WP
    Wallet -->|OpenID4VCI| PID
    PID -->|approved identification / delivery| IDPROOF
    IDPROOF -->|LoA High assurance inputs| PID
    PID -->|authoritative lookup contract| REGADP
    REGADP --> SRC
    Wallet -->|"remote: OpenID4VP + ISO 18013-7<br/>proximity: ISO 18013-5"| RP
    RP -->|registration и intended use| RPREG
    Wallet -->|consented TS7/TS8 contact lookup| RPREG
    RPREG -->|registration / lifecycle contract| ACCESSADP
    RPREG -->|optional registration-certificate contract| REGCERTADP
    Wallet -->|validate RP access certificate| ACCESSADP
    Wallet -->|validate optional registration certificate| REGCERTADP
    ACCESSADP --> ACCESSCA
    REGCERTADP --> REGCERTCA
    ACCESSCA -->|access certificate| RP
    REGCERTCA -->|optional registration certificate| RP
    Wallet -->|issuer / trust checks| TRUST
    Wallet -->|credential / unit status checks| STATUS
    WP -->|publish unit / WIA / KA status| STATUS
    PID -->|publish PID and check WIA / KA status| STATUS
    Wallet -->|CSC + DEC-020-approved AER evidence; production gate| QTSPADP
    QTSPADP --> QTSP
    WP -->|unit-revocation notice| NOTIFADP
    Wallet -->|optional QES notice after final validation| NOTIFADP
    NOTIFADP --> NOTIFY
    WP -->|regulated solution incident package| INCNOTIFADP
    INCNOTIFADP -->|CIRAS and authority routes| CIRAS
    INCNOTIFADP -->|affected-user / registered-RP notices| NOTIFY
    Wallet -->|payload-minimised support / security report| SUPPORTADP
    SUPPORTADP --> SUPPORT
    Wallet -->|TS8 suspicious / unlawful request report| DPA
    Wallet -->|TS7 external erasure hand-off| RP
    RP --> VAL
    Wallet -->|QES / evidence validation| VAL
    EU -->|Commission trust artefacts / history| TRUST
    WP -->|wallet_attestation commitment| TLOG
    PID -->|pid_issuance_commit| TLOG
    QTSPADP -->|qes_event_commit| TLOG
    CI -->|release manifest hash + provenance| TLOG
    TLOG --> WIT
    CI -. release evidence .-> WP
    CI -. release evidence .-> PID
```

Wallet-ът не извиква provider-specific RP CA endpoint директно. Двата CA
adapter-а са versioned contract/status boundaries както за registry lifecycle,
така и за presentation-time validation. `SVC-TRUST` и `SVC-STATUS` остават
отделни услуги. Producer-ите към transparency log-а съвпадат с контролираните
log-gated event типове: wallet attestation, PID issuance, QES и public release
manifest/provenance. RP registration не създава неописан log event.

## Логически компоненти

| ID | Компонент | Основа/стек по подразбиране | Отговорност | Основни данни |
|---|---|---|---|---|
| APP-AND | Android Wallet | EUDI Android app + wallet libraries; Kotlin/Compose | ключове, credentials, consent, presentation, QES UX | криптирани credentials и history само на устройството |
| APP-IOS | iOS Wallet | EUDI iOS app + wallet libraries; Swift/SwiftUI | ключове, credentials, consent, presentation, QES UX | криптирани credentials и history само на устройството |
| SVC-PID | PID Provider | fork/adaptation на `eudi-srv-pid-issuer`; запазва се upstream stack | canonical mapping и issuance | минимални issuance metadata; без presentation history |
| SVC-WP | Wallet Provider | JVM/Kotlin service по подразбиране | ARF Wallet Unit states, project hold, user account association и WIA/KA issuance по пинования TS3 profile | `INSTALLED`/`OPERATIONAL`/`VALID`/`REVOKED`; hold и opaque replacement relation; attestation/status metadata |
| SVC-RPREG | RP Registry | JVM/Kotlin + relational DB | RP legal identity, intended use, attribute policy и registry lifecycle | публични/регулаторни registration records; не държи certificate-provider signing keys |
| SVC-TRUST | Trust Publication | подписани статични artefacts + API | валидира Commission trust artefacts и публикува само actor-scoped national/project mirror artefacts | trust entries, versions и signatures без приписване на Commission publication duties |
| SVC-STATUS | Status Service | stateless/read-optimised API + compact status data | privacy-preserving validity/revocation status по конкретния credential/unit profile | compact status без subject lookup API |
| SVC-VAL | Validation Service | adapter around mature ETSI/e-signature validation libraries | signature/attestation validation API | policies; report retention само по заявена политика |
| SVC-TLOG | Transparency Service | RFC-9162-class append-only interface; engine replaceable | append-only wallet-attestation, PID-issuance, QES и release-manifest commitments/checkpoints | без raw PID attributes и low-entropy identity identifier; linkability и personal-data classification остават Q-08/Q-14/DPIA |
| SVC-WIT | Witness/Gossip | независима минимална услуга | consistency и split-view evidence | checkpoints и consistency proofs |
| ADP-REG | Authentic Source Adapter | отделен adapter за RegiX/ГРАО/МВР/друг източник | authoritative-source contract boundary | transient data само ако е разрешено |
| ADP-RP-ACCESS-CA | RP Access-CA Adapter | provider-neutral contract към отделния access-certificate provider | contract/status boundary към отделния access-certificate provider | certificate references и минимални status metadata |
| ADP-RP-REGCERT-CA | RP Registration-CA Adapter | provider-neutral contract към optional registration-certificate provider | contract/status boundary към optional registration-certificate provider | certificate references и минимални status metadata |
| ADP-QTSP | QTSP Adapter | CSC API v2/ETSI profile adapter | CSC/ETSI provider boundary | provider config, transaction refs, evidence hashes |
| ADP-NOTIF | Notification Adapter | provider-neutral boundary за mandatory independent Wallet Unit revocation notices и optional separately consented QES second channel | mandatory independent Wallet Unit revocation notices и optional separately consented QES second channel | destination token/consent; без document payload |
| ADP-INCIDENT-NOTIF | Regulatory Incident Notification Adapter | separate provider-neutral boundary за 2025/847 notifications към Commission/national SPOC чрез CIRAS и към affected users/registered RPs | recipient resolution, deadline-aware delivery, retry и immutable dispatch evidence; не взема authority suspension/revocation decisions | incident package, recipient/channel status и protected evidence references; без credential payload |
| ADP-SUPPORT | Support/Reporting Adapter | provider-neutral inbound boundary само за technical support, vulnerability и security-incident reports; DPA reporting остава отделен external route | inbound support, vulnerability и security-incident boundary; competent-DPA reporting остава отделен external route | case metadata, contact/consent и payload-minimised attachments |
| PKG-CONTRACTS | Shared Contracts | OpenAPI 3.1, JSON Schema, AsyncAPI | versioned shared interfaces | няма runtime data |
| PKG-TESTKIT | Conformance/Test Kit | fixtures, simulators, negative tests | conformance и interoperability support | само synthetic data |
| PKG-POLICY | Shared Policy Models | versioned intended-use, retention, risk и lifecycle policy schemas | shared policy contracts | няма runtime data |
| OPS-PLATFORM | Platform | Kubernetes-compatible manifests, Helm, OpenTofu/Terraform, OpenTelemetry | deployment, telemetry и evidence collection | operational metadata без business payload |

Контролираните service задължения са в
[Service requirements](../requirements/services.md), а външните и вътрешните
договори са в [Interfaces and contracts](interfaces.md).
Локалните upstream repositories са само candidates; component-to-repository
shortlist-ът и review state са в
[upstream adoption map](../upstream/README.md#candidate-component-adoption-map).

До изрично разрешение за real identities и одобрена DPIA `ADP-REG` сочи към
synthetic authentic-source adapter. Нито наличен production connector, нито
успешен integration test разрешава самостоятелно обработване на реални данни.

TS7 data-erasure flow-ът не добавя backend, който твърди, че RP е
изтрила данни. `APP-AND`/`APP-IOS` избират пинован `supportURI`, при
нужда четат `SVC-RPREG` след user consent и предават контрола към
external browser/e-mail/phone application. Local record-ът доказва само
initiation/result на hand-off-а, освен ако RP не върне отделно обвързано
потвърждение.

## Trust boundaries

```mermaid
flowchart TB
    UserTrust[Потребителска trust зона] -->|device-bound proof| ServiceTrust[Държавна service зона]
    ServiceTrust -->|signed commitments| PublicTrust[Публична verification зона]
    ExternalTrust[Външни trust roots] -->|certificates, status, contracts| ServiceTrust
    PublicTrust -->|independent checkpoints| Auditor[Witnesses / auditors]

    DeviceKey[Wallet private key] -. никога не напуска .-> UserTrust
    HSMKey[Service / QTSP key] -. HSM или rQSCD .-> ServiceTrust
    PII[PID attributes] -. не се публикуват .-> PublicTrust
```

Границите не премахват доверието. Те го правят изрично:

- wallet secure hardware защитава device-bound keys;
- държавните услуги имат отделни service identities, policies и audit scopes;
- QTSP, authoritative sources и националните trust anchors са външни корени на доверие;
- transparency доказва точно определени събития, но не доказва сама по себе си
  законосъобразност или identity-wide completeness;
- CAB и supervisory functions остават извън имплементационния екип.

## Интерфейсна граница

Архитектурата определя кои компоненти комуникират; точните protocol, API,
error, event и adapter contracts имат единствен каноничен дом в
[Интерфейси и договори](interfaces.md). QES-specific
authorization profile-ът е в [QES](qes.md).

## Целева workspace структура

Тук се различават текущото repository layout и целевата component структура:

| Състояние | Директории | Значение |
|---|---|---|
| Текущо | `.github/`, `docs/`, `baseline/`, `scripts/`, `upstream/` | CI, wiki, baseline/change-control инструменти и отделно linked upstream submodules; product компонентите още не са scaffold-нати |
| Целево след одобрен baseline | `apps/`, `services/`, `adapters/`, `packages/`, `infra/`, `integration/`, `tools/` | project-owned components, cross-component tests/orchestration и release-tooling boundaries |

```text
/
├── .github/
├── baseline/
├── docs/
│   ├── architecture/
│   │   └── adr/
│   ├── governance/
│   │   └── decisions/
│   ├── threat-models/
│   ├── data-inventories/
│   └── evidence/
│       └── artifacts/
├── apps/
│   ├── android-wallet/
│   └── ios-wallet/
├── services/
│   ├── pid-provider/
│   ├── wallet-provider/
│   ├── rp-registry/
│   ├── trust-publication/
│   ├── status-service/
│   ├── validation-service/
│   ├── transparency-service/
│   └── witness-service/
├── adapters/
│   ├── authentic-sources/
│   ├── rp-access-ca/
│   ├── rp-registration-ca/
│   ├── qtsp/
│   ├── notifications/
│   ├── incident-notifications/
│   └── support-reporting/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   └── policy-model/
├── infra/
│   ├── local/
│   ├── staging/
│   ├── pilot/
│   └── observability/
├── integration/
│   ├── presentation/
│   ├── qes/
│   ├── recovery-migration-incidents/
│   └── release/
├── scripts/
├── upstream/
└── tools/
    ├── sbom/
    ├── provenance/
    └── conformance/
```

Непромененият upstream код остава под
[`upstream/eu-digital-identity-wallet/`](../../upstream/eu-digital-identity-wallet/).
Съществуващите `docs/architecture/` и `docs/governance/` са wiki секции, а
`docs/evidence/` вече съдържа coordinator-owned traceability registry, а
бъдещите immutable outputs са под `docs/evidence/artifacts/`. Дървото разгръща
само планираните record/artifact leaves под тях; `adr/`, `decisions/`,
`threat-models/` и `data-inventories/`, както и product директориите, се
създават след пинован baseline и одобрени component contracts. Текущата wiki
структура и каноничните й входни точки са в
[`docs/README.md`](../README.md).

```mermaid
flowchart LR
    Upstream[EUDI upstream submodule] -->|pin exact commit| Baseline[Shared baseline]
    Upstream -->|fork or adapt| Component[Project component repository]
    Contracts[Shared contracts] --> Component
    Component --> Integration[Integration CI]
    Baseline --> Integration
    Integration --> Evidence[Evidence pack]
```
