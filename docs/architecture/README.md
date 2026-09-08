# Архитектура

[← Baseline](../foundation/baseline.md) · [Wiki начало](../README.md) · [Потоци →](journeys.md)

**В тази секция:** [Интерфейси и договори](interfaces.md) ·
[System capabilities](capabilities.md) · [Deployment](deployment.md) ·
[Data and events](data-and-events.md) · [Потоци и жизнени цикли](journeys.md) ·
[Capability crosswalk](capability-crosswalk.md) ·
[Release profiles](release-profiles.md) ·
[Implementation technology stack](implementation-technology-stack.md) ·
[Architecture decisions](adr/README.md) ·
[Component catalog](../components/README.md) ·
[Integrations](../integrations/README.md) · [Signing и QES](qes.md) ·
[Own-QTSP target](qtsp.md) ·
[Сигурност и поверителност](security-and-privacy.md) ·
[Transparency](transparency.md)

## System context

Това е full target context. Pilot release-ът избира подмножество чрез
[capability profiles](capabilities.md), но не премахва system boundary.

```mermaid
flowchart LR
    User[Holder / represented person]
    RPUser[RP operator / service user]
    Operator[Institutional operator / reviewer]

    subgraph WalletSystem[Wallet Unit system]
        Wallet[APP-AND / APP-IOS]
        Selfcare[APP-SELFCARE]
        Operator[APP-OPERATOR]
        WUS[SVC-WUS optional]
    end

    subgraph ProviderPlane[Provider and issuance plane]
        WP[SVC-WP]
        PID[SVC-PID]
        Attest[SVC-ATTEST]
        PReg[SVC-PREG]
        Catalog[SVC-CATALOG]
    end

    subgraph RPPlane[RP and verifier plane]
        Verifier[SVC-VERIFIER / APP-VERIFIER]
        RPReg[SVC-RPREG]
        RPSDK[PKG-RP-SDK]
    end

    subgraph Assurance[Trust, status and assurance]
        Trust[SVC-TRUST]
        Status[SVC-STATUS]
        Validate[SVC-VAL]
        TLog[SVC-TLOG / SVC-WIT]
        Incident[SVC-INCIDENT]
    end

    subgraph OwnQTSPTarget[Own-QTSP target trust domain - V2/V3 only]
        QTSPGateway[Candidate QTSP gateway]
        QTSPTrust[Candidate RA / CA / status / TSA]
        QTSPCore[Candidate SAM / rQSCD / HSM]
        QTSPGateway --> QTSPTrust
        QTSPGateway --> QTSPCore
    end

    subgraph Platform[Production control plane]
        Release["CI / release controller"]
        Runtime[OPS-PLATFORM]
        IAM[OPS-IAM]
        Keys[OPS-KEYS]
        Obs[OPS-OBS]
        Evidence[OPS-EVIDENCE]
    end

    External["External authorities, issuers, RPs, QTSPs, sources, catalogues,<br/>CAs, payment providers, CIRAS/DPA, devices and distribution"]

    User --> Wallet
    User --> Selfcare
    RPUser --> RPSDK --> Verifier
    Operator --> IAM
    Wallet --> WP
    Wallet --> PID
    Wallet --> Attest
    Wallet <--> Verifier
    Wallet -. V2/V3 only .-> QTSPGateway
    QTSPGateway -. independent result .-> Validate
    Selfcare --> WP
    Wallet --> WUS
    Catalog --> PID
    Catalog --> Attest
    Catalog --> Verifier
    Catalog --> RPReg
    PReg --> Catalog
    Verifier --> RPReg
    Trust --> Wallet
    Status --> Wallet
    Trust --> Verifier
    Status --> Verifier
    Verifier --> Validate
    WP -. CAP-050 conditional .-> TLog
    PID -. CAP-050 conditional .-> TLog
    Release -->|CAP-052 release manifest| TLog
    TLog --> Evidence
    Incident --> Status
    Runtime --> Obs --> Incident
    IAM --> Runtime
    Keys --> ProviderPlane
    Obs --> Evidence
    External <--> WalletSystem
    External <--> ProviderPlane
    External <--> RPPlane
    External <--> Assurance
    External <--> Platform
    External <--> OwnQTSPTarget
```

Външната кутия е декомпозирана с stable `EXT-*` IDs в
[integration catalog](../integrations/README.md). Точните edges са само в
[contract register](interfaces.md); diagram-ът не създава неописан API.

Active `SYNTHETIC_E2E_V1` не materialise-ва показаните full-target edges за
`SVC-PREG`, `SVC-CATALOG` runtime/source worker, `ADP-RP-REGCERT-CA`,
`ADP-QTSP` или `ADP-PROVIDER-NOTIF`: съществуват само schema/models и negative
no-route fixtures, без process/image/endpoint/credential/egress/queue/cache/
state. Active `SVC-TRUST`/`SVC-STATUS` запазват synthetic core publisher/
validator/read paths, но нямат external fetch workers. Active user notice
terminates в `PKG-TESTKIT` `.test` mailbox; няма `ADP-NOTIF` runtime или real
e-mail/SMS/push provider route.

Пунктираните Wallet Provider/PID edges към transparency log съществуват само
за identity-adjacent event types, изрично включени чрез conditional `CAP-050`.
Независимият CI/release-manifest edge е core `CAP-052`/`SUP-001` и остава
enabled дори когато всички identity event types са disabled.

Own-QTSP subgraph-ът е full-target descriptive boundary, не нов stable
component allocation. V1-A няма QES runtime dependency, а V1-B използва
съществуващия external-QTSP adapter boundary. Candidate labels, отделните trust
domains и qualification gates за V2/V3 са в
[own-QTSP архитектурата](qtsp.md); controlled component/contract IDs се добавят
само чрез отделна atomic catalog промяна.

Presentation-time RP certificate validation е локална или verifier-local върху
exact unsigned release-bound local PID/RP profile/policy плюс подписани
issuer/registry/trust/status artefacts. Wallet не прави central per-use CA
lookup, който би създал usage graph. Active `SVC-TRUST` публикува generated
synthetic trust artefacts и `SVC-STATUS` публикува active namespaces; external
trust mirroring/ingestion and fetch workers са future-promotion-only. Validation
policy е unsigned compiled/embedded release input и се изпълнява в
Wallet/Verifier и `SVC-VAL`; няма policy signer или signed validation
projection/cache.

## Component и integration model

Единственият каноничен project component catalog е
[в `docs/components/`](../components/README.md). Той съдържа 39 stable IDs и по
една DRAFT dossier страница с capabilities, internal elements, interfaces,
state/data/trust, security, deployment и verification path. Тази страница не
повтаря component responsibility таблицата.

Външните systems и authority boundaries имат отделни stable `EXT-*` IDs в
[integration catalog](../integrations/README.md). Те описват какво проектът
изисква на границата, без да приписват ownership върху чужда имплементация.

[Own-QTSP target](qtsp.md) използва само descriptive candidate labels, докато
accountable decomposition бъде приета в component и interface catalogs. Тези
labels не се броят сред 39-те stable component IDs и не могат да бъдат runtime
dependency на V1 по силата на architecture diagram.

Контролираните service задължения са в [Service
requirements](../requirements/services.md), функционалният target е в
[System capabilities](capabilities.md), а външните и вътрешните договори са в
[Interfaces and contracts](interfaces.md). Локалните upstream repositories са
само candidates; shortlist-ът и review state са в [upstream adoption
map](../upstream/README.md#candidate-component-adoption-map).

До изрично разрешение за real identities и одобрена DPIA `ADP-REG` сочи към
synthetic authentic-source adapter. Нито наличен production connector, нито
успешен integration test разрешава самостоятелно обработване на реални данни.

TS7 data-erasure flow-ът не добавя backend, който твърди, че RP е
изтрила данни. `APP-AND`/`APP-IOS` избират пинован `supportURI`, при
нужда четат `SVC-RPREG` след fresh user authorization за lookup-а и предават контрола към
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
- external QTSP във V1-B, authoritative sources и националните trust anchors са
  външни корени на доверие;
- project-operated QTSP target е отделен accountable trust domain от Wallet
  Provider, със собствени IAM, CA/TSA/SAM/rQSCD/HSM и audit boundaries; CAB,
  certification body и supervisory/notification functions остават външни;
- transparency доказва точно определени събития, но не доказва сама по себе си
  законосъобразност или identity-wide completeness;
- CAB и supervisory functions остават извън имплементационния екип.

## Интерфейсна граница

Архитектурата определя кои компоненти комуникират; точните protocol, API,
error, event и adapter contracts имат единствен каноничен дом в
[Интерфейси и договори](interfaces.md). QES-specific
authorization profile-ът е в [Signing и QES](qes.md), а target service и
qualification boundary за собствен доставчик е в
[Own-QTSP target](qtsp.md).

## Целева workspace структура

Тук се различават текущото repository layout и целевата component структура:

| Състояние | Директории | Значение |
|---|---|---|
| Текущо | root agent instructions, `.devcontainer/`, `.agents/`, `.claude/`, `.codex/`, `.github/`, `automation/`, `backlog/`, `docs/`, `baseline/`, `scripts/`, `upstream/` | canonical DinD development entry point, operationally inactive R0 agent-delivery scaffold, CI, wiki, baseline/change-control инструменти и linked upstream submodules; product компонентите още не са scaffold-нати |
| Целево след одобрен baseline | root build files, current agent-delivery paths, `apps/`, `services/`, `adapters/`, `packages/`, `infra/`, `integration/` | qualified shared workspace/agent-delivery foundation, project-owned components и cross-component tests/orchestration |

```text
/
├── AGENTS.md
├── CLAUDE.md
├── Makefile
├── settings.gradle.kts
├── build.gradle.kts
├── gradlew
├── gradlew.bat
├── package.json
├── package-lock.json
├── go.work
├── go.work.sum
├── .devcontainer/
├── .agents/
├── .claude/
├── .codex/
├── .github/
├── automation/
├── backlog/
├── baseline/
├── gradle/
├── docs/
│   ├── architecture/
│   │   └── adr/
│   ├── components/
│   ├── integrations/
│   ├── governance/
│   │   └── decisions/
│   ├── threat-models/
│   ├── data-inventories/
│   └── evidence/
│       └── artifacts/
├── apps/
│   ├── android-wallet/
│   ├── ios-wallet/
│   ├── selfcare-portal/
│   ├── operator-portal/
│   └── verifier/
├── services/
│   ├── pid-provider/
│   ├── wallet-provider/
│   ├── wallet-unit-services/
│   ├── attestation-provider/
│   ├── verifier/
│   ├── rp-registry/
│   ├── provider-registry/
│   ├── catalogue/
│   ├── trust-publication/
│   ├── status-service/
│   ├── validation-service/
│   ├── transparency-service/
│   ├── witness-service/
│   └── incident-orchestration/
├── adapters/
│   ├── authentic-sources/
│   ├── identity-proofing/
│   ├── identity-matching/
│   ├── rp-access-ca/
│   ├── rp-registration-ca/
│   ├── qtsp/
│   ├── notifications/
│   ├── incident-notifications/
│   ├── provider-notifications/
│   ├── support-reporting/
│   └── payment-sca/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   ├── policy-model/
│   └── rp-sdk/
├── infra/
│   ├── platform/
│   │   ├── local/
│   │   ├── staging/
│   │   ├── pilot/
│   │   ├── production/
│   │   ├── edge/
│   │   └── backup-dr/
│   ├── iam/
│   ├── key-management/
│   ├── observability/
│   └── evidence/
├── integration/
│   ├── onboarding/
│   ├── attestation/
│   ├── presentation/
│   ├── verifier/
│   ├── qes/
│   ├── payment-sca/
│   ├── provider-registry-catalogue/
│   ├── control-plane/
│   ├── recovery-migration-incidents/
│   └── release/
├── scripts/
└── upstream/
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

## SYNTHETIC_FULL_V1 execution contracts

[Canonical FULL contracts](synthetic-full-v1.md) свързват Tier B actors,
Browser/combined/intermediary, TS12, matching и единствения `AgeAtLeast18V1`
profile с typed findings, threat/data boundaries и emulator evidence.
