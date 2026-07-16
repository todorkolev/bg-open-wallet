# Архитектура

[← Baseline](baseline.md) · [Wiki начало](README.md) · [Потоци →](user-journeys.md)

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
        SRC[Автентични източници]
        RP[Relying Parties]
        QTSP[QTSP / rQES]
        EU[EU trust / test ecosystem]
    end

    Wallet -->|lifecycle и attestations| WP
    Wallet -->|OpenID4VCI| PID
    PID -->|authoritative lookup| SRC
    Wallet -->|OpenID4VP / ISO 18013-5| RP
    RP -->|registration и access certificate| RPREG
    Wallet -->|trust и revocation checks| TRUST
    Wallet --> STATUS
    Wallet -->|CSC / AER| QTSP
    RP --> VAL
    TRUST --> EU
    PID --> TLOG
    WP --> TLOG
    RPREG --> TLOG
    TLOG --> WIT
    CI -. release evidence .-> WP
    CI -. release evidence .-> PID
```

## Логически компоненти

| ID | Компонент | Отговорност | Основни данни |
|---|---|---|---|
| APP-AND / APP-IOS | Mobile wallets | ключове, credentials, consent, presentation, QES UX | криптирани credentials и history само на устройството |
| SVC-PID | PID Provider | canonical mapping и issuance | минимални issuance metadata; без presentation history |
| SVC-WP | Wallet Provider | wallet-unit state, WUA и pilot WIA | unit state, attestation и revocation metadata |
| SVC-RPREG | RP Registry | RP, purpose, attribute policy и access certificates | публични/регулаторни registration records |
| SVC-TRUST | Trust Publication | подписани trust artefacts | trust entries и версии |
| SVC-STATUS | Status Service | privacy-preserving suspension/revocation | compact status без subject lookup API |
| SVC-VAL | Validation Service | signature/attestation validation API | policies; report retention само по заявена политика |
| SVC-TLOG | Transparency Service | append-only commitments/checkpoints | никакъв raw PII или low-entropy identity identifier |
| SVC-WIT | Witness/Gossip | consistency и split-view evidence | checkpoints и consistency proofs |
| ADP-REG | Authentic Source Adapter | RegiX/ГРАО/МВР contract boundary | transient data само ако е разрешено |
| ADP-QTSP | QTSP Adapter | CSC/ETSI provider boundary | provider config, transaction refs, evidence hashes |
| PKG-CONTRACTS | Shared Contracts | OpenAPI, JSON Schema, AsyncAPI | няма runtime data |
| PKG-TESTKIT | Conformance/Test Kit | fixtures, simulators, negative tests | само synthetic data |
| OPS-PLATFORM | Platform | deployment, telemetry и evidence collection | operational metadata без business payload |

Пълният каталог е в
[§6 на спецификацията](reference/specification-v0.2.md#6-компонентен-каталог).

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

## Основни договори

| Поток | Договор |
|---|---|
| PID/EAA issuance | OpenID4VCI + proof of possession + issuer metadata validation |
| Online presentation | OpenID4VP с подписана request object и RP access certificate binding |
| Proximity presentation | ISO 18013-5; ISO 18013-7 само ако е част от пинования профил |
| Credential formats | mdoc и SD-JWT VC |
| QES | CSC API v2 / приложим ETSI profile + transaction-bound authorization evidence |
| Trust/status | ETSI trusted lists и пинован privacy-preserving status profile |
| Internal APIs | OpenAPI 3.1, mTLS, OAuth2 workload identity, idempotency и unified errors |
| Events | AsyncAPI/schema registry; PII-free payloads по подразбиране |

## Federated workspace

Проектните компоненти остават под бъдещите `apps/`, `services/`, `adapters/`,
`packages/` и `infra/`. Непромененият upstream код е отделен под
[`upstream/eu-digital-identity-wallet/`](upstream-repositories.md), за да не се
смесват upstream history и българските product release boundaries.

```mermaid
flowchart LR
    Upstream[EUDI upstream submodule] -->|pin exact commit| Baseline[Shared baseline]
    Upstream -->|fork or adapt| Component[Project component repository]
    Contracts[Shared contracts] --> Component
    Component --> Integration[Integration CI]
    Baseline --> Integration
    Integration --> Evidence[Evidence pack]
```
