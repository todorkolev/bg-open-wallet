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
        REGADP[Authentic Source Adapter]
        ACCESSADP[RP Access-CA Adapter]
        REGCERTADP[RP Registration-CA Adapter]
        QTSPADP[QTSP Adapter]
        NOTIFADP[Notification Adapter]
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
        ACCESSCA[RP Access-Certificate Provider]
        REGCERTCA[RP Registration-Certificate Provider]
        QTSP[QTSP / rQES]
        NOTIFY[Independent notification provider]
        EU[EU trust / test ecosystem]
    end

    Wallet -->|lifecycle и attestations| WP
    Wallet -->|OpenID4VCI| PID
    PID -->|authoritative lookup contract| REGADP
    REGADP --> SRC
    Wallet -->|"remote: OpenID4VP + ISO 18013-7<br/>proximity: ISO 18013-5"| RP
    RP -->|registration и intended use| RPREG
    RPREG --> ACCESSADP
    RPREG --> REGCERTADP
    ACCESSADP --> ACCESSCA
    REGCERTADP --> REGCERTCA
    ACCESSCA -->|access certificate| RP
    REGCERTCA -->|optional registration certificate| RP
    Wallet -->|trust и revocation checks| TRUST
    Wallet --> STATUS
    Wallet -->|CSC + mapped authorization evidence| QTSPADP
    QTSPADP --> QTSP
    WP -->|unit-revocation notice| NOTIFADP
    NOTIFADP --> NOTIFY
    RP --> VAL
    EU -->|Commission trust artefacts / history| TRUST
    PID --> TLOG
    WP --> TLOG
    RPREG --> TLOG
    QTSPADP -->|signing commitment| TLOG
    TLOG --> WIT
    CI -. release evidence .-> WP
    CI -. release evidence .-> PID
```

## Логически компоненти

| ID | Компонент | Отговорност | Основни данни |
|---|---|---|---|
| APP-AND / APP-IOS | Mobile wallets | ключове, credentials, consent, presentation, QES UX | криптирани credentials и history само на устройството |
| SVC-PID | PID Provider | canonical mapping и issuance | минимални issuance metadata; без presentation history |
| SVC-WP | Wallet Provider | ARF Wallet Unit states, project hold, user account association и WIA/KA issuance по пинования TS3 profile | `INSTALLED`/`OPERATIONAL`/`VALID`/`REVOKED`; hold и opaque replacement relation; attestation/status metadata |
| SVC-RPREG | RP Registry | RP legal identity, intended use, attribute policy и registry lifecycle | публични/регулаторни registration records; не държи certificate-provider signing keys |
| SVC-TRUST | Trust Publication | валидира Commission trust artefacts и публикува само actor-scoped national/project mirror artefacts | trust entries, versions и signatures без приписване на Commission publication duties |
| SVC-STATUS | Status Service | privacy-preserving validity/revocation status по конкретния credential/unit profile | compact status без subject lookup API |
| SVC-VAL | Validation Service | signature/attestation validation API | policies; report retention само по заявена политика |
| SVC-TLOG | Transparency Service | append-only commitments/checkpoints | без raw PID attributes и low-entropy identity identifier; linkability и personal-data classification остават Q-08/Q-14/DPIA |
| SVC-WIT | Witness/Gossip | consistency и split-view evidence | checkpoints и consistency proofs |
| ADP-REG | Authentic Source Adapter | RegiX/ГРАО/МВР contract boundary | transient data само ако е разрешено |
| ADP-RP-ACCESS-CA | RP Access-CA Adapter | contract/status boundary към отделния access-certificate provider | certificate references и минимални status metadata |
| ADP-RP-REGCERT-CA | RP Registration-CA Adapter | contract/status boundary към optional registration-certificate provider | certificate references и минимални status metadata |
| ADP-QTSP | QTSP Adapter | CSC/ETSI provider boundary | provider config, transaction refs, evidence hashes |
| ADP-NOTIF | Notification Adapter | mandatory independent Wallet Unit revocation notices и optional separately consented QES second channel | destination token/consent; без document payload |
| PKG-CONTRACTS | Shared Contracts | OpenAPI, JSON Schema, AsyncAPI | няма runtime data |
| PKG-TESTKIT | Conformance/Test Kit | fixtures, simulators, negative tests | само synthetic data |
| PKG-POLICY | Shared Policy Models | versioned intended-use, retention, risk и lifecycle schemas | няма runtime data |
| OPS-PLATFORM | Platform | deployment, telemetry и evidence collection | operational metadata без business payload |

Пълният каталог е в
[§6 на спецификацията](reference/specification-v0.2.md#6-компонентен-каталог).

До изрично разрешение за real identities и одобрена DPIA `ADP-REG` сочи към
synthetic authentic-source adapter. Нито наличен production connector, нито
успешен integration test разрешава самостоятелно обработване на реални данни.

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
| Online presentation | OpenID4VP с подписана request object, валиден RP access certificate и отделна проверка на registry/intended-use data; optional registration certificate само когато е издаден по приложимия profile |
| Remote presentation | OpenID4VP + приложим ISO 18013-7 profile |
| Proximity presentation | ISO 18013-5; пинован transport/reader-auth profile |
| Credential formats | ISO/IEC 18013-5 mdoc и SD-JWT VC по пинования ARF/PID Rulebook profile; съответствието на втория profile с W3C VCDM 1.1 legal reference остава неустановено до пинован clause-level mapping и независим review |
| QES | CSC API v2 / приложим ETSI profile + валидно SAD по пинован SCAL profile; проектният AER е допълнителен evidence object и не е еквивалент на SAD |
| Trust/status | ETSI trusted lists и пинован privacy-preserving status profile |
| Internal APIs | OpenAPI 3.1, mTLS, OAuth2 workload identity, idempotency и unified errors |
| Events | AsyncAPI/schema registry; allowlisted operational fields и без business payload; personal-data classification/retention по Q-14/DPIA |

## Federated workspace

Тук се различават текущото repository layout и целевата component структура:

| Състояние | Директории | Значение |
|---|---|---|
| Текущо | `docs/`, `baseline/`, `scripts/`, `upstream/` | спецификация, baseline/change-control инструменти и отделно linked upstream submodules; product компонентите още не са scaffold-нати |
| Целево след одобрен baseline | `apps/`, `services/`, `adapters/`, `packages/`, `infra/`, `integration/`, `tools/` | project-owned components, cross-component tests/orchestration и release-tooling boundaries |

Непромененият upstream код остава под
[`upstream/eu-digital-identity-wallet/`](upstream-repositories.md). Целевите
директории са архитектурен план, не описание на вече наличен код; създават се
само след пинован baseline и одобрени component contracts.

```mermaid
flowchart LR
    Upstream[EUDI upstream submodule] -->|pin exact commit| Baseline[Shared baseline]
    Upstream -->|fork or adapt| Component[Project component repository]
    Contracts[Shared contracts] --> Component
    Component --> Integration[Integration CI]
    Baseline --> Integration
    Integration --> Evidence[Evidence pack]
```
