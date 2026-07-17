# Потоци и жизнени цикли

[← Архитектура](architecture.md) · [Wiki начало](README.md) · [Security →](security-and-privacy.md)

## Wallet Solution и Wallet Unit lifecycle

```mermaid
stateDiagram-v2
    state "Wallet Solution" as Solution {
        state "CANDIDATE" as SOLUTION_CANDIDATE
        state "VALID" as SOLUTION_VALID
        state "SUSPENDED" as SOLUTION_SUSPENDED
        state "WITHDRAWN" as SOLUTION_WITHDRAWN
        [*] --> SOLUTION_CANDIDATE
        SOLUTION_CANDIDATE --> SOLUTION_VALID: certification + Member-State decision
        SOLUTION_VALID --> SOLUTION_SUSPENDED: temporary solution measure
        SOLUTION_SUSPENDED --> SOLUTION_VALID: re-established
        SOLUTION_VALID --> SOLUTION_WITHDRAWN: withdrawal
        SOLUTION_SUSPENDED --> SOLUTION_WITHDRAWN: unresolved withdrawal
    }

    state "Wallet Unit" as Unit {
        state "INSTALLED" as UNIT_INSTALLED
        state "OPERATIONAL" as UNIT_OPERATIONAL
        state "VALID" as UNIT_VALID
        state "REVOKED" as UNIT_REVOKED
        [*] --> UNIT_INSTALLED
        UNIT_INSTALLED --> UNIT_OPERATIONAL: unit activation + WIA/KA
        UNIT_OPERATIONAL --> UNIT_VALID: first valid PID
        UNIT_VALID --> UNIT_OPERATIONAL: no valid PID remains
        UNIT_OPERATIONAL --> UNIT_REVOKED: unit revocation
        UNIT_VALID --> UNIT_REVOKED: unit revocation
    }
```

Всеки телефон е отделен wallet unit със собствени non-exportable keys и
attestations. Wallet Solution suspension и Wallet Unit revocation са различни
решения; solution suspension не създава автоматично unit state. Reversible
`PROJECT_LOCAL_HOLD` е отделен fail-closed operation gate за loss/risk review,
не ARF state. Replacement revoke-ва стария unit, създава successor с нови
keys/WIA/KA и не възстановява private keys от backup.

## Activation и PID issuance

```mermaid
sequenceDiagram
    actor U as Потребител
    participant W as Wallet
    participant Id as PID identification / LoA High
    participant WP as Wallet Provider
    participant PID as PID Provider
    participant A as Authentic Source Adapter
    participant Src as Authentic Source
    participant Log as Transparency Log

    U->>W: Инсталира и стартира Wallet Unit activation
    W->>W: Създава non-exportable device key
    W->>WP: Mutual authentication + WSCA/WSCD and key-control evidence
    WP->>WP: Validate the approved device / certification profile
    WP-->>W: Account + device-independent user-authentication setup
    WP->>Log: Commit на допустимото issuance събитие
    Log-->>WP: Signed receipt
    WP-->>W: WUA artefacts WIA + KA
    W->>W: Verify token time, bindings and status; unit OPERATIONAL
    U->>W: Заявява PID
    W->>PID: OpenID4VCI + proof + WIA/KA
    PID->>Id: Approved PID subject identification/delivery route
    Id-->>PID: LoA High assurance inputs
    PID->>A: Versioned canonical PID lookup contract
    A->>Src: Authorised source query
    Src-->>A: Authoritative attributes + provenance
    A-->>PID: Validated canonical response
    PID->>Log: Request-correlated commitment
    Log-->>PID: Signed receipt
    PID-->>W: mdoc / SD-JWT VC + issuer state + receipt reference
    Note over PID,WP: PID and Wallet Unit lifecycles transition at issuance under the pinned contract
    W->>W: Validate cross-format data, signatures, status and receipt
    W->>W: Local ACTIVATION_PENDING gate blocks use
    W->>PID: Complete the pinned LoA High activation mechanism
    PID-->>W: Activation success; local gate ACTIVATED
    W->>W: Local issuance / activation result history entry
```

Успешен отговор не се връща преди приет log commitment. Това доказва
request-correlated събитие; не доказва, че никъде не е издадена друга
идентичност — Q-08 остава отворен.

Неуспешният issuance/activation path също създава local result entry с failure
reason; диаграмата показва успешния path за четимост.

При ordinary issuance на или след `validFrom` issuer PID и Wallet Unit
lifecycle transitions настъпват при issuance, независимо от local activation
gate-а. Pre-provisioned `ISSUED` преди `validFrom` остава отделен edge за
пиноване; диаграмата не го решава по подразбиране.

> [!IMPORTANT]
> Този поток използва synthetic identity и synthetic authentic-source adapter,
> докато няма изрично разрешение за real identities и одобрена DPIA с notices,
> access controls, incident и support процеси.

## Online presentation

```mermaid
sequenceDiagram
    actor U as Потребител
    participant RP as Relying Party
    participant W as Wallet
    participant AccessADP as RP Access-CA Adapter
    participant AccessCA as RP Access-Certificate Provider
    participant RegCertADP as RP Registration-CA Adapter
    participant RegCertCA as Optional RP Registration-Certificate Provider
    participant Reg as RP Registry
    participant Trust as Trust Publication
    participant Status as Status Service

    RP->>W: Signed OpenID4VP request + RP certificate artefacts
    W->>AccessADP: Validate RP access certificate
    AccessADP->>AccessCA: Provider-specific certificate/status check
    AccessCA-->>AccessADP: Status and legal identity
    AccessADP-->>W: Provider-neutral validation result
    W->>Reg: Validate registry state, intended use и attribute policy
    Reg-->>W: Registration decision
    opt Registration certificate is supplied or required by profile
        W->>RegCertADP: Validate optional registration certificate
        RegCertADP->>RegCertCA: Provider-specific certificate/status check
        RegCertCA-->>RegCertADP: Status + registered intended use/attributes
        RegCertADP-->>W: Provider-neutral validation result
    end
    W->>Trust: Validate credential issuer and trust chain
    Trust-->>W: Trust result
    W->>Status: Validate credential status and freshness
    Status-->>W: Status / freshness result
    W->>U: RP identity, purpose, retention и exact attributes
    U->>W: Approve selected disclosure
    W->>RP: Selective presentation
    RP-->>W: Result / optional receipt
    W->>W: Local-only history entry
```

Wallet блокира нерегистрирана RP, revoked access certificate, purpose mismatch,
overasking или downgrade преди disclosure. Provider-specific CA calls остават
зад adapter-ите; Wallet не се свързва директно с външен CA endpoint.

## RP registration lifecycle

```mermaid
stateDiagram-v2
    [*] --> DRAFT
    DRAFT --> REVIEW: подадена регистрация
    REVIEW --> REGISTERED: одобрени policy и certificates
    REGISTERED --> SUSPENDED: incident или policy breach
    SUSPENDED --> REGISTERED: разрешен review
    REGISTERED --> CANCELLED: окончателно прекратяване
    SUSPENDED --> CANCELLED: окончателно прекратяване
    CANCELLED --> [*]
```

Промяна на intended use, attribute set, legal entity или endpoint създава нова
policy version и може да изисква нов certificate. RP access certificate
автентикира RP; optional registration certificate може да носи регистриран
intended use/attributes по приложимия profile. Те са различни роли/artefacts и
UI labels не създават допълнителни registry states.

## Proximity / offline presentation

Offline означава, че wallet не се нуждае от мрежа в момента на presentation.
Verifier използва кеширани trust/status данни и документирана freshness/risk
policy. UI не трябва да представя stale cache като актуална online проверка.

```mermaid
flowchart LR
    Wallet[Wallet] -->|ISO 18013-5 device response| Verifier[Proximity verifier]
    Wallet -->|local attempt / result| Local[Local transaction history]
    Cache[Cached trust / status] --> Verifier
    Policy[Use-case freshness policy] --> Verifier
    Verifier --> Accept[Accept]
    Verifier --> Warn[Warn / step-up]
    Verifier --> Reject[Reject]
```

## Wallet-to-wallet presentation gate

```mermaid
flowchart LR
    Request[Verifier Wallet requests presentation] --> Gate{"DEC-026 + immutable TS9 profile approved?"}
    Gate -->|no| Disabled[Capability remains disabled]
    Gate -->|yes| Engage[QR engagement + BLE device retrieval]
    Engage --> Auth{"Genuine non-revoked Verifier Wallet Unit?"}
    Auth -->|no| Reject[Reject without disclosure]
    Auth -->|yes| Limit{"Pinned sliding rate limits allow?"}
    Limit -->|no| Reject
    Limit -->|yes| Disclosure[Show RP role, purpose and exact mdoc attributes]
    Disclosure --> Consent{"User approves disclosure?"}
    Consent -->|no| Reject
    Consent -->|yes| Present[Send proximity-only mdoc presentation]
    Present --> Verify{"Verifier validation succeeds?"}
    Reject --> History[Each participating unit records its local result]
    Verify -->|yes / no| History
    Profile[Approved TS9 trust/status/privacy profile] --> Gate
```

Преди `DEC-026` могат да се изпълняват само isolated fixtures и capability-то
не се предлага на user. Candidate profile-ът използва QR + BLE, proximity-only
mdoc и sliding verifier limits `5/hour`, `20/day`, `50/week`, освен ако
решението изрично ги замени. WIA/KA никога не се показват на друг wallet/RP, а
всеки успешен или неуспешен опит се записва локално.

## Qualified electronic signature

```mermaid
sequenceDiagram
    actor U as Потребител
    participant RP as Signing RP
    participant W as Wallet
    participant A as QTSP Adapter
    participant Q as QTSP SAM / rQSCD or simulator
    participant Log as Transparency Log
    participant V as Validation Service
    participant N as Notification Adapter

    RP->>W: DTBS/R + human-readable context
    W->>U: WYSIWYS summary, QTSP и правен ефект
    U->>W: Изрично потвърждение
    W->>W: Sign single-use, audience- and DTBS/R-bound project AER
    W->>A: CSC request + detached AER + pinned SAD/SCAL inputs
    A->>A: Reject expired, replayed, altered or wrong-bound AER
    A->>Log: Prepare request-correlated signing commitment
    Log-->>A: LOG_COMMITMENT_ACCEPTED
    alt Approved production contract + pinned, testable AER-to-SAM mapping
        A->>Q: Verify mapped SAD/authorization evidence
        Q-->>A: QES + timestamp data
    else Pilot / simulator only
        A->>Q: Exercise contract/simulator authorization mapping
        Q-->>A: Simulator result + evidence; no production-enforcement claim
    end
    A->>Log: Finalize artifact hash
    Log-->>A: Signed receipt
    A-->>W: Signature + detached evidence + log receipt
    W->>V: Validate signature, certificate, timestamp и evidence
    V-->>W: Validation report
    W->>W: Local signing result history entry
    opt ACC-031 enabled by approved decision and separate consent
        A->>N: Payload-free QES result notification
    end
    W-->>RP: Signature result
```

За всяка project QES transaction wallet-ът създава signed, single-use,
audience- и DTBS/R-bound AER и пази detached evidence package. Това е
задължително и за pilot/simulator flow, но не е твърдение за production
enforcement. AER не е SAD и не го заменя; bearer-only activation/signing без
валидно SAD по пинования SCAL profile са недопустими. Production rQES остава
disabled, докато approved QTSP contract и pinned profile не направят
AER-to-SAM/authorization mapping-а testable. Standard-profile embedding също
остава disabled до Q-20. Successful signature result не се връща преди
`LOG_COMMITMENT_ACCEPTED`. Cancel, validation failure, replay и provider outage
също създават local signing history entry; диаграмата показва happy path.

## Credential lifecycle

```mermaid
stateDiagram-v2
    [*] --> ISSUED
    ISSUED --> VALID: validity start / approved profile
    VALID --> REVOKED: issuer revocation
    VALID --> EXPIRED: validity end
    REVOKED --> [*]
    EXPIRED --> [*]
```

Това е issuer lifecycle. PID activation се следи отделно с local
`ACTIVATION_PENDING → ACTIVATED | ACTIVATION_FAILED` gate; той не е wire
status. WIA/KA също не използват тази диаграма: token time, Wallet
Instance/WSCD/keystore revocation status и status-maintenance horizon са
отделни dimensions. Local credential deletion не променя issuer status.

## Migration/export gate

```mermaid
flowchart LR
    Request[User requests migration/export] --> Gate{"DEC-027 + immutable ARF/TS10 profile approved?"}
    Gate -->|no| Disabled[Capability remains disabled]
    Gate -->|yes| Inventory[Classify device-bound and non-device-bound attestations]
    Inventory --> Choice{"Choice for each non-device-bound attestation"}
    Choice -->|metadata fallback| Metadata[Include reissuance metadata only]
    Choice -->|explicit full-transfer consent| Full[Include transferable credential]
    Metadata --> Build[Build exact TS10 MigrationData]
    Full --> Build
    Build --> Export[Encrypt TS10 JWE Migration Object]
    Export --> Import[Verify and import on the new Wallet Unit]
    Import --> Outcome[Reissue metadata-only items; restore consented transferable items]
    Profile[ARF Mig_03a + exact TS10 schema] --> Gate
```

Преди `DEC-027` wallet не export-ва proprietary approximation. Final
`ACC-022` pass изисква approved exact representation и negative tests за
tamper, wrong password, downgrade и неразрешено включване на attribute
identifiers/values или private keys.

## Поведение при lost device

```mermaid
sequenceDiagram
    actor U as Потребител
    participant WP as Wallet Provider
    participant Status as Status Service
    participant N as Notification Adapter
    participant P as Independent notification provider
    participant New as New Wallet Unit

    U->>WP: Report old unit through account / recovery channel
    WP->>WP: Apply immediate PROJECT_LOCAL_HOLD
    WP->>U: Authenticate registered user + request confirmation
    alt authentication or confirmation fails
        WP-->>U: Reject terminal revocation; retain/review the safety hold
    else authenticated confirmation succeeds
        WP->>WP: Terminally revoke old Wallet Unit
        WP->>Status: Publish privacy-preserving revoked-unit status
        WP->>N: Reason, consequences, functions and recovery measures
        N->>P: Send without credential payload
        P-->>U: Independent-channel notice without delay and within 24 hours
        U->>New: Start fresh Wallet Unit activation
        New->>WP: New device-bound keys + WIA/KA flow
        WP-->>New: Successor relation; no old private-key restore
    end
```

Credentials се revoke/reissue-ват само според policy на съответния issuer.
PID identification/activation и QES enrollment/entitlement остават отделни
flows. Старите device keys не се извличат или прехвърлят, а wallet delivery на
revocation notice е само допълнителен канал.

Подробните flow contracts са в
[§11 на спецификацията](reference/specification-v0.2.md#11-жизнени-цикли-и-ключови-потоци).
