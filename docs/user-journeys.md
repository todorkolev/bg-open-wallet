# Потоци и жизнени цикли

[← Архитектура](architecture.md) · [Wiki начало](README.md) · [Security →](security-and-privacy.md)

## Wallet Solution и Wallet Unit lifecycle

```mermaid
stateDiagram-v2
    state "Wallet Solution" as Solution {
        [*] --> CANDIDATE
        CANDIDATE --> VALID_SOLUTION: certification + Member-State decision
        VALID_SOLUTION --> SUSPENDED_SOLUTION: temporary solution measure
        SUSPENDED_SOLUTION --> VALID_SOLUTION: re-established
        VALID_SOLUTION --> WITHDRAWN: withdrawal
        SUSPENDED_SOLUTION --> WITHDRAWN: unresolved withdrawal
    }

    state "Wallet Unit" as Unit {
        [*] --> INSTALLED
        INSTALLED --> OPERATIONAL: unit activation + WIA/KA
        OPERATIONAL --> VALID_UNIT: first valid PID
        VALID_UNIT --> OPERATIONAL: no valid PID remains
        OPERATIONAL --> REVOKED: unit revocation
        VALID_UNIT --> REVOKED: unit revocation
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
    W->>WP: Mutual provider/instance authentication + device characteristics
    WP-->>W: User-authentication setup + account association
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
    PID-->>W: mdoc / SD-JWT VC + receipt reference
    W->>W: Validate cross-format data, signatures, status and receipt
    W->>W: Local ACTIVATION_PENDING gate
    W->>PID: Complete the pinned LoA High activation mechanism
    PID-->>W: Issuer VALID + activation success; unit VALID
```

Успешен отговор не се връща преди приет log commitment. Това доказва
request-correlated събитие; не доказва, че никъде не е издадена друга
идентичност — Q-08 остава отворен.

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
    participant AccessCA as RP Access-Certificate Provider
    participant RegCertCA as Optional RP Registration-Certificate Provider
    participant Reg as RP Registry
    participant Trust as Trust + Status

    RP->>W: Signed OpenID4VP request
    W->>AccessCA: Validate RP access certificate
    AccessCA-->>W: Authentication-certificate status and legal identity
    W->>Reg: Validate registry state, intended use и attribute policy
    Reg-->>W: Registration decision
    opt Registration certificate is supplied or required by profile
        W->>RegCertCA: Validate optional registration certificate
        RegCertCA-->>W: Certificate status + registered intended use/attributes
    end
    W->>Trust: Validate issuer/status/freshness
    Trust-->>W: Validation result
    W->>U: RP identity, purpose, retention и exact attributes
    U->>W: Approve selected disclosure
    W->>RP: Selective presentation
    RP-->>W: Result / optional receipt
    W->>W: Local-only history entry
```

Wallet блокира нерегистрирана RP, revoked access certificate, purpose mismatch,
overasking или downgrade преди disclosure.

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
    Cache[Cached trust / status] --> Verifier
    Policy[Use-case freshness policy] --> Verifier
    Verifier --> Accept[Accept]
    Verifier --> Warn[Warn / step-up]
    Verifier --> Reject[Reject]
```

## Qualified electronic signature

```mermaid
sequenceDiagram
    actor U as Потребител
    participant RP as Signing RP
    participant W as Wallet
    participant A as QTSP Adapter
    participant Q as QTSP SAM / rQSCD
    participant Log as Transparency Log
    participant V as Validation Service

    RP->>W: DTBS/R + human-readable context
    W->>U: WYSIWYS summary, QTSP и правен ефект
    U->>W: Изрично потвърждение
    W->>W: Device-signs transaction-bound project AER
    W->>A: CSC request + AER + pinned SAD/SCAL inputs
    A->>Log: Prepare request-correlated signing commitment
    Log-->>A: LOG_COMMITMENT_ACCEPTED
    A->>Q: Verify mapped SAD/authorization evidence
    Q-->>A: QES + timestamp data
    A->>Log: Finalize artifact hash
    Log-->>A: Signed receipt
    A-->>W: Signature + detached evidence + log receipt
    W->>V: Validate signature, certificate, timestamp и evidence
    V-->>W: Validation report
    W-->>RP: Signature result
```

Bearer-only activation и signing без валидно SAD по пинования SCAL profile са
недопустими. AER е проектен, transaction-bound evidence object; той не е SAD,
не го заменя и не доказва interoperability, докато mapping-ът и verification
contract не бъдат пиновани по Q-20. Detached AER package е проектният fallback
за audit/evidence до това решение. Successful signature result не се връща
преди `LOG_COMMITMENT_ACCEPTED`.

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
    Gate -->|yes| Export[Create TS10 JWE Migration Object]
    Export --> Choice{"Non-device-bound attestation choice"}
    Choice -->|metadata fallback| Reissue[Reissue on the new Wallet Unit]
    Choice -->|explicit full-transfer choice| Restore[Restore transferable credential]
    Profile[ARF Mig_03a + exact TS10 schema] --> Gate
```

Преди `DEC-027` wallet не export-ва proprietary approximation. Final
`ACC-022` pass изисква approved exact representation и negative tests за
tamper, wrong password, downgrade и неразрешено включване на attribute
identifiers/values или private keys.

## Поведение при lost device

1. Потребителят report-ва стария unit; системата прилага незабавен
   `PROJECT_LOCAL_HOLD`, без да го нарича Wallet Unit suspension.
2. Wallet Provider автентикира регистрирания user преди да приеме заявката за
   revocation; след потвърждение terminally revoke-ва стария unit.
3. Старите device keys остават неизвличаеми и не се прехвърлят.
4. Новото устройство преминава нова Wallet Unit activation; PID subject
   identification/activation остава отделен LoA High flow.
5. Издават се нови unit keys/WIA/KA; credentials се revoke/reissue-ват
   само според policy на съответния issuer.
6. QES enrollment/entitlement се обработва отделно от wallet recovery.
7. Revocation notice-ът използва канал, независим от стария Wallet Unit; самият
   wallet може да е само допълнителен канал.

Подробните flow contracts са в
[§11 на спецификацията](reference/specification-v0.2.md#11-жизнени-цикли-и-ключови-потоци).
