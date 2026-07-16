# Потоци и жизнени цикли

[← Архитектура](architecture.md) · [Wiki начало](README.md) · [Security →](security-and-privacy.md)

## Wallet unit lifecycle

```mermaid
stateDiagram-v2
    [*] --> Unregistered
    Unregistered --> PendingActivation: onboarding започва
    PendingActivation --> Active: identity + device proof са валидни
    PendingActivation --> Unregistered: cancel / timeout
    Active --> Suspended: user, risk или incident
    Suspended --> Active: разрешено възстановяване
    Active --> Revoked: loss, replacement или policy event
    Suspended --> Revoked: окончателно отнемане
    Active --> UpgradeRequired: неподдържан или рисков build
    UpgradeRequired --> Active: одобрен upgrade
    UpgradeRequired --> Revoked: deadline / incident
    Revoked --> [*]
```

Всеки телефон е отделен wallet unit със собствени non-exportable keys и
attestations. Replacement създава нови ключове; не възстановява старите private
keys от backup.

## Activation и PID issuance

```mermaid
sequenceDiagram
    actor U as Потребител
    participant W as Wallet
    participant On as Onboarding / LoA High
    participant WP as Wallet Provider
    participant PID as PID Provider
    participant Src as Authentic Source
    participant Log as Transparency Log

    U->>W: Стартира activation
    W->>W: Създава non-exportable device key
    W->>On: Identity proof + device/key evidence
    On-->>WP: Проверен onboarding result
    WP->>Log: Commit на допустимото issuance събитие
    Log-->>WP: Signed receipt
    WP-->>W: Active unit + WUA / pilot WIA
    U->>W: Заявява PID
    W->>PID: OpenID4VCI + proof of possession
    PID->>Src: Canonical PID lookup
    Src-->>PID: Authoritative attributes
    PID->>Log: Request-correlated commitment
    Log-->>PID: Signed receipt
    PID-->>W: mdoc / SD-JWT VC + receipt reference
```

Успешен отговор не се връща преди приет log commitment. Това доказва
request-correlated събитие; не доказва, че никъде не е издадена друга
идентичност — Q-08 остава отворен.

## Online presentation

```mermaid
sequenceDiagram
    actor U as Потребител
    participant RP as Relying Party
    participant W as Wallet
    participant Reg as RP Registry / CA
    participant Trust as Trust + Status

    RP->>W: Signed OpenID4VP request
    W->>Reg: Validate RP certificate, purpose и attribute policy
    Reg-->>W: Registration decision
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
    participant V as Validation Service

    RP->>W: DTBS/R + human-readable context
    W->>U: WYSIWYS summary, QTSP и правен ефект
    U->>W: Изрично потвърждение
    W->>W: Device-signs transaction-bound AER/SAD
    W->>A: CSC request + authorization evidence
    A->>Q: Verify evidence and activate signing key
    Q-->>A: QES + timestamp data
    A-->>W: Signature + detached evidence reference
    W->>V: Validate signature, certificate, timestamp и evidence
    V-->>W: Validation report
    W-->>RP: Signature result
```

Bearer-only activation и signing без валидна transaction-bound authorization
evidence са недопустими. Detached evidence е задължителният fallback, докато
интероперабилен embedding profile не бъде одобрен по Q-20.

## Credential lifecycle

```mermaid
stateDiagram-v2
    [*] --> Offered
    Offered --> Issued: валидно issuance
    Issued --> Suspended: временно състояние
    Suspended --> Issued: възстановяване
    Issued --> Revoked: отнемане
    Suspended --> Revoked: окончателно отнемане
    Issued --> Expired: срокът изтича
    Revoked --> [*]
    Expired --> [*]
```

## Поведение при lost device

1. Потребителят или incident process suspend/revoke-ва стария wallet unit.
2. Старите device keys остават неизвличаеми и не се прехвърлят.
3. Новото устройство преминава нов LoA High onboarding.
4. Издават се нови unit keys/attestations и credentials.
5. QES enrollment/entitlement се обработва отделно от wallet recovery.

Подробните flow contracts са в
[§11 на спецификацията](reference/specification-v0.2.md#11-жизнени-цикли-и-ключови-потоци).
