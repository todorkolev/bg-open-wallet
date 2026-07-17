# Потоци и жизнени цикли

[← Архитектура](README.md) · [Wiki начало](../README.md) · [Security →](security-and-privacy.md)

## Каталог на потребителските сценарии

| ID | Сценарий | Приемлив резултат |
|---|---|---|
| <a id="j-01"></a>J-01 | Wallet Unit activation | Wallet Instance и Wallet Provider се автентикират взаимно, създават се user-authentication methods/account и key storage, издават се WIA+KA и unit става `OPERATIONAL`; това само по себе си не е LoA High доказване на civil identity. |
| <a id="j-02"></a>J-02 | Получаване и activation на PID | PID subject identification/delivery достига LoA High; потребителят вижда issuer, тип, атрибути и срок; PID остава под local `ACTIVATION_PENDING` gate и е използваем само след успешен activation mapping. |
| <a id="j-03"></a>J-03 | Online presentation | RP е валидирана; заявката е в регистрирания purpose/attribute set; потребителят потвърждава disclosure. |
| <a id="j-04"></a>J-04 | Proximity/offline presentation | Представянето работи без wallet network; verifier прилага freshness и risk policy. |
| <a id="j-05"></a>J-05 | Pseudonymous access | Избраният регистриран pseudonym е стабилен в scope-а на същата RP; user може да има повече от един pseudonym за RP, а различни RP не могат да ги корелират по стойност или protocol metadata. |
| <a id="j-06"></a>J-06 | Qualified signature | Потребителят вижда DTBS/R контекст, потвърждава, device създава authorization evidence и QTSP връща валидируем QES. |
| <a id="j-07"></a>J-07 | Загубено устройство | Старият unit влиза в immediate project hold и след потвърждение се revoke-ва terminally; successor минава нова Wallet Unit activation; private keys не се възстановяват от backup. |
| <a id="j-08"></a>J-08 | RP data-erasure request | От prior presentation record user избира RP и claim identifiers, Wallet прилага пинования TS7 `supportURI` resolution и отваря external browser/e-mail/phone application; local status различава initiation/hand-off от RP acknowledgement и никога не твърди completed erasure без обвързано RP evidence. Access и complaint requests са отделен optional profile. |
| <a id="j-09"></a>J-09 | Второ устройство | Capability-то е disabled до `DEC-013`; след решението всеки simultaneously valid wallet unit има отделни keys/attestations и се управлява/отнема независимо според approved entitlement policy. |
| <a id="j-10"></a>J-10 | Upgrade | Нов build има одобрена provenance/measurement; няма downgrade; credential data се мигрира без export на non-exportable keys. |
| <a id="j-11"></a>J-11 | Wallet-to-wallet | Capability остава disabled до Q-26. След pin Holder wallet автентикира genuine/non-revoked Verifier wallet по approved TS9 mechanism, Verifier валидира presentation, user одобрява, rate limits важат и двата units записват type-specific result без WIA/KA disclosure. |
| <a id="j-12"></a>J-12 | Export/migration | До `DEC-027` capability-то е disabled. Одобреният profile трябва да reconcile-не ARF Mig_03a metadata fallback с exact TS10 schema, без private-key export или proprietary field по подразбиране. |
| <a id="j-13"></a>J-13 | Support/report | User достига technical support и може да report-не vulnerability/security incident през payload-minimised support boundary; suspicious/unlawful RP request използва отделно публикуваните канали на компетентния DPA и се записва локално. |

Точните контролирани wallet изисквания са в
[requirements каталога](../requirements/wallet.md); таблицата по-горе описва
резултата, който потребителят трябва да наблюдава.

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
keys/WIA/KA и не възстановява private keys от backup. `REVOKED` е
terminal и блокира всяко ново PID/attestation issuance; точното service
изискване е в [SRV-005](../requirements/services.md#srv-005).

### WIA/KA измерения

WUA е umbrella понятието за WIA и KA. За всеки artefact се следят
четири отделни измерения:

| Измерение | Точен lifecycle |
|---|---|
| Token time | `NOT_YET_VALID → TEMPORALLY_VALID → TOKEN_EXPIRED` |
| WIA status target | `WALLET_INSTANCE_NOT_REVOKED → WALLET_INSTANCE_REVOKED` |
| KA status target | `KEY_STORAGE_NOT_REVOKED → KEY_STORAGE_REVOKED` |
| Status maintenance | `STATUS_MAINTAINED_UNTIL <timestamp>` |

WIA status reference описва Wallet Instance; KA status reference описва
WSCD/keystore type или instance според пинованата index option. Token
expiry, underlying-object revocation и maintenance horizon не се сливат в
един state. Точните reuse, horizon, PID-validity и checking правила са
канонични само в [SRV-020](../requirements/services.md#srv-020), а
изборът на exact TS3 profile остава [Q-07](../governance/decision-register.md#q-07).

## Activation и PID issuance

```mermaid
sequenceDiagram
    actor U as Потребител
    participant W as Wallet
    participant Id as PID identification / LoA High
    participant WP as Wallet Provider
    participant PID as PID Provider
    participant Act as Approved activation endpoint
    participant A as Authentic Source Adapter
    participant Src as Authentic Source
    participant Log as Transparency Log

    U->>W: Инсталира и стартира Wallet Unit activation
    W->>W: Създава non-exportable device key
    W->>U: Purpose + minimum device/key-storage characteristics
    U-->>W: Explicit consent
    W->>WP: Mutual authentication + minimised WSCA/WSCD and key-control evidence
    WP->>WP: Validate the approved device / certification profile
    WP-->>W: Pseudonymous account association + device-independent authentication setup
    WP->>Log: Prepare WUA issuance commitment
    Log-->>WP: LOG_COMMITMENT_ACCEPTED
    WP->>WP: Issue WUA artefacts WIA + KA
    WP->>Log: Finalize exact WUA artifact hash
    Log-->>WP: LOG_FINALIZED signed receipt
    WP-->>W: WUA artefacts WIA + KA + receipt
    W->>W: Verify token time, bindings and status; unit OPERATIONAL
    U->>W: Заявява PID
    W->>PID: OpenID4VCI + proof + WIA/KA
    PID->>Id: Approved PID subject identification/delivery route
    Id-->>PID: LoA High assurance inputs
    PID->>A: Versioned canonical PID lookup contract
    A->>Src: Authorised source query
    Src-->>A: Authoritative attributes + provenance
    A-->>PID: Validated canonical response
    PID->>Log: Prepare request-correlated PID commitment
    Log-->>PID: LOG_COMMITMENT_ACCEPTED
    PID->>PID: Issue mdoc / SD-JWT VC
    PID->>Log: Finalize exact credential hash
    Log-->>PID: LOG_FINALIZED signed receipt
    PID-->>W: mdoc / SD-JWT VC + issuer state + receipt reference
    Note over WP,PID,Log: Post-accept pre-artifact failure → ABORTED_AFTER_COMMIT; post-artifact outage → FINALIZATION_PENDING/no success; hash conflict → SECURITY_INCIDENT
    Note over PID,WP: PID and Wallet Unit lifecycles transition at issuance under the pinned contract
    W->>W: Validate cross-format data, signatures, status and receipt
    W->>U: Issuer, type, attributes, validity and storage approval
    U-->>W: Approve secure credential storage
    W->>W: Store credential; local ACTIVATION_PENDING gate blocks use
    W->>Act: Complete the pinned LoA High activation mechanism
    Act-->>W: Activation success; local gate ACTIVATED
    W->>W: Local issuance / activation result history entry
```

Приетият log commitment е необходим, но не е достатъчен: успешен отговор се
връща само след `LOG_FINALIZED` с exact artifact hash. Failure path-овете след
acceptance следват [каноничната transparency state
machine](transparency.md#log-gated-издаване). Това доказва request-correlated
събитие; не доказва, че никъде не е издадена друга идентичност — Q-08 остава
отворен.

Неуспешният issuance/activation path също създава local result entry с failure
reason; отказаното storage approval не персистира credential.
Диаграмата показва успешния path за четимост. Pseudonymous account
association е default; real-world attributes в Wallet Provider account са допустими
само ако изрично одобрен PID-activation policy го изисква.
Участникът `Act` остава PID Provider или Wallet Provider според бъдещото
[Q-06](../governance/decision-register.md#q-06) решение; диаграмата не избира endpoint.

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
    W->>W: Holder binding + device authentication bound to request/session
    W->>RP: Selective presentation
    RP-->>W: Result / optional receipt
    W->>W: Local-only history entry
```

Wallet блокира нерегистрирана RP, revoked access certificate, purpose mismatch,
overasking или downgrade преди disclosure. Provider-specific CA calls остават
зад adapter-ите; Wallet не се свързва директно с външен CA endpoint.

## Anti-overasking решение

Wallet не решава самостоятелно дали всяка цел е законосъобразна; той проверява
криптографски и регистърно заявеното:

1. валидира RP certificate и registry status;
2. извлича регистрираните `intended_use`, `requested_attribute_set` и `policy_version`, както и project extensions `retention`, `controller` и `legal_basis_reference`, ако са налични;
3. сравнява ги с подписаната presentation request;
4. пресмята минималното сечение между допустими, налични и user-selected атрибути;
5. блокира неизвестен атрибут, по-широка цел, по-дълъг retention или несъответстващ endpoint;
6. показва на потребителя несъответствието и локална възможност за report.

Derived claim като `age_over_18=true` се предпочита пред пълна дата на раждане,
когато RP profile го допуска.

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

## RP data-erasure hand-off

```mermaid
flowchart LR
    History[Prior presentation in local history] --> Select[User selects RP and claim identifiers]
    Select --> Contact{"Pinned supportURI available in recorded WRPRC/RPAC?"}
    Contact -->|yes| Channel[Choose pinned browser, e-mail or phone route]
    Contact -->|no| Consent{"User consents to RP Registry lookup?"}
    Consent -->|no| Cancel[Record NotCompleted / cancelled]
    Consent -->|yes| Registry[SVC-RPREG supportURI lookup]
    Registry --> Channel
    Channel --> Handoff[Open external application with TS7 context]
    Handoff --> Local[Record DataDeletionRequest initiation/result locally]
    Local --> Await[Await separate RP acknowledgement if any]
    Await --> NoClaim[Do not claim delivery, authentication or completed erasure]
```

Wallet-ът не изпраща credential/attribute values в този hand-off. E-mail
subject/body и channel priority идват от пинования TS7 profile; RP
автентикира user/request по собствения си одобрен процес. Exact
requirement, contract и oracle са [WAL-028](../requirements/wallet.md#wal-028),
[CTR-023](interfaces.md#ctr-023) и
[ACC-045](../requirements/acceptance-criteria.md#acc-045).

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
    Gate -->|yes| Engage[Establish engagement and transport from approved profile]
    Engage --> Auth{"Genuine non-revoked Verifier Wallet Unit?"}
    Auth -->|no| Reject[Reject without disclosure]
    Auth -->|yes| Limit{"Pinned sliding rate limits allow?"}
    Limit -->|no| Reject
    Limit -->|yes| Disclosure[Show verifier role, purpose and exact requested attributes]
    Disclosure --> Consent{"User approves disclosure?"}
    Consent -->|no| Reject
    Consent -->|yes| Present[Send presentation per approved DEC-026 profile]
    Present --> Verify{"Verifier validation succeeds?"}
    Reject --> History[Each participating unit records its local result]
    Verify -->|yes / no| History
    Profile[Approved TS9 trust/status/privacy profile] --> Gate
```

Диаграмата визуализира gated flow-а. Точните candidate restrictions и release
gate са дефинирани само в [WAL-018](../requirements/wallet.md#wal-018)
и [Q-26](../governance/decision-register.md#q-26).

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
    W->>A: CSC request + DEC-020-approved AER evidence + pinned SAD/SCAL inputs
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
    A-->>W: Signature + applicable evidence + log receipt
    W->>V: Mandatory independent final validation of signature, certificate, timestamp and evidence
    V-->>W: Validation report
    alt Final validation succeeds
        W->>W: Local successful signing history entry
        opt ACC-031 enabled by DEC-011/Q-11 and separate consent
            W->>N: Payload-free notification after final validation
        end
        W-->>RP: Validated signature result
    else Final validation fails
        W->>W: Local failed signing history entry
        W-->>RP: Failure; no QES success result
    end
```

Диаграмата е визуален flow. Единственият каноничен AER/SAD, enrollment, format
и production-gate contract е в [QES](qes.md); точните acceptance резултати са
в [ACC-009](../requirements/acceptance-criteria.md#acc-009) и
[ACC-010](../requirements/acceptance-criteria.md#acc-010).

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

Точният enablement contract е в [WAL-023](../requirements/wallet.md#wal-023),
[Q-27](../governance/decision-register.md#q-27) и [ACC-022](../requirements/acceptance-criteria.md#acc-022);
диаграмата не добавя отделна policy.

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

Свързани точни договори:

- [Wallet requirements](../requirements/wallet.md)
- [Service requirements](../requirements/services.md)
- [Интерфейси и договори](interfaces.md)
- [QES profile](qes.md)
- [Operations и resilience](../delivery/operations.md)
