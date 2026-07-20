# Потоци и жизнени цикли

[← Архитектура](README.md) · [Wiki начало](../README.md) · [Security →](security-and-privacy.md)

## Каталог на потребителските сценарии

| ID | Сценарий | Приемлив резултат |
|---|---|---|
| <a id="j-01"></a>J-01 | Wallet Unit activation | Wallet Instance и Wallet Provider се автентикират взаимно, създават се user-authentication methods/account и key storage, издават се WIA+KA и unit става `OPERATIONAL`; това само по себе си не е LoA High доказване на civil identity. |
| <a id="j-02"></a>J-02 | Получаване, ordinary reissuance и activation на PID | PID subject identification/delivery достига LoA High; потребителят вижда issuer, тип, атрибути и срок; PID остава под local `ACTIVATION_PENDING` gate и е използваем само след успешен activation mapping. Approved ordinary reissuance повтаря source/WIA/KA/key/status/profile проверките, пази predecessor/provenance linkage и не се смесва с migration. |
| <a id="j-03"></a>J-03 | Online presentation | RP е валидирана; заявката е в регистрирания purpose/attribute set; преди fresh disclosure authorization Wallet показва verified RP identity, purpose, exact attributes, controller, separately sourced lawful basis, recipients и retention declaration. |
| <a id="j-04"></a>J-04 | Proximity/offline presentation | Представянето работи без wallet network; verifier прилага freshness и risk policy. |
| <a id="j-05"></a>J-05 | Pseudonymous access | Избраният регистриран pseudonym е стабилен в scope-а на същата RP; user може да има повече от един pseudonym за RP, а различни RP не могат да ги корелират по стойност или protocol metadata. |
| <a id="j-06"></a>J-06 | Qualified signature | Потребителят вижда DTBS/R контекст, потвърждава, device създава authorization evidence и QTSP връща валидируем QES. |
| <a id="j-07"></a>J-07 | Загубено устройство | Независимият channel автентикира holder-а преди приемане на user-requested hold/revocation; след потвърждение старият unit влиза в immediate project hold и се revoke-ва terminally. Отделен evidence-based security/risk hold не се представя като приета user заявка; successor минава нова Wallet Unit activation и private keys не се възстановяват от backup. |
| <a id="j-08"></a>J-08 | RP data-erasure request | От prior presentation record user избира RP и claim identifiers, Wallet прилага пинования TS7 `supportURI` resolution и отваря external browser/e-mail/phone application; local status различава initiation/hand-off от RP acknowledgement и никога не твърди completed erasure без обвързано RP evidence. Access и complaint requests са отделен optional profile. |
| <a id="j-09"></a>J-09 | Второ устройство | Capability-то е disabled до `DEC-013`; след решението всеки simultaneously valid wallet unit има отделни keys/attestations и се управлява/отнема независимо според approved entitlement policy. |
| <a id="j-10"></a>J-10 | Upgrade | Нов build има одобрена provenance/measurement; няма downgrade; credential data се мигрира без export на non-exportable keys. |
| <a id="j-11"></a>J-11 | Wallet-to-wallet | Capability остава disabled до Q-26. След pin Holder wallet автентикира genuine/non-revoked Verifier wallet по approved TS9 mechanism, Verifier валидира presentation, user одобрява, rate limits важат и двата units записват type-specific result без WIA/KA disclosure. |
| <a id="j-12"></a>J-12 | Export/migration | До `DEC-027` capability-то е disabled. Одобреният profile трябва да reconcile-не ARF Mig_03a metadata fallback с exact TS10 schema, без private-key export или proprietary field по подразбиране. |
| <a id="j-13"></a>J-13 | Support/report | User достига technical support и може да report-не vulnerability/security incident през payload-minimised support boundary; suspicious/unlawful RP request използва отделно публикуваните канали на компетентния DPA и се записва локално. |
| <a id="j-14"></a>J-14 | Generic attestation issuance | Wallet избира approved issuer/rulebook, proofing и catalogue snapshot; immediate/deferred/batch/reissuance result се валидира и пази с отделен qualification/status provenance, без PID policy conflation. |
| <a id="j-15"></a>J-15 | Browser, combined и intermediary presentation | Digital Credentials API/native request се активира изрично; requester/intermediary, purpose и attribute sets се показват отделно; всяка част има собствен validation/wallet-disclosure-authorization/result и partial failure не става full success. |
| <a id="j-16"></a>J-16 | Reference verifier | RP създава session през PKG-RP-SDK/SVC-VERIFIER или APP-VERIFIER; request и response bindings, trust, status, schema, device proof и policy се валидират преди minimised result. |
| <a id="j-17"></a>J-17 | Payment SCA | External ASPSP/PSP издава SCA Attestation; Wallet валидира и render-ва TS12 OID4VP request, прилага два независими factor categories и връща holder/request/transaction-bound KB-JWT response, отделен от последващото PSP/payment outcome; capability остава disabled без approved TS12/Rulebook/actor contract. |
| <a id="j-18"></a>J-18 | Provider registration, TS2 и TS11 | Provider record и qualification evidence се одобряват; само TS2-allowlisted actor type получава authority-approved package/receipt (PubEAA след 2025/1569 Article 5/Annex III gate, никога QTSP/QEAA/non-qualified-EAA trust route), а exact authoritative TS11 catalogue/rulebook snapshot се mirror-ва към consumers без adapter-ът да взема authority решение. |
| <a id="j-19"></a>J-19 | Cross-border identity matching | Authorised minimum attributes се match-ват с provenance; `AMBIGUOUS` спира issuance и отваря отделна authenticated remediation, без silent identity merge или RP-visible stable identifier. |
| <a id="j-20"></a>J-20 | Incident orchestration | Finding, assessment, affected scope, competent decision, containment/status actions, portability и recipient notices образуват една immutable deadline-aware timeline; delivery status не се представя като authority decision. |
| <a id="j-21"></a>J-21 | Independent holder self-care | Без изгубения unit holder се автентикира по независим channel, вижда opaque unit inventory, заявява hold/revocation и започва fresh recovery без credential, history или key export. |
| <a id="j-22"></a>J-22 | Privileged operation | Admin се автентикира през PAM, получава narrowly scoped approval, secondary approver потвърждава, key/service action се изпълнява и immutable audit/evidence се свързва с exact change; break-glass има expiry и retrospective review. |
| <a id="j-23"></a>J-23 | Natural-person representation / conditional legal-entity mandate | Wallet и verifier показват holder natural person, represented natural person или conditionally represented legal entity, role, issuer, scope и validity отделно; out-of-scope/expired/revoked mandate се отхвърля и history запазва represented context без unrelated PID data. Това не създава legal-person Wallet Unit. |
| <a id="j-24"></a>J-24 | ZKP / derived attribute | Wallet показва predicate, създава request-bound proof без raw attribute и verifier валидира proof system, issuer, statement, nonce/domain и status; downgrade изисква нова wallet disclosure authorization. |
| <a id="j-25"></a>J-25 | Qualified electronic seal | Authorised natural-person representative избира represented legal entity и отделен qualified-seal credential/provider; Wallet показва exact DTBS/R, capacity и legal effect, QTSP създава seal, а independent validation потвърждава certificate, qualified-service status, mandate/capacity и result, без holder QES key да се reuse-ва като seal key. |
| <a id="j-26"></a>J-26 | Qualified preservation | След валидиран signature/seal и изрично одобрена retention/lawful-basis policy документът и validation material се предават към qualified preservation service; renewal/status/proof се проверяват независимо, export е verifiable, а project evidence repository не се представя като qualified preservation service. |
| <a id="j-27"></a>J-27 | Controller-scoped privacy rights and deletion | User избира конкретен controller, record family и право; Wallet/self-care отваря или извиква approved controller route с minimum scope, а всеки controller връща отделен authenticated disposition/receipt. Active stores, projections, queues, processors и backup-erasure state се проследяват без central identity/activity aggregator; hand-off, partial action и retention exception никога не се показват като completed deletion. |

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
    participant WUS as Optional Wallet Unit Service
    participant PID as PID Provider
    participant Act as Approved activation endpoint
    participant A as Authentic Source Adapter
    participant Src as Authentic Source
    participant Log as Transparency Log

    U->>W: Инсталира и стартира Wallet Unit activation
    W->>W: Създава non-exportable device key
    W->>U: Purpose + minimum device/key-storage characteristics
    U-->>W: Explicit activation authorization
    W->>WP: Mutual authentication + minimised WSCA/WSCD and key-control evidence
    WP->>WP: Validate the approved device / certification profile
    WP-->>W: Pseudonymous account association + device-independent authentication setup
    alt WUA transaction executed directly by Wallet Provider
        opt CAP-050 WUA event type enabled
            WP->>Log: Prepare WUA issuance commitment
            Log-->>WP: LOG_COMMITMENT_ACCEPTED
        end
        WP->>WP: Issue WUA artefacts WIA + KA
        opt CAP-050 WUA event type enabled
            WP->>Log: Finalize exact WUA artifact hash
            Log-->>WP: LOG_FINALIZED signed receipt
        end
    else exact transaction delegated to enabled SVC-WUS
        WP->>WUS: CTR-025 exclusive producer delegation + transaction ID
        opt CAP-050 WUA event type enabled
            WUS->>Log: Prepare the same WUA transaction commitment
            Log-->>WUS: LOG_COMMITMENT_ACCEPTED
        end
        WUS->>WUS: Issue delegated WUA artefacts WIA + KA
        opt CAP-050 WUA event type enabled
            WUS->>Log: Finalize exact WUA artifact hash
            Log-->>WUS: LOG_FINALIZED signed receipt
        end
        WUS-->>WP: CTR-025 artefact/result + optional receipt
    end
    WP-->>W: WUA artefacts WIA + KA + optional transparency receipt
    W->>W: Verify token time, bindings and status; unit OPERATIONAL
    U->>W: Заявява PID
    W->>PID: OpenID4VCI + proof + WIA/KA
    PID->>Id: Approved PID subject identification/delivery route
    Id-->>PID: LoA High assurance inputs
    PID->>A: Versioned canonical PID lookup contract
    A->>Src: Authorised source query
    Src-->>A: Authoritative attributes + provenance
    A-->>PID: Validated canonical response
    opt CAP-050 PID event type enabled
        PID->>Log: Prepare request-correlated PID commitment
        Log-->>PID: LOG_COMMITMENT_ACCEPTED
    end
    PID->>PID: Issue mdoc / SD-JWT VC
    opt CAP-050 PID event type enabled
        PID->>Log: Finalize exact credential hash
        Log-->>PID: LOG_FINALIZED signed receipt
    end
    PID-->>W: mdoc / SD-JWT VC + issuer state + optional receipt reference
    Note over WP,PID,Log: Only for enabled event types: post-accept pre-artifact failure → ABORTED_AFTER_COMMIT; post-artifact outage → FINALIZATION_PENDING/no success; hash conflict → SECURITY_INCIDENT
    Note over PID,WP: PID and Wallet Unit lifecycles transition at issuance under the pinned contract
    W->>W: Validate cross-format data, signatures, status and receipt
    W->>U: Issuer, type, attributes, validity and storage approval
    U-->>W: Approve secure credential storage
    W->>W: Store credential; local ACTIVATION_PENDING gate blocks use
    W->>Act: Complete the pinned LoA High activation mechanism
    Act-->>W: Activation success; local gate ACTIVATED
    W->>W: Local issuance / activation result history entry
```

Само когато съответният WUA/PID event type е активиран чрез conditional
`CAP-050`, приетият log commitment е необходим, но не е достатъчен: успешен
отговор се връща след `LOG_FINALIZED` с exact artifact hash, а failure path-овете
следват [каноничната transparency state
machine](transparency.md#log-gated-издаване). При disabled type producer-ът не
извиква и не чака log, а основният activation/issuance flow продължава без
receipt. Enabled receipt доказва request-correlated събитие; не доказва, че
никъде не е издадена друга идентичност — Q-08 остава отворен.

Неуспешният issuance/activation path също създава local result entry с failure
reason; отказаното storage approval не персистира credential.
Диаграмата показва успешния path за четимост. Pseudonymous account
association е default; real-world attributes в Wallet Provider account са допустими
само ако изрично одобрен PID-activation policy го изисква.
Участникът `Act` остава PID Provider или Wallet Provider според бъдещото
[Q-06](../governance/decision-register.md#q-06) решение; диаграмата не избира
endpoint. Ако `SVC-PID` е owner, activation операцията се включва в `CTR-002`;
ако е `SVC-WP` или външна authority boundary, първо се регистрира отделен
contract. Account/recovery и допустимият opaque account/PID link се решават по
[Q-29](../governance/decision-register.md#q-29).

При ordinary issuance на или след `validFrom` issuer PID и Wallet Unit
lifecycle transitions настъпват при issuance, независимо от local activation
gate-а. Pre-provisioned `ISSUED` преди `validFrom` остава отделен edge за
пиноване; диаграмата не го решава по подразбиране.

> [!IMPORTANT]
> Този поток използва synthetic identity и synthetic authentic-source adapter,
> докато няма изрично разрешение за real identities и одобрена DPIA с notices,
> access controls, incident и support процеси.

### Onboarding orchestration и binding model

Тази секция свързва и elaborates `J-01` и `J-02`; тя не създава нов ARF
issuer/Wallet Unit state machine. Маркерите по-долу са transaction phases за contract/test oracle и не
се публикуват като нормативни wallet states.

```mermaid
flowchart LR
    I["Installed wallet"] --> K["Fresh device key + CTR-043 evidence"]
    K --> A["Pseudonymous account + independent recovery enrolled"]
    A --> U["WIA/KA issued; Wallet Unit OPERATIONAL"]
    U --> P["Purpose-bound LoA High proofing result"]
    P --> S["Authoritative source result bound to the same transaction/key"]
    S --> C["PID issued and user-approved storage"]
    C --> G["Local ACTIVATION_PENDING gate"]
    G --> X["Q-06-approved activation success"]
    X --> V["PID locally ACTIVATED"]
```

| Transaction phase | Required correlation and success marker | Failure/retry behavior | Canonical boundary/gate |
|---|---|---|---|
| provider/device bootstrap | app authenticates the configured Wallet Provider; provider validates a fresh, audience-bound signed challenge plus bounded `CTR-043` device/key evidence | wrong provider/app/key binding, expired challenge, replay, unsupported device/profile or missing user control leaves the unit `INSTALLED`; retry uses the same idempotency contract or a newly linked challenge | `CTR-001`, `CTR-043`, Q-04, Q-07 |
| account/recovery bootstrap | pseudonymous account association plus confirmed enrollment of at least one approved authentication/recovery method independent of the Wallet Unit/device | duplicate, cancelled or abandoned enrollment creates no second active account/unit; no transition to `OPERATIONAL` without the independent method | `CTR-001`, `CTR-024`, Q-29 |
| Wallet Unit activation | every selected keystore/key passes the approved evidence and user-control gate; required WIA and per-keystore KA are returned and validated | partial WIA/KA or evidence result is not success; private-key/software fallback is forbidden | `CTR-001`, Q-04, Q-07 |
| PID proofing | successful normalized result pins provider/profile, purpose, audience, state, nonce, issuer transaction, issue/expiry time and opaque subject/evidence references | cancel, expiry, replay, wrong binding, downgrade, ambiguity or remediation-required stays non-success | `CTR-004`, `CTR-029`, Q-06 |
| authentic-source lookup and issuance | `CTR-003` result, current WIA/KA, target wallet key, issuance transaction and the normalized proofing result when required by the initial/reissuance profile resolve to one consistent canonical record and provenance decision | partial/stale/ambiguous/mismatched source result, missing applicable proofing binding or cross-session substitution blocks issuance; idempotent retry cannot create an extra credential event | `CTR-002`–`CTR-004`, Q-05–Q-07 |
| local PID activation | stored credential remains unusable until an exact request-/credential-/wallet-key-bound success from the Q-06-selected operation | timeout/outage/ambiguous result remains `ACTIVATION_PENDING`; wrong binding/replay fails closed; idempotent retry creates no second activation event | `CTR-002` when PID-owned, otherwise a future registered boundary; Q-06/Q-29 |

The proofing subject, authentic-source record, wallet key and issuance transaction
are correlated through opaque, purpose-bound handles inside the bounded
transaction. This does not authorise a durable account-to-civil-identity graph.
`SVC-WP` keeps pseudonymous account/unit ownership; `SVC-PID` keeps proofing,
canonical mapping and issuance truth. PID attributes, raw proofing artefacts and
reusable authentic-source identifiers do not cross into the Wallet Provider
account. A Q-06/Q-29-approved activation confirmation, if needed, contains only
the minimum one-time binding/result fields defined by its controlled contract.

The executable synthetic-to-provider sequence, scenario manifest and promotion
gates are maintained in the
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md),
not duplicated in this lifecycle catalog.

## Online presentation

```mermaid
sequenceDiagram
    actor U as Потребител
    participant RP as Relying Party
    participant W as Wallet
    participant Reg as Signed RP registry projection
    participant Trust as Signed trust projection
    participant Status as Privacy-preserving status artefacts

    Note over W,Status: Refresh is scheduled/bucketed outside the transaction without RP/subject/use identifiers
    par Scheduled and use-independent cache refresh
        Reg-->>W: Signed registration/policy and CA-status snapshot
        Trust-->>W: Signed trust snapshot
        Status-->>W: Privacy-preserving credential-status artefacts
    end
    RP->>W: Signed OpenID4VP request + RP certificate artefacts
    W->>W: Validate RP access certificate against pinned local CA/status artefacts
    W->>W: Validate signed registry snapshot, intended use and attribute policy
    opt Registration certificate is supplied or required by profile
        W->>W: Validate registration certificate and policy binding against pinned local artefacts
    end
    W->>W: Validate issuer/trust chain and credential status/freshness from signed projections
    W->>U: RP identity, purpose, exact attributes, controller, lawful basis, recipients, retention
    U->>W: Approve selected disclosure
    W->>W: Holder binding + device authentication bound to request/session
    W->>RP: Selective presentation
    RP-->>W: Result / optional receipt
    W->>W: Local-only history entry
```

Wallet блокира нерегистрирана RP, revoked access certificate, purpose mismatch,
overasking или downgrade преди disclosure. `ADP-RP-ACCESS-CA`, optional
`ADP-RP-REGCERT-CA`, `SVC-RPREG`, `SVC-TRUST` и `SVC-STATUS` ingest-ват и
публикуват подписани/cacheable artefacts извън presentation transaction-а.
Wallet не прави per-use lookup към тях или към външен CA и не изпраща RP,
subject, credential или transaction identifier при refresh. Presentation
request, wallet disclosure authorization, local history и response processing
не задействат background refresh или mobile telemetry. Direct external status
lookup в presentation path е забранен във всеки profile; бъдещ profile може
само да избере различен use-independent scheduled/batched prefetch/cache
механизъм със същите observer oracles. Ако freshness policy не може да бъде изпълнена от валиден snapshot,
flow-ът fail-ва closed или прилага изрично одобрения offline risk profile;
central usage graph и just-in-time lookup не са fallback.

За всяка enabled mdoc, SD-JWT VC, OpenID4VP, browser и proximity комбинация
`PKG-TESTKIT` сравнява множество presentations на един wallet към colluding RP,
verifier, intermediary, edge и status observers. След изваждане на exact
user-approved disclosed values и RP-specific pseudonym не трябва да остава
stable wallet/device/credential/key/attestation/session metadata. Размер,
timing, certificate chain, response encryption/holder binding и failure behavior
са част от oracle-а; неизбежната correlation от самите disclosed values се
документира като residual risk, не като protocol unlinkability.

## Anti-overasking решение

Wallet не решава самостоятелно дали всяка цел е законосъобразна; той проверява
криптографски и регистърно заявеното:

1. валидира RP certificate и registry status;
2. извлича регистрираните `intended_use`, `requested_attribute_set`, `policy_version`, `retention`, `controller`, `legal_basis_reference` и `recipients`; липсващо задължително display/policy поле блокира authorization, вместо да се скрива от user-а;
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
    Contact -->|no| Authorization{"User authorizes RP Registry lookup?"}
    Authorization -->|no| Cancel[Record NotCompleted / cancelled]
    Authorization -->|yes| Registry[SVC-RPREG supportURI lookup]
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

## Controller-scoped privacy rights and deletion

`J-27` разширява truthful hand-off semantics извън тесния TS7 RP flow, без да
превръща Wallet Provider или self-care portal в central data-subject dossier.

```mermaid
sequenceDiagram
    actor U as User
    participant C as Wallet / APP-SELFCARE / alternative intake
    participant P as Signed controller/rights policy
    participant O as Accountable controller endpoint
    participant S as Controller stores and processors

    U->>C: Select controller, record family and right
    C->>P: Resolve approved route, scope, basis and verification profile
    C->>U: Show recipient, fields, consequences and retained-record rules
    U->>C: Submit request; wallet/account is optional
    C->>O: CTR-042 purpose-bound intake with one-time handle
    O-->>C: Intake reference / proportionate verification challenge if needed
    C->>O: Minimum verification evidence before disclosure or mutation
    O->>O: Scope request; extra identity data only on recorded reasonable doubt
    O->>S: Apply access/export/correction/restriction/deletion as applicable
    S-->>O: Per-store/processor/backup disposition receipts
    O-->>C: ACCEPTED / PARTIAL / RETAINED / COMPLETED + bounded receipt
    C->>C: Store optional local receipt index without payload aggregation
```

`COMPLETED` is valid only when all applicable active stores, projections,
indexes, caches, queues/dead letters and processors have bound receipts and the
approved backup expiry/crypto-erasure condition is met. A retained field returns
its controlled reason, scope and expiry. A restore applies deletion markers and
key-destruction state before service traffic. Local receipt storage contains no
returned data payload and uses a different identifier namespace per controller;
neither `APP-SELFCARE` nor `OPS-EVIDENCE` offers cross-controller search.
Intake не се отказва само поради липса на wallet/account. Verification преди
disclosure или mutation е controller-specific и risk-proportionate; request за
допълнителна identity information изисква записано reasonable doubt и не може
да създава stable identity data само за обслужване на правото. The controlled
service behavior is `SRV-033`; completion and processor/location
oracles are `ACC-068` and `ACC-069`, carried through `CTR-042` without a central
rights dossier.

## Proximity / offline presentation

Offline означава, че wallet не се нуждае от мрежа в момента на presentation.
Verifier използва кеширани trust/status данни и документирана freshness/risk
policy. Wallet и verifier не emit-ват interaction telemetry или status lookup;
UI не трябва да представя stale cache като актуална online проверка.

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
    Disclosure --> Authorization{"User authorizes disclosure?"}
    Authorization -->|no| Reject
    Authorization -->|yes| Present[Send presentation per approved DEC-026 profile]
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
    W->>W: Create single-use, audience/key/DTBS/R-bound provider authorization
    W->>A: CSC request + pinned evaluated SAD/SCAL inputs
    A->>A: Reject expired, replayed, altered or wrong-bound authorization
    opt CAP-050 qes event type enabled
        A->>Log: Prepare request-correlated signing commitment
        Log-->>A: LOG_COMMITMENT_ACCEPTED
    end
    alt Approved production contract + pinned direct SAD-to-SAM enforcement
        A->>Q: Send exact evaluated authorization inputs
        Q->>Q: SAM verifies binding before one rQSCD operation
        Q-->>A: QES + timestamp data
    else Pilot / simulator only
        A->>Q: Exercise contract/simulator authorization mapping
        Q-->>A: Simulator result + evidence; no production-enforcement claim
    end
    opt CAP-050 qes event type enabled
        A->>Log: Finalize artifact hash
        Log-->>A: Signed receipt
    end
    A-->>W: Signature + applicable evidence + optional transparency receipt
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

Диаграмата е визуален flow. Единственият каноничен SAD/SAM authorization,
optional legacy-evidence, enrollment, format и production-gate contract е в
[QES](qes.md); точните acceptance резултати са
в [ACC-009](../requirements/acceptance-criteria.md#acc-009) и
[ACC-010](../requirements/acceptance-criteria.md#acc-010).

## Qualified electronic seal и preservation

```mermaid
sequenceDiagram
    actor R as Authorised representative
    participant W as Wallet
    participant A as ADP-QTSP
    participant Q as Qualified seal / preservation service
    participant Log as SVC-TLOG
    participant V as SVC-VAL
    participant E as OPS-EVIDENCE

    R->>W: Select represented legal entity, capacity and seal credential
    W->>W: Validate mandate, audience, expiry/revocation and typed credential role
    W-->>R: Show exact DTBS/R, entity, capacity, provider and legal effect
    R->>W: One-time explicit authorisation
    W->>A: CTR-012 typed seal request + bound evidence
    opt CAP-050 qseal event type enabled
        A->>Log: Prepare request-correlated qseal commitment
        Log-->>A: LOG_COMMITMENT_ACCEPTED
    end
    A->>Q: Provider-specific qualified-seal operation
    Q-->>A: Seal, certificate/service evidence and receipt
    opt CAP-050 qseal event type enabled
        A->>Log: Finalize exact seal artifact hash
        Log-->>A: LOG_FINALIZED signed receipt
    end
    A-->>W: Typed result + optional transparency receipt; never substitute holder QES credential
    W->>V: Independent seal/certificate/status/mandate validation
    V-->>W: Machine-readable validation report
    alt seal validation succeeds
        W-->>R: Qualified-seal success with validation report
        opt CAP-038 preservation approved by initiating client/operator policy
            V->>A: CTR-041 validated package + policy/version
            A->>Q: Qualified-preservation submission or renewal
            Q-->>A: Preservation proof, status and export reference
            A->>V: Proof and current validation material
            V-->>A: Independent preservation-validation result
            A->>E: Bounded evidence refs and report, not an unbounded document archive
            A-->>V: Verified preserved result or stable preservation failure
        end
    else seal validation fails
        W-->>R: Stable failure; no qualified-seal success claim
    end
```

`J-25` е отделен от natural-person QES и не създава legal-person Wallet Unit.
Успешният seal result се съобщава независимо от optional preservation: по-късна
preservation грешка не инвалидира вече валидния seal и не се представя като seal
failure. `J-26` е conditional external qualified-service flow с канонична
посока `SVC-VAL/OPS-EVIDENCE ↔ ADP-QTSP ↔ EXT-QTSP`; exact initiating client/UX
и ownership на retention policy остават `OPEN`. `OPS-EVIDENCE` пази bounded
assurance artefacts, но не получава qualified-service status по архитектурна
декларация. Controlled behavior е в
[WAL-035](../requirements/wallet.md#wal-035),
[SRV-032](../requirements/services.md#srv-032),
[ACC-060](../requirements/acceptance-criteria.md#acc-060) и
[ACC-061](../requirements/acceptance-criteria.md#acc-061).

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
    Choice -->|explicit full-transfer authorization| Full[Include transferable credential]
    Metadata --> Build[Build exact TS10 MigrationData]
    Full --> Build
    Build --> Export[Encrypt TS10 JWE Migration Object]
    Export --> Import[Verify and import on the new Wallet Unit]
    Import --> Outcome[Reissue metadata-only items; restore explicitly authorized transferable items]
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
    WP->>U: Authenticate registered user + request confirmation
    alt authentication or confirmation fails
        WP-->>U: Reject user-requested hold/revocation; no account state change
        Note over WP: A separately evidenced security/risk hold may be assessed under its own policy
    else authenticated confirmation succeeds
        WP->>WP: Apply immediate PROJECT_LOCAL_HOLD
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

## Generic attestation, catalogue и provider lifecycle

```mermaid
sequenceDiagram
    actor U as Holder
    participant W as APP-AND / APP-IOS
    participant C as SVC-CATALOG
    participant A as SVC-ATTEST
    participant E as EXT-ATTEST-ISSUER
    participant P as ADP-IDPROOF / ADP-REG
    participant X as Approved proofing / authentic source
    participant S as SVC-STATUS

    W->>C: CTR-031 resolve exact rulebook/schema snapshot
    C-->>W: Signed version + provenance
    alt project-operated SVC-ATTEST issuer
        W->>A: CTR-026 issuance request
        A->>P: CTR-004 proofing request or CTR-003 source request
        P->>X: CTR-029 proofing ceremony or approved source-specific lookup
        X-->>P: Provider/source result + provenance
        P-->>A: Normalized result or remediation-required
        alt approved actor, rulebook and proofing
            A->>S: CTR-010 project credential-status publication
            A-->>W: Immediate/deferred/batch result + provenance
            W->>W: Validate issuer, qualification, schema, project status and issuance authorization
            W-->>U: Store EAA/PuB-EAA/QEAA with distinct policy state
        else any project-issuer gate fails
            A-->>W: Stable failure; no partial credential success
        end
    else external attestation issuer
        W->>E: CTR-039 external issuance request
        alt approved external actor, rulebook and issuer-owned lifecycle/status
            E-->>W: Immediate/deferred/batch result + issuer status/provenance
            W->>W: Validate issuer, qualification, schema, issuer status and issuance authorization
            W-->>U: Store EAA/PuB-EAA/QEAA with distinct policy state
        else any external-issuer gate fails
            E-->>W: Stable failure; no partial credential success
        end
    end
```

Provider registration and Commission notification use [CTR-030](interfaces.md#ctr-030),
provider registry/admin/discovery uses [CTR-040](interfaces.md#ctr-040), external
attestation issuance uses [CTR-039](interfaces.md#ctr-039), while catalogue
consumption uses [CTR-031](interfaces.md#ctr-031). Registration,
qualification and notification receipt are separate states; none is inferred from
successful issuance.

## Verifier, browser, combined и privacy-preserving proof flows

```mermaid
flowchart LR
    RP[RP application / APP-VERIFIER online mode] --> SDK[Embedded PKG-RP-SDK]
    SDK -->|CTR-027| V[SVC-VERIFIER]
    Reader[APP-VERIFIER proximity reader] -->|CTR-008 local proximity request| W[Wallet]
    V -->|CTR-008 remote / browser request| W
    W --> Choice{Requested capability}
    Choice --> Native[Native disclosure]
    Choice --> Browser[Digital Credentials API]
    Choice --> Combined[Combined / intermediary]
    Choice --> ZKP[ZKP / derived attribute]
    W --> Authorization[Actor, purpose, attributes and role-specific wallet disclosure authorization]
    Authorization --> Response[Request-bound response]
    Response --> Route{Online or device-local verifier}
    Route -->|CTR-008 response| V
    Route -->|CTR-008 proximity response| Reader
    V -->|CTR-028 online dependencies| Validate
    Reader -->|CTR-028 pinned cached artefacts| Validate
    Validate --> Result[Minimised RP result]
    Validate --> Reject[Stable failure / no partial-success upgrade]
```

Combined/intermediary profile остава disabled, докато exact contract не докаже
actor/purpose separation и intermediary zero-persistence. Intermediary може да
route-не only one transaction-bound encrypted response към exact final RP, но
не пази raw response, disclosed values, derived result, disclosure authorization, reusable
correlation handle или backup/debug copy след forward/terminal failure. Partial
result не се materialize-ва като общ multi-RP record. Colluding intermediary/RP
и crash/retry/queue/dead-letter persistence tests са mandatory profile gates.

Diagram edges cite the canonical contracts. Exact protocol and error semantics
remain in [interfaces](interfaces.md), а controlled behavior е в
[WAL-029–WAL-031](../requirements/wallet.md#wal-029) и
[SRV-022](../requirements/services.md#srv-022).

## Payment SCA transaction binding

```mermaid
sequenceDiagram
    actor U as Payer
    participant I as ASPSP Attestation Provider
    participant W as Wallet
    participant RP as Payment RP
    participant A as ADP-SCA / RP SDK
    participant V as SVC-VERIFIER

    I->>W: CTR-039 external issuance of SCA Attestation
    RP->>A: Signed and preferably JAR-encrypted OID4VP request + transaction_data
    A->>V: CTR-033 RP/rulebook/category/type/schema context
    V->>W: OID4VP presentation request
    W->>W: Validate SCA category, type metadata, disclosure policy, signature/encryption and schema
    W-->>U: Render exact transaction payload and requesting actor
    U->>W: Explicit one-time transaction authorization
    W->>W: Apply at least two independent factor categories
    W-->>V: SD-JWT VC + KB-JWT(jti,response_mode,amr,aud,nonce,transaction hash)
    V->>V: Verify holder/request/transaction binding and distinct amr categories
    V-->>A: SCA authentication result or stable rejection
    A-->>RP: Result; no inferred payment acceptance
    opt Separate external payment-network/PSP processing
        RP-->>A: Payment acknowledgement/outcome
    end
    W->>W: Record TS12-required local fields for success/failure; no account-history telemetry
```

Wallet поддържа четирите TS12 basic transaction types: payment,
login-risk transaction, account access и e-mandate. При unsigned request
прилага изричния warning + separate confirmation branch; invalid signature не
се downgrade-ва към него. Capability остава disabled, докато exact TS12/SCA
Attestation Rulebook, external issuer/payment-RP actors, trust/status и
conformance profile не са независимо прегледани; диаграмата не е compliance
claim и не приписва issuer role на `SVC-ATTEST` или `ADP-SCA`.

## Incident и privileged-control orchestration

```mermaid
flowchart TD
    Finding[Security finding / alert] -->|CTR-034| Incident[SVC-INCIDENT timeline]
    Incident --> Assess[Assessment, affected scope and deadlines]
    Authority[Competent authority decision] --> Incident
    Incident --> Actions[Containment, portability, status/revocation tasks]
    Incident --> Delivery[ADP-INCIDENT-NOTIF / CTR-022]
    Delivery --> Receipts[Recipient-specific receipts and retries]

    Admin[Privileged operator] -->|CTR-035| IAM[OPS-IAM / PAM]
    IAM --> Approval[Four-eyes or expiring break-glass]
    Approval -->|CTR-036| Keys[OPS-KEYS or scoped service action]
    Approval --> Audit[OPS-OBS immutable security audit]
    Actions --> Audit
    Audit -->|CTR-038| Evidence[OPS-EVIDENCE]
```

`SVC-INCIDENT` оркестрира и пази timeline; authority decision, delivery adapter,
status owner и key owner остават отделни trust/approval boundaries.

Свързани точни договори:

- [Wallet requirements](../requirements/wallet.md)
- [Service requirements](../requirements/services.md)
- [Интерфейси и договори](interfaces.md)
- [QES profile](qes.md)
- [Operations и resilience](../delivery/operations.md)
