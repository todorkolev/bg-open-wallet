# Потоци и жизнени цикли

[← Архитектура](README.md) · [Wiki начало](../README.md) · [Security →](security-and-privacy.md)

## Каталог на потребителските сценарии

| ID | Сценарий | Приемлив резултат |
|---|---|---|
| <a id="j-01"></a>J-01 | Wallet Unit activation | Wallet Instance и Wallet Provider се автентикират взаимно, създават се user-authentication methods, independent WebAuthn recovery, pseudonymous account и key storage, а provider-ът проверява keystore/user-control challenge-а и authorise-ва бъдещата attestation capability. Activation не издава reusable OpenID4VCI WIA/KA; те се издават едва за конкретен issuance process след target-issuer `c_nonce`. Unit-ът става `OPERATIONAL`, но това само по себе си не е LoA High доказване на civil identity. |
| <a id="j-02"></a>J-02 | Получаване, ordinary reissuance и activation на PID | `SYNTHETIC_E2E_V1` упражнява пълния subject/source/key/transaction binding със `synthetic-proofing-v1`, но резултатът е `SYNTHETIC_ONLY` и не твърди LoA High; production LoA High остава G5/G6 admission. Потребителят вижда issuer, тип, атрибути и срок; PID остава под local `ACTIVATION_PENDING` gate и е използваем само след request-/credential-/wallet-key-bound success от `SVC-PID` през `CTR-002`. Ordinary successor е неизползваем, докато predecessor остава unchanged; activation атомарно активира successor и invalidates двата predecessor formats с lineage/receipt. Lost-unit replacement invalidates predecessor преди new issuance и допуска no overlap. Migration е отделен path. |
| <a id="j-03"></a>J-03 | Online presentation | RP е валидирана; заявката е в регистрирания purpose/attribute set; преди fresh disclosure authorization Wallet показва verified RP identity, purpose, exact attributes, controller, lawful-basis field, recipients и retention declaration. В synthetic profile полето е explicit `NOT_APPLICABLE_SYNTHETIC` и се показва като test marker, а не като правно основание. |
| <a id="j-04"></a>J-04 | Proximity/offline presentation | Представянето работи с нула wallet/verifier network calls; active age-check policy е `LOW`, приема trust/status material до 24 часа при signed trusted-time anchor и ±5 минути skew и отхвърля stale/unknown/invalid input. |
| <a id="j-05"></a>J-05 | Pseudonymous access | Избраният регистриран pseudonym е стабилен в scope-а на същата RP; user може да има повече от един pseudonym за RP, а различни RP не могат да ги корелират по стойност или protocol metadata. |
| <a id="j-06"></a>J-06 | Synthetic device signing и future AdES/QES gate | Active V1-A подписва generated PDF чрез PAdES Baseline B-B mechanics със separate hardware-backed non-exportable ECDSA P-256 key и fresh OS authentication; `CTR-044` осигурява synthetic certificate lifecycle, след което `SVC-VAL` връща typed final result. UI/result е `SYNTHETIC TEST`, без УЕП/AdES, timestamp, QES/QC, qseal, legal-effect, qualified-service или production claim. External AdES/QES routes остават executable-disabled. |
| <a id="j-07"></a>J-07 | Загубено устройство | Независимият channel автентикира holder-а преди приемане на user-requested hold/revocation; след потвърждение старият unit влиза в immediate project hold и се revoke-ва terminally. Отделен evidence-based security/risk hold не се представя като приета user заявка; successor минава нова Wallet Unit activation и private keys не се възстановяват от backup. |
| <a id="j-08"></a>J-08 | RP data-erasure request | От prior presentation record user избира RP и claim identifiers, Wallet прилага пинования TS7 `supportURI` resolution и отваря external browser/e-mail/phone application; local status различава initiation/hand-off от RP acknowledgement и никога не твърди completed erasure без обвързано RP evidence. Access и complaint requests са отделен optional profile. |
| <a id="j-09"></a>J-09 | Второ устройство | **Active-synthetic в FULL (`DEC-013`):** до два independently activated units с отделни keys/attestations; self-care ги управлява/отнема отделно; трети unit е отказ. E2E остава disabled, real entitlement е promotion gate. |
| <a id="j-10"></a>J-10 | Upgrade | Нов build има одобрена provenance/measurement; няма downgrade; credential data се мигрира без export на non-exportable keys. |
| <a id="j-11"></a>J-11 | Wallet-to-wallet | **Active-synthetic в FULL (`DEC-026`):** TS9 1.1 QR/BLE между два KVM emulators с dedicated synthetic verifier-wallet ReaderAuth, non-revoked status, fresh consent и restart-safe quotas; WIA/KA не се разкриват. E2E остава disabled; STS9_30 substitute не е TS9 conformance. |
| <a id="j-12"></a>J-12 | Export/migration | **Active-synthetic в FULL (`DEC-027`):** TS10 1.2 JWE export/import с per-item metadata/full choice, fresh destination activation и reissuance без private keys; CredentialInfo metadata semantics изрично reconcile-ват ARF Mig_03a само synthetic, без proprietary field. E2E остава disabled. |
| <a id="j-13"></a>J-13 | Support/report | User достига technical support и може да report-не vulnerability/security incident през payload-minimised support boundary; suspicious/unlawful RP request използва отделно публикуваните канали на компетентния DPA и се записва локално. |
| <a id="j-14"></a>J-14 | Generic attestation issuance | **Active-synthetic в FULL (`DEC-022`/`DEC-030`):** issuer picker и общ SVC-CATALOG за non-qualified demo-membership; immediate/deferred/batch/reissue, separate type/status и embedded policy. E2E остава no-route; narrow PoA CTR-026 и real issuer/qualification gates са отделни. |
| <a id="j-15"></a>J-15 | Browser, combined и intermediary presentation | **Active-synthetic в FULL (`DEC-030`):** browser lane, combined PID + synthetic membership и отделно регистриран intermediary; actor/purpose/attribute sets се показват отделно, intermediary не пази business data и partial result не става full success. E2E остава no-route. |
| <a id="j-16"></a>J-16 | Reference verifier | RP създава session през PKG-RP-SDK/SVC-VERIFIER или APP-VERIFIER; request и response bindings, trust, status, schema, device proof и policy се валидират преди minimised result. |
| <a id="j-17"></a>J-17 | Payment SCA | **Active-synthetic в FULL (`DEC-030`):** separate synthetic PSP издава TS12 SCA Attestation; ADP-SCA/wallet/verifier изпълняват четирите transaction schemas и два independent factor categories с exact KB-JWT binding. PSP/payment outcome е отделен simulated state; E2E остава disabled и няма PSD2 claim. |
| <a id="j-18"></a>J-18 | Provider registration, TS2 и TS11 | **Active-synthetic в FULL (`DEC-030`/`DEC-022`):** APP-OPERATOR registrar → SVC-PREG → ADP-PROVIDER-NOTIF → synthetic TS2 receiver; общият SVC-CATALOG служи namespaced synthetic metadata и exact provider projection. Submission/receipt/simulated publication са отделни; няма Commission/authoritative TS11 claim. E2E остава no-route за CTR-030/CTR-031/CTR-040; real authority е promotion gate. |
| <a id="j-19"></a>J-19 | Cross-border identity matching | **Active-synthetic в FULL (`DEC-030`):** ADP-MATCH използва minimum generated country-pair inputs/provenance; exact MATCH допуска continuation, AMBIGUOUS/NO_MATCH/INSUFFICIENT блокират issuance; няма manual/silent merge или RP-visible stable ID. E2E CTR-032 остава no-route. |
| <a id="j-20"></a>J-20 | Incident orchestration | Finding, assessment, affected scope, competent decision, containment/status actions, portability и recipient notices образуват една immutable deadline-aware timeline; delivery status не се представя като authority decision. |
| <a id="j-21"></a>J-21 | Independent holder self-care | Без изгубения unit holder се автентикира по независим channel, вижда opaque unit inventory, заявява hold/revocation и започва fresh recovery без credential, history или key export. |
| <a id="j-22"></a>J-22 | Privileged operation | Admin се автентикира през PAM, получава narrowly scoped approval, secondary approver потвърждава, key/service action се изпълнява и immutable audit/evidence се свързва с exact change; break-glass има expiry и retrospective review. |
| <a id="j-23"></a>J-23 | Natural-person representation / conditional legal-entity mandate | Wallet и verifier показват holder natural person, represented natural person или conditionally represented legal entity, role, issuer, scope и validity отделно; out-of-scope/expired/revoked mandate се отхвърля и history запазва represented context без unrelated PID data. Това не създава legal-person Wallet Unit. |
| <a id="j-24"></a>J-24 | ZKP / derived attribute | **Active-synthetic в FULL (`DEC-030`):** само AgeAtLeast18V1, Android local Longfellow proof от age-only mdoc и JVM SVC-VAL verification; RP вижда минимален predicate result плюс explicit non-production holder/status findings. Няма raw DOB или silent downgrade; E2E остава no-route. |
| <a id="j-25"></a>J-25 | Qualified electronic seal | **Future/disabled in active:** qseal and `ADP-QTSP` routes reject before adapter call/state. After promotion, an authorised representative uses a separate qualified-seal credential/provider and independent validation verifies service status, mandate/capacity and result without reusing a holder-QES key. |
| <a id="j-26"></a>J-26 | Qualified preservation | **Future/disabled in active:** `CTR-041` rejects before adapter call/state and evidence storage is not a substitute. After promotion, a validated signature/seal package follows an approved retention/lawful-basis policy through a qualified preservation service with independently checked proof/status/export. |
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
        UNIT_INSTALLED --> UNIT_OPERATIONAL: activation + recovery + attestation capability authorization
        UNIT_INSTALLED --> UNIT_REVOKED: unit revocation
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
не ARF state. Replacement revoke-ва стария unit, създава successor с нови keys,
recovery и attestation-capability authorization и не възстановява private keys
от backup. Никакъв credential-flow WIA/KA не се pre-issue-ва при activation.
`REVOKED` е
terminal и блокира всяко ново PID/attestation issuance; точното service
изискване е в [SRV-005](../requirements/services.md#srv-005).

Всички journeys използват един вече verified synthetic run horizon от
one-use trust bootstrap: bootstrap instant е exact `generated_at`, start е
отделното exact `run_start`, planned teardown е exact `expires_at`, а
immutable RFC 3339 UTC seconds triple-ът има `generated_at < run_start <
expires_at` и run duration `>24 часа` и `≤30` дни. Bootstrap terminal transition
и sole-`NEXT` staging са строго преди start. Преди bootstrap signature exact
sequence-zero RP-registry, PID-status-snapshot и trusted-time JWS bytes са
immutable staged с effective `issued_at=run_start`; bootstrap-ът bind-ва exact
трите digests, но publication/acceptance преди start е забранено. Initial
projection се подписва/
издава точно в start. Missed deadline никога не се backdate-ва, а създава new
run. Никой component не ги извежда от local clock/config,
не ги удължа in-run и не издава след planned teardown. Early
shutdown изтрива identity/application state и спира issuance веднага, но пази
само anonymous status/trust/time/static-transport publication plane до
original teardown+31d final-tombstone horizon и не
променя вече signed validity/status/retention bytes; по-късен horizon е изцяло
нов run.

При exact planned teardown status service-ът извършва един atomic final
tombstone commit: freeze-ва allocation, запазва fixed decoys, прави всеки
assigned WIA/KA/PID/PoA index invalid и публикува exact JWT set плюс една final
PID-pair snapshot с `iat=teardown`/`exp=teardown+31d`. SVC-TRUST предварително
изгражда final trusted-time anchor и един exact trust-projection successor,
който digest-bind-ва целия final status set, PID snapshot и time anchor.
Само compare-and-swap-ът на този final head прави candidate-а public
current; partial/unfetchable preparation пази prior complete unexpired head.
Status/trust/time/static-transport public roots/leaves/keys покриват exact
`run_start..teardown+31d` (maximum 61 days). След
commit private custody е policy-sealed без операции до destruction at expiry и
се replay-ват само същите bytes; няма allocation, issuance, reactivation или
nonidentical successor. При teardown TLS edge-ът премахва всички dynamic
routes и оставя само read-only GET/HEAD за exact final status/trust/time/
certification/release/content-addressed-history bytes до teardown+31d; тогава
listener-ът спира и edge key-ът се destroy-ва. Early shutdown изтрива identity data, но запазва
анонимния final publication plane до original signed horizon.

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
канонични само в [SRV-020](../requirements/services.md#srv-020). За
`SYNTHETIC_E2E_V1` [Q-07](../governance/decision-register.md#q-07) е приет чрез
`DEC-007`: TS3 1.5.2, ES256, 15-minute WIA/KA и one-use WIA/KA/key. Всеки
status reference изтича точно при verified bootstrap `expires_at` + 31 дни,
capped до `notAfter` на status root-а; хоризонтът е поне 31 дни след
WIA/KA issuance/use и при issuance/presentation е строго след
максималния `validUntil` на bound PID/PoA credential. G1
материализира exact schemas и negative fixtures.

## Activation и PID issuance

```mermaid
sequenceDiagram
    actor U as Потребител
    participant W as Wallet
    participant Id as PID identification / proofing
    participant WP as Wallet Provider
    participant WUS as FUTURE ONLY Wallet Unit Service
    participant PID as PID Provider
    participant Act as SVC-PID activation endpoint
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
    Note over WUS,Log: Active profile has no WUS route and CAP-050 identity events are disabled
    WP->>WP: Commit activation capability authorization; issue no WIA/KA
    WP-->>W: Account/unit activation receipt + capability authorization
    W->>W: Verify activation challenge/result; unit OPERATIONAL
    U->>W: Заявява PID
    W->>W: Generate fresh pid_mdoc_v1 target key
    W->>PID: Standard empty Nonce Endpoint request for pid_mdoc_v1
    PID-->>W: Fresh c_nonce for pid_mdoc_v1
    W->>WP: Request one-process WIA + single-key KA bound to mdoc c_nonce
    opt CAP-050 WUA event type enabled — FUTURE ONLY after separate promotion
        WP->>Log: Prepare exact per-issuance WIA/KA commitment
        Log-->>WP: LOG_COMMITMENT_ACCEPTED
        WP->>Log: Finalize exact WIA/KA artifact hashes before response
        Log-->>WP: LOG_FINALIZED signed receipt
    end
    WP-->>W: Fresh 15m WIA + one-use nonce-bound mdoc KA
    W->>PID: Wallet-initiated auth code + PKCE/PAR/fresh DPoP + same WIA client auth
    PID->>Id: Approved PID subject identification/delivery route
    Id-->>PID: SYNTHETIC_ONLY result bound to purpose/audience/state/nonce/transaction
    PID->>A: Versioned canonical PID lookup contract
    A->>Src: Authorised source query
    Src-->>A: Authoritative attributes + provenance
    A-->>PID: Validated canonical response
    opt CAP-050 PID event type enabled — FUTURE ONLY after separate promotion
        PID->>Log: Prepare request-correlated PID commitment
        Log-->>PID: LOG_COMMITMENT_ACCEPTED
    end
    PID-->>W: Access token; authorize exact mdoc + SD-JWT configurations
    W->>PID: PID mdoc Credential request + same unissued target key + mdoc KA/JWT proof
    PID-->>W: pid_mdoc_v1 credential, pair still pending
    W->>W: Generate fresh pid_sd_jwt_vc_v1 target key
    W->>PID: Standard empty Nonce Endpoint request for pid_sd_jwt_vc_v1
    PID-->>W: Fresh c_nonce for pid_sd_jwt_vc_v1
    W->>WP: Request fresh single-key KA under same valid WIA, bound to SD-JWT c_nonce
    WP-->>W: One-use nonce-bound SD-JWT KA
    W->>PID: PID SD-JWT VC Credential request + same unissued target key + KA/JWT proof
    PID->>PID: Bind exact wire artefacts to one canonical record/saga
    opt CAP-050 PID event type enabled — FUTURE ONLY after separate promotion
        PID->>Log: Finalize exact credential hash
        Log-->>PID: LOG_FINALIZED signed receipt
    end
    PID-->>W: pid_sd_jwt_vc_v1 credential; whole pair ACTIVATION_PENDING
    Note over WP,PID,Log: Only for enabled event types: post-accept pre-artifact failure → ABORTED_AFTER_COMMIT; post-artifact outage → FINALIZATION_PENDING/no success; hash conflict → SECURITY_INCIDENT
    Note over PID,WP: PID and Wallet Unit lifecycles transition at issuance under the pinned contract
    W->>W: Validate exact wire claims, issuerAuth/chains/CRLs, status and pair binding
    W->>U: Issuer, type, attributes, validity and storage approval
    U-->>W: Approve secure credential storage
    W->>W: Store credential; local ACTIVATION_PENDING gate blocks use
    W->>Act: Two target-key ES256 proofs over exact run-scoped ordered pair activation payload
    Act-->>W: One ES256 pair receipt, expires activated_at+24h; exact pending pair ACTIVATED
    W->>W: Local issuance / activation result history entry
```

В active `SYNTHETIC_E2E_V1` WUA и PID event type-овете са
executable-disabled. Producer-ът не прави log call, wait, queue, retry,
precomputation или shared identifier; не създава receipt и normal
activation/issuance flow не зависи от log. Activation няма WIA/KA artefact.
Показаният WUA `FUTURE ONLY` block е representative за всяко конкретно
per-issuance WIA/KA издаване след issuer nonce, включително fresh KA за втория
PID format; той не е activation event. Изпълнението му изисква отделна reviewed
`CAP-050` promotion, която enable-ва exact WUA type, избира точно един producer
(`SVC-WP`, или `SVC-WUS` само след отделна `CTR-025` promotion) и фиксира
privacy/linkability и finalization contract; диаграмата сама не прави тази
promotion.

Само след такава отделна promotion за съответния WUA/PID type приетият log
commitment е необходим, но не е достатъчен: успешен отговор се връща след
`LOG_FINALIZED` с exact artifact hash, а failure path-овете следват
[каноничната transparency state
machine](transparency.md#log-gated-издаване). Enabled receipt доказва
request-correlated събитие; не доказва, че никъде не е издадена друга
идентичност. `DEC-008` изрично изключва identity-wide detection и забранява
substitute identity event/hash; бъдещо enablement изисква ново решение и
privacy evidence.

Неуспешният issuance/activation path също създава local result entry с failure
reason; отказаното storage approval не персистира credential.
Диаграмата показва успешния path за четимост. Pseudonymous account
association е default, account ID е random opaque 128-bit value и Wallet
Provider account не съдържа real-world PID attributes. По `DEC-006` участникът
`Act` е `SVC-PID`, а activation операцията е част от `CTR-002`. По `DEC-029`
`SVC-PID` не изпраща activation/account confirmation към `SVC-WP` и не се
създава reusable PID/account graph.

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
    A --> U["Keystore/user-control verified; future attestation capability authorized; no WIA/KA; Wallet Unit OPERATIONAL"]
    U --> P["Purpose-bound SYNTHETIC_ONLY proofing result"]
    P --> S["Authoritative source result bound to the same transaction/key"]
    S --> M["pid_mdoc_v1: nonce → one-process WIA + fresh nonce-bound single-key KA → Credential"]
    M --> D["pid_sd_jwt_vc_v1: nonce → fresh nonce-bound single-key KA under same WIA → Credential"]
    D --> C["Atomic logical pair from one canonical record"]
    C --> G["Local ACTIVATION_PENDING gate"]
    G --> X["Two target-key proofs + one SVC-PID pair receipt"]
    X --> V["Both PID formats locally ACTIVATED"]
```

| Transaction phase | Required correlation and success marker | Failure/retry behavior | Canonical boundary/gate |
|---|---|---|---|
| provider/device bootstrap | app authenticates the configured Wallet Provider; provider validates a fresh, audience-bound signed challenge plus bounded `CTR-043` device/key evidence | wrong provider/app/key binding, expired challenge, replay, unsupported device/profile or missing user control leaves the unit `INSTALLED`; retry uses the same idempotency contract or a newly linked challenge | `CTR-001`, `CTR-043`, Q-04, Q-07 |
| account/recovery bootstrap | random opaque 128-bit account ID plus confirmed enrollment of at least one phishing-resistant WebAuthn credential whose key is distinct from Wallet Unit keys and remains independently accessible; two credentials are recommended | duplicate, replayed, cancelled or abandoned enrollment creates no second active account/unit; SMS/e-mail-only recovery and transition to `OPERATIONAL` without WebAuthn are rejected | `CTR-001`, `CTR-024`, `DEC-029` |
| Wallet Unit activation | every selected keystore/key passes the approved fresh challenge, evidence and user-control gate; account/unit, at least one independent WebAuthn recovery credential and authorization to obtain later per-process WIA/KA commit atomically. Activation emits no reusable OpenID4VCI WIA/KA; actual WIA/KA are created only after a target Credential Issuer `c_nonce` | partial challenge/evidence/recovery/capability authorization is not success; `iso_18045_high` under synthetic root is a protocol fixture, not certification; private-key/software fallback and activation-time credential-flow WIA/KA are forbidden | `CTR-001`, `CTR-043`, Q-04, Q-07 |
| PID proofing | successful `synthetic-proofing-v1` result pins profile, purpose, audience, state, nonce, issuer transaction, issue/expiry time and opaque subject/evidence references and is labelled `SYNTHETIC_ONLY` | cancel, expiry, replay, wrong binding, downgrade, ambiguity or remediation-required stays non-success; no LoA claim is emitted | `CTR-004`, `CTR-029`, `DEC-006` |
| authentic-source lookup and PID issuance | one wallet-initiated authorization/token transaction uses PKCE S256, PAR, fresh P-256 DPoP and one 15-minute one-process WIA at PAR and Token. Each ordered format is an exact three-leg subflow: target issuer Nonce Endpoint → fresh nonce-bound one-use single-target-key KA under that same valid WIA → standard Credential Endpoint proof/request, first `pid_mdoc_v1`, then `pid_sd_jwt_vc_v1`; exact wire claims/status/issuerAuth bind one canonical record/saga | mixed-format batch or reused proof/key/KA rejects. One authenticated `invalid_nonce` may restart only the affected three-leg subflow with the same still-unissued target key and a new nonce/KA/proof; PAR, Token and the other format are not repeated. A second `invalid_nonce`, expired WIA/access token, insufficient time or other/ambiguous error fails closed; partial first credential remains unactivated and is compensated by revoke/delete. Credential offer is supported same/cross-device but unused; pre-authorized/deferred and ordinary-PID refresh are rejected. The narrow PoA-only rotating refresh family below is the sole scoped exception | `CTR-002`–`CTR-004`, `DEC-005`–`DEC-007` |
| atomic PID-pair activation | wallet signs `BGOW_PID_PAIR_ACTIVATION_V1`, profile, exact base64url 16-octet run ID, issuance/activation IDs, fresh challenge and ordered credential digests/RFC7638 key thumbprints separately with both target keys; only one issuer ES256 pair receipt with the same run binding and `expires_at=activated_at+24h` lifts the gate for both formats | first acceptance is only for the exact locally pending profile/run/issuance/challenge/pair and both target keys; partial proof never activates one format; timeout/outage/ambiguity leaves the whole pair `ACTIVATION_PENDING`; cross-run/wrong binding/replay fails closed; same fresh receipt retry is one idempotent gate lift/no-op, while expired receipt remains historical lineage/evidence and never activates or reactivates | `CTR-002`; `DEC-006`; `DEC-029` |

The proofing subject, authentic-source record, wallet key and issuance transaction
are correlated through opaque, purpose-bound handles inside the bounded
transaction. This does not authorise a durable account-to-civil-identity graph.
`SVC-WP` keeps pseudonymous account/unit ownership; `SVC-PID` keeps proofing,
canonical mapping and issuance truth. PID attributes, raw proofing artefacts and
reusable authentic-source identifiers do not cross into the Wallet Provider
account. `SVC-PID` does not send an activation/account confirmation to `SVC-WP`;
the activation result remains inside `CTR-002` and local wallet state.

След atomic PID activation wallet-ът може да поиска от `SVC-PID` по `CTR-002`
one-time ES256 predicate grant с TTL 5 минути и по-късно да го представи на
`SVC-ATTEST` по `CTR-026`. Grant-ът е bound към profile/request/run, WIA/KA,
ordered 30-key set и random one-time `derivation_reference` (base64url/no-padding
на точно 16 OS-CSPRNG octets). Source-profile snapshot digest в grant-а е
забранен: `SVC-PID` пази evidence само protected-internal, bound към
`jti`/request/reference, а `SVC-ATTEST` няма lookup по reference. Grant-ът
съдържа само `age_over_18=true` и exact protocol bindings; DOB, exact age,
PID/source/person/account identifiers са забранени и transient payload-ът се
изтрива до 15 минути без backup.
`SVC-ATTEST` консумира grant-а по тесния `CTR-026` branch: един fresh WIA/KA
process attests exactly 30 fresh P-256 keys and returns 30 single-use
`eu.europa.ec.av.1` mdocs, всеки върху различен key и само с boolean
`age_over_18`. Batch timestamps са coarsened/identical, validity е ≤30 дни и
status index-ите са fresh/unpredictable. За PID и PoA mdoc MSO `signed` и
`validFrom` са exact authenticated document-signer version activation timestamp,
shared за всички credentials под version-а, а не UTC-day/issuance timestamp;
`validUntil` е min(validFrom+30d, teardown, DS notAfter, IACA notAfter) и няма
`expectedUpdate`. Document signer не се replace-ва in-run; compromise/expiry
invalidates run-а и изисква new-run domain reseed. Before initial PID PAR wallet-ът
създава dedicated protected P-256 DPoP family key, различен от ordinary
transaction key-а. PAR подава `proof_of_age_replenishment_dpop_jkt` и
compact `proof_of_age_replenishment_dpop_proof`, signed by dedicated key-а и
bound към и двата JKT и exact client/profile/run/scope/PAR endpoint. Consent,
accepted PAR, authorization code и token transaction bind-ват и двата keys;
Token Request-ът носи ordinary RFC 9449 proof плюс fresh dedicated proof за
Token Endpoint. PID access token-ът остава bound към ordinary key-а, а
narrow rotating refresh family-то е bound само към dedicated key-а, с expiry at
teardown, inactive до atomic PID-pair activation и забранено за ordinary PID/друг
credential. Wrong/replayed/substituted proof/JKT или one-key/two-role не създава
family; denied/abandoned authorization destroy-ва dedicated key-а. Първият PoA
epoch е exactly once:
30 fresh keys → ATTEST fresh 5m standard unprotected `c_nonce` чрез exact empty
Nonce Endpoint request → WP fresh 15m WIA+KA exchange, bound към същия nonce,
като WIA няма nonce claim, а KA bind-ва ordered keys и съдържа
`nonce=<exact c_nonce>` → PID atomic DPoP refresh/access-token rotation → PID
grant → един ATTEST standard Credential Endpoint request за точно 30
credentials. Credential request-ът има exactly one `proofs.jwt`, signed by
`attested_keys[0]`; JOSE protected header-ът има exact `alg=ES256`,
`typ=openid4vci-proof+jwt`, `jwk=<exact crv/kty/x/y-only public projection of
KA attested_keys[0]>` и
`key_attestation=<exact KA>`, а body-то има exact `aud`, `iat` и
`nonce=<exact c_nonce>`. KA nonce-ът е exact същият; top-level/separate
non-standard KA reject-ва. Non-active `attestation` proof lane прилага същото
nonce-bound KA правило само в tests и не променя normal counts. Всеки later leg чака
authenticated durable acceptance на prior.
Never-sent offline initial binding се пази; connectivity само arm-ва first UTC
5-minute boundary, не изпраща веднага, и PoA presentation остава blocked.

За crash-safe `CTR-026` `SVC-ATTEST` durably bind-ва profile/run/grant `jti`,
ordered 30-key digest и exact 30 canonical public keys. State-ът минава
`PREPARED` exact credential/status/response bytes → committed status association
→ един atomic batch/receipt/30-credential/exact-response/grant-consumed commit.
Credential Endpoint никога не приема expired access token, KA, `c_nonce` или
proof. Same committed body replay-ва byte-identically само в first next
UTC-minute slot, докато всички са valid (proof `iat+60s`) и nonce state е
unused или identical-digest committed. Conflicting/later/expired binding е
fixed terminal, fail-ва run-а и няма recovery endpoint/24h replay. След
ambiguous send wallet-ът retry-ва само със същото exact padded body и fresh
DPoP header в този slot. Grant expiry преди commit destroy-ва staged target
keys и чака next fixed epoch; unresolved ambiguity fail-ва целия run, блокира
PoA presentation и invalidates евентуално committed unclaimed batch преди
teardown. Immediate/adaptive/pool-driven retry е забранен.

След bootstrap replenishment има един epoch за всеки UTC календарен ден с base
`00:00:00Z` и един независим local OS-CSPRNG integer offset `0..86399` секунди
за wallet-а, persisted за run-а. Due time се извежда само от приетото synthetic
trusted time и persisted at-most-once epoch journal; reboot, clock jump или
duplicate scheduler fire не изпраща втори request за същия epoch. На всеки
epoch — включително при 0, 1 или всички consumed prior credentials — wallet-ът
изпълнява fresh nonce→WIA+KA→token rotation→grant→standard Credential
Endpoint; daily epoch добавя retirement след fixed 120-second barrier. Nonce,
WIA/KA, token и grant
ambiguous legs retry-ват само на UTC minute boundaries, със същото padded body
и fresh required proof/DPoP headers. Credential committed-body replay има само
first next UTC-minute slot при valid token/KA/nonce/proof и exact nonce digest;
retirement recovery остава на UTC five-minute boundaries. Token rotation
atomic consume-ва prior refresh token и stores successor, DPoP access token и
exact response; expired WIA/KA reject-ват, committed result replay horizon е
earliest first-request+24h/teardown/pre-rotation refresh absolute expiry/
`WIA.exp`/`KA.exp`, а conflict/replay revoke-ва whole family и fail-ва run-а.
Ако rotation е вече confirmed, но WIA/KA expire преди later commit, epoch-ът е
terminal, а successor refresh token остава current unchanged за next fixed
epoch.
Daily offline/missed epoch е terminal без reconnect catch-up. Initial start е
admissible само strictly before teardown−150s, daily — before teardown−300s;
иначе се записва terminal skipped epoch с zero network. На/след teardown няма
request, commit или replay. Credential later/expired/different binding връща
fixed terminal outcome, invalidates committed-unclaimed credentials и destroy-
ва raw response; token idempotency не съживява expired WIA/KA. Predicate false/unknown
приключва terminally след grant leg 4 с four normal connections и без batch/
retirement; five/six counts са само за admitted true и това е извън pool-use
oracle-а.
Grant leg-ът връща fixed padded HTTP 200 с exact typed
`PREDICATE_NOT_SATISFIED` + `issuance_request_id`, без grant/reference. SVC-PID
atomically terminalize-ва result-а и refresh family-то, изпраща една idempotent
cleanup command и чака committed receipt от SVC-WP-owned `CTR-010` WIA/
per-KA invalidation преди response-а. Wallet-ът после authentication
atomically маркира non-enrolled, destroy-ва 30 target keys, WIA/KA, access/
refresh tokens и dedicated DPoP key-а и disable-ва schedule-а. Ambiguity е
same-binding fixed-schedule byte replay без reevaluation/duplicate cleanup;
re-enrollment изисква new explicit initial authorization, current PID policy и
fresh family material.

Шестте request/response pairs в normal order са exact: nonce 16,384/16,384,
WIA+KA 65,536/65,536, token 65,536/32,768, grant 16,384/16,384, standard
Credential Endpoint 65,536/1,048,576 и retirement 32,768/32,768 bytes. Всички използват HTTP/2 over
TLS 1.3, dynamic table 0, literal-never-indexed/Huffman-disabled HPACK, exact
`bgow-pad-v1`, exact content length и 16,384-byte DATA frames освен final
remainder. Release-bound endpoints са exact
`attest.bg-open-wallet.test/openid4vci/{run_id}/nonce`,
`wallet-provider.bg-open-wallet.test/proof-of-age/v1/{run_id}/wallet-attestations`,
`pid.bg-open-wallet.test/oauth/{run_id}/token`,
`pid.bg-open-wallet.test/proof-of-age/v1/{run_id}/derivation-grants`,
`attest.bg-open-wallet.test/openid4vci/{run_id}/credential` и
`status.bg-open-wallet.test/proof-of-age/v1/{run_id}/prior-generation-retirements`;
run segment-ът е exact 22 base64url characters decoding to 16 octets. Ordered
headers са message-class exact: nonce leg няма auth/DPoP; WIA leg носи fresh
`CTR-001` proof и exact `c_nonce`; token leg носи fresh DPoP without `ath` +
WIA/client-attestation PoP; grant/credential носят exact DPoP access token +
fresh DPoP proof with `ath` върху token-а. Retirement носи отделния exact
status-signed retirement authorization receipt + fresh family-key DPoP proof с
`ath` върху receipt-а, не access token. Credential request-ът има exactly one
`proofs.jwt` entry, signed by `attested_keys[0]`; JOSE protected header-ът има
exact `alg`, `typ`, `jwk`, `key_attestation`, а body-то exact `aud`, `iat`,
`nonce`, with proof nonce = KA nonce = issued `c_nonce`. WIA няма nonce claim и
няма top-level/separate non-standard KA field. Optional identity/pool/tracing
headers, query/fragment/redirect и compression reject. Всеки normal leg е нова
dedicated non-coalesced/non-multiplexed one-stream connection: admitted-true
initial order е exact five nonce→WIA+KA→token→grant→standard Credential
Endpoint, daily е exact six с retirement last.
Recovery connection-ите не променят counts. Всеки response се release-ва в
inclusive 5,000–5,100ms и round trip е ≤30s; oracle-ът сравнява body,
DATA-frame size/count и timing, не HPACK byte length или TCP/TLS record shape.

Единствената protocol-level restart възможност е authenticated padded
OpenID4VCI `400 invalid_nonce`, който attests zero credential/status
association, grant consumption и batch commit. Той е разрешен най-много веднъж
per epoch. Преди response-а SVC-ATTEST durably terminalize-ва old uncommitted
request-а и command-ва SVC-PID old-grant terminalization и SVC-WP old WIA/KA
invalidation; след authentication wallet-ът destroy-ва old 30 target private
keys, nonce, WIA/KA, access token и grant, но пази current successor refresh
token и dedicated family DPoP key. Ако преди first restart connection има
≥150s initial или ≥300s daily и всеки recalculated gate побира full restart, а
за daily и fixed barrier+retirement commit, се генерират 30 new keys и се
изпълнява fresh nonce→nonce-bound WIA/KA→token rotation от current successor→
grant→standard Credential Endpoint. Никакъв old nonce/WIA/KA/access token/
grant/key/proof не се reuse-ва. Друг protocol error, insufficient deadline,
втори `invalid_nonce` или ambiguous restart error terminalize-ва и cleanup-ва
epoch-а без adaptive retry. Петте restart connections са recovery и не се
броят в normal five/six.

Всяка pool generation има run-scoped monotonic `uint64 generation_id`, започващ
от 1. Новите 30 credentials/keys/status bindings/grant receipt остават staged и
не selectable до пълна проверка; atomic cutover прави тях единствената active
selectable generation, а предишната — draining. Нови reservations се допускат
само от active generation. Prior `AVAILABLE` entries се маркират pending fixed
generation retirement без per-item network или variable outbox. Prior
`RESERVED` lease (maximum 120 s) може да завърши, но denial/pre-`CONSUMING`
failure invalidates entry-то вместо да го върне available; prior `CONSUMING`
завършва terminal. Точно 120 s след cutover, независимо от lease/use count,
draining barrier force-ва останалите nonterminal leases по определения terminal
recovery path и wallet-ът изпраща към `SVC-STATUS` по `CTR-010` точно всичките
30 prior-generation indices в credential-ordinal order с target `INVALID`.
Fixed padded response връща точно 30 ordered result rows без count summary;
already-invalid/consumed entry има idempotent fixed row. Старите keys/generation
се пазят, докато всички leases са terminal, invalidation е durably committed и
status completion е получен; чак тогава generation се изтрива. Exact durable
retirement binding е profile/run/generation ID + ordered 30 status refs +
`INVALID`; `SVC-STATUS` commit-ва atomically 30 transitions, status outbox и
exact response. Same binding и exact response bytes се пазят through
confirmation+24h; conflict reject-ва. HTTP same-binding recovery replay-ва
byte-identical response само strictly before teardown, а at/after teardown е
terminal `GONE`. Ambiguous client retry на същото padded body с fresh DPoP
authorization/proof е само на първата UTC 5-minute boundary strictly
after trigger и всяка следваща до confirmation, но strictly before teardown. До
confirmation presentation fail-ва closed и every later batch
cutover/new-generation creation е blocked. Crash recovery replay-ва durable
cutover/lease/retirement journals без second active/stacked prior generation или
reuse.
Low watermark
променя само local UI до следващия epoch; presentation и reconnect не причиняват
network/catch-up trigger, а след offline период се чака следващият scheduled
epoch след connectivity.
Това не активира generic EAA/QEAA flows.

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
    opt FUTURE ONLY after CTR-007 promotion: registration certificate required by profile
        W->>W: Validate registration certificate and policy binding against pinned local artefacts
    end
    W->>W: Validate issuer/trust chain and credential status/freshness from signed projections
    W->>U: RP identity, purpose, exact attributes, controller, lawful-basis field, recipients, retention
    U->>W: Approve selected disclosure
    W->>W: Holder binding + device authentication bound to request/session
    W->>RP: Selective presentation
    RP-->>W: Result / optional receipt
    W->>W: Local-only history entry
```

Wallet блокира нерегистрирана RP, revoked access certificate, purpose mismatch,
overasking или downgrade преди disclosure. Active profile използва
`ADP-RP-ACCESS-CA`, `SVC-RPREG` и generated-core `SVC-TRUST`/`SVC-STATUS`
artefacts; `ADP-RP-REGCERT-CA` и external trust/status ingestion workers са
future-only and undeployed. Active `CTR-007` rejects before call/state.
Wallet не прави per-use lookup към тях или към външен CA и не изпраща RP,
subject, credential или transaction identifier при refresh. Presentation
request, wallet disclosure authorization, local history и response processing
не задействат background refresh или mobile telemetry. Direct external status
lookup в presentation path е забранен във всеки profile; бъдещ profile може
само да избере различен use-independent scheduled/batched prefetch/cache
механизъм със същите observer oracles. Ако freshness policy не може да бъде изпълнена от валиден snapshot,
flow-ът fail-ва closed или прилага изрично одобрения offline risk profile;
central usage graph и just-in-time lookup не са fallback.

Exact online lane е same-device OpenID4VP 1.0 Final + HAIP 1.0 Final с
`vp_token`, `direct_post.jwt`, DCQL trusted-authority AKI, SD-JWT VC
`urn:eudi:pid:1`, JAR by `request_uri`, `client_id` prefix `x509_hash` и
`ECDH-ES`/P-256. Verifier advertise-ва `A128GCM` и `A256GCM`, wallet избира
първо `A256GCM`, после `A128GCM`, със fresh response key/request и follow-up
само в същата redirect session. Wallet не render-ва image URI/data от issuer
metadata, а използва bundled neutral placeholder.
`request_uri` е валиден 300 секунди: всеки duplicate GET преди first accepted
presentation response или expiry връща byte-identical
`application/oauth-authz-req+jwt` JAR без new key, nonce, state или time. First
accepted response или expiry terminalize-ва fetch state-а и всеки следващ GET
връща fixed 410/GONE без session/presentation information; non-GET reject-ва.

За всяка enabled mdoc, SD-JWT VC, OpenID4VP, browser и proximity комбинация
`PKG-TESTKIT` сравнява множество presentations на един wallet към colluding RP,
verifier, intermediary, edge и status observers. След изваждане на exact
user-approved disclosed values и RP-specific pseudonym не трябва да остава
stable wallet/device/credential/key/attestation/session metadata. Размер,
timing, certificate chain, response encryption/holder binding и failure behavior
са част от oracle-а; неизбежната correlation от самите disclosed values се
документира като residual risk, не като protocol unlinkability.
Online identity lane умишлено разкрива избраните PID identity values и приема
този use-case-specific residual. Proof-of-age lane използва separate one-time
grant и distinct single-use credential/device key/status index на presentation;
допустимият остатък е само shared signer/coarsened batch cohort и disclosed
boolean, не stable holder/credential handle.

## Anti-overasking решение

Wallet не решава самостоятелно дали всяка цел е законосъобразна; той проверява
криптографски и регистърно заявеното:

1. валидира RP certificate и registry status;
2. извлича регистрираните `intended_use`, `requested_attribute_set`, `policy_version`, `retention`, `controller`, `legal_basis_reference` и `recipients`; synthetic record използва explicit `NOT_APPLICABLE_SYNTHETIC`, показан като test marker, не като правно основание; при non-synthetic profile липсващо задължително display/policy поле блокира authorization;
3. сравнява ги с подписаната presentation request;
4. пресмята минималното сечение между допустими, налични и user-selected атрибути;
5. блокира неизвестен атрибут, по-широка цел, по-дълъг retention или несъответстващ endpoint;
6. показва на потребителя несъответствието и локална възможност за report.

За `RP-SYN-AGE-CHECK` се допуска единствено issuer-derived
`age_over_18=true`; заявка или disclosure на `birth_date` се блокира. Това е
точният minimisation oracle, а не optional UX preference.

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

Offline означава нула network/status/trust/registry/telemetry calls от wallet и
verifier в момента на presentation. `RP-SYN-AGE-CHECK` е signed `LOW` policy:
trust/status/RP material е до 24 часа. `synthetic-trusted-time-v1` валидира
ES256 `{sequence, issued_at, expires_at, previous_digest}`, пази signed UTC с OS
monotonic reading и изчислява trusted-now чрез monotonic delta. Skew е ≤±5
минути; reboot/lost monotonic state, rollback, expiry или chain break hard-fail-ва
до online refresh. `ELEVATED` е ≤1 час, `HIGH` offline е забранен.
RP registry, trust, PID snapshot и trusted-time publishers издават immediate
content-change successor и unchanged heartbeat ≤15 min; release manifest-ът —
≤720 min. Това не удължава старите bytes: missed heartbeat alerts, consumer
fail-ва closed на signed expiry и complete recovery приема само normal chained
successor към exact expired head. PID heartbeat първо republishes двата complete
list sets с new epoch и чак тогава CAS-ва snapshot-а; partial/mixed epoch rejects.

```mermaid
sequenceDiagram
    participant R as APP-VERIFIER reader
    participant W as Wallet mdoc
    participant C as Signed local cache/time
    W->>W: Fresh wallet ECDH key + random BLE service UUID
    W->>R: Display wallet-owned QR mdoc URI, cipher suite 1
    R->>R: Fresh reader ECDH key + distinct RP ReaderAuth key
    R->>W: Scan engagement and connect as BLE central/client
    W->>R: Serve BLE as peripheral/server
    R->>W: One DeviceRequest v1.0 + detached ES256 ReaderAuth
    W->>C: Verify RP chain/projection/status/time with zero network calls
    W->>W: Verify transcript/items binding and only eu.europa.ec.av.1/age_over_18
    W->>W: Atomically mark credential CONSUMING before first response byte
    W->>R: Final SessionData status=20 carrying encrypted DeviceResponse status=0 + DeviceSignature ES256 + age_over_18=true
    W->>W: Mark CONSUMED; erase session plaintext/ephemeral keys
    R->>R: Emit one-time minimal TEST result; erase raw session
```

Wallet ReaderAuth policy е always-require и няма user override. Missing/bad,
wrong-chain/RP/service/instance/purpose/attribute, stale/revoked или transcript-
mismatched ReaderAuth, както и stale DS/RP CRL (`nextUpdate` >24 часа), отказва
преди disclosure. NFC, Wi-Fi Aware, L2CAP,
reverse/server retrieval, DeviceMAC, second request/response, extra element,
`intentToRetain=true`, wrong terminal status и transport downgrade са negative
oracles. Wallet session ECDH, reader session ECDH, RP ReaderAuth и single-use
credential DeviceAuth са четири distinct key purposes и cross-purpose reuse се
отхвърля. След first response byte всеки error, timeout, disconnect, ambiguous
send или crash recovery from `CONSUMING` terminally consume-ва credential-а и
retry е забранен; само denial/failure преди `CONSUMING` го връща `AVAILABLE`.
Отделен reader termination message е забранен.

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

## Synthetic device signing — active V1-A

```mermaid
sequenceDiagram
    actor U as Потребител
    participant R as Synthetic signing requester
    participant W as Wallet
    participant D as OS secure-key boundary
    participant C as Synthetic signing CA
    participant V as Validation Service

    R->>W: Generated PDF + human-readable signing context
    W->>W: Verify PDF/profile and render exact document summary/hash
    W->>U: Show SYNTHETIC TEST scope; explicit no-AdES/QES/legal-effect label
    U->>W: Explicit authorization
    W->>D: Manifest-selected physical or synthetic test key lane
    W->>C: CTR-044 request for 256-bit/5m bound challenge
    C-->>W: Challenge bound to profile + CSR hash + request + run
    W->>D: Domain-separated target-key challenge signature + PKCS#10 CSR
    W->>C: Idempotent CSR/PoP request; replay state 24h
    C-->>W: Identity-free ≤30d leaf + chain + current CRL
    W->>W: Verify SPKI/profile/status binding
    W->>D: Fresh lane-specific authorization + sign exact PDF digest
    D-->>W: ECDSA P-256/SHA-256 signature
    W->>W: Build PAdES Baseline B-B with synthetic non-qualified certificate
    W->>V: Validate exact signed PDF under active DEC-021 policy
    V-->>W: VALID / INVALID / INDETERMINATE / UNSUPPORTED + findings
    alt VALID
        W->>W: Local successful signing history entry
        W-->>R: Signed PDF + typed validation result; no qualified/legal claim
    else any non-VALID result
        W->>W: Local failed signing history entry
        W-->>R: Failure; no signed-success result
    end
```

Signed manifest избира точно една lane без fallback: physical hardware-backed
key/fresh OS authorization или opaque non-exportable-through-contract CI key с
deterministic fresh test authorization, assurance `NONE` и production reject.
Wallet Unit/PID keys не се reuse-ват. Challenge replay, expired/misbound
challenge, conflicting idempotency binding, cancellation, stale authorization,
key invalidation, altered PDF, invalid PAdES structure,
test-root escape or any non-`VALID` result fails closed. `CTR-043` owns the
device/key operation, `CTR-044` the CSR/PoP/issuance/renewal/revocation/CRL
test lifecycle and `CTR-011` final validation; `CTR-012`, QTSP,
timestamp and transparency identity events do not participate.

Единственият injected-clock rotation drill подготвя fresh key/CSR/
verified certificate като staged non-selectable successor. New signing се
блокира до 120 s, докато every predecessor operation стане
terminal; timeout/ambiguity abort-ва cutover-а, destroy-ва staged key и изпраща
orphan-revocation command за вече issued certificate. Wallet-local atomic
commit-ът оставя exactly one active successor handle и predecessor-certificate
revocation-command outbox, след което old private handle-ът се destroy-ва.
Test CA-то консумира predecessor/orphan command-ите idempotently и
публикува CRL; completion evidence чака fresh CRL с predecessor serial-а.
Няма selectable-handle/private-operation overlap или old-key operation;
certificate status converges до 15 min. Prior unexpired cache може временно
да приеме predecessor leaf-а, но fresh CRL-ът го revokes и untimestamped
B-B validation след това е `INVALID_REVOKED`, без inferred pre-revocation
time. Same-binding retry и crash преди/след commit recover-ват one exact
active handle и replay-ват durable work.

## Qualified electronic signature

Следващата диаграма е target V1-B design, а не active route. External-QES
discovery, enrollment, credentials, adapter calls and claims remain
executable-disabled; it cannot silently replace or downgrade into the active
synthetic-signing flow.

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

Следващата диаграма е само target future design. Qualified seal,
qualified-preservation, `ADP-QTSP`, `CTR-012` seal branch и `CTR-041` са
executable-disabled в active profile; invocation се отхвърля преди adapter call,
queue, evidence transaction или durable state и synthetic device signing не е
fallback.

```mermaid
sequenceDiagram
    actor R as Authorised representative
    participant W as Wallet
    participant A as ADP-QTSP
    participant Q as Qualified seal / preservation service
    participant Log as SVC-TLOG
    participant V as SVC-VAL
    participant E as OPS-EVIDENCE

    Note over R,E: FUTURE ONLY — active invocation rejects before adapter call or state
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

`J-25` е future-only, отделен от natural-person QES и не създава legal-person Wallet Unit.
Успешният seal result се съобщава независимо от optional preservation: по-късна
preservation грешка не инвалидира вече валидния seal и не се представя като seal
failure. `J-26` е future/disabled external qualified-service flow с канонична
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
    participant P as PKG-TESTKIT synthetic .test mailbox
    participant New as New Wallet Unit

    U->>WP: Report old unit through account / recovery channel
    WP->>U: Authenticate registered user + request confirmation
    alt authentication or confirmation fails
        WP-->>U: Reject user-requested hold/revocation; no account state change
        Note over WP: A separately evidenced security/risk hold may be assessed under its own policy
    else authenticated confirmation succeeds
        WP->>WP: Apply immediate PROJECT_LOCAL_HOLD
        WP->>WP: Atomic terminal state + enumerate every unexpired WIA/per-KA index
        WP->>Status: Commit CTR-010 INVALID outbox for complete WIA/per-KA set
        Status->>Status: Cascade either source INVALID to every unexpired associated PoA index
        alt any historical index, PoA association/index or durable commit is missing
            Status-->>WP: Pending/retryable; no successor admitted
        else durable transition/outbox committed
            Note over Status: Signed list publication <=15m; no cache-propagation wait
        end
        WP->>P: CTR-015 UNIT_REVOKED_BG_EN_V1 within 60s; one-time reference only
        P-->>WP: Ack within 30s; retry 0/60/300/900/3600, max 5; expiry within 24h
        U->>New: Start fresh Wallet Unit activation after complete commit
        New->>WP: New device-bound keys + WIA/KA flow
        WP-->>New: Successor relation; no old private-key restore
    end
```

Active receipt доказва само isolated `.test` mailbox delivery, не real/human
notification. Payload се изтрива до 24h, receipt metadata до 30d и няма backup;
notification failure не връща назад terminal revocation. Real provider/channel
и `ADP-NOTIF` process остават promotion gate. Credentials се revoke/reissue-ват
само според policy на съответния issuer.
Unit→status association mapping-ът се пази през expiry/idempotency horizon-а на
всеки WIA/KA reference. PID pair-ът вижда `INVALID` чрез пинования ≤24-hour
lifecycle check и се revoke-ва atomically. Separate status-only PoA association-ът
bind-ва exact WIA/KA URI+index pair към exact 30 ordered PoA status
references преди batch release и не съдържа person/PID/credential/
derivation reference. `SVC-STATUS` проверява източниците най-късно през
24h; either invalid или missed/unverifiable deadline прави всички
unexpired associated PoA indices `INVALID` в същия durable outbox.
Поради това terminal unit commit-ът и successor admission-ът не са
complete преди PoA cascade commit-а; не чакат external cache propagation.
PID identification/activation и QES enrollment/entitlement остават отделни
flows. Старите device keys не се извличат или прехвърлят, а wallet delivery на
revocation notice е само допълнителен канал.

## Generic attestation, catalogue и provider lifecycle

Следващата generic diagram е **future production target**; FULL synthetic actors и изпълнимият subset са в [FULL contracts](synthetic-full-v1.md). В active
`SYNTHETIC_E2E_V1` generic `CAP-010`–`CAP-015`, provider `CAP-039`/`CAP-040`
и `CTR-030`/`CTR-031`/`CTR-039`/`CTR-040` се прекратяват с deterministic
negative no-route result преди process/endpoint call, credential/egress,
queue/cache или durable state. Диаграмата по-долу е real-authority target, не SYNTHETIC_E2E_V1 runtime; FULL internal actors follow DEC-022/DEC-030.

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

    Note over U,S: REAL-AUTHORITY TARGET; SYNTHETIC_E2E_V1 no-route; FULL uses only DEC-022/DEC-030 internal fixtures
    W-->>C: future CTR-031 resolve exact rulebook/schema snapshot
    C-->>W: future signed version + provenance
    alt future project-operated generic SVC-ATTEST issuer
        W-->>A: future generic issuance request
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
    else future external attestation issuer
        W-->>E: future CTR-039 external issuance request
        alt approved external actor, rulebook and issuer-owned lifecycle/status
            E-->>W: Immediate/deferred/batch result + issuer status/provenance
            W->>W: Validate issuer, qualification, schema, issuer status and issuance authorization
            W-->>U: Store EAA/PuB-EAA/QEAA with distinct policy state
        else any external-issuer gate fails
            E-->>W: Stable failure; no partial credential success
        end
    end
```

Единственият parent E2E active non-PID attestation slice е тесният hidden
`synthetic-proof-of-age-mdoc-v1` pool по `CTR-026`: `SVC-PID` издава
privacy-safe one-time predicate grant след active PID pair, `SVC-ATTEST`
издава exact batch от 30 single-use PoA mdocs и `SVC-STATUS` публикува техния
type-separated status. Преди да върне който и да е credential,
`SVC-ATTEST` регистрира durable по `CTR-010` exact status references
на bound WIA/KA и всичките 30 PoA ordinal rows; partial/duplicate/conflict
задържа целия batch. Този slice чете release-bound local profile/schema
manifest и **не** извиква `SVC-CATALOG`, `SVC-PREG`, `ADP-PROVIDER-NOTIF` или
external attestation issuer.

След real-authority promotion provider registration/Commission notification използва
[CTR-030](interfaces.md#ctr-030), provider registry/admin/discovery —
[CTR-040](interfaces.md#ctr-040), external attestation issuance —
[CTR-039](interfaces.md#ctr-039), а catalogue consumption —
[CTR-031](interfaces.md#ctr-031). Registration, qualification и notification
receipt остават отделни states; никое не се извежда от successful issuance. FULL DEC-022/DEC-030 already executes the internal synthetic catalogue/provider/issuer branches, without real-source/Commission authority.

## Verifier, browser, combined и privacy-preserving proof flows

```mermaid
flowchart LR
    RP[RP application / APP-VERIFIER online mode] --> SDK[Embedded PKG-RP-SDK]
    SDK -->|CTR-027| V[SVC-VERIFIER]
    Reader[APP-VERIFIER proximity reader] -->|CTR-008 local proximity request| W[Wallet]
    V -->|CTR-008 active native remote request| W
    W --> Choice{Requested capability}
    Choice --> Native[Native disclosure]
    Choice -->|FULL CAP-017; E2E disabled| Browser[Digital Credentials API]
    Choice -->|FULL CAP-021/CAP-022; E2E disabled| Combined[Combined / named intermediary]
    Choice -->|FULL CAP-031; E2E disabled| ZKP[AgeAtLeast18V1]
    Choice -->|FULL CAP-029; E2E disabled| W2W[Local wallet-to-wallet peers]
    Browser --> Gate{Selected FULL profile and bindings valid?}
    Combined --> Gate
    ZKP --> Gate
    W2W --> Local[DEC-026 local authorization, peer validation and history; E2E rejects before call]
    Native --> Authorization[Actor, purpose, attributes and role-specific wallet disclosure authorization]
    Gate -->|FULL accepted browser or proof profile| Authorization
    Authorization --> Response[Request-bound response]
    Response --> Route{Online or device-local verifier}
    Route -->|CTR-008 response| V
    Route -->|CTR-008 proximity response| Reader
    V -->|CTR-028 online dependencies| Validate
    Reader -->|CTR-028 pinned cached artefacts| Validate
    Validate --> Result[Minimised typed RP result; unresolved age-proof holder/status is INDETERMINATE / NON_PRODUCTION]
    Validate --> Reject[Stable failure / no partial-success upgrade]
    Gate -->|E2E, unsupported or invalid| Reject
```

`CAP-017` browser/DC API, `CAP-021` intermediary, `CAP-022` combined,
`CAP-029` wallet-to-wallet и `CAP-031` ZKP са executable-disabled в
`SYNTHETIC_E2E_V1`: няма entry point, resolver, bridge, prover/verifier, parameters, queue
или state, а invocation се отхвърля преди request/disclosure/domain call.
`SYNTHETIC_FULL_V1` DEC-030 `synthetic-browser-intermediary-v1` изисква
exact contract, actor/purpose separation и intermediary zero-persistence.
Intermediary може тогава да route-не only one transaction-bound encrypted
response към exact final RP, но не пази raw response, disclosed values,
derived result, disclosure authorization, reusable correlation handle или
backup/debug copy след forward/terminal failure. Partial result не се
materialize-ва като общ multi-RP record. Colluding intermediary/RP и
crash/retry/queue/dead-letter persistence tests са mandatory promotion gates.

Diagram edges cite the canonical contracts. Exact protocol and error semantics
remain in [interfaces](interfaces.md), а controlled behavior е в
[WAL-029–WAL-031](../requirements/wallet.md#wal-029) и
[SRV-022](../requirements/services.md#srv-022).

## Payment SCA transaction binding — FULL synthetic и future production

Следващата диаграма е active-synthetic във FULL по `DEC-030` със synthetic
PSP/issuer actors и [synthetic TS12 rulebook](synthetic-full-v1.md#synthetic-ts12-sca-rulebook).
В E2E `CAP-033`, `CTR-033` и `CTR-039` остават disabled; real actors са promotion-only.

```mermaid
sequenceDiagram
    actor U as Payer
    participant I as ASPSP Attestation Provider
    participant W as Wallet
    participant RP as Payment RP
    participant A as ADP-SCA / RP SDK
    participant V as SVC-VERIFIER

    Note over U,V: FULL synthetic PSP only; E2E disabled; no PSD2 or payment acceptance claim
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
се downgrade-ва към него. Production capability остава disabled, докато exact TS12/SCA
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

## SYNTHETIC_FULL_V1 execution view

[FULL contracts](synthetic-full-v1.md) определят изпълнимия synthetic subset
на target diagrams: `DEC-013` за J-09, `DEC-026` за J-11, `DEC-027` за J-12,
`DEC-022` за J-14 и `DEC-030` за J-15/J-17/J-18/J-19/J-24. No-route labels в
parent diagrams са E2E-only за тези additions; общите privacy/failure controls
се наследяват. Q-18/Q-24 и J-25/J-26 остават deferred/disabled.

Demo acceptance включва APP-OPERATOR incident four-eyes и privileged approval,
AUDITOR view, provider registration и RP registrar SUSPENDED → signed projection
→ verifier RP_REVOKED; mailbox viewer и independent self-care enrollment са
реални synthetic endpoints. Всяка задача има human execution и automated smoke;
неизпълнен emulator lane или unavailable iOS native prover не се брои за PASS.
