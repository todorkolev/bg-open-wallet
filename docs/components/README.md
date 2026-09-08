# Компонентни спецификации

[← Архитектура](../architecture/README.md) ·
[Upstream reuse](../upstream/README.md#candidate-component-adoption-map) ·
[Wiki начало](../README.md)

> **Статус на секцията:** `DRAFT`
>
> Този каталог описва целевите project-owned логически компоненти. `DRAFT` не
> означава implemented, compliant, certified или verified. Когато липсва
> controlled requirement, точен contract/profile или прието решение, dossier-ът
> го маркира като `OPEN`, вместо да създава подразбиращо се задължение.

Архитектурните изгледи показват отношенията между компонентите, но не са втори
източник на contract semantics. Точният API/protocol/event contract остава в
[Интерфейси и договори](../architecture/interfaces.md), нормативният текст — в
[Controlled requirements](../requirements/README.md), а evidence status — в
[Evidence workspace](../evidence/README.md).

Наличен upstream code не променя target ownership или component boundary.
Каноничните `dependency`/`fork`/`reference` classifications и gap-овете до тази
спецификация се поддържат еднократно в
[upstream reuse assessment-а](../upstream/README.md#candidate-component-adoption-map)
под Q-02; те не се копират във всеки dossier.

## Карта на компонентите

Диаграмата е profile-scoped component view: FULL = `SYNTHETIC_FULL_V1`, E2E = `SYNTHETIC_E2E_V1`.
Solid edges са admitted в означения profile; dotted future edges нямат runtime в нито един от двата synthetic profiles.
`FULL CTR-*; E2E disabled` означава FULL-admitted synthetic route, не completed implementation; controlled/planned IDs и readiness статусът им са
канонични в interface register-а.

```mermaid
flowchart LR
    subgraph Apps[User и relying-party приложения]
        AND[APP-AND]
        IOS[APP-IOS]
        SELF[APP-SELFCARE]
        OAPP[APP-OPERATOR]
        VAPP[APP-VERIFIER]
    end

    subgraph Domain[Domain services]
        WP[SVC-WP]
        WUS[SVC-WUS]
        PID[SVC-PID]
        ATT[SVC-ATTEST]
        VER[SVC-VERIFIER]
        RPREG[SVC-RPREG]
        PREG[SVC-PREG]
        CAT[SVC-CATALOG]
    end

    subgraph Assurance[Trust, status и assurance]
        TRUST[SVC-TRUST]
        STATUS[SVC-STATUS]
        VAL[SVC-VAL]
        TLOG[SVC-TLOG]
        WIT[SVC-WIT]
        INC[SVC-INCIDENT]
    end

    subgraph Adapters[External boundaries]
        REG[ADP-REG]
        IDP[ADP-IDPROOF]
        MATCH[ADP-MATCH]
        ACA[ADP-RP-ACCESS-CA]
        RCA[ADP-RP-REGCERT-CA]
        QTSP[ADP-QTSP]
        NOTIF[ADP-NOTIF]
        INOTIF[ADP-INCIDENT-NOTIF]
        PNOTIF[ADP-PROVIDER-NOTIF]
        SUPPORT[ADP-SUPPORT]
        SCA[ADP-SCA]
    end

    subgraph Shared[Shared packages]
        CONTRACTS[PKG-CONTRACTS]
        TESTKIT[PKG-TESTKIT]
        POLICY[PKG-POLICY]
        RPSDK[PKG-RP-SDK]
    end

    subgraph Platform[Platform controls]
        PLAT[OPS-PLATFORM]
        IAM[OPS-IAM]
        KEYS[OPS-KEYS]
        OBS[OPS-OBS]
        EVID[OPS-EVIDENCE]
    end

    AND -->|CTR-001| WP
    IOS -->|CTR-001| WP
    AND -. future/disabled CTR-025; active no-route .-> WUS
    IOS -. future/disabled CTR-025; active no-route .-> WUS
    WP -. future/disabled CTR-025; active no-route .-> WUS
    WP -->|CTR-010| STATUS
    AND -->|CTR-002| PID
    IOS -->|CTR-002| PID
    AND -->|active CTR-008| VER
    IOS -->|active CTR-008| VER
    AND -->|FULL CTR-033; E2E disabled| SCA
    IOS -->|FULL CTR-033; E2E disabled| SCA
    AND -. future CTR-012 disabled .-> QTSP
    IOS -. future CTR-012 disabled .-> QTSP
    OAPP -->|FULL CTR-035| IAM
    OAPP -->|FULL CTR-034| INC
    OAPP -->|FULL CTR-005| RPREG
    OAPP -->|FULL CTR-040| PREG
    OAPP -->|FULL CTR-037 audit read| OBS
    OAPP -->|FULL CTR-038 evidence read| EVID
    SELF -->|CTR-024| WP
    VAPP --> RPSDK
    RPSDK -->|CTR-027| VER
    WP -. CTR-013 CAP-050 optional .-> TLOG
    WUS -. CTR-013 CAP-050 optional .-> TLOG
    PID -->|CTR-003| REG
    PID -->|CTR-004| IDP
    PID -->|FULL CTR-032; E2E disabled| MATCH
    PID -->|CTR-010| STATUS
    PID -. CTR-013 CAP-050 optional .-> TLOG
    AND -->|CTR-026| ATT
    IOS -->|CTR-026| ATT
    CAT -->|FULL CTR-031; E2E disabled| ATT
    CAT -->|FULL CTR-031; E2E disabled| PID
    CAT -->|FULL CTR-031; E2E disabled| VER
    CAT -->|FULL CTR-031; E2E disabled| RPREG
    CAT -->|FULL CTR-031; E2E disabled| PREG
    CAT -->|FULL CTR-031; E2E disabled| TRUST
    CAT -->|FULL CTR-031; E2E disabled| VAL
    CAT -->|FULL CTR-031; E2E disabled| AND
    CAT -->|FULL CTR-031; E2E disabled| IOS
    ATT -->|CTR-010| STATUS
    TRUST -->|CTR-009 authority profile| STATUS
    VER -->|CTR-028| TRUST
    VER -->|CTR-028| STATUS
    VER -->|CTR-011 transient validation| VAL
    VAPP -->|CTR-028 approved cache| TRUST
    VAPP -->|CTR-028 approved cache| STATUS
    VAPP -->|local validator or CTR-011 transient validation| VAL
    RPREG -->|CTR-006| ACA
    RPREG -. future CTR-007 disabled .-> RCA
    PREG -->|FULL CTR-040; E2E disabled| CAT
    PREG -->|FULL CTR-010; E2E disabled| STATUS
    PREG -->|FULL CTR-030; E2E disabled| PNOTIF
    INC -->|CTR-034| WP
    INC -->|CTR-022| INOTIF
    WP -->|active CTR-015 internal sink| TESTKIT
    WP -. future external notification .-> NOTIF
    AND -->|CTR-016| SUPPORT
    IOS -->|CTR-016| SUPPORT
    SELF -->|CTR-016| SUPPORT
    RPSDK -->|FULL CTR-033; E2E disabled| SCA
    SCA -->|FULL CTR-033; E2E disabled| VER
    TLOG -->|CTR-014| WIT
    WIT -->|CTR-014 split-view finding| INC
    CONTRACTS --> AND
    CONTRACTS --> WP
    POLICY --> WP
    TESTKIT --> VER
    TESTKIT --> ATT
    PLAT --> WP
    PLAT -->|CTR-013 release| TLOG
    WIT -->|CTR-014 release verification| PLAT
    IAM --> WP
    KEYS --> PID
    OBS --> INC
    INC -->|CTR-038| EVID
```

За WUA `CTR-013` стрелките към `SVC-WP` и `SVC-WUS` са взаимно изключващи
се за конкретен transaction ID: `SVC-WP` е producer по подразбиране, а
`SVC-WUS` става единствен producer само чрез explicit `CTR-025` delegation.
`SVC-WP` запазва lifecycle semantic ownership и не прави втори commitment.

## Каноничен каталог

`Spec status` е статус на документа, не на имплементацията или compliance
оценката. Target path е планирана ownership граница и не твърди, че директорията
или deployable artefact вече съществува.

За active `SYNTHETIC_E2E_V1` target paths на `SVC-PREG`, runtime/source-worker
частта на `SVC-CATALOG`, `ADP-RP-REGCERT-CA`, `ADP-QTSP` и
`ADP-PROVIDER-NOTIF` са future-only и не се scaffold-ват/deploy-ват. Активни са
само техните `WP-00` schema/models и negative no-route fixtures. `ADP-NOTIF`
има само logical contract; active implementation/queue/state е изцяло в
isolated `PKG-TESTKIT` `.test` mailbox, без adapter image или external provider.

За `SYNTHETIC_FULL_V1` `DEC-030`/`DEC-022` активират `SVC-PREG`,
общия `SVC-CATALOG` runtime/source worker и `ADP-PROVIDER-NOTIF` само към
synthetic TS2 receiver. `APP-OPERATOR` е активният operator portal, а testkit
mailbox има receiver/viewer. E2E future-only правилото по-горе остава
профилно ограничено; `ADP-RP-REGCERT-CA`, `ADP-QTSP` и real `ADP-NOTIF`
остават absent и в FULL. `ADP-SCA` и `ADP-MATCH` имат active-synthetic
FULL branches по [execution contracts](../architecture/synthetic-full-v1.md);
`SVC-WUS` остава optional/no-route и не се активира от multi-unit/migration.

| ID | Компонент | Kind | Target path | Work package | Spec status | Dossier |
|---|---|---|---|---|---|---|
| `APP-AND` | Android Wallet | application | `apps/android-wallet/` | `WP-20` | `DRAFT` | [APP-AND](app-and.md) |
| `APP-IOS` | iOS Wallet | application | `apps/ios-wallet/` | `WP-21` | `DRAFT` | [APP-IOS](app-ios.md) |
| `APP-SELFCARE` | User Self-Service Portal | application | `apps/selfcare-portal/` | `WP-80` | `DRAFT` | [APP-SELFCARE](app-selfcare.md) |
| `APP-OPERATOR` | Operator Portal | application | `apps/operator-portal/` | `WP-80` | `DRAFT` | [APP-OPERATOR](app-operator.md) |
| `APP-VERIFIER` | Reference Verifier / RP Application | application | `apps/verifier/` | `WP-50` | `DRAFT` | [APP-VERIFIER](app-verifier.md) |
| `SVC-WP` | Wallet Provider control plane | service | `services/wallet-provider/` | `WP-30` | `DRAFT` | [SVC-WP](svc-wp.md) |
| `SVC-WUS` | Wallet Unit Services | service | `services/wallet-unit-services/` | `WP-30` | `DRAFT` | [SVC-WUS](svc-wus.md) |
| `SVC-PID` | PID Provider | service | `services/pid-provider/` | `WP-40` | `DRAFT` | [SVC-PID](svc-pid.md) |
| `SVC-ATTEST` | Generic Attestation Provider | service | `services/attestation-provider/` | `WP-40` | `DRAFT` | [SVC-ATTEST](svc-attest.md) |
| `SVC-VERIFIER` | Verifier Backend | service | `services/verifier/` | `WP-50` | `DRAFT` | [SVC-VERIFIER](svc-verifier.md) |
| `SVC-RPREG` | Relying Party Registry | service | `services/rp-registry/` | `WP-50` | `DRAFT` | [SVC-RPREG](svc-rpreg.md) |
| `SVC-PREG` | Provider Registry | service | `services/provider-registry/` | `WP-50` | `DRAFT` | [SVC-PREG](svc-preg.md) |
| `SVC-CATALOG` | Scheme and Metadata Catalogue | service | `services/catalogue/` | `WP-50` | `DRAFT` | [SVC-CATALOG](svc-catalog.md) |
| `SVC-TRUST` | Trust Publication | service | `services/trust-publication/` | `WP-60` | `DRAFT` | [SVC-TRUST](svc-trust.md) |
| `SVC-STATUS` | Status Service | service | `services/status-service/` | `WP-60` | `DRAFT` | [SVC-STATUS](svc-status.md) |
| `SVC-VAL` | Validation Service | service | `services/validation-service/` | `WP-70` | `DRAFT` | [SVC-VAL](svc-val.md) |
| `SVC-TLOG` | Transparency Service | service | `services/transparency-service/` | `WP-90` | `DRAFT` | [SVC-TLOG](svc-tlog.md) |
| `SVC-WIT` | Witness and Gossip Service | service | `services/witness-service/` | `WP-90` | `DRAFT` | [SVC-WIT](svc-wit.md) |
| `SVC-INCIDENT` | Incident Orchestration Service | service | `services/incident-orchestration/` | `WP-80` | `DRAFT` | [SVC-INCIDENT](svc-incident.md) |
| `ADP-REG` | Authentic Source Adapter | adapter | `adapters/authentic-sources/` | `WP-40` | `DRAFT` | [ADP-REG](adp-reg.md) |
| `ADP-IDPROOF` | Identity-Proofing Adapter | adapter | `adapters/identity-proofing/` | `WP-40` | `DRAFT` | [ADP-IDPROOF](adp-idproof.md) |
| `ADP-MATCH` | Identity-Matching Adapter | adapter | `adapters/identity-matching/` | `WP-40` | `DRAFT` | [ADP-MATCH](adp-match.md) |
| `ADP-RP-ACCESS-CA` | RP Access-CA Adapter | adapter | `adapters/rp-access-ca/` | `WP-50` | `DRAFT` | [ADP-RP-ACCESS-CA](adp-rp-access-ca.md) |
| `ADP-RP-REGCERT-CA` | RP Registration-CA Adapter | adapter | `adapters/rp-registration-ca/` | `WP-50` | `DRAFT` | [ADP-RP-REGCERT-CA](adp-rp-regcert-ca.md) |
| `ADP-QTSP` | QTSP Adapter | adapter | `adapters/qtsp/` | `WP-70` | `DRAFT` | [ADP-QTSP](adp-qtsp.md) |
| `ADP-NOTIF` | User Notification Adapter | adapter | `adapters/notifications/` | `WP-80` | `DRAFT` | [ADP-NOTIF](adp-notif.md) |
| `ADP-INCIDENT-NOTIF` | Regulatory Incident Notification Adapter | adapter | `adapters/incident-notifications/` | `WP-80` | `DRAFT` | [ADP-INCIDENT-NOTIF](adp-incident-notif.md) |
| `ADP-PROVIDER-NOTIF` | Provider Notification Adapter | adapter | `adapters/provider-notifications/` | `WP-50` | `DRAFT` | [ADP-PROVIDER-NOTIF](adp-provider-notif.md) |
| `ADP-SUPPORT` | Support and Reporting Adapter | adapter | `adapters/support-reporting/` | `WP-80` | `DRAFT` | [ADP-SUPPORT](adp-support.md) |
| `ADP-SCA` | Payment SCA Adapter | adapter | `adapters/payment-sca/` | `WP-70` | `DRAFT` | [ADP-SCA](adp-sca.md) |
| `PKG-CONTRACTS` | Shared Contracts | shared package | `packages/contracts/` | `WP-00` | `DRAFT` | [PKG-CONTRACTS](pkg-contracts.md) |
| `PKG-TESTKIT` | Conformance and Test Kit | shared package | `packages/testkit/` | `WP-00` | `DRAFT` | [PKG-TESTKIT](pkg-testkit.md) |
| `PKG-POLICY` | Shared Policy Models | shared package | `packages/policy-model/` | `WP-00` | `DRAFT` | [PKG-POLICY](pkg-policy.md) |
| `PKG-RP-SDK` | Relying Party SDK | shared package | `packages/rp-sdk/` | `WP-50` | `DRAFT` | [PKG-RP-SDK](pkg-rp-sdk.md) |
| `OPS-PLATFORM` | Runtime Platform | platform | `infra/platform/` | `WP-10` | `DRAFT` | [OPS-PLATFORM](ops-platform.md) |
| `OPS-IAM` | IAM and Workload Identity | platform | `infra/iam/` | `WP-90` | `DRAFT` | [OPS-IAM](ops-iam.md) |
| `OPS-KEYS` | Key and Secret Management | platform | `infra/key-management/` | `WP-90` | `DRAFT` | [OPS-KEYS](ops-keys.md) |
| `OPS-OBS` | Observability and Security Audit | platform | `infra/observability/` | `WP-90` | `DRAFT` | [OPS-OBS](ops-obs.md) |
| `OPS-EVIDENCE` | Evidence Store | platform | `infra/evidence/` | `WP-90` | `DRAFT` | [OPS-EVIDENCE](ops-evidence.md) |

## Spec status

| Status | Значение |
|---|---|
| `SKELETON` | Идентифицирана е граница, но задължителните раздели не са попълнени. |
| `DRAFT` | Има reviewable design; неквалифицираните `OPEN` редове и decision gates блокират само профила/branch-а, за който са приложими. Изричното `OPEN — PROMOTION ONLY` не блокира приетия synthetic profile. |
| `REVIEWED` | Architecture, security, privacy, operations и verification reviewers са приели съдържанието. |
| `BASELINED` | Спецификацията е фиксирана към reviewed baseline commit и всички приложими gates са затворени. |

Нито един spec status не заменя contract readiness, implementation status,
evidence status, legal review или certification verdict.

## Каноничен dossier contract

Всеки component dossier съдържа еднакви раздели:

1. **Purpose and boundary** — какво притежава, какво не притежава и инварианти.
2. **Capabilities and internal elements** — атомарни `CAP-*` функционалности и
   вътрешни `ELM-*` елементи.
3. **Interfaces and dependencies** — само `CTR-*`, peer и failure behavior;
   contract semantics не се копират.
4. **State, data and trust** — локални състояния/активи и връзки към каноничните
   data-class, retention и trust правила.
5. **Security, privacy and failure handling** — component-specific controls и
   забранени твърдения.
6. **Deployment and operations** — deployable units, exposure, HA, SLO, backup
   и upgrade expectations.
7. **Verification and traceability** — requirement, acceptance и evidence path.
8. **Decisions, risks and deviations** — само explicit `OPEN`, `Q-*`, `DEC-*`,
   risk или deviation references.

`CAP-<COMPONENT-ID>-NNN` е каноничната функционална декомпозиция на компонента.
`ELM-<COMPONENT-ID>-NNN` е вътрешен implementation/deployment element. Елемент
става отделен component само когато има самостоятелен owner, versioned contract,
deployment lifecycle или trust/failure boundary.

## Правила срещу дублиране

| Предмет | Единствен каноничен дом |
|---|---|
| Нормативно/project requirement wording | [Requirements](../requirements/README.md) |
| Component capability и internal element | съответният dossier в тази папка |
| API, protocol, event и adapter semantics | [Interfaces](../architecture/interfaces.md) |
| Cross-component sequence | [Journeys](../architecture/journeys.md) |
| Общи data classes, privacy и trust правила | [Security and privacy](../architecture/security-and-privacy.md) |
| SLO, DR и runbook policy | [Operations](../delivery/operations.md) |
| Legal mapping и evidence status | [Evidence](../evidence/README.md) |
| Решения и временни defaults | [Decision register](../governance/decision-register.md) |
| Upstream adoption | [Upstream repositories](../upstream/README.md) |

Component страниците могат да сочат requirement/ACC/CTR IDs, но не повтарят
каноничния им текст. Неквалифицирано `OPEN` означава, че липсва controlled
decomposition или решение за приложимия profile и не е разрешение за
implementation по предположение. `OPEN — PROMOTION ONLY` означава, че active
synthetic branch има отделно exact решение или е executable-disabled, а
отвореният въпрос се активира едва при promotion.

## Component closure по execution overlay

`SYNTHETIC_E2E_V1`: 38 total / 29 active / 9 inactive. `SYNTHETIC_FULL_V1`: 39 total / 35 active / 4 inactive.
`APP-OPERATOR` is added active; `ADP-MATCH`, `ADP-PROVIDER-NOTIF`, `ADP-SCA`, `SVC-CATALOG` and `SVC-PREG` change to active; `ADP-RP-REGCERT-CA`, `ADP-QTSP`, `ADP-NOTIF` and `SVC-WUS` stay inactive.
Точният machine delta е в [FULL profile](../../baseline/test-profiles/synthetic-full-v1.yaml),
върху parent `distribution.implementation_lock_closure.component_manifest_registry`.
Всички други component IDs, paths и activation states се наследяват.
`DEC-013` държи independent-unit inventory в `SVC-WP`, без `SVC-WUS`;
`DEC-030` mailbox receiver/viewer са `PKG-TESTKIT` elements, без `ADP-NOTIF` deployment.

FULL изисква точно 39 regular tracked `COMPONENT.yaml` files, по един на
effective registry path, със същите пет closed schema fields и exact JCS bytes.
Всички имат `profile_id=synthetic-full-v1`; 35 active имат точно
`execution_overlays=[SYNTHETIC_FULL_V1]` и поне един native lock, а 4 inactive
имат празни overlay/lock списъци. Mixed-profile/unknown/missing/duplicate
manifest или activation drift се отказва; няма implicit runtime activation.
E2E запазва `profile_id=onboarding-synthetic-v1`, `[SYNTHETIC_E2E_V1]` за
29 active и празни overlay/lock списъци за 9 inactive. Ако inherited
seven-owner-lock index е приложим, FULL има 54 fixed rows (7 + 7 + 1 + 39),
вместо E2E 53 (7 + 7 + 1 + 38); това не връща E2E release tail като
FULL UI/final prerequisite. Първите Run 2 implementation задачи materialise-ват
registry/schema/manifests; канонната delta не променя code-side registries.
