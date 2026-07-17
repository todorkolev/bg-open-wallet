# Implementation work packages

[← Изпълнение и assurance](delivery-and-assurance.md) · [Wiki начало](README.md)

> **Статус:** planning model за бъдеща multi-agent имплементация
>
> Feature work package не се стартира, ако изискванията, baseline входовете или
> blocking decisions в него не са в състояние `READY`. `WP-00` е единственият
> bootstrap package: той приема изрично регистрирани gaps като вход и завършва
> само когато създаде reviewed baseline/contracts/testkit за следващите WPs.

Тази страница разделя MVP на независимо притежавани промени. Целта е няколко
агента да работят паралелно, без да създават различни интерпретации на
протоколите, lifecycle-а или evidence изискванията.

## Dependency graph

```mermaid
flowchart LR
    WP00[WP-00 Baseline, contracts, testkit]
    WP10[WP-10 Build and platform]
    WP20[WP-20 Android wallet]
    WP21[WP-21 iOS wallet]
    WP30[WP-30 Wallet activation and lifecycle]
    WP40[WP-40 PID and authentic sources]
    WP50[WP-50 RP registry and verifier]
    WP60[WP-60 Presentation, trust and status]
    WP70[WP-70 QES and validation]
    WP80[WP-80 Recovery, migration, support and incidents]
    WP90[WP-90 Evidence, security and operations]
    WP99[WP-99 Integrated pilot release]

    WP00 --> WP10
    WP00 --> WP20
    WP00 --> WP21
    WP00 --> WP30
    WP00 --> WP40
    WP00 --> WP50
    WP10 --> WP90
    WP20 --> WP60
    WP21 --> WP60
    WP30 --> WP40
    WP30 --> WP80
    WP20 --> WP80
    WP21 --> WP80
    WP40 --> WP60
    WP50 --> WP60
    WP20 --> WP70
    WP21 --> WP70
    WP70 --> WP90
    WP60 --> WP90
    WP80 --> WP90
    WP90 --> WP99
```

## Work package catalog

| ID | Резултат | Primary ownership | Основни gates |
|---|---|---|---|
| `WP-00` | exact-pinned baseline, linked-upstream governance, decomposition на coarse requirement groups, shared schemas, simulators и negative fixtures | `baseline/`, `scripts/`, `upstream/`, `packages/contracts/`, `packages/testkit/`, `packages/policy-model/`, `tools/conformance/` | M0; child-control traceability; contract review |
| `WP-10` | възпроизводими build, CI, SBOM, provenance и staging foundation | `.github/`, `infra/local/`, `infra/staging/`, `infra/pilot/`, `tools/sbom/`, `tools/provenance/` | V1; ACC-014; clean bootstrap |
| `WP-20` | Android wallet shell, secure storage и общ wallet-domain contract | `apps/android-wallet/` | WAL requirements; platform security tests |
| `WP-21` | iOS wallet shell, secure storage и общ wallet-domain contract | `apps/ios-wallet/` | WAL requirements; platform security tests |
| `WP-30` | onboarding, wallet-unit activation, WUA/WIA/KA, lifecycle и validation mechanisms | `services/wallet-provider/` | ACC-001/008/011/039/044; independent recovery authentication, LoA-High-certified WSCA/WSCD evidence and per-keystore KA/key-control matrix; lifecycle, log-gated WUA issuance, TS3 privacy/status and independent-channel notice tests |
| `WP-40` | canonical PID, authoritative-source mapping, issuance, activation и revocation | `services/pid-provider/`, `adapters/authentic-sources/` | ACC-002/011/016/019/039; separately pinned `GUIDE-EU-004` PID Rulebook; orthogonal issuer/unit/activation lifecycle; issuer policy |
| `WP-50` | RP registration, signed registry data, separate certificate-provider contracts и verifier policy | `services/rp-registry/`, `adapters/rp-access-ca/`, `adapters/rp-registration-ca/` | ACC-003/004/005/020/025/040; 2025/848 mapping; provider keys remain outside registry custody |
| `WP-60` | online/proximity/W2W presentation, local history, trust/status и pseudonyms | `services/trust-publication/`, `services/status-service/`, `integration/presentation/` | ACC-003–007/017/018/024/027/028/030/032/036/039; Q-26 blocks W2W completion and M5 |
| `WP-70` | explicit QES enrollment, transaction-bound authorization, log-gated QTSP adapter и validation report | `adapters/qtsp/`, `services/validation-service/`, `integration/qes/` | WAL-027; ACC-009/010/011/032/034/037/038; ACC-031 only if enabled; detached AER plus contractually testable AER-to-SAM/SAD mapping; pinned CSC/ETSI profile |
| `WP-80` | lost-device recovery, TS10 migration/export, mandatory independent Wallet Unit revocation notice, inbound support/vulnerability/security reporting, separate competent-DPA route, optional QES second channel и regulatory incident workflows | `adapters/notifications/`, `adapters/support-reporting/`, `integration/recovery-migration-incidents/` | ACC-008/019/022/023/044; ACC-031 only if enabled; notification-deadline exercises; Q-27 blocks migration enablement |
| `WP-90` | transparency/witness services, threat models, privacy controls, resilience, evidence store и operational runbooks | `services/transparency-service/`, `services/witness-service/`, `docs/evidence/`, `docs/threat-models/`, `docs/data-inventories/`, `infra/observability/` | ACC-011–015/021/026/029/032/033/035/040–043; DPIA inputs; V7–V9 |
| `WP-99` | интегриран release candidate и handoff pack | `integration/release/`; без component ownership | всички P0 acceptance scenarios; independent review |

Таблицата описва бъдещи target paths. Текущото repository съдържа документация
и upstream gitlinks; създаването на implementation repositories/directories се
управлява от M0 workspace decision.

`docs/architecture/`, `docs/adr/` и `docs/decisions/` са coordinator-owned shared
record paths, а не feature-agent ownership. Промяна там се подава като отделен
architecture/decision commit и се интегрира от coordinator след преглед на
засегнатите contracts и consumers.

`integration/` директориите съдържат orchestration, cross-component contracts и
tests, а не втори owner на component code. Consumer commits в mobile apps за
`WP-60`, `WP-70` и `WP-80` остават собственост на `WP-20`/`WP-21`; consumer
промените в Wallet Provider остават собственост на `WP-30`. Coordinator-ът ги
разделя в последователни commits, за да няма едновременно ownership върху един
path.

## Task contract за агент

Всяка задача към implementation agent съдържа следния минимален contract:

```yaml
work_package: WP-40
requirement_ids: [WAL-003, WAL-017, SRV-001, SRV-002]
acceptance_ids: [ACC-002, ACC-016]
baseline_ref: <reviewed commit containing versions.lock>
owned_paths: []
forbidden_paths: []
inputs: []
outputs: []
verification_commands: []
evidence_outputs: []
blocking_decisions: []
```

`baseline_ref` е immutable Git commit. Agent не обновява dependency, правен
mapping или protocol profile като страничен ефект на feature задача.

## Definition of Ready

С изключение на bootstrap `WP-00`, work package е `READY`, само ако:

- всички requirement и acceptance IDs съществуват и coarse parent groups са
  разбити така, че една задача/status да не скрива независимо задължение,
  provenance или partial implementation;
- source-of-norm и exact versions са записани в controlled baseline;
- blocking P0 decisions имат прието решение или изрично synthetic substitute;
- input/output contracts и owner на всяко поле са определени;
- allowed/forbidden paths не се застъпват с друг активен agent;
- има positive, negative, privacy и failure-path acceptance tests;
- очакваните evidence artefacts и reviewer role са известни;
- test data са synthetic, освен ако DPIA и legal authority изрично разрешават
  друго.

## Agent execution protocol

```mermaid
sequenceDiagram
    participant C as Coordinator
    participant A as Implementation agent
    participant V as Verification agent
    participant H as Human/CAB/DPO gate

    C->>A: Frozen task contract + baseline_ref
    A->>A: Inspect owned paths and dependencies
    A->>A: Implement + local tests + evidence draft
    A-->>C: Conventional Commit + changed contracts + risks
    C->>V: Independent verification at exact commit
    V-->>C: Test results and traceability update proposal
    alt legal/security/certification decision required
        C->>H: Decision request with alternatives and evidence
        H-->>C: Approved decision or explicit blocker
    end
    C->>C: Merge only after gates pass
```

Implementation agent не маркира собствената си работа `COMPLIANT` и не е
независим reviewer. Той може да достигне `IMPLEMENTED`; отделен verification
agent може да предложи `VERIFIED`; правният/CAB/DPO gate остава човешки или
формално делегиран.

## Contract и ownership правила

1. Само `WP-00` променя shared protocol/data contracts по подразбиране.
2. Feature agent може да предложи contract change, но я отделя в самостоятелен
   commit и записва всички consumers.
3. Един path има точно един активен owner. Cross-cutting промяна се разделя на
   contract commit и последващи consumer commits.
4. Няма скрити fallbacks, demo credentials, production secrets или
   unversioned remote schemas.
5. Не се имплементира собствена криптография. Използваната библиотека и нейният
   profile са част от `baseline/versions.lock` и SBOM.
6. Failure path е част от feature-а, а не отделен backlog: timeout, cancel,
   replay, stale status, partial commit и dependency outage имат deterministic
   result.
7. Ново изискване или отклонение първо променя specification/traceability, след
   това implementation.

## Commit и review правила

Използват се Conventional Commits с ясен scope:

```text
docs(spec): clarify PID activation requirements
feat(wallet): add local transaction history export
feat(rp-registry): validate signed intended-use records
test(qes): reject replayed authorization evidence
fix(status): avoid stable subject lookup keys
chore(baseline): pin PID rulebook profile
```

Един commit носи една reviewable промяна. Generated evidence, dependency pin и
feature code не се смесват, освен ако reproducible build изисква атомарността.

## Human decision gates

Следните решения не се делегират мълчаливо на implementation agent:

- институционални роли, legal mandate и controllers/processors;
- lawful basis, retention и реални лични данни;
- certification boundary и приемане на CAB findings;
- trust anchors, production keys и key ceremony;
- QTSP договор, free-QES entitlement и liability;
- отклонение от приложим акт, ARF или пинован стандарт;
- production incident suspension, withdrawal или public notification.

## Integration order

Първо се изпълнява bootstrap `WP-00`. След reviewed baseline и замразяване на
shared contracts `WP-10`, `WP-20`, `WP-21`, `WP-30`, `WP-40` и `WP-50` могат да
се изпълняват в паралелни worktrees според graph-а. `WP-60`, `WP-70` и `WP-80`
интегрират тези вертикали; `WP-90` проверява целия result, преди `WP-99` да
създаде release candidate.
