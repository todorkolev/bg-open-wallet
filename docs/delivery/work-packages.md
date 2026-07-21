# Implementation work packages

[← Изпълнение и assurance](README.md) · [Wiki начало](../README.md)

> **Статус:** planning model за бъдеща multi-agent имплементация
>
> Feature task или independently owned work-package slice не се стартира, ако
> приложимият domain-specific readiness projection по-долу не е изпълнен. Един
> package може да движи готовите си slices, докато отделен decision-gated final
> pass остава unassigned. `WP-00` е semantic foundation package: първият му
> independently reviewed semantic-foundation milestone съдържа controlled
> baseline, candidate contracts/profile и deterministic reference traces и
> отключва `WP-10`. След `WP-10 build-foundation READY` същият `WP-00` owner
> довършва executable oracle/simulator slice под `packages/testkit/`; целият
> `WP-00` не е prerequisite за старта на `WP-10`. Двата owner-а не пишат
> едновременно по shared root paths.

Тази страница разделя целевото решение на независимо притежавани промени.
Първият pilot release profile е интеграционен етап, а не граница на target
архитектурата. Независимото ownership позволява ясни task граници; първият lean
agent runtime ги изпълнява serial, по една implementation задача наведнъж.

`READY` не е общ status за всички артефакти. Readiness projection-ът е
изпълнен само когато:

| Input domain | Изискван gate |
|---|---|
| Requirement/control | independently testable atomic control, canonical owner/test и evidence status поне `PLANNED`; conjunctive parent без children не минава gate-а |
| Controlled baseline/profile | приложимите source, version и conformance gates са `APPROVED`, не `PENDING`/`NOT_ASSESSED` |
| Governing question | status `DECIDED` и linked accepted `DEC-###`; decision `READY` означава готовност за решение, не прието решение |
| Interface contract | contract status `READY`: reviewed artifact, exact profile, owner и passing contract tests |
| Work-package task/slice | всички горни gates, приложими за този independently testable slice, плюс Definition of Ready са изпълнени |

Временен Q-default не минава нито един от тези gates. Само `WP-00` може да го
използва за documentation, schema/contract design и isolated synthetic fixtures.

## Dependency graph

```mermaid
flowchart LR
    WP00A["WP-00 semantic foundation"]
    WP00B["WP-00 executable onboarding testkit"]
    WP10[WP-10 Build and platform]
    B10{"WP-10 build-foundation READY"}
    WP20[WP-20 Android wallet]
    WP21[WP-21 iOS wallet]
    WP30[WP-30 Wallet activation and lifecycle]
    WP40[WP-40 PID and authentic sources]
    WP50[WP-50 RP registry and verifier]
    WP60[WP-60 Presentation, trust and status]
    WP70["WP-70 Conditional QES/payment and validation"]
    WP80[WP-80 Recovery, migration, support and incidents]
    WP90[WP-90 Evidence, security and operations]
    WP99[WP-99 Integrated pilot release]

    WP00A --> WP10
    WP10 --> B10
    WP00A --> WP00B
    B10 --> WP00B
    B10 --> WP20
    B10 --> WP21
    B10 --> WP30
    B10 --> WP40
    B10 --> WP50
    WP10 --> WP90
    WP20 --> WP60
    WP21 --> WP60
    WP30 --> WP60
    WP30 --> WP80
    WP20 --> WP80
    WP21 --> WP80
    WP40 -->|issuer reissuance and provenance dependency| WP80
    WP40 --> WP60
    WP50 --> WP60
    WP50 -->|payment-SCA RP/SDK dependency| WP70
    WP60 -->|trust/status/representation dependency| WP70
    WP50 -->|TS7 RP lookup dependency| WP80
    WP20 --> WP70
    WP21 --> WP70
    WP70 --> WP90
    WP60 --> WP90
    WP80 --> WP90
    WP90 --> WP99
```

`WP-00 semantic-foundation READY` е междинен milestone в `WP-00`: reviewed
controlled documentation, candidate shared schemas/profile, data-only scenario
manifests and deterministic reference traces. Той отключва `WP-10`, без да
твърди, че целият `WP-00` или executable onboarding lab е завършен. След
`WP-10 build-foundation READY` същият `WP-00` owner материализира semantic
oracle и protocol simulators заедно под `packages/testkit/onboarding/`; така
няма цикъл `WP-00 ↔ WP-10`.

`WP-10 build-foundation READY` е междинен, independently verified milestone,
не завършване на целия `WP-10`. Той изисква root Gradle/npm/Go workspaces,
`Makefile`, canonical devcontainer/DinD entry point, Backlog.md config,
canonical roles/skills, generated native
adapters с drift check, clean build, baseline lock consumption, минималния
GitHub Actions workflow и passing local/CI verification върху empty component
skeleton. Едва тогава активният manager може да dispatch-не `WP-20`–`WP-50`.
Production hosting, edge, backup/DR и Q-25-gated slices на `WP-10` продължават
отделно и не блокират feature development след този milestone.

## Work package catalog

| ID | Резултат | Primary ownership | Основни gates |
|---|---|---|---|
| <a id="wp-00"></a>`WP-00` | first a headless semantic foundation with exact-pinned baseline, linked-upstream governance, decomposition, candidate shared schemas, provider-neutral onboarding profile and reference traces; after the WP-10 build foundation, versioned semantic oracle, protocol simulators and negative fixtures | `baseline/`, `scripts/`, `upstream/`, `packages/contracts/`, `packages/testkit/`, `packages/policy-model/` | M0; explicit semantic-foundation milestone before WP-10; child-control traceability; contract review; `GOV-004` exact enabled-profile suites and executable disabled-profile gates; synthetic profiles never unlock feature packages |
| <a id="wp-10"></a>`WP-10` | възпроизводими build, CI, SBOM/licence/provenance, release-controller candidate inputs, runtime/edge foundation и platform backup/DR mechanics | root `AGENTS.md`, `CLAUDE.md`, `Makefile`, Gradle wrapper/settings/version catalog and `gradle/`, npm workspace/lock, Go workspace; `automation/`, `backlog/`, `.devcontainer/`, `.agents/`, `.claude/`, `.codex/`, `.github/`, `infra/platform/local/`, `infra/platform/staging/`, `infra/platform/pilot/`, `infra/platform/production/`, `infra/platform/edge/`, `infra/platform/backup-dr/` | V1; `GOV-001`/`ACC-026` source-and-licence disposition; producer-side `SUP-001` inputs and `ACC-015`/`ACC-043`/`ACC-058`; clean build and exercised restore; full ACC-014 release inclusion/checkpoint/witness verdict remains WP-90/WP-99; production zones remain blocked until Q-25 |
| <a id="wp-20"></a>`WP-20` | Android wallet shell, secure storage и общ wallet-domain contract | `apps/android-wallet/` | WAL requirements; `ACC-066` Android backup/screen/clipboard/export-residue slice; platform security tests |
| <a id="wp-21"></a>`WP-21` | iOS wallet shell, secure storage и общ wallet-domain contract | `apps/ios-wallet/` | WAL requirements; `ACC-066` iOS backup/screen/clipboard/export-residue slice; platform security tests |
| <a id="wp-30"></a>`WP-30` | onboarding, optional Wallet Unit Service, wallet-unit activation, WUA/WIA/KA, lifecycle и validation mechanisms | `services/wallet-provider/`, `services/wallet-unit-services/` | ACC-001/008/038/039/044/055/056; ACC-011 only when the matching disabled-by-default `CAP-050` WUA type is enabled; Q-13/DEC-013 blocks the final multiple-unit pass; Q-29 gates account/recovery bootstrap; SVC-WUS remains disabled until its privacy/certification/degraded-mode gate; `CTR-043` device evidence, independent recovery authentication, LoA-High-certified WSCA/WSCD evidence and per-keystore KA/key-control matrix |
| <a id="wp-40"></a>`WP-40` | canonical PID и generic attestations, authoritative-source/proofing/matching, issuance, approved ordinary reissuance, activation и revocation; cross-component onboarding test orchestration without taking consumer/component ownership | `services/pid-provider/`, `services/attestation-provider/`, `adapters/authentic-sources/`, `adapters/identity-proofing/`, `adapters/identity-matching/`, `integration/onboarding/`, `integration/attestation/` | ACC-002/016/019/039/046/054/059; ACC-011 only when the matching disabled-by-default `CAP-050` PID type is enabled; Q-06 selects proofing/activation owner and contract, Q-29 gates any account confirmation; separately pinned PID versus generic-attestation trigger/rulebook policies; positive applicable-proofing/source/key transaction binding, orthogonal issuer/unit/activation lifecycle, negative/remediation, matching and QEAA gates |
| <a id="wp-50"></a>`WP-50` | RP/provider registration, TS2/TS11 catalogues, verifier backend/reference app/RP SDK, signed registry data и separate certificate-provider contracts | `apps/verifier/`, `services/verifier/`, `services/rp-registry/`, `services/provider-registry/`, `services/catalogue/`, `adapters/rp-access-ca/`, `adapters/rp-registration-ca/`, `adapters/provider-notifications/`, `packages/rp-sdk/`, `integration/verifier/`, `integration/provider-registry-catalogue/` | ACC-003/004/005/020/025/040/047/048/051/052/053/062/063/067/069; provider/registrar authority, request-manifest, intermediary-zero-persistence and controller/processor gates; CA keys remain outside registry custody |
| <a id="wp-60"></a>`WP-60` | online/proximity/browser/W2W/combined/ZKP/representation presentation, local history, trust/status и pseudonyms | `services/trust-publication/`, `services/status-service/`, `integration/presentation/` | ACC-003–007/017/018/024/027/028/030/032/036/039/047/048/049/051/063/064; transcript-collusion and no-phone-home gates; Q-26 blocks W2W completion; conditional capabilities require disabled-gate tests |
| <a id="wp-70"></a>`WP-70` | core validation report plus disabled-by-default future external-QES enrollment/signature, qualified seal, qualified preservation and payment-SCA slices; QTSP transparency is independently conditional | `adapters/qtsp/`, `adapters/payment-sca/`, `services/validation-service/`, `integration/qes/`, `integration/payment-sca/` | Active V1 runs only the applicable validation slice and proves external QES disabled. Future V1-B requires at least two independently accepted external providers, equal admission criteria, neutral explicit user choice and no switch/downgrade; WAL-027/WAL-032/WAL-035, SRV-032; ACC-009/010/032/034/037/038/050/060/061 only for selected domain profiles and otherwise their disabled/gate results; ACC-011 only when the matching disabled-by-default `CAP-050` QES/qseal type is enabled; ACC-031 only if `DEC-011` enables it; consumes WP-50 RP/payment-SCA and WP-60 trust/status/representation contracts; evaluated SAD/SAM enforcement, DEC-020 optional legacy-evidence disposition, typed seal/mandate and `CTR-041` preservation gates plus pinned CSC/ETSI/TS12 profiles |
| <a id="wp-80"></a>`WP-80` | independent self-care/lost-device recovery, migration/export, TS7 erasure, notifications, support/DPA и regulatory incident orchestration | `apps/selfcare-portal/`, `services/incident-orchestration/`, `adapters/notifications/`, `adapters/incident-notifications/`, `adapters/support-reporting/`, `integration/recovery-migration-incidents/` | ACC-008/019/022/023/044/045/055/057/066/068/069; consumes WP-40 issuer-owned reissuance/provenance contracts without taking PID/EAA issuance ownership; Q-13 gates multi-unit recovery; ACC-031 only if DEC-011 enables it; Q-27 gates migration; rights orchestration keeps only status/reference and authority decisions remain external |
| <a id="wp-90"></a>`WP-90` | core release transparency/witness gate, production IAM/keys/observability/evidence assurance, threat models, privacy controls and recovery runbooks/tests; identity-adjacent transparency types remain conditional | `services/transparency-service/`, `services/witness-service/`, `docs/evidence/artifacts/`, `docs/threat-models/`, `docs/data-inventories/`, `infra/iam/`, `infra/key-management/`, `infra/observability/`, `infra/evidence/`, `integration/control-plane/` | full ACC-012/014 release checkpoint/witness evidence; ACC-011/013/070 only for enabled identity-adjacent `CAP-050` types; ACC-015/021/026/029/032/033/035/038/040–043/058/062/065/068/069; DPIA, processing-manifest, metadata-canary and delete-after-restore evidence; V7–V9; no universal admin/key/audit boundary; verifies `OPS-PLATFORM` restore without sharing path ownership |
| <a id="wp-99"></a>`WP-99` | интегриран release candidate и handoff pack | `integration/release/`; без component ownership | всички приложими `ACC-001`–`ACC-070`; conditional/future capability има disabled/gate test; independent legal, privacy and technical review |

`WP-10 → WP-90 → WP-99` is intentionally acyclic. `WP-10` owns the build and
release-controller producer mechanics and emits an exact candidate manifest,
SBOM/licence/provenance and evidence references. `WP-90` independently supplies
the `SVC-TLOG`/`SVC-WIT` inclusion, checkpoint and witness gate required by
`ACC-014`; it does not rebuild or promote the candidate. `WP-99` consumes both
outcomes and performs the integrated distribution/handoff decision. Likewise,
`WP-30`, `WP-40` and `WP-70` do not depend on transparency unless their
separately gated `CAP-050` event type is enabled.

Shared-root ownership е изчерпателно: `WP-00` притежава `baseline/` и shared
contract/testkit/policy source; `WP-10` притежава root
build/workspace/verification files, agent-delivery automation и GitHub
configuration. Onboarding oracle/simulator semantics live only under
`packages/testkit/onboarding/`. Feature WP
не редактира тези paths директно: предлага отделен commit към съответния owner,
след което променя своя consumer path. Няма foundation handoff на един и същ path
и няма паралелен owner.

Таблицата описва и текущите shared agent-delivery paths, и бъдещите product
paths. Automation/backlog tooling-ът сам по себе си не създава campaign;
създаването на product implementation directories продължава да се управлява
от M0 workspace decision и изричния implementation start.

`docs/architecture/adr/` и `docs/governance/decisions/` са human-controlled
shared record paths, а не feature-agent ownership. Промяна там се подава като
отделен architecture/decision commit и се интегрира от human owner след преглед
на засегнатите contracts и consumers. Каноничните wiki каталози около тях се
поддържат чрез същия review процес.

По време на `WP-00` human integration owner-ът е единствен active owner на
`docs/requirements/`, `docs/architecture/interfaces.md` и
`docs/evidence/traceability.csv`. `WP-00` agents предлагат atomic
requirement/control, contract и mapping changes, но human integration owner-ът ги интегрира
като отделни controlled-document commits. След baseline freeze `WP-90` поема
evidence artefact/store work само под `docs/evidence/artifacts/`, а
registry/schema changes остават human-controlled; feature agents и independent
reviewers връщат само reviewable proposals и immutable evidence outputs.

`integration/` директориите съдържат orchestration, cross-component contracts и
tests, а не втори owner на component code или reusable testkit assets. Shared
oracles, fixtures, manifests and simulators остават в owning package. Consumer
commits в mobile apps за `WP-60`, `WP-70` и `WP-80` остават собственост на
`WP-20`/`WP-21`; consumer промените в Wallet Provider остават собственост на
`WP-30`. Integration owner-ът ги разделя в последователни commits, за да няма
едновременно ownership върху един path.

## Onboarding implementation track

[Onboarding implementation plan](onboarding-implementation-plan.md) дефинира
`G0`–`G6` за semantic freeze, synthetic contracts/lab, mobile vertical slice,
provider sandbox, real-data/pre-production и production admission. Gates са
bounded subtrack, а не нови stable `WP-*` identifiers.

| Onboarding slice | Existing work-package integration point |
|---|---|
| G0–G1 — decisions, contracts, synthetic profile, manifests and reference traces | `WP-00`; its headless semantic-foundation milestone unlocks WP-10; unresolved Q/contract remains blocked |
| G2 — executable semantic oracle and protocol simulators | `WP-00`; materialised together under `packages/testkit/onboarding/` after the WP-10 build foundation; exact testkit/contract/profile versions live in manifests and released artefacts |
| G3 — Android/iOS + self-care → Wallet Provider → PID synthetic vertical slice | consumer code остава `WP-20`/`WP-21`; account/Wallet Unit semantics са `WP-30`; proofing/source/PID semantics и `integration/onboarding/` test orchestration са `WP-40`; independent self-care/lost-unit consumer остава `WP-80` |
| G4 — provider sandbox | exact adapter остава `WP-40` за proofing/source и съответният mobile `WP-20`/`WP-21` за `CTR-043`; shared contract/profile change се връща към `WP-00` |
| G5–G6 — real-data/pre-production/production evidence | `WP-90` проверява privacy/security/operations evidence; `WP-99` взема integrated release decision без да relabel-ва synthetic/sandbox result |

До G0/G1 няма feature implementation permission. Няма one-off provider branch,
production `mock=true` или automatic simulator fallback; provider profile-ът
заменя само adapter/configuration слоя и минава същата portable suite.

## Own-QTSP implementation track

[Поетапният план за собствен QTSP](qtsp-implementation-plan.md) дефинира
release profiles `V1-A UEP_ONLY`, `V1-B UEP_EXTERNAL_QTSP`,
`V2 OWN_QTSP_CANDIDATE` и `V3 OWN_QTSP_PRODUCTION`, както и delivery
workstreams `QTSP-00`–`QTSP-80`. Те са bounded subtrack, а не нови stable
`WP-*` identifiers и не променят catalog/count-а по-горе.

| Own-QTSP slice | Existing work-package integration point |
|---|---|
| `QTSP-00`–`QTSP-10` — scope, allocation, normative baseline и contracts | `WP-00`; G0 решава component/contract allocation преди stable IDs или permanent implementation paths |
| `QTSP-20`–`QTSP-40` — security design, certified-product qualification и isolated candidate | conditional QES slice на `WP-70`, с `WP-10` build/runtime inputs; production `V1-A`/`V1-B` routing не се променя |
| `QTSP-50`–`QTSP-70` — independent evidence, CAB/supervisory path и production operations | `WP-90`; engineering или CAB-preparation success не разрешава qualified claim |
| `QTSP-80` — staged rollout, migration, rollback и lifecycle | `WP-99`, само след всички formal и operational gates за exact service/configuration |

До G0 сегашната 38-component/20-integration allocation остава непроменена:
`V1-B` използва external `ADP-QTSP`/`EXT-QTSP` boundary, `V2` е изолиран
candidate без production claim, а `V3` не се активира преди independently
verified qualified-status, trusted-list, QSCD/configuration и production
readiness evidence.

## Component repository contract

Всеки компонент ТРЯБВА да има `COMPONENT.yaml` със:

- owner и backup owner;
- source/upstream и license;
- runtime и pinned toolchain;
- public/internal interfaces;
- data classes и retention;
- secrets/keys;
- trust assumptions;
- dependencies и consumers;
- verification commands;
- threat-model path;
- deployment profile;
- current status и known deviations.

Общите задължителни component files са:

```text
README.md
COMPONENT.yaml
CHANGELOG.md
LICENSE / NOTICE
SECURITY.md
THREAT_MODEL.md
data-inventory.yaml
VERIFICATION.md
adr/
tests/
```

Interface artefact-ът е **kind-specific**, а не фиктивен универсален API файл:

| Component kind | Задължителен interface/source artefact, когато е приложим |
|---|---|
| Project-owned business HTTP service или adapter | reviewed OpenAPI 3.1 `api/openapi.yaml` over HTTPS/JSON; gRPC/protobuf не е допустим project transport |
| External-protocol adapter | exact official binding; protobuf/service definition се допуска само когато външният договор го изисква изрично или accepted ADR pin-ва binding-а |
| event producer/consumer | `api/asyncapi.yaml` и/или versioned event JSON Schema |
| mobile/web application | protocol/client bindings, deep-link/intent/reader and OS/WSCA/WSCD manifest; не се изисква несъществуващ server OpenAPI |
| shared package/SDK | package manifest, exported API/type/schema sources, compatibility and consumer fixtures |
| platform/operations component | infrastructure-module interface, policy/configuration schemas, runbook and health/reconciliation contract |
| pure UI/reference tool | navigation/input/output and external-boundary contract plus deterministic test fixtures |

Всеки declared `CTR-*` трябва да сочи точния kind-specific artefact и version;
ако component няма network/event interface, `COMPONENT.yaml` записва `none` с
обосновка вместо празен `openapi.yaml`/`asyncapi.yaml`.

Целевите component paths са в
[Architecture](../architecture/README.md#целева-workspace-структура), а shared
interface contracts са в
[Interfaces and contracts](../architecture/interfaces.md).
Каноничният [implementation technology
baseline](../architecture/implementation-technology-stack.md) е единственият
product-allocation authority за нова implementation. Това не прави
автоматично задача `READY`: applicable exact source/version/digest,
licence, security, contract и conformance gates остават задължителни.
Агентът не може да замества selected product family, да избира
непинован artefact или да активира disabled release capability.

## Task contract за агент

Всяка task instance се създава и променя само чрез публичните Backlog.md CLI
полета и секции; няма custom YAML/run/schema модел:

| Backlog.md поле/секция | Съдържание |
|---|---|
| title, type, labels, milestone, dependencies | bounded outcome, work package и dependency graph; `controlled-change` само за manager-executed control-path task |
| Description | unabridged controlled IDs, optionally grouped by textual labels such as `requirement_ids:`, `acceptance_ids:` and `contract_ids:` (not custom front matter), plus exact `Blocking decisions: none` or `Blocking decisions: Q-..` line |
| References | точните текущи `docs/`/`baseline/` файлове и anchors |
| Modified files | позволените project-relative worker paths |
| Acceptance Criteria / Definition of Done | observable result и приложимите verification/evidence gates |
| Implementation Plan | конкретният подход за текущата задача |
| Implementation Notes | monotonic attempt, worker branch и verification commands/results |
| Final Summary | exact `Attempt`, `Assigned base`, `Candidate commit`, `Reviewed candidate`, `Review verdict`, `Verification result` и `Integration commit` evidence lines |

Използват се `automation/bin/backlog task create` и `task edit` с `--ref`,
`--modified-file`, `--ac`, `--dod`, `--plan`, `--notes` и `--final-summary`.
Manager-ът никога не използва task `archive` или `complete`, защото те могат да
скрият работа или да прескочат evidence-bearing `task edit` прехода.

Manager-ът първо commit-ва active-task checkpoint `A` и едва тогава прочита
неговия SHA като base; `A` не може да се self-reference-не в самия checkpoint.
Final Summary записва `Assigned base: A` след exact candidate integration. Ако текущите
canonical docs се променят, manager-ът replans remaining work вместо да избира
стара documentation версия. Agent не обновява dependency, правен mapping или
protocol profile като страничен ефект на feature задача.

## Agent autonomy boundary

Агент може самостоятелно да променя компонент само когато:

- входният contract е пинован;
- acceptance criteria са машинно проверими;
- няма промяна на trust boundary, legal interpretation, cryptographic profile
  или public API major version;
- тестовите данни са synthetic;
- промяната не изисква production secret или институционален достъп.

Промяна извън тези граници създава ADR/decision request и не се „довършва“ чрез
скрито допускане.

## Verification interface

Всеки компонент излага следните root targets, директно или чрез wrapper:

```bash
make bootstrap
make format-check
make lint
make unit-test
make contract-test
make integration-test
make security-test
make sbom
make provenance
make verify
```

`make verify` е non-interactive, deterministic и връща non-zero при failure.
Няма тест, който зависи от лични данни, production account или ръчно натискане
в UI. Manual tests са отделни и генерират подписан result record.

## Definition of Ready

Каноничният checklist с устойчиви `DOR-###` identifiers е в
[Definition of Ready и Definition of Done](quality-gates.md#definition-of-ready).
Той не се дублира в work-package graph-а или в конкретни task instances.

## Definition of Done

Каноничният checklist с устойчиви `DOD-###` identifiers е в
[Definition of Ready и Definition of Done](quality-gates.md#definition-of-done).
`DONE` не установява compliance или certification status.

## Agent delivery protocol

Оперативният lifecycle се поддържа еднократно в
[`automation/`](../../automation/README.md): един main-session manager,
един serial Backlog.md task-scoped worker, independent reviewer и deterministic
gates. Campaign `HEAD` остава на active checkpoint `A`, докато descendant
candidate `C` бъде validated и reviewed; няма pre-integration `Review` commit.
При `PASS` manager-ът fast-forward-ва точно `A → C` и след това commit-ва
`Done`/evidence state. При interruption review-ът се повтаря.
Изричното user start request е единствената нормална campaign approval граница;
след нея няма per-task approvals.
Worker claim не установява reviewer `PASS`, task `DONE`, campaign `COMPLETE` или
traceability/compliance статус. `IMPLEMENTED`, `VERIFIED` и `COMPLIANT` остават
отделни evidence namespaces; правният/CAB/DPO gate остава човешки.

## Contract и ownership правила

1. Само `WP-00` променя shared protocol/data contracts по подразбиране.
2. Feature agent може да предложи contract change, но я отделя в самостоятелен
   commit и записва всички consumers.
3. Един path има точно един активен owner. Cross-cutting промяна се разделя на
   contract commit и последващи consumer commits.
4. Използваната crypto library и нейният profile са част от
   `baseline/versions.lock` и SBOM.
5. Failure path е част от feature-а, а не отделен backlog: timeout, cancel,
   replay, stale status, partial commit и dependency outage имат deterministic
   result.
6. Ново изискване или отклонение първо променя requirements/traceability, след
   това implementation.

## Забранени агентни анти-модели

- нов crypto protocol или „по-проста“ JWT схема вместо пинования стандарт;
- копиране на production-like personal data в fixtures;
- floating dependencies или unpinned containers;
- заобикаляне на failing security test;
- mock, който остава активен в release profile;
- „temporary“ admin bypass;
- direct DB integration между services;
- one-off provider branch вместо plug-in contract;
- telemetry, добавена без data inventory;
- твърдение за compliance само защото happy path работи.

## Commit и review правила

Използват се Conventional Commits с ясен scope:

```text
docs(requirements): clarify PID activation requirements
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

Първо се изпълнява semantic foundation `WP-00`, след това build-foundation
slice-ът на `WP-10`. Само след independently verified
`WP-10 build-foundation READY` `WP-20`, `WP-21`, `WP-30`, `WP-40` и `WP-50`
могат да се изпълняват в паралелни worktrees; останалите platform slices на
`WP-10` продължават независимо. `WP-60`, `WP-70` и `WP-80` интегрират тези
вертикали; `WP-90` проверява целия result, преди `WP-99` да създаде release
candidate.
