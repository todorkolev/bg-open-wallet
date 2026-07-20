# Драфт: agent-driven имплементация и автоматизация

> **Статус:** MATERIALIZED AS R0 CANDIDATE — GOVERNANCE ADOPTION PENDING;
> design history and rationale only
>
> **Версия:** 0.9
>
> **Snapshot:** 20.07.2026 г.
>
> **Обхват:** конкретен operating model, инструменти, repository
> организация, agent delivery orchestration, human gates и поетапно приемане

[← Работни драфтове](README.md) ·
[Development environment](development-environment-and-agent-isolation.md) ·
[Canonical technology stack](../architecture/implementation-technology-stack.md) ·
[Canonical agent delivery automation](../../automation/README.md)

Този документ запазва rationale-а на първоначалния работен план. Той не е
project policy или runtime инструкция. Материализираният R0 candidate за
lifecycle, roles, schemas, recovery и qualification е в
[`automation/`](../../automation/README.md), а бъдещото mutable state е само в
[`backlog/`](../../backlog/README.md). Формалното governance adoption и
activation остават отделни стъпки.
Текущият materialized contract използва content-addressed
`spec_snapshot_digest`, произведен от `tools/spec_bridge/`, вместо да дублира
specification/baseline/assurance refs във всеки task и run.

Към този snapshot R0 control-plane проверките за отделен BOOTSTRAP scope,
readiness, Git/result/review/evidence/task-DoD facts, lifecycle/completion,
end-to-end contract closure и exact human authorization са материализирани
read-only. Runtime-ът остава `UNSELECTED`,
environment-ът `UNQUALIFIED`, activation lock-ът `LOCKED`, а `backlog/` не
съдържа plan, task, run или campaign state.

Следващият activation-locked tranche добавя provider-neutral manager core за
exact committed-fact composition, local `flock`/atomic primitives,
checkpoint-before-invocation interface и read-only reconciliation/recovery
planning. Това не е избран provider, operational state writer, real dispatch,
integration/push/relaunch или qualification evidence; write boundary-ът
остава hard-blocked.

Като оригинален draft този документ **не е разрешавал**:

- създава `backlog/tasks/`, `backlog/runs/`, manager instructions, worktrees
  или operational task state;
- променя Definition of Ready, Definition of Done или merge policy;
- дава credentials, write access или право за автоматичен merge;
- отключва feature implementation преди приложимите baseline, contract и
  human-decision gates;
- заменя controlled requirements, acceptance criteria, contracts, решения или
  evidence records.

## 1. Цел и критерии за успех

Целта е, след формално замразяване на приложимите requirements, decisions,
contracts, acceptance criteria и baseline, агентната система да може автономно
да изпълни целия предварително определен implementation scope в продължение на
няколко дни: да планира и подрежда задачите, имплементира, тества, независимо
верифицира, поправя, интегрира и произведе evidence без обичайна човешка
намеса и без да измисля нови продуктови, правни, security или protocol
решения.

Предложеният модел трябва да осигури едновременно:

1. traceability от source и requirement до код, тест и evidence;
2. точно един owner на всеки активен write scope;
3. deterministic readiness и verification проверки извън езиковия модел;
4. изолиран execution context за всяка задача;
5. независима проверка на точния commit;
6. човешки контрол върху необратими, нормативни и високорискови решения;
7. възстановяване след crash, retry или частично изпълнение без двойно
   приемане или интегриране на резултат; повторение на bounded attempt е
   допустимо;
8. постепенно увеличаване на автономността само след измерен успешен пилот;
9. многодневна работа върху една машина/implementation container, която
   преживява worker/manager process restart и container recreation чрез
   persistent workspace и Git checkpoints; host recovery зависи от provider
   contract;
10. еднозначен краен резултат без прикриване на residual scope като успех.

Максимално автономното unattended implementation е целевото крайно състояние.
То не включва право да се променя замразената спецификация или baseline, да се
вземат нормативни или институционални решения, да се използват production
credentials, да се промотира в production или да се заявява `COMPLIANT`, освен
ако тези действия не са изрично разрешени чрез отделна policy.

Термините в тази цел са проверими спрямо immutable schema-v4 run tuple
`(run_id, campaign_branch, spec_snapshot_digest, scope_kind, scope_digest,
manifest_digest)`. При `RELEASE` manifest-ът допълнително pin-ва
`release_profile_id`; при `BOOTSTRAP` то е `null`. Snapshot-ът съдържа exact
specification, baseline и assurance-policy refs; те не се дублират като
самостоятелни task/run полета:

| Термин | Operational значение |
|---|---|
| `AUTONOMOUS` | Няма нормална човешка намеса между `ACTIVATE` и terminal state; emergency stop остава достъпен. |
| `EVERYTHING` | Всички и само елементите в immutable run manifest-а; не бъдещи, неописани или извън-scope изисквания. |
| `CORRECT` | Task acceptance, independent verification и global integration, conformance, security и resilience gates са зелени върху точни commits. |
| `COMPLETE` | 100% от manifest scope-а има traceability до implementation, test и evidence и final exact commit е независимо проверен. |

Това не е обещание за абсолютна безгрешност. Защитимият резултат е един от
следните: `COMPLETE` по горната дефиниция, `BLOCKED` с изчерпателен residual
manifest или `ABORTED`. Частичен резултат никога не се представя като
`COMPLETE`.

## 2. Канонични източници, които предложението не променя

При противоречие този драфт винаги отстъпва на каноничния източник.

| Предмет | Каноничен източник |
|---|---|
| Source pins и change control | [`baseline/`](../../baseline/README.md) |
| Controlled requirements | [Requirements](../requirements/README.md) |
| Acceptance tests | [Acceptance criteria](../requirements/acceptance-criteria.md) |
| Target architecture и workspace | [Architecture](../architecture/README.md) |
| Protocol и service contracts | [Interfaces and contracts](../architecture/interfaces.md) |
| Component boundaries | [Component catalog](../components/README.md) |
| Task-contract policy/schema, autonomy, readiness, verification и ownership | [Implementation work packages](../delivery/work-packages.md) |
| Decisions и open questions | [Decision register](../governance/decision-register.md) |
| Risks | [Risk register](../governance/risks.md) |
| Traceability и evidence | [Evidence workspace](../evidence/README.md) |

По-специално, този документ не дублира task-contract policy, Definition of
Ready, Definition of Done, execution protocol, ownership правилата или human
gates от implementation work packages. След активиране на модела конкретният
`backlog/tasks/<task_id>.md` е каноничната task instance: той реферира frozen
requirements/contracts и съдържа immutable semantic section плюс mutable
execution state. Едни и същи instance values не се поддържат паралелно и в
work-package документа. Този драфт предлага operational envelope около тях.

## 3. Изходна позиция

Проектът вече има:

- Git-native Markdown документационна йерархия и controlled baseline;
- requirement и acceptance каталози;
- target modular-monorepo структура;
- component и integration dossiers;
- contract register и work-package dependency graph;
- task contract и изрични agent autonomy boundaries;
- docs и upstream validators.

Това означава, че не е необходим втори specification framework, remote issue
tracker или workflow database. Необходимо е да се добави само repo-local
operational слой, след като каноничните договори станат достатъчно готови за
изпълнение.

Post-`WP-00` feature задача не трябва да се стартира само защото има свободен
агент. Тя се отключва единствено от приложимата Definition of Ready и
достатъчно зрели contract records.

### 3.1 `SPEC_FROZEN` gate

„Документите са фиксирани“ трябва да бъде machine-checkable състояние, а не
субективна преценка. Преди създаване на run manifest preflight validator-ът
трябва да потвърди поне:

- release profile-ът и всички приложими baseline gates са одобрени;
- всеки приложим `Q-##` има accepted `DEC-###`;
- всеки приложим `CTR-*` е `READY` и сочи versioned contract artefact;
- coarse requirements са разбити на достатъчно atomic child controls;
- всеки atomic control има owner, component, test oracle, synthetic fixtures
  и evidence output;
- всяка capability е еднозначно `ENABLED` или `DISABLED`, а не `CONDITIONAL`
  или `PENDING`; `DISABLED` изисква explicit negative acceptance gate;
- външните dependencies, source inputs и контролируемите toolchain/job images
  са immutable pinned; provider-managed host image/Xcode/SDK identity се
  записва и policy-check-ва, когато digest pin не е възможен;
- task graph-ът покрива точно release scope-а и е ацикличен; задачи със
  застъпващи се write scopes са dependency-ordered и никога не се dispatch-ват
  едновременно;
- няма manual-only acceptance или decision gate вътре в unattended campaign;
- generated manifest digest-ът и разрешената assurance policy са човешки
  одобрени преди `ACTIVATE`.

След `ACTIVATE` каноничните docs и baseline са read-only за run-а. Открита
неяснота или противоречие задава `state: BLOCKED` и `failure_class:
SPEC_AMBIGUITY|SPEC_CONTRADICTION`, блокира само засегнатия dependency cone и
не се „поправя“ от feature worker. Одобрена промяна на spec или baseline
създава нова campaign generation с нов manifest digest.

### 3.2 Фиксирани deployment assumptions за agent campaign

Този план приема конкретно:

- една implementation машина, управлявана от provider;
- един implementation container върху нея;
- точно един активен Codex или Claude manager process/session;
- worker и reviewer сесии като локални процеси в отделни Git worktrees;
- repository checkout и worktrees върху persistent bind mount или volume;
- Git remote като off-container checkpoint/recovery boundary;
- automatic relaunch capability за R4 — предпочитано native agent/container
  lifecycle, а при липса на такава функция thin stateless lifecycle wrapper —
  само за process liveness;
  manual restart е допустим единствено в по-ниските qualification levels.

Няма multi-host agent execution, high-availability scheduler, concurrent
manager instances, distributed locking или външен task tracker. Всички agents
са в един provider/OS trust domain; worktree изолацията предотвратява normal
write conflicts, но не е security sandbox срещу злонамерен процес.

## 4. Предложен operating model

```mermaid
flowchart TD
    H["Human spec freeze"] --> D["Immutable run manifest<br/>docs, baseline и scope"]
    D --> V["Preflight compiler и readiness validator"]
    V --> Q["READY dependency graph"]

    Q --> C["Един Codex/Claude manager<br/>single authorized state writer"]
    C --> W["Worker agent<br/>отделен Git worktree и branch"]
    W --> P["Candidate commit<br/>tests и evidence claims"]
    P --> R["Independent reviewer<br/>clean worktree + deterministic gates"]
    R -->|"REWORK verdict"| C
    R -->|"PASS"| I["Manager прилага reviewed candidate<br/>и записва integration SHA"]
    I --> M["Manager обновява и push-ва<br/>Markdown тикета"]
    M --> C
    C -->|"Graph exhausted"| F["Whole-system completeness,<br/>conformance и security gate"]
    F -->|"Repairable finding<br/>inside frozen scope + budget"| C
    F -->|"100% closure"| RC["Verified release candidate"]
    F -->|"Spec/budget/unrecoverable residual"| B["BLOCKED + residual manifest"]
    RC --> A["Human release / compliance gate"]
```

Основни инварианти на предложението:

- всички implementation тикети и durable run transitions са Markdown файлове
  в Git; няма GitHub Issues или втори task database;
- една пишеща задача има един branch и един Git worktree върху единствения
  implementation host/container;
- един Codex или Claude manager е единственият authorized writer на
  централното Markdown task/run състояние;
- worker claim не може сам да установи reviewer verdict `PASS` или state
  `DONE`, нито да причини `COMPLIANT` claim;
- independent reviewer-ът проверява exact commit и не поправя същата работа;
- manager-ът проверява current `attempt`, allowed/forbidden paths и exact base
  преди интеграция; worker-ът не е authorized да пише в `backlog/`, campaign
  branch или protected `main`;
- repo-local deterministic validators са задължителната enforcement граница,
  не prompt-ът; remote CI не е tracker или state store, но става задължителен,
  ако run manifest-ът изисква gate, който не може да се възпроизведе локално;
- всеки run има immutable manifest с пълния scope и точните spec/baseline refs;
- manager-ът може да преподрежда graph-а и да отваря нов attempt за засегнат
  manifest task или предварително деклариран integration task, но не добавя
  нов scope/task ID след activation;
- reviewer failure връща задачата в автоматичен `REWORK` цикъл;
- блокирана задача спира зависимия subgraph, но независимите задачи
  продължават;
- reviewed task results се събират в изолиран campaign branch, без
  per-task Issue, pull request или human merge към protected `main`;
- след изчерпване на graph-а се изпълнява общ completeness и system assurance
  gate;
- run-ът завършва само като `COMPLETE`, `BLOCKED` или `ABORTED`;
- production access не се предоставя на implementation agents; push и
  integration authority остава само в manager boundary;
- след process/container restart нов manager реконструира състоянието от
  Markdown, Git branches/commits и verification evidence; не се възстановява
  точната вътрешна reasoning стъпка на прекъснатия agent;
- human gates за unattended run са изпълнени преди `ACTIVATE` или се прилагат
  върху получения release candidate, а не като нормални mid-run спирания.

Manager-only write е authorization и acceptance protocol, а не доказана
security containment граница в споделения OS/Git trust domain. Manager-ът
отхвърля forbidden diff, non-current attempt и непозволен branch result;
remote branch protection/разделени credentials са hard boundary само ако
реално са конфигурирани. Устойчивост срещу злонамерен worker е извън този
baseline и изисква отделен UID/credential или container/VM boundary.

Терминът **agent delivery orchestration** се използва вместо общото „control
plane“, защото в проекта `control plane` вече има production operational
значение. Тук orchestration е поведението на Codex/Claude manager-а плюс
deterministic repo checks, а не custom workflow service.

## 5. Избран минимален стек — без решение за активиране

| Технология | Точна роля | Статус в този драфт |
|---|---|---|
| Markdown тикети + Git | единствен каноничен task/run state, immutable spec refs, checkpoints, audit и recovery | `SELECTED TARGET MODEL` |
| Един implementation host/container | общ execution substrate за manager, workers, worktrees и local verification | `GIVEN / SELECTED` |
| Codex или Claude manager | чете dependency graph-а, claim-ва, dispatch-ва, reconciles, проверява и интегрира; логическа роля, не custom service | `SELECTED ROLE; PROVIDER NOT YET PINNED` |
| Native subagents/CLI/SDK според избрания agent | bounded worker, repair и reviewer сесии | `QUALIFICATION REQUIRED` |
| Git worktrees + task branches | паралелна файлова/Git изолация върху същия host; не се представя като security sandbox | `SELECTED` |
| Campaign branch + remote Git | интеграция без per-task human merge и off-container checkpoint при push | `SELECTED` |
| Root verification interface, Markdown schema и repo scripts | deterministic readiness, dependency, path, evidence и completion проверки | `SELECTED TARGET` |
| Existing Git remote | required off-container state/campaign checkpoint за R4 | `EXISTING / REQUIRED FOR R4` |
| Manifest-selected remote CI/runners + protected `main` и optional final PR | external verification за нелокални gates, publication и евентуален финален campaign review | `CONDITIONALLY REQUIRED; PR OPTIONAL` |
| Persistent workspace/bind mount | пази checkout, worktrees, retention-controlled cache и local staging при container recreation | `PROVIDER QUALIFICATION REQUIRED FOR R4` |
| Automatic relaunch capability | native agent/container lifecycle или thin stateless lifecycle wrapper; възстановява manager process, без task/run state | `PROVIDER QUALIFICATION REQUIRED FOR R4` |

Моделът е избран, но не се материализира или активира чрез този драфт. Exact
agent client/version, container image, persistent path, restart policy,
verification commands и credentials се pin-ват преди R0/R4 activation.
Manager-ът може да бъде една продължителна сесия или поредица от bounded
сесии; всяка нова сесия трябва да може да реконструира кампанията от Git.

### 5.1 Какво не се предлага на този етап

- OpenSpec или Spec Kit като втори specification source;
- GitHub Issues, GitHub Projects или друг remote task tracker;
- двупосочна синхронизация между Markdown и външен backlog;
- database или dashboard като втори източник на task/run истина;
- Backlog.md като отделен state model; ако по-късно се използва, той може да е
  само UI/CLI върху същите repo-local Markdown файлове;
- Beans, Task Master или BMAD като втори orchestration/process модел;
- OpenAI Symphony като runtime dependency; остава design reference, не
  паралелен scheduler/store;
- custom Node/TypeScript coordinator service, Temporal, dedicated coordinator
  PostgreSQL, OpenBao/SoftHSM за development-agent credentials или stateful
  task supervisor;
- native provider/container lifecycle е предпочитан; само ако той не може да
  стартира отново manager-а, малък stateless wrapper може да supervise-ва
  process liveness/backoff, но не пази queue, leases или task state;
- mandatory nested Moby/Compose, gVisor или model proxy само за agent
  orchestration; такъв контрол се добавя единствено след измерена нужда и ADR;
- отделно first-party repository за всеки target component;
- Bazel, Nx, Pants или друг тежък общ build orchestrator преди да са известни
  реалните implementation toolchains;
- автоматична промяна на security-, protocol-, legal- или trust decisions.
  Имплементация на предварително одобрено и замразено решение може да стане
  допустима едва в квалифициран R4 run.

Temporal/database или централен secrets broker за development-agent runtime-а
могат да бъдат разгледани наново само ако пилотът докаже конкретна необходимост
от multiple managers, multi-host execution, distributed locking, durable
fine-grained timers, non-idempotent external effects, recovery SLA отвъд
task-boundary replay или централизирано dynamic credential issuance за
agent-ите. Това не променя отделно избрания product OpenBao/SoftHSM stack.
Активирането на такава agent инфраструктура изисква отделен ADR,
source-of-truth migration и rollback.

## 6. Предложена repository организация

Следната структура разделя вече материализирания неактивен control plane от
бъдещите product directories. Драфтът не разрешава създаването на product
scaffold или operational state:

```text
bg-open-wallet/
├── AGENTS.md
├── CLAUDE.md                     # optional thin pointer към общите правила
├── Makefile
├── docs/                         # канонична спецификация
├── baseline/                     # source pins и change control
├── backlog/
│   ├── README.md                 # state semantics и single-writer rules
│   ├── snapshots/                # content-addressed frozen spec inputs
│   ├── scopes/                   # content-addressed READY RELEASE closure
│   ├── bootstrap-plans/          # reviewed preparation-only plans
│   ├── bootstrap-scopes/         # content-addressed READY BOOTSTRAP closure
│   ├── tasks/                    # един Markdown файл за task contract + state
│   ├── runs/                     # run Markdown: immutable manifest + mutable state
│   ├── records/                  # readiness/result/review/evidence/task-DoD records
│   └── schemas/                  # shared snapshot/scope boundary contracts
├── automation/
│   ├── spec/                     # lifecycle, authority, recovery и qualification
│   ├── roles/                    # provider-neutral role definitions
│   ├── skills/                   # manager/worker/reviewer procedures
│   ├── schemas/                  # Markdown front matter/result/evidence schemas
│   └── validators/               # stateless readiness, graph и completion checks
├── tools/spec_bridge/            # docs/baseline → immutable snapshot boundary
├── apps/
├── services/
├── adapters/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   └── policy-model/
├── integration/
├── infra/
├── .agents/skills/
│   ├── project-manager/
│   ├── implement-ticket/
│   └── review-ticket/
├── .codex/agents/
│   ├── worker.toml
│   ├── reviewer.toml
│   └── security.toml
└── .github/                       # optional remote verification/publication
    ├── CODEOWNERS
    └── workflows/verify.yml
```

First-party code остава в modular monorepo, докато конкретен компонент не
докаже независим owner, versioned public contract, release/deployment
lifecycle или отделна trust/failure boundary. Linked upstream repositories
остават read-only reference inputs, а не място за project implementation.

## 7. Предложен task envelope

Всеки implementation ticket е отделен Markdown файл с YAML front matter.
[Implementation work packages](../delivery/work-packages.md) определя общата
policy/schema, DoR и DoD; конкретният ticket файл е единствената канонична task
instance и не дублира mutable или semantic instance values другаде. Той
съдържа immutable semantic section и минималното durable execution state,
например:

```json
---
{
  "schema_version": 4,
  "kind": "task",
  "immutable": {
    "id": "BGOW-001",
    "run_id": "BGOW-RUN-001",
    "campaign_branch": "campaign/BGOW-RUN-001",
    "manifest_digest": "sha256:<immutable-run-manifest>",
    "task_contract_digest": "sha256:<immutable-fields-and-body>",
    "spec_snapshot_digest": "sha256:<frozen-spec-snapshot>",
    "scope_kind": "BOOTSTRAP",
    "scope_digest": "sha256:<compiled-scope>",
    "work_package": "WP-00",
    "obligation_ids": ["BOOT-001"],
    "component_id": "PKG-TESTKIT",
    "referenced_ids": ["PKG-TESTKIT", "WP-00"],
    "requirement_ids": [],
    "acceptance_ids": [],
    "contract_ids": [],
    "control_ids": [],
    "whole_release_gate_ids": [],
    "enforced_disabled_capability_ids": [],
    "applicable_dor_ids": ["DOR-011", "DOR-012"],
    "applicable_dod_ids": [
      "DOD-001", "DOD-002", "DOD-003", "DOD-004", "DOD-005",
      "DOD-006", "DOD-007", "DOD-008", "DOD-009", "DOD-010",
      "DOD-011"
    ],
    "depends_on": [],
    "inputs": [],
    "outputs": ["packages/testkit/"],
    "blocking_decisions": [],
    "owned_paths": ["packages/testkit/**"],
    "forbidden_paths": ["backlog/**"],
    "verification_commands": ["make verify"],
    "evidence_outputs": ["testkit-contract-report"],
    "risk_class": "L1",
    "reviewer_role": "reviewer",
    "max_attempts": 3,
    "model_ref": "<pinned-role/model-policy>"
  },
  "execution": {
    "state": "PLANNED",
    "attempt": 0,
    "attempt_id": null,
    "base_commit": null,
    "branch": null,
    "candidate_commit": null,
    "review_verdict": null,
    "integration_commit": null,
    "readiness_record_digest": "sha256:<content-addressed-readiness-record>",
    "evidence": [],
    "failure_class": null,
    "failure_details": null
  }
}
---
```

PID, session ID, worktree path, live queue, timer, heartbeat и stream cursor са
ephemeral process data и не са source of truth. Не се commit-ват
високочестотни heartbeats. `task_contract_digest` се изчислява от canonical
serialization на immutable semantic section, но изключва собственото поле,
`manifest_digest` и всички mutable runtime полета. `campaign_branch` участва в
task contract-а; изключването на `manifest_digest` предотвратява circular
digest dependency. Промяна на
scope, dependencies, acceptance или owned paths след activation е spec drift.

Всеки `backlog/runs/<run_id>.md` има две schema-defined части: immutable
manifest и mutable run state. Immutable manifest-ът съдържа run tuple,
`campaign_branch`, `scope_kind`, `release_profile_id`,
`spec_snapshot_digest`, generic `scope_digest`, exact `coverage_digest`, task
IDs + `task_contract_digest`/`readiness_record_digest` maps и maximum budgets.
`manifest_digest` е
digest на canonical serialization само на тази immutable част, като изключва
собственото поле `manifest_digest`; mutable run/task state и текущото budget
usage не участват. Така `RUNNING`, `DONE` или retry transition не променя
manifest-а и не създава self-reference.

Schema/graph validator-ът налага cross-file binding за всяка task instance:
`task.run_id == run.run_id`, `task.campaign_branch == run.campaign_branch` и
`task.manifest_digest == run.manifest_digest`, както и еднакъв
`spec_snapshot_digest`, `scope_kind`, `scope_digest` и readiness digest.
Validator-ът преизчислява и
`coverage_digest` върху exact obligation-to-task assignment. Mismatch,
непокрита/двойно покрита obligation или dependency извън run-а е fail-closed
spec/state drift, а не поле, което manager-ът може да „поправи“ по
предположение.

Всички `backlog/**` runtime файлове за активен run се четат и променят само на
записания `campaign_branch`; run Markdown файлът записва името му. При restart
automatic lifecycle-ът подава exact `(remote, run_id, campaign_branch)` като
bootstrap locator; manager-ът fetch-ва/check-out-ва branch-а и проверява, че
run файлът съдържа същия tuple и manifest digest, преди да reconciles task
state, candidate и integration commits. Locator-ът не съдържа queue/task
state. Друг branch или chat/session state не може да бъде източник на run
истина.

Предложен lifecycle:

```text
PLANNED → READY → RUNNING → VERIFYING → DONE
                    ↑          │
                    └─ REWORK ─┘
                    └────────────→ BLOCKED
```

Предложен run lifecycle:

```text
PLANNED → VALIDATED → ACTIVATED → RUNNING → FINAL_VERIFYING → COMPLETE
                                          └──────────────→ BLOCKED / ABORTED
```

`RUNNING` се записва и push-ва преди worker dispatch. `VERIFYING` съдържа
immutable candidate commit. `DONE` означава, че current candidate е независимо
проверен, приложен е върху campaign branch, resulting `integration_commit` е
записан и приложимите integration gates са зелени. `REWORK` създава нов
монотонен integer `attempt`; `attempt_id` е уникален derived identifier за
конкретния `(run_id, task_id, attempt)`. `BLOCKED` съдържа точен failure class
и residual scope. `ACTIVATED` е атомарната freeze/authorization граница и сочи
вече commit-натия/push-нат `VALIDATED` manifest digest.

`DONE` е task-level accepted state, но не е необратим преди run `COMPLETE`.
Reparable finding при `FINAL_VERIFYING` връща засегнатия manifest task (или
предварително декларирания integration task) в `REWORK` с нов attempt. Това не
добавя task ID, не разширява frozen scope и не променя manifest digest-а;
предишният candidate/integration/evidence history остава проследим.

Преди `READY` семантичната част на task contract-а трябва да е замразена:
`spec_snapshot_digest`, `scope_kind`, `scope_digest`, readiness-record digest,
work package, component и
atomic-control IDs, requirement/acceptance/contract IDs, приложимите DoR/DoD
IDs, owned/forbidden paths, verification commands, evidence outputs, blocking
decisions и reviewer role. Baseline input се адресира само през manifest-а на
пинования snapshot.

Състоянията и преходите подлежат на отделно решение. Този драфт не създава
реални задачи и не активира lifecycle-а.

## 8. Предложени роли

| Роля | Отговорност | Няма право да |
|---|---|---|
| Human product/governance owner | приема решения и readiness за висок риск | делегира мълчаливо правно или institutional решение |
| Codex/Claude manager | единствен authorized writer на mutable `backlog/**` state; reconciles Git, създава attempts/worktrees, dispatch-ва, проверява и интегрира current result | променя frozen scope или приема резултат без deterministic gates |
| Worker | имплементира frozen task contract в собствен worktree и връща candidate commit | пише по протокола в `backlog/**`, campaign branch, извън owned paths или дава compliance verdict |
| Independent reviewer | проверява exact candidate commit и evidence в clean context/worktree | променя candidate-а, task state или се самоодобрява |
| Deterministic validators/CI | налагат schema, graph, path, test, evidence и completion predicates | измислят requirements или заменят reviewer judgement |
| Security/legal/CAB/DPO reviewer | управлява приложимите human gates | приема зелено CI като достатъчно compliance доказателство |

За паралелни пишещи задачи се използват отделни local Git worktrees и branches
в един implementation container. Worktree е concurrency и reproducibility
boundary, не security sandbox; всички agents остават в един OS/provider trust
domain, както е описано в
[development environment draft-а](development-environment-and-agent-isolation.md#8-workspace-и-git-boundary).
Manager-ът не стартира едновременно задачи с припокриващи се owned paths.
В този документ „reviewer“ и „independent reviewer“ означават една и съща
role; „verifier“ се използва само за product verifier component/context.

## 9. Рискови класове и автономност

Избраният draft risk model е:

| Клас | Пример | Начално ниво | В квалифициран R4 run |
|---|---|---|---|
| L0 | форматиране, генерирани bindings, безопасна механична промяна | candidate commit, human-approved integration | autonomous integration в campaign branch |
| L1 | feature по замразен contract и synthetic fixtures | candidate commit, independent review и human-approved integration | autonomous implementation, rework и integration в campaign branch |
| L2 | public contract, security, protocol, crypto или infrastructure | human plan/READY/merge и independent security review | autonomous implementation само при предварително frozen design и enhanced independent verification |
| L3 | legal interpretation, institutional role, trust profile, production data/keys или compliance claim | agent research/evidence само | decision не се автоматизира; произтичащ код може да се имплементира само след предварително одобрение и без production authority |

Risk class ограничава правото на агента да променя source-of-truth, а не
автоматично правото му да имплементира вече одобрено и замразено решение.
R4 може автономно да имплементира L2 и произтичащ от L3 код, когато всички
семантични решения, boundaries и verification profiles са предварително
одобрени. Агентите не могат да създават или променят тези решения, да използват
production authority или да правят compliance verdict.

Постоянни human gates остават поне за:

- нормативни и institutional роли;
- baseline/conformance profile и отклонения;
- trust anchors, cryptographic profile и key ceremonies;
- public contract или major API промяна;
- production credentials, secrets и identity-bearing data;
- CAB, DPO, legal и security exceptions;
- production promotion и всяко `COMPLIANT` твърдение.

За unattended campaign тези gates трябва да бъдат изпълнени преди `ACTIVATE`,
оставени върху крайния release candidate или съответната задача да не влиза в
READY scope. Планиран mid-run human gate е несъвместим с R4.

## 10. Поетапно приемане

### D0 — documentation-only snapshot (historически завършен)

Първоначалният D0 етап е съдържал само:

1. този неканоничен документ;
2. навигационен линк от индекса на драфтовете;
3. стандартните docs validations.

Той не е създавал runtime artefacts или project commitments. Текущият
repository вече съдържа неактивен R0 candidate; тази секция остава като
история на поетапното приемане.

### R0 — материализиран orchestration candidate, без activation

Текущият schema-v4 contract вече може да опише тази целева bootstrap
последователност, но не я активира и не е създаден реален plan:

- първо `WP-00` създава само component-bounded shared
  contracts/testkit/policy и synthetic conformance fixtures и ги предава като
  reviewed immutable bootstrap input; `baseline/` остава protected;
- след това `WP-10` може да подготви само component-bounded build/platform
  срезове, които не заобикалят protected control-plane paths;
- GitHub Issues/Projects не се създават; manifest-selected remote CI/runners и
  optional един финален campaign PR не са task tracker;
- worktree/integration helper се добавя само ако избраният Codex/Claude runtime
  не покрива нужната функция; thin lifecycle wrapper се добавя само ако native
  provider/container lifecycle не може автоматично да рестартира manager-а;
- bootstrap phases са последователни; един path никога няма два active owner-а;
- R1/feature dispatch е забранен до independently verified
  `WP-10 build-foundation READY` milestone от work-package graph-а.

Материализираният R0 candidate включва следния fail-closed hardening пакет.
Пакетът подготвя проверимия input/task boundary, но сам по себе си не е
достатъчен за R1/P0 activation:

1. strict JSON и canonical path/ref/file boundary, включително забрана на
   symlink state, non-finite числа и malformed input crashes;
2. task/run schema и digest closure, при която всички dependencies принадлежат
   на същия manifest;
3. пълен snapshot catalog за release profiles, capabilities, components,
   integrations, risks, atomic controls, traceability и формални decisions;
4. официални `verify`, `resolve` и `read-baseline` операции с provenance replay;
5. deterministic scope compiler, който превръща крайния capability profile в
   exact obligation set и проверява 100% task coverage;
6. versioned adversarial corpus, в който всеки path escape, forged snapshot,
   cross-run dependency, unresolved capability и missing obligation fail-ва с
   очаквана стабилна грешка;
7. отделен reviewed `bootstrap-plan`/`bootstrap-scope` compiler за
   `WP-00`/`WP-10`, `PREPARATION_ONLY` и `authorizes_release: false`;
8. content-addressed readiness assessment с full `DOR-001…012` replay;
9. exact Git ancestry/diff/path и result/review/evidence binding за current
   attempt/candidate commit;
10. conditionally mandatory DoR gates и exact task-level DoD gate/evidence
    records, така че applicability metadata да не може да заобиколи gate;
11. pure lifecycle-transition и completion oracle с qualification corpus,
    който fail-ва при false `COMPLETE` и никога не дава mutation authority;
12. exact expiring activation-authorization validator, който query-ва текущия
    remote branch head и изисква reviewed manifest commit-ът да е негов
    ancestor, плюс Git replace/config hardening; authorization digest-ът не
    bind-ва exact observed remote SHA и при текущия lock винаги оставя
    `activation_authorized: false`.
13. атомарни content-addressed BOOTSTRAP writes и schema-valid end-to-end
    BOOTSTRAP/синтетичен RELEASE contract-closure tests.
14. provider-neutral activation-locked manager core с exact committed-record
    provenance, stale/duplicate/missing fact rejection, local manager lock,
    atomic primitive, proposal/validation/write separation,
    checkpoint-before-effect dispatch interface и read-only Git recovery plan.

Schema, semantic, provenance, replay, scope и adversarial проверките се
изпълняват от root verification interface. Този hardening пакет не отключва
activation. Schema v4 поддържа отделни BOOTSTRAP и RELEASE semantics;
завършването на бъдещ bootstrap run няма да е release или project completion.
Не са избрани runtime/container. Committed-fact и locked manager primitives са
имплементирани, но authenticated state mutation, real checkpoint/push,
Codex/Claude dispatch, candidate integration, relaunch и activation path не са;
не е проведен supervised P0 run.

### R1 — интерактивен пилот

- човек одобрява `READY`, плана и интеграцията;
- една задача използва един local Git worktree, branch и candidate commit;
- worker и independent reviewer са различни роли;
- manager и retry/reconciliation поведението се наблюдават;
- intentionally се тестват worker/manager crash, container restart, stale
  attempt, baseline drift и overlapping paths.

### R2 — полуавтоматична оркестрация

- manager наблюдава одобрените `READY` Markdown задачи;
- стартира workers в отделни worktrees;
- записва candidate commit и evidence refs в task файла;
- transitions се commit-ват/push-ват, а retries и reconciliation са
  идемпотентни от task boundary;
- integration в campaign branch остава човешки одобрена.

### R3 — селективна автономност

- автоматизацията се увеличава по risk class и измерена reliability;
- autonomous integration в campaign branch се допуска първо само за тесни L0
  категории; promotion към `main` остава отделен gate;
- feature, security, protocol, legal и production gates не се разширяват по
  подразбиране;
- всяко ново ниво има rollback и expiry/review дата.

### R4 — bounded multi-day unattended implementation campaign

- стартира само от immutable run manifest и замразени docs, baseline,
  decisions и contracts;
- manifest-ът може да покрива целия предварително определен implementation
  scope на проекта;
- няма blocking decisions или планирани human approvals в активирания scope;
- един Codex/Claude manager автономно dispatch-ва, retry-ва, rework-ва,
  интегрира и
  reconciles пълния dependency graph;
- Markdown task/run transitions, candidate/integration commits и evidence refs
  преживяват worker/manager process restart и container recreation чрез
  persistent workspace и pushed Git checkpoints; PID, live session, timer и
  heartbeat state могат да бъдат загубени;
- qualified automatic relaunch стартира fresh manager след process/container
  failure; resume на disposable session е optional optimization, не correctness
  dependency;
- task failure блокира само зависимия subgraph, докато независимата работа
  продължава;
- time, cost, concurrency и attempt budgets имат circuit breakers;
- verified tasks се интегрират в campaign branch, за да не чакат human merge към
  protected `main`;
- production promotion и compliance claims остават извън run-а, освен ако
  отделна policy изрично не ги разреши;
- `COMPLETE` се допуска само при 100% manifest closure, пълна traceability,
  зелен whole-system verification и независима проверка на final exact commit;
- непокрит елемент или изчерпан retry budget води до `BLOCKED` с точен
  residual manifest, а не до частичен успех, представен като завършване.

R4 използва at-least-once task attempts с идемпотентни външни операции,
монотонен integer `attempt` и уникален derived `attempt_id`; не предполага
недоказуемо „exactly once“ поведение.
Worker-ите не са authorized да пишат към campaign branch. В общия OS/Git trust
domain това се налага чрез rejection на forbidden/non-current result и, ако е
конфигурирано, branch protection/разделени credentials; не е hostile-process
containment. Manager-ът приема само резултат от current attempt, така че
закъснял стар worker може да произведе commit, но резултатът му не се
интегрира.

Required evidence за `DONE` също трябва да преживява container loss. Малки
authoritative verdicts/attestations се commit-ват и push-ват; големи artefacts
са или reproducibly regenerable от exact commit, или се пазят в квалифициран
immutable off-container store с digest. Local-only evidence не поддържа
`DONE`; при recovery липсващо required evidence връща task-а във `VERIFYING`
или нов attempt.

Failure policy различава поне:

- `TRANSIENT_INFRA` и `RATE_LIMIT` — bounded automatic retry с backoff;
- `CODE_OR_TEST_FAILURE` — bounded automatic repair върху същия task;
- `STALE_BASE` или `MERGE_CONFLICT` — fresh integration attempt и пълна
  повторна проверка;
- `SPEC_AMBIGUITY` или `SPEC_CONTRADICTION` — `state: BLOCKED` със съответния
  `failure_class`, без retry;
- `SCOPE_OR_SECURITY_VIOLATION` — quarantine и campaign pause според severity;
- `BUDGET_EXHAUSTED` — `BLOCKED`, а не безкраен retry.

Global pause се задейства поне при spec/baseline drift, duplicate manager или
concurrent current attempt, stale-result integration attempt, secret/PII
exposure, environment-boundary violation, evidence mismatch, изчерпан campaign
budget или operator kill switch. Local process lock предотвратява два manager-а
на единствения host, а Markdown + Git reconciliation позволява безопасно resume.

Completion oracle-ът не проверява само дали няма `READY` Markdown tasks. Той
сравнява manifest obligations с task states, exact candidate/integration
commits, tests, evidence и independent review. Самият oracle е pure fact
consumer: Git/result/evidence validator-ът и declared runners трябва
предварително да докажат clean bootstrap/build и приложимите V1–V8
върху exact final commit. Успешният
резултат означава `ENGINEERING_COMPLETE` спрямо exact run tuple, не `COMPLIANT`
или `CERTIFIED`. Arbitrary caller-supplied facts могат да произведат само
diagnostic report. Checked-in manager composer-ът чете canonical committed
records и отхвърля stale/duplicate/missing tuples, но qualified runner outputs,
producer identity и записаното command execution още не са authenticated.

## 11. Qualification пилот

Първият agent-runtime пилот трябва да използва 5–10 малки `WP-00` задачи в
`PKG-CONTRACTS`, `PKG-TESTKIT` и `PKG-POLICY` с ясни
schema/fixture/validator outputs. Той не трябва да започва с цял wallet,
issuer или verifier feature.

Пилотът е еднократен като campaign, но не и throw-away като резултат:
приетите package contracts, synthetic fixtures, validators и tests остават
в repository. Disposable са branches, worktrees, agent sessions, injected
failures и generated test data. До отделно одобрение този драфт не
материализира exact plan, tasks или run.

Задължителни success критерии:

- нито една задача не пише извън owned paths;
- няма duplicate integration, приет stale attempt или загубена задача след
  restart;
- всеки accepted candidate commit сочи immutable baseline и приложими IDs;
- всяко твърдение за резултат има reproducible verification command;
- independent reviewer-ът може да възпроизведе резултата от clean workspace;
- блокирана задача спира без скрито допускане;
- човешките review gates не могат да бъдат заобиколени;
- 5–10 задачи, включително dependency chain и паралелни owned paths,
  приключват без неконтролирано state divergence.

След успешен bootstrap и достатъчно READY contracts първият feature vertical
slice може да бъде synthetic PID issuance и remote age-over-18 presentation.
Това е отделно бъдещо решение и не е част от D0 или R0.

### 11.1 R4 qualification

Преди активиране на full-scope unattended campaign системата трябва да докаже:

- поне един пълен vertical slice;
- реален multi-day или еквивалентен accelerated soak run без човешка намеса;
- deliberate manager/worker restart и implementation-container recreation;
  host restart само ако provider contract-ът позволява измерим test/evidence;
- stale attempt, interrupted push, missing/corrupt local worktree и временен
  Git/model API outage;
- reviewer rejection и успешен автоматичен rework;
- integration conflict и dependency blocker без спиране на независимия graph;
- clean-workspace replay на крайния commit;
- отделно, всеки task с deployable OCI claim минава приложимия Rocky Linux
  10/Podman/Quadlet parity gate; това не е qualification на manager runtime-а;
- нулев false-`COMPLETE` резултат в предварително декларирания qualification
  corpus и failure-injection suite;
- измерени manifest coverage, intervention rate, retry rate, cost и elapsed
  time.

### 11.2 Failure и rollback критерии

Пилотът се спира или връща към изцяло интерактивно изпълнение при:

- duplicate concurrent dispatch за същия `attempt_id` или dispatch без нов
  монотонен `attempt`;
- промяна извън разрешения scope;
- непроверимо evidence или разминаване между Markdown task state, attempt
  result и exact commit;
- възможност worker да заобиколи required gate;
- загуба на task state след restart;
- automation-induced baseline или contract drift;
- неприемлив разход, latency или operational burden.

Rollback означава спиране на manager-а и продължаване чрез обикновени
human-created branches/PR-и. Каноничните docs и Git историята не трябва да
зависят от наличността на конкретния agent runtime.

## 12. Избрани assurance инструменти

Тези инструменти са избрани, но не се инсталират или активират чрез този драфт:

- JSON Schema 2020-12 за task/run, snapshot, scope и evidence manifests;
  R0 го налага offline чрез reviewed dependency-free closed subset, а AJV
  може по-късно да бъде независим cross-check, не втори source of truth;
- OpenAPI 3.1 и [oasdiff](https://github.com/oasdiff/oasdiff) за HTTP contract
  compatibility;
- [AsyncAPI CLI](https://github.com/asyncapi/cli) за event contracts;
- [Schemathesis](https://github.com/schemathesis/schemathesis) след появата на
  реални HTTP endpoints;
- GitHub dependency review и Dependabot като допълнителни signals, но не като
  единствен portable gate;
- Opengrep и Gitleaks за SAST/secrets;
- OSS Review Toolkit с локален ScanCode backend и OSV advisor за dependency,
  licence, NOTICE и CycloneDX 1.6 source SBOM;
- digest-pinned direct [Trivy](https://github.com/aquasecurity/trivy) CLI/image
  само за final OCI/OS/IaC scan, без Action wrapper и secret scanner;
- [zizmor](https://github.com/zizmorcore/zizmor) за GitHub Actions security;
- OWASP ZAP за web/API DAST, MobSF за mobile binaries и OWASP
  Dependency-Track за continuous SBOM monitoring;
- Cosign с built-in in-toto attestations като portable provenance baseline, а
  [actions/attest](https://github.com/actions/attest) само като GitHub
  integration.
- production-runtime parity harness за exact OCI digest върху Rocky Linux 10,
  Podman и rendered Quadlet units; implementation-container green не го
  заменя.

Пълният избран assurance stack и причината SonarQube да не е required
baseline са в
[canonical technology stack-а](../architecture/implementation-technology-stack.md#8-quality-security-и-supply-chain-gates).

Инструментален резултат може да подкрепя evidence, но сам по себе си не доказва
regulatory compliance, certification или пълна reproducibility.

## 13. Решения преди activation

Част от договорите по-долу вече имат materialized R0 candidate, но преди
планът да стане operationally изпълним, те трябва да бъдат формално
приети и да се затворят оставащите runtime въпроси:

1. точният task state machine и кой има право на всеки transition;
2. Git remote, campaign branch, checkpoint/push, manifest-selected external CI
   gates и optional final PR policy;
3. process/worktree, network, secrets и credential policy за manager/worker според
   [development environment draft-а](development-environment-and-agent-isolation.md);
4. Markdown task/run front matter, result и evidence schemas;
5. retention и audit policy за prompts, logs и agent runs;
6. началните risk classes и забранените autonomous-integration категории;
7. success budget и срок на пилота;
8. exact Codex/Claude runtime, manager ownership, persistent workspace,
   container restart/recovery и incident response;
9. model endpoint, data-use/retention и budget policy.

Решенията се записват чрез приложимите `Q-##`/`DEC-###` записи и атомарни
промени в каноничните delivery, governance, security и evidence документи.

### 13.1 Решения преди R4

Преди multi-day unattended activation трябва да са одобрени:

1. формалната spec freeze/unfreeze процедура;
2. run manifest schema и правилото за 100% scope coverage;
3. campaign integration и protected-`main` стратегията;
4. authority за automatic retry, rework и ограничено replanning;
5. concurrency, time, cost и retry budgets;
6. Markdown/Git state, монотонен attempt, local manager lock, checkpoint/push
   и container restart-recovery моделът;
7. terminal-state и completeness predicates;
8. incident kill switch и residual-work reporting;
9. final independent-verification и release-candidate policy;
10. qualification evidence, с което R4 се активира и отнема.

## 14. Какво е безопасно сега и какво остава отложено

| Безопасно и обратимо сега | Изисква отделно решение по-късно |
|---|---|
| Hardening на materialized R0 schemas, validators и snapshot bridge при запазен activation lock | Избор/pin на Codex или Claude runtime и invocation policy |
| Synthetic RELEASE/BOOTSTRAP fixtures и deterministic scope/coverage/readiness compiler | Създаване и human approval на exact bootstrap plan/tasks/run |
| Формални decision/control templates без измисляне на product решения | Product, legal, institutional или protocol decision |
| Exact committed-fact composition, local lock/atomic primitives, locked proposal evaluation, provider-neutral dispatch interface и read-only recovery simulations | Authenticated manager mutation, real checkpoint/push/integration, Codex/Claude dispatch/relaunch и реална P0–P3 qualification |
| Синхронизиране на този historical draft с `automation/spec/` | Feature coding или autonomous campaign integration |
| Планиран, неактивен candidate след пълен read-only preflight | Реален `WP-00` run, promotion към protected `main` или production |

## 15. Промотиране към каноничния процес

R0 candidate вече е материализиран под `automation/`, но не става нормативен
или активен само чрез наличието на runtime файловете. Governance adoption
трябва да review-не един съгласуван пакет:

1. избраните решения се записват в decision register;
2. tool-neutral правилата се пренасят в implementation work packages;
3. security, credential и evidence границите се добавят към каноничните им
   страници;
4. материализираните `AGENTS.md`, optional `CLAUDE.md`, shared
   manager/worker/reviewer workflow и validators се проверяват срещу
   каноничната policy;
5. избраният agent runtime, container, persistence, invocation,
   manifest-selected external-gate и optional final-PR policy се pin-ват и
   проверяват;
6. activation lock-ът се премахва само чрез отделна reviewed activation/state
   implementation след избран runtime, supervised end-to-end P0 evidence и
   qualification failure tests;
7. създава се ограничен R1/P0 pilot с owner, expiry и rollback;
8. този документ се маркира като `SUPERSEDED` или се запазва като историческа
   обосновка.

До такова решение допустимото състояние е неактивен R0 candidate: tooling и
празна Markdown/Git state структура без активна agent orchestration или
автоматична product имплементация.
