# Драфт: agent-driven имплементация и автоматизация

> **Статус:** CONCRETE RECOMMENDATION — NOT ADOPTED; не разрешава
> автоматично изпълнение
>
> **Версия:** 0.3
>
> **Snapshot:** 18.07.2026 г.
>
> **Обхват:** конкретен operating model, инструменти, repository
> организация, agent delivery orchestration, human gates и поетапно приемане

[← Работни драфтове](README.md) ·
[Development environment](development-environment-and-agent-isolation.md) ·
[Technology stack](implementation-technology-stack.md)

Този документ запазва работния план за преминаване от спецификация към
контролирана имплементация чрез coding agents. Той е предложение за обсъждане,
а не решение, project policy, runtime инструкция или разрешение за стартиране
на агенти.

Документът **не**:

- инсталира или активира избрания ticket/orchestration инструмент;
- създава operational task state;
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
7. възстановяване след crash, retry или частично изпълнение без двойна работа;
8. постепенно увеличаване на автономността само след измерен успешен пилот;
9. многодневна работа, която преживява worker/coordinator restart и
   outer-container recreation; Rocky host recovery зависи от provider contract;
10. еднозначен краен резултат без прикриване на residual scope като успех.

Максимално автономното unattended implementation е целевото крайно състояние.
То не включва право да се променя замразената спецификация или baseline, да се
вземат нормативни или институционални решения, да се използват production
credentials, да се промотира в production или да се заявява `COMPLIANT`, освен
ако тези действия не са изрично разрешени чрез отделна policy.

Термините в тази цел са проверими спрямо immutable run tuple
`(run_id, release_profile, spec_ref, baseline_ref, manifest_digest,
assurance_policy_ref)`:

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
| Task contract, autonomy, readiness, verification и ownership | [Implementation work packages](../delivery/work-packages.md) |
| Decisions и open questions | [Decision register](../governance/decision-register.md) |
| Risks | [Risk register](../governance/risks.md) |
| Traceability и evidence | [Evidence workspace](../evidence/README.md) |

По-специално, този документ не дублира agent task contract, Definition of
Ready, Definition of Done, execution protocol, ownership правилата или human
gates от implementation work packages. Той предлага operational envelope
около тях.

## 3. Изходна позиция

Проектът вече има:

- GitHub-native документационна йерархия и controlled baseline;
- requirement и acceptance каталози;
- target modular-monorepo структура;
- component и integration dossiers;
- contract register и work-package dependency graph;
- task contract и изрични agent autonomy boundaries;
- docs и upstream validators.

Това означава, че не е необходим втори specification framework. Необходимо е
да се добави само operational слой, след като каноничните договори станат
достатъчно готови за изпълнение.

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
- всяка capability е еднозначно `ENABLED`, `DISABLED` или `OUT_OF_SCOPE`, а не
  `PENDING`;
- външните dependencies, source inputs и контролируемите toolchain/job images
  са immutable pinned; provider-managed host image/Xcode/SDK identity се
  записва и policy-check-ва, когато digest pin не е възможен;
- task graph-ът покрива точно release scope-а, ацикличен е и write scopes не се
  застъпват;
- няма manual-only acceptance или decision gate вътре в unattended campaign;
- generated manifest digest-ът и разрешената assurance policy са човешки
  одобрени преди `ACTIVATE`.

След `ACTIVATE` каноничните docs и baseline са read-only за run-а. Открита
неяснота или противоречие създава `BLOCKED_SPEC`, блокира само засегнатия
dependency cone и не се „поправя“ от feature worker. Одобрена промяна на spec
или baseline създава нова campaign generation с нов manifest digest.

## 4. Предложен operating model

```mermaid
flowchart TD
    H["Human spec freeze"] --> D["Immutable run manifest<br/>docs, baseline и scope"]
    D --> V["Preflight compiler и readiness validator"]
    V --> Q["READY dependency graph"]

    Q --> C["Single-writer coordinator"]
    C --> W["Изолиран implementation worker"]
    W --> P["Patch и evidence draft"]
    P --> U["Deterministic publisher"]
    U --> PR["Draft pull request"]

    PR --> CI["CI, tests и evidence"]
    CI --> R["Independent verifier"]
    R -->|"REWORK"| W
    R -->|"VERIFIED"| I["Campaign integration ref"]
    I --> C
    C -->|"Graph exhausted"| F["Whole-system completeness,<br/>conformance и security gate"]
    F -->|"100% closure"| RC["Verified release candidate"]
    F -->|"Residual scope"| B["BLOCKED + residual manifest"]
    RC --> A["Human release / compliance gate"]
```

Основни инварианти на предложението:

- една пишеща задача има един branch, един isolated workspace и един draft PR;
- coordinator-ът е единственият writer на централното task състояние;
- worker-ът не може сам да се обяви за `VERIFIED` или `COMPLIANT`;
- verifier-ът проверява exact commit и не поправя същата работа;
- publisher-ът проверява allowed/forbidden paths преди push;
- CI и deterministic validators са enforcement границата, не prompt-ът;
- всеки run има immutable manifest с пълния scope и точните spec/baseline refs;
- coordinator-ът може да препланира и създава repair задачи само вътре в
  замразения scope;
- verifier failure връща задачата в автоматичен `REWORK` цикъл;
- блокирана задача спира зависимия subgraph, но независимите задачи
  продължават;
- verified commits се събират в изолиран campaign integration ref, без
  per-task human merge към protected `main`;
- след изчерпване на graph-а се изпълнява общ completeness и system assurance
  gate;
- run-ът завършва само като `COMPLETE`, `BLOCKED` или `ABORTED`;
- merge и production access не се предоставят директно на implementation
  agent;
- human gates за unattended run са изпълнени преди `ACTIVATE` или се прилагат
  върху получения release candidate, а не като нормални mid-run спирания.

Терминът **agent delivery orchestration** се използва вместо общото „control
plane“, защото в проекта `control plane` вече има production operational
значение.

## 5. Избран минимален стек — без решение за активиране

| Технология | Точна роля | Статус в този драфт |
|---|---|---|
| Markdown docs + Git | product truth, immutable spec ref и version history | `EXISTING / SELECTED` |
| GitHub Issues, pull requests, Actions and branch protections | human backlog/read model, publication, required checks и review boundary | `EXISTING / SELECTED` |
| `@openai/codex-sdk` TypeScript + pinned Codex CLI | programmatic start/resume/stream на bounded coding threads; SDK wraps CLI JSONL, без custom app-server protocol client | `SELECTED EXTERNAL DEVELOPMENT TOOL` |
| Repo-local Codex skills и agents | planner, implementer, repair, verifier и security роли | `SELECTED` |
| Node.js 24 + TypeScript coordinator + Temporal TypeScript SDK | deterministic dispatch/state transitions; reuse на избраната TypeScript toolchain и official Codex SDK без Kotlin/JSON-RPC bridge | `SELECTED` |
| Self-hosted Temporal + dedicated PostgreSQL database | durable workflow state, timers, retries, leases, checkpoints и R4 recovery | `SELECTED` |
| Pinned `codex-responses-api-proxy` from `openai/codex` | coordinator-owned strict `/v1/responses` credential boundary; API key enters proxy over stdin, not agent environment; task process has only bounded proxy access | `SELECTED` — [environment boundary](development-environment-and-agent-isolation.md#61-model-access-и-agent-controller) |
| Moby Engine + Compose v2 + gVisor `runsc/systrap` | disposable task workers and sidecars | `SELECTED / QUALIFICATION REQUIRED` |
| Root `Makefile`, JSON Schema and existing scripts | deterministic readiness, validation and evidence commands | `SELECTED`; няма custom `bgowctl` control plane |

Технологиите са избрани, но не са инсталирани или активирани с този драфт.
Exact versions/images се pin-ват, Temporal persistence/recovery се квалифицира,
а всеки external tool получава owner, update policy, security review и rollback
преди R0/R4 activation.

### 5.1 Какво не се предлага на този етап

- OpenSpec или Spec Kit като втори specification source;
- Backlog.md или втори task tracker; GitHub е human backlog/read model, а
  Temporal е единственият runtime workflow state;
- Beans, Task Master или BMAD като втори orchestration/process модел;
- OpenAI Symphony като runtime dependency; остава design reference, не
  паралелен scheduler/store;
- отделно first-party repository за всеки target component;
- Bazel, Nx, Pants или друг тежък общ build orchestrator преди да са известни
  реалните implementation toolchains;
- отделен custom workflow engine или task database около Temporal;
- автоматична промяна на security-, protocol-, legal- или trust decisions.
  Имплементация на предварително одобрено и замразено решение може да стане
  допустима едва в квалифициран R4 run.

## 6. Предложена repository организация

Следната структура е target proposal и **не трябва да се създава от този
драфт**:

```text
bg-open-wallet/
├── AGENTS.md
├── Makefile
├── docs/                         # канонична спецификация
├── baseline/                     # source pins и change control
├── automation/
│   ├── coordinator/              # Node.js/TypeScript/Temporal workers
│   └── schemas/                  # task, run, result and evidence contracts
├── apps/
├── services/
├── adapters/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   └── policy-model/
├── integration/
├── infra/
├── tools/conformance/
├── .agents/skills/
│   ├── project-manager/
│   ├── implement-ticket/
│   └── verify-ticket/
├── .codex/agents/
│   ├── planner.toml
│   ├── worker.toml
│   ├── verifier.toml
│   └── security.toml
└── .github/
    ├── CODEOWNERS
    └── workflows/verify.yml
```

First-party code остава в modular monorepo, докато конкретен компонент не
докаже независим owner, versioned public contract, release/deployment
lifecycle или отделна trust/failure boundary. Linked upstream repositories
остават read-only reference inputs, а не място за project implementation.

## 7. Предложен task envelope

Каноничните семантични полета остават тези в
[task contract-а](../delivery/work-packages.md). Operational системата би
добавила само coordination metadata, например:

```yaml
task_id: BGOW-001
run_id: BGOW-RUN-001
state: READY
attempt: 1
attempt_id: BGOW-001-A1
risk_class: L1
spec_ref: <immutable manifest commit>
policy_ref: <immutable assurance policy commit>
depends_on: []
branch: codex/bgow-001-example
base_sha: <exact campaign integration commit>
worker_session: null
reviewer: verifier
claimed_at: null
lease_expires_at: null
fencing_token: null
heartbeat_at: null
workspace_id: null
checkpoint_ref: null
max_attempts: 3
integration_ref: codex/run-bgow-run-001
model_ref: <pinned role/model policy>
output_digest: null
failure_class: null
```

Предложен lifecycle:

```text
DRAFT → READY → CLAIMED → RUNNING → REVIEW → REWORK → RUNNING
                    │                  └→ VERIFIED → INTEGRATED → DONE
                    └────→ BLOCKED / FAILED / CANCELLED
```

Предложен run lifecycle:

```text
PLANNED → VALIDATED → ACTIVATED → RUNNING → FINAL_VERIFY → COMPLETE
                                      └────→ BLOCKED / ABORTED
```

Преди `READY` семантичната част на task contract-а трябва да е замразена:
`baseline_ref`, work package, requirement/acceptance/contract IDs,
owned/forbidden paths, verification commands, evidence outputs, blocking
decisions и reviewer role.

Състоянията и преходите подлежат на отделно решение. Този драфт не създава
реални задачи и не активира lifecycle-а.

## 8. Предложени роли

| Роля | Отговорност | Няма право да |
|---|---|---|
| Human product/governance owner | приема решения и readiness за висок риск | делегира мълчаливо правно или institutional решение |
| Coordinator | deterministic workflow service, който атомарно claim-ва, стартира, reconciles и приключва задачи | използва LLM преценка за state transitions или променя requirements/baseline |
| Planner | проверява scope, dependencies и изпълнимост | разширява scope без ново решение |
| Worker | имплементира само frozen task contract | пише извън owned paths или дава compliance verdict |
| Publisher | проверява patch boundary и отваря draft PR | публикува непроверен или извън-scope patch |
| Verifier | проверява exact commit и evidence независимо | поправя същата задача или се самоодобрява |
| Security/legal/CAB/DPO reviewer | управлява приложимите human gates | приема зелено CI като достатъчно compliance доказателство |

За паралелни пишещи задачи се използват отделни workspaces/tasks. Worktree е
достатъчен за trusted Git concurrency, но недоверен container worker получава
task-local clone/source snapshot без common Git directory, както е описано в
[development environment draft-а](development-environment-and-agent-isolation.md#8-workspace-и-git-boundary).
Subagents в една task сесия са подходящи основно за read-heavy проучване,
анализ и review, а не за конкурентно писане в един checkout.

## 9. Рискови класове и автономност

Избраният draft risk model е:

| Клас | Пример | Начално ниво | В квалифициран R4 run |
|---|---|---|---|
| L0 | форматиране, генерирани bindings, безопасна механична промяна | automatic draft PR | autonomous integration |
| L1 | feature по замразен contract и synthetic fixtures | automatic draft PR, human merge | autonomous implementation, rework и integration |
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

### D0 — documentation-only snapshot

Текущият допустим етап включва само:

1. този неканоничен документ;
2. навигационен линк от индекса на драфтовете;
3. стандартните docs validations.

Той не създава runtime artefacts или project commitments.

### R0 — orchestration bootstrap, само след изрично решение

Фиксираният bootstrap scope е:

- първо `WP-00` създава само `baseline/`, shared contracts/testkit/policy и
  conformance fixtures и ги предава като reviewed immutable bootstrap input;
- след това `WP-10` е единственият owner на root `AGENTS.md`, `Makefile`, Gradle
  wrapper/settings/version catalog, npm workspace/lock, Go workspace,
  `automation/`, `.agents/`, `.codex/` и `.github/`;
- GitHub Issues/PRs са human read model без втори tracker;
- `WP-10` добавя versioned repo-local YAML task/run manifests, JSON Schema,
  deterministic validator, root verification interface, CODEOWNERS и общ
  required verification workflow;
- bootstrap phases са последователни; един path никога няма два active owner-а;
- R1/feature dispatch е забранен до independently verified
  `WP-10 build-foundation READY` milestone от work-package graph-а.

### R1 — интерактивен пилот

- човек одобрява `READY`, плана и merge-а;
- една задача използва един task-local workspace/clone, branch и draft PR;
- worker и verifier са различни роли;
- coordinator и retry/reconciliation поведението се наблюдават;
- intentionally се тестват crash/restart, duplicate dispatch, baseline drift и
  overlapping paths.

### R2 — полуавтоматична оркестрация

- coordinator наблюдава одобрените READY задачи;
- стартира isolated workers;
- създава draft PR и evidence manifest;
- retries и reconciliation са persistent и idempotent;
- merge остава човешки, освен ако отделно решение не разреши друго.

### R3 — селективна автономност

- автоматизацията се увеличава по risk class и измерена reliability;
- auto-merge се допуска първо само за тесни L0 категории;
- feature, security, protocol, legal и production gates не се разширяват по
  подразбиране;
- всяко ново ниво има rollback и expiry/review дата.

### R4 — bounded multi-day unattended implementation campaign

- стартира само от immutable run manifest и замразени docs, baseline,
  decisions и contracts;
- manifest-ът може да покрива целия предварително определен implementation
  scope на проекта;
- няма blocking decisions или планирани human approvals в активирания scope;
- coordinator-ът автономно dispatch-ва, retry-ва, rework-ва, интегрира и
  reconciles пълния dependency graph;
- state, leases, checkpoints, logs и evidence преживяват worker/coordinator
  process restart и outer-container recreation; host restart изисква отделно
  provider evidence;
- task failure блокира само зависимия subgraph, докато независимата работа
  продължава;
- time, cost, concurrency и attempt budgets имат circuit breakers;
- verified tasks се интегрират в campaign ref, за да не чакат human merge към
  protected `main`;
- production promotion и compliance claims остават извън run-а, освен ако
  отделна policy изрично не ги разреши;
- `COMPLETE` се допуска само при 100% manifest closure, пълна traceability,
  зелен whole-system verification и независима проверка на final exact commit;
- непокрит елемент или изчерпан retry budget води до `BLOCKED` с точен
  residual manifest, а не до частичен успех, представен като завършване.

R4 използва at-least-once execution с idempotent външни операции, уникални
workflow IDs, leases и fencing tokens; не предполага недоказуемо „exactly
once“ поведение. Стар worker не може да публикува след отнет lease.

Failure policy различава поне:

- `TRANSIENT_INFRA` и `RATE_LIMIT` — bounded automatic retry с backoff;
- `CODE_OR_TEST_FAILURE` — bounded automatic repair върху същия task;
- `STALE_BASE` или `MERGE_CONFLICT` — fresh integration attempt и пълна
  повторна проверка;
- `SPEC_AMBIGUITY` или `SPEC_CONTRADICTION` — `BLOCKED_SPEC`, без retry;
- `SCOPE_OR_SECURITY_VIOLATION` — quarantine и campaign pause според severity;
- `BUDGET_EXHAUSTED` — `BLOCKED`, а не безкраен retry.

Global pause се задейства поне при spec/baseline drift, duplicate live lease,
fencing violation, secret/PII exposure, sandbox escape, evidence mismatch,
изчерпан campaign budget или operator kill switch. Durable state трябва да
позволи безопасно resume след отстраняване на причината.

Completion oracle-ът не проверява само дали няма отворени tickets. Той сравнява
manifest obligations със merged implementation, tests, evidence и independent
review; изпълнява clean bootstrap/build и пълните приложими V1–V8 проверки
върху final integration commit; отхвърля runtime mocks, demo defaults,
undeclared stubs и orphan requirements. Успешният резултат означава
`ENGINEERING_COMPLETE` спрямо exact run tuple, не `COMPLIANT` или `CERTIFIED`.

## 11. Qualification пилот

Първият orchestration пилот трябва да използва 5–10 малки `WP-00` задачи с
ясни docs/schema/fixture/validator outputs. Той не трябва да започва с цял
wallet, issuer или verifier feature.

Задължителни success критерии:

- нито една задача не пише извън owned paths;
- няма duplicate merge или загубена задача след restart;
- всеки PR сочи immutable baseline и приложими IDs;
- всяко твърдение за резултат има reproducible verification command;
- независимият verifier може да възпроизведе резултата от clean workspace;
- блокирана задача спира без скрито допускане;
- човешките review gates не могат да бъдат заобиколени;
- 5–10 последователни задачи приключват без неконтролирано state divergence.

След успешен bootstrap и достатъчно READY contracts първият feature vertical
slice може да бъде synthetic PID issuance и remote age-over-18 presentation.
Това е отделно бъдещо решение и не е част от D0 или R0.

### 11.1 R4 qualification

Преди активиране на full-scope unattended campaign системата трябва да докаже:

- поне един пълен vertical slice;
- реален multi-day или еквивалентен accelerated soak run без човешка намеса;
- deliberate coordinator/worker restart и outer-container recreation; Rocky
  host restart само ако provider contract-ът позволява измерим test/evidence;
- duplicate event/webhook, API outage, stale lease и merge-queue ejection;
- verifier rejection и успешен автоматичен rework;
- integration conflict и dependency blocker без спиране на независимия graph;
- clean-workspace replay на крайния commit;
- всеки deployable OCI digest минава Rocky Linux 10/Podman 5.8/Quadlet parity
  gate с production health, failure, volume, mTLS/network и restart checks;
- нулев false-`COMPLETE` резултат;
- измерени manifest coverage, intervention rate, retry rate, cost и elapsed
  time.

### 11.2 Failure и rollback критерии

Пилотът се спира или връща към изцяло интерактивно изпълнение при:

- повторно dispatch-ване или конкурентен claim на една задача;
- промяна извън разрешения scope;
- непроверимо evidence или разминаване между task, PR и commit;
- възможност worker да заобиколи required gate;
- загуба на task state след restart;
- automation-induced baseline или contract drift;
- неприемлив разход, latency или operational burden.

Rollback означава спиране на coordinator-а и продължаване чрез обикновени
human-created branches/PR-и. Каноничните docs и Git историята не трябва да
зависят от наличността на orchestration инструмента.

## 12. Избрани assurance инструменти

Тези инструменти са избрани, но не се инсталират или активират чрез този драфт:

- JSON Schema и AJV за task, component и evidence manifests;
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
  Podman 5.8 и rendered Quadlet units; Moby/Compose green не го заменя.

Пълният избран assurance stack и причината SonarQube да не е required
baseline са в
[technology stack draft-а](implementation-technology-stack.md#8-quality-security-и-supply-chain-gates).

Инструментален резултат може да подкрепя evidence, но сам по себе си не доказва
regulatory compliance, certification или пълна reproducibility.

## 13. Решения преди R0

Преди този план да стане изпълним, трябва изрично да бъдат решени поне:

1. точният task state machine и кой има право на всеки transition;
2. кои GitHub features и branch protections са налични;
3. sandbox, network, secrets и credential policy за worker и publisher според
   [development environment draft-а](development-environment-and-agent-isolation.md);
4. task, result и evidence schemas;
5. retention и audit policy за prompts, logs и agent runs;
6. началните risk classes и забранените auto-merge категории;
7. success budget и срок на пилота;
8. Temporal namespace, worker ownership, backup/restore и incident response;
9. model endpoint, data-use/retention and budget policy.

Решенията се записват чрез приложимите `Q-##`/`DEC-###` записи и атомарни
промени в каноничните delivery, governance, security и evidence документи.

### 13.1 Решения преди R4

Преди multi-day unattended activation трябва да са одобрени:

1. формалната spec freeze/unfreeze процедура;
2. run manifest schema и правилото за 100% scope coverage;
3. campaign integration и protected-`main` стратегията;
4. authority за automatic retry, rework и ограничено replanning;
5. concurrency, time, cost и retry budgets;
6. durable state, lease, checkpoint и restart-recovery моделът;
7. terminal-state и completeness predicates;
8. incident kill switch и residual-work reporting;
9. final independent-verification и release-candidate policy;
10. qualification evidence, с което R4 се активира и отнема.

## 14. Какво е безопасно сега и какво остава отложено

| Безопасно и обратимо сега | Изисква отделно решение по-късно |
|---|---|
| Поддържане на този concrete recommendation draft | Инсталиране/pin-ване на Temporal и Codex integration |
| Обсъждане на рискове и schemas | Създаване на Temporal namespace и operational state |
| Уточняване на R4 run/completeness contract | Активиране на unattended campaign |
| Уточняване на success/rollback критерии | Root `AGENTS.md`, skills и custom agents |
| Проверка за дублиране с каноничните docs | schemas, coordinator и root `Makefile` |
| Docs link и стандартни docs checks | Required CI, CODEOWNERS, rulesets и merge queue |
| Отбелязване на unresolved decisions | Temporal coordinator, Codex controller/Responses proxy и publisher |
| — | Scaffold на implementation directories |
| — | Feature coding или auto-merge |

## 15. Промотиране към каноничния процес

Този драфт не става задължителен чрез постепенното добавяне на отделни
runtime файлове. При решение за R0 промяната трябва да бъде review-ната като
един съгласуван governance пакет:

1. избраните решения се записват в decision register;
2. tool-neutral правилата се пренасят в implementation work packages;
3. security, credential и evidence границите се добавят към каноничните им
   страници;
4. runtime инструкциите се материализират в `AGENTS.md`, skills и CI;
5. инструментите се pin-ват и проверяват;
6. създава се ограничен R1 pilot с owner, expiry и rollback;
7. този документ се маркира като `SUPERSEDED` или се запазва като историческа
   обосновка.

До такова решение допустимото състояние остава D0: документиран план без
активна agent orchestration или автоматична имплементация.
