# Драфт: agent-driven имплементация и автоматизация

> **Статус:** WORKING DRAFT — NOT ADOPTED; не разрешава автоматично
> изпълнение
>
> **Версия:** 0.1
>
> **Snapshot:** 18.07.2026 г.
>
> **Обхват:** candidate operating model, инструменти, repository
> организация, agent delivery orchestration, human gates и поетапно приемане

[← Работни драфтове](README.md)

Този документ запазва работния план за преминаване от спецификация към
контролирана имплементация чрез coding agents. Той е предложение за обсъждане,
а не решение, project policy, runtime инструкция или разрешение за стартиране
на агенти.

Документът **не**:

- избира или инсталира ticket/orchestration инструмент;
- създава operational task state;
- променя Definition of Ready, Definition of Done или merge policy;
- дава credentials, write access или право за автоматичен merge;
- отключва feature implementation преди приложимите baseline, contract и
  human-decision gates;
- заменя controlled requirements, acceptance criteria, contracts, решения или
  evidence records.

## 1. Цел и критерии за успех

Целта е документацията да остане authoritative product definition, но да стане
достатъчно точна и машинно проверима, за да може агент да имплементира малка
задача без скрити продуктови, правни, security или protocol решения.

Предложеният модел трябва да осигури едновременно:

1. traceability от source и requirement до код, тест и evidence;
2. точно един owner на всеки активен write scope;
3. deterministic readiness и verification проверки извън езиковия модел;
4. изолиран execution context за всяка задача;
5. независима проверка на точния commit;
6. човешки контрол върху необратими, нормативни и високорискови решения;
7. възстановяване след crash, retry или частично изпълнение без двойна работа;
8. постепенно увеличаване на автономността само след измерен успешен пилот.

Пълна автоматизация не е самостоятелна цел. Целта е най-високото доказано
ниво на автоматизация, което не отслабва project governance и assurance.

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

## 4. Предложен operating model

```mermaid
flowchart TD
    H["Човешки решения"] --> D["Canonical docs и baseline"]
    D --> V["Deterministic readiness validator"]
    V --> Q["READY task queue"]

    Q --> C["Single-writer coordinator"]
    C --> W["Изолиран implementation worker"]
    W --> P["Patch и evidence draft"]
    P --> U["Deterministic publisher"]
    U --> PR["Draft pull request"]

    PR --> CI["CI, tests и evidence"]
    CI --> R["Independent verifier"]
    R --> G{"Risk gate"}
    G -->|"Допустим риск"| M["Merge queue"]
    G -->|"Human decision"| A["CODEOWNERS / legal / security approval"]
    A --> M
    M --> X["Task closure и traceability update"]
    X --> C
```

Основни инварианти на предложението:

- една пишеща задача има един branch, един isolated workspace и един draft PR;
- coordinator-ът е единственият writer на централното task състояние;
- worker-ът не може сам да се обяви за `VERIFIED` или `COMPLIANT`;
- verifier-ът проверява exact commit и не поправя същата работа;
- publisher-ът проверява allowed/forbidden paths преди push;
- CI и deterministic validators са enforcement границата, не prompt-ът;
- merge и production access не се предоставят директно на implementation
  agent;
- човешките gates остават в сила независимо от технически зелен резултат.

Терминът **agent delivery orchestration** се използва вместо общото „control
plane“, защото в проекта `control plane` вече има production operational
значение.

## 5. Кандидатен стек — без решение за приемане

| Кандидат | Предложена роля | Статус в този драфт |
|---|---|---|
| Съществуващите Markdown docs и Git | product truth и version history | EXISTING |
| [Backlog.md](https://github.com/MrLesk/Backlog.md) | Markdown task queue, dependency graph и human-readable board | PREFERRED CANDIDATE |
| [Codex worktrees](https://learn.chatgpt.com/docs/environments/git-worktrees) | изолиран execution context за една пишеща задача | PREFERRED CANDIDATE |
| Repo-local Codex skills и agents | planner, implementer, verifier и security роли | CANDIDATE |
| GitHub pull requests и Actions | execution ledger, required checks и review boundary | CANDIDATE |
| Малък project CLI, условно `bgowctl` | deterministic validation, readiness и evidence checks | CANDIDATE |
| [OpenAI Symphony](https://github.com/openai/symphony) | бъдещ scheduler/runner и reconciliation основа | REASSESS AFTER PILOT |
| [Temporal](https://github.com/temporalio/temporal) + [Codex SDK](https://learn.chatgpt.com/docs/codex-sdk) | durable fallback при непокрити orchestration нужди | DEFERRED FALLBACK |

Нито един `CANDIDATE` не е одобрен с този документ. При евентуално приемане
всяка външна зависимост трябва да бъде пинована към точна версия и да има
owner, update policy, security review и rollback процедура.

### 5.1 Какво не се предлага на този етап

- OpenSpec или Spec Kit като втори specification source;
- Beans, Task Master или BMAD като втори orchestration/process модел;
- отделно first-party repository за всеки target component;
- Bazel, Nx, Pants или друг тежък общ build orchestrator преди да са известни
  реалните implementation toolchains;
- собствен дълго живеещ orchestration service преди интерактивният процес да
  е доказан;
- автоматичен merge на security-, protocol-, legal- или trust-sensitive
  промени.

## 6. Предложена repository организация

Следната структура е target proposal и **не трябва да се създава от този
драфт**:

```text
bg-open-wallet/
├── AGENTS.md
├── Makefile
├── docs/                         # канонична спецификация
├── baseline/                     # source pins и change control
├── backlog/tasks/                # candidate operational queue
├── apps/
├── services/
├── adapters/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   └── policy-model/
├── integration/
├── infra/
├── tools/
│   ├── bgowctl/
│   └── conformance/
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
state: READY
attempt: 1
risk_class: L1
branch: codex/bgow-001-example
worker_session: null
reviewer: verifier
claimed_at: null
```

Предложен lifecycle:

```text
DRAFT → READY → CLAIMED → RUNNING → REVIEW → VERIFIED → DONE
                    └────→ BLOCKED / FAILED / CANCELLED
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
| Coordinator | атомарно claim-ва, стартира, reconciles и приключва задачи | променя requirements или baseline като страничен ефект |
| Planner | проверява scope, dependencies и изпълнимост | разширява scope без ново решение |
| Worker | имплементира само frozen task contract | пише извън owned paths или дава compliance verdict |
| Publisher | проверява patch boundary и отваря draft PR | публикува непроверен или извън-scope patch |
| Verifier | проверява exact commit и evidence независимо | поправя същата задача или се самоодобрява |
| Security/legal/CAB/DPO reviewer | управлява приложимите human gates | приема зелено CI като достатъчно compliance доказателство |

За паралелни пишещи задачи се използват отделни worktrees/tasks. Subagents в
една task сесия са подходящи основно за read-heavy проучване, анализ и review,
а не за конкурентно писане в един checkout.

## 9. Рискови класове и автономност

Точната класификация подлежи на решение, но кандидатният модел е:

| Клас | Пример | Максимална начална автономност |
|---|---|---|
| L0 | форматиране, генерирани bindings, безопасна механична промяна | automatic draft PR; auto-merge едва след доказан пилот |
| L1 | feature по замразен contract и synthetic fixtures | automatic draft PR, human merge |
| L2 | public contract, security, protocol, crypto или infrastructure | human plan/READY/merge и независим security review |
| L3 | legal interpretation, institutional role, trust profile, production data/keys или compliance claim | agent research/evidence само; задължително човешко решение |

Постоянни human gates остават поне за:

- нормативни и institutional роли;
- baseline/conformance profile и отклонения;
- trust anchors, cryptographic profile и key ceremonies;
- public contract или major API промяна;
- production credentials, secrets и identity-bearing data;
- CAB, DPO, legal и security exceptions;
- production promotion и всяко `COMPLIANT` твърдение.

## 10. Поетапно приемане

### D0 — documentation-only snapshot

Текущият допустим етап включва само:

1. този неканоничен документ;
2. навигационен линк от индекса на драфтовете;
3. стандартните docs validations.

Той не създава runtime artefacts или project commitments.

### R0 — orchestration bootstrap, само след изрично решение

Кандидатен scope:

- кратък root `AGENTS.md` като карта към каноничните правила;
- пинован task tool или одобрен собствен Markdown формат;
- task/lifecycle schema;
- deterministic project validator;
- root verification interface;
- CODEOWNERS и общ required verification workflow;
- ограничен набор `WP-00` bootstrap задачи.

### R1 — интерактивен пилот

- човек одобрява `READY`, плана и merge-а;
- една задача използва един isolated worktree, branch и draft PR;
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

## 11. Кандидатен пилот

Първият orchestration пилот трябва да използва 5–10 малки `WP-00` задачи с
ясни docs/schema/fixture/validator outputs. Той не трябва да започва с цял
wallet, issuer или verifier feature.

Кандидатни success критерии:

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

### 11.1 Failure и rollback критерии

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

## 12. Кандидатни assurance инструменти

Тези инструменти се оценяват поетапно и не се инсталират чрез този драфт:

- JSON Schema и
  [check-jsonschema](https://github.com/python-jsonschema/check-jsonschema) за
  task, component и evidence manifests;
- OpenAPI 3.1 и [oasdiff](https://github.com/oasdiff/oasdiff) за HTTP contract
  compatibility;
- [AsyncAPI CLI](https://github.com/asyncapi/cli) за event contracts;
- [Schemathesis](https://github.com/schemathesis/schemathesis) след появата на
  реални HTTP endpoints;
- GitHub dependency review, Dependabot и CodeQL според наличния plan;
- [Trivy](https://github.com/aquasecurity/trivy) като начален общ scanner;
- [zizmor](https://github.com/zizmorcore/zizmor) за GitHub Actions security;
- [actions/attest](https://github.com/actions/attest) за provenance и artifact
  attestations.

Инструментален резултат може да подкрепя evidence, но сам по себе си не доказва
regulatory compliance, certification или пълна reproducibility.

## 13. Решения преди R0

Преди този план да стане изпълним, трябва изрично да бъдат решени поне:

1. Backlog.md ли е operational queue, или използваме минимален собствен
   Markdown schema;
2. точният task state machine и кой има право на всеки transition;
3. кои GitHub features и branch protections са налични;
4. sandbox, network, secrets и credential policy за worker и publisher;
5. task, result и evidence schemas;
6. retention и audit policy за prompts, logs и agent runs;
7. началните risk classes и забранените auto-merge категории;
8. success budget и срок на пилота;
9. дали Symphony е достатъчно зрял след пилота и какъв tracker adapter е
   необходим;
10. кой е owner на orchestration runtime и incident response-а му.

Решенията се записват чрез приложимите `Q-##`/`DEC-###` записи и атомарни
промени в каноничните delivery, governance, security и evidence документи.

## 14. Какво е безопасно сега и какво остава отложено

| Безопасно и обратимо сега | Изисква отделно решение по-късно |
|---|---|
| Поддържане на този WORKING DRAFT | Инсталиране или pin-ване на Backlog.md |
| Обсъждане на варианти и рискове | Създаване на `backlog/` и operational state |
| Уточняване на success/rollback критерии | Root `AGENTS.md`, skills и custom agents |
| Проверка за дублиране с каноничните docs | `bgowctl`, schemas и root `Makefile` |
| Docs link и стандартни docs checks | Required CI, CODEOWNERS, rulesets и merge queue |
| Отбелязване на unresolved decisions | Symphony/Temporal coordinator и publisher |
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
