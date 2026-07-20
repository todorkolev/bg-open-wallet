# Драфт: опростен autonomous implementation workflow

> **Статус:** SIMPLIFIED DESIGN MATERIALIZED
>
> **Версия:** 1.0
>
> **Дата:** 20.07.2026 г.
>
> **Runtime authority:** [`automation/`](../../automation/README.md)

[← Работни драфтове](README.md) ·
[Development environment](development-environment-and-agent-isolation.md) ·
[Canonical technology stack](../architecture/implementation-technology-stack.md)

Този документ пази rationale-а, а не изпълнимите инструкции. Целта е след
финализиране на документацията потребителят да каже веднъж „имплементирай
цялата система“ и главната Codex или Claude сесия да доведе engineering work-а
до независимо проверено `COMPLETE` или честно `BLOCKED` без рутинни междинни
въпроси.

## Приет минимален модел

```mermaid
flowchart LR
    D[Current docs + baseline] --> M[Main Codex/Claude manager]
    M --> B[Backlog.md tasks]
    B --> W[Worker worktree]
    W --> R[Independent reviewer]
    R -->|PASS| I[Manager integration]
    R -->|REWORK| W
    I --> B
    B --> F[Final current-doc review]
    F -->|residual| B
    F -->|zero residual| C[COMPLETE]
```

- `docs/` и `baseline/` са текущата истина и се четат директно.
- Backlog.md е единственият task ledger; той не е orchestrator или authority.
- Git пази checkpoints, candidates, integration и recovery history.
- Main session-ът е manager; workers/reviewers са native provider agents и
  първата lean версия изпълнява точно една implementation задача наведнъж.
- Required automation и derived evidence/threat-model/data-inventory paths
  използват отделен `controlled-change` task: manager-ът създава candidate-а в
  изолиран worktree, а fresh reviewer го проверява; task state остава защитен.
- Foundation/build setup са първите нормални dependency tasks; няма отделен
  preparation scope или agent.
- Един user start authorizes целия campaign. Review/rework/integration цикълът
  е автоматичен.

Ако документите се променят, manager-ът replans remaining work спрямо новите
текущи файлове. Не се пази и не се избира стара версия на implementation
inputs.

## Защо премахнахме стария control plane

Предишният кандидат добавяше отделен specification/task state model с copied
inputs, специални scope типове, custom task/run/readiness/evidence schemas и
custom lifecycle. Той решаваше сценарий за изпълнение на стара документация,
който проектът няма, и дублираше Markdown/Git/Backlog.md.

Запазени са само gates с практическа стойност:

- един cooperative manager;
- commit-before-dispatch;
- отделни worktrees;
- exact base/candidate/ancestry/path validation;
- независим reviewer на същия candidate SHA;
- current-doc coverage и финален residual review;
- recovery от committed Backlog.md и Git;
- `COMPLETE` само при нулев residual.

Тези проверки не твърдят hostile-process isolation, reviewer identity
authentication, certification или production approval.

## Serial commit protocol

Manager-ът записва active task/attempt/branch/commands чрез Backlog CLI и
commit-ва checkpoint `A`. Едва след commit-а прочита SHA на `A`, затова няма
self-reference в самия task checkpoint. Worker candidate `C` е descendant на
`A`, а campaign `HEAD` остава `A` по време на deterministic validation и fresh
independent review. Няма pre-integration `Review` state commit. При `PASS`
manager-ът fast-forward-ва точно `A → C`, след което записва `Done`, `Assigned
base: A`, attempt-а, exact candidate/review/integration SHA и verification
result във Final Summary и commit-ва state промяната. При interruption review-ът
се повтаря. Recovery извежда `A` от последния commit, който е променил exact
task path, защото crash след fast-forward и преди `Done` commit оставя
`HEAD == C`, но task status още е `In Progress`.

Този serial ред избягва commit graph цикъл и ненужен rebase/re-review. По-късна
паралелизация изисква измерима полза и отделно решение; тя не е част от първия
работещ runtime.

## Full-system execution

Manager-ът създава един full-implementation milestone и complete dependency
graph. Той може да добавя repair/residual tasks, когато те са директно изведени
от текущата документация. Не може да измисля legal, institutional, trust,
security-profile или protocol решения. Нерешим външен blocker не води до
въпрос по средата на campaign-а: manager-ът завършва независимата работа и
връща точен residual `BLOCKED` отчет.

На всеки start и recovery fresh planning reviewer сравнява outstanding graph-а
семантично с всеки текущ файл в `docs/` и `baseline/`, включително onboarding
implementation plan-а, journeys, provider integration dossiers и risks.
ID/path coverage е само deterministic smoke check и не доказва правилна
decomposition или implementation. Reviewer `PASS` е unauthenticated procedural
assessment върху exact commit, не външна authority атестация.

„Една сесия“ означава един user-facing campaign. Worker/reviewer context-ите и
дори manager process-ът могат да се сменят; correctness идва от Git и
Backlog.md, не от запазена chat памет.
