# Документация

> **Статус:** работна GitHub-native wiki за технически пилот
>
> **Каноничен регистър на решенията:** [Решения и отворени въпроси](decisions.md)
>
> **Последно структуриране:** 18.07.2026 г.

Всяка страница има един ясно определен предмет. Няма паралелна монолитна
спецификация: controlled requirement groups и бъдещите им child controls,
договорите и acceptance criteria се поддържат само в каноничните им каталози,
а визуалните страници сочат към тях.

## Карта на знанието

```mermaid
flowchart TD
    Home["Wiki начало"] --> Overview["Обхват и readiness"]
    Home --> Baseline["Правна и техническа база"]
    Home --> Requirements["Controlled requirements"]
    Home --> Architecture["Архитектура"]
    Home --> Decisions["Решения"]
    Home --> Compliance["Compliance workspace"]
    Home --> Glossary["Речник"]

    Requirements --> WalletReq["Wallet requirements"]
    Requirements --> ServiceReq["Service requirements"]
    Requirements --> CrossReq["Cross-cutting requirements"]
    Requirements --> IncidentReq["Incident requirements"]

    Architecture --> Interfaces["Интерфейси и договори"]
    Architecture --> Journeys["Потоци и lifecycle"]
    Journeys --> QES["QES profile"]
    Journeys --> Security["Security и privacy"]
    Security --> Transparency["Transparency guarantees"]

    Security --> Delivery["Delivery и assurance"]
    Delivery --> Acceptance["Acceptance criteria"]
    Delivery --> Operations["Operations и resilience"]
    Delivery --> Packages["Implementation work packages"]
    Operations --> Risks["Risk register"]

    Baseline --> Sources["Pinned baseline registers"]
    Sources --> Compliance
    Compliance --> Trace["Traceability и evidence"]
    Architecture --> Upstreams["Upstream repositories"]
```

## Препоръчани маршрути

### За първо запознаване

1. [Обхват и цел](overview.md)
2. [Архитектура](architecture.md)
3. [Потоци и жизнени цикли](user-journeys.md)
4. [Сигурност и поверителност](security-and-privacy.md)
5. [Решения и отворени въпроси](decisions.md)
6. [Речник](glossary.md)

### За имплементация

1. [Пинован baseline и change control](../baseline/README.md)
2. [Controlled requirements](requirements/README.md)
3. [Архитектура](architecture.md)
4. [Интерфейси и договори](interfaces-and-contracts.md)
5. [Implementation work packages](implementation-work-packages.md)
6. [Acceptance criteria](acceptance-criteria.md)
7. [Operations и resilience](operations.md)
8. [Compliance и traceability](compliance/README.md)
9. [Evidence workspace](evidence/README.md)
10. [Upstream repositories](upstream-repositories.md)

### За governance, legal и assurance review

1. [Обхват и граници](overview.md)
2. [Регистър на правните източници](../baseline/legal-sources.md)
3. [Candidate conformance profile](../baseline/conformance-profile.md)
4. [Решения](decisions.md)
5. [Risk register](risks.md)
6. [Compliance gap assessment](compliance/gap-assessment-2026-07-17.md)
7. [Traceability и evidence](evidence/README.md)

## Канонични страници

| Предмет | Единствен каноничен дом |
|---|---|
| Scope, MVP и readiness | [Обхват и цел](overview.md) |
| Legal/technical sources, pins и change control | [`baseline/`](../baseline/README.md) |
| Controlled requirement groups и child-control decomposition | [Requirements index](requirements/README.md) |
| Component catalog, workspace и trust boundaries | [Архитектура](architecture.md) |
| Protocol и internal service contracts | [Интерфейси и договори](interfaces-and-contracts.md) |
| User journeys и lifecycle semantics | [Потоци и жизнени цикли](user-journeys.md) |
| Qualified-signature project profile | [QES](qes.md) |
| Data, privacy, threat model и security controls | [Сигурност и поверителност](security-and-privacy.md) |
| Public commitments, log-gating и witnesses | [Transparency](transparency.md) |
| Operational SLO targets, fixed retention rules, resilience и runbooks | [Operations](operations.md) |
| Verification model, roadmap и evidence pack | [Изпълнение и assurance](delivery-and-assurance.md) |
| Exact expected result за всеки `ACC-*` | [Acceptance criteria](acceptance-criteria.md) |
| Agent ownership и delivery graph | [Implementation work packages](implementation-work-packages.md) |
| `Q-##` briefs и временни defaults | [Решения](decisions.md) |
| Project risks и mitigations | [Risk register](risks.md) |
| Requirement-to-source/control/test/evidence mapping | [Traceability](evidence/README.md) |
| EUDI source-code pins и update workflow | [Upstream repositories](upstream-repositories.md) |
| Термини | [Речник](glossary.md) |

## Йерархия на източниците

1. Автентичните приложими правни актове имат предимство в своя actor,
   material и temporal scope.
2. [`baseline/`](../baseline/README.md) фиксира source classification, exact
   versions, conformance profile, exceptions и change watch; това не е правно
   становище или certification verdict.
3. [Controlled requirements](requirements/README.md) определят project
   obligations и provenance labels. Domain pages определят архитектурата и
   contracts само в посочения им предмет.
4. [Решенията](decisions.md) управляват open assumptions. Одобрен `DEC-###`
   може да промени project policy само чрез атомарна промяна на засегнатите
   requirements, baseline, tests и traceability.
5. [`docs/evidence/`](evidence/README.md) свързва source clause, requirement,
   component, control, test, evidence, reviewer и deviation. Status никога не
   надделява над source applicability или нерешен decision gate.

Git историята и release tags пазят предишните версии. Стари копия не се държат
в активното wiki дърво, защото могат да станат неволен източник за човек или
implementation agent.
