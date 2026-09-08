# Документация

> **Статус:** работна GitHub-native wiki за full target architecture;
> `SYNTHETIC_E2E_V1` и `SYNTHETIC_FULL_V1` са приети engineering overlays; official pilot/
> production остава отделен promotion stage
>
> **Каноничен регистър на решенията:** [Решения и отворени въпроси](governance/decision-register.md)
>
> **Последно структуриране:** 21.07.2026 г.

Всяка страница има един ясно определен предмет. Няма паралелна монолитна
спецификация: controlled requirement groups и бъдещите им child controls,
договорите и acceptance criteria се поддържат само в каноничните им каталози,
а визуалните страници сочат към тях.

## Карта на знанието

```mermaid
flowchart TD
    Home["docs/README.md"] --> Foundation["foundation/"]
    Home --> Requirements["requirements/"]
    Home --> Architecture["architecture/"]
    Home --> ComponentSpecs["components/"]
    Home --> Integrations["integrations/"]
    Home --> Delivery["delivery/"]
    Home --> Governance["governance/"]
    Home --> Compliance["compliance/"]
    Home --> Evidence["evidence/"]
    Home --> Upstream["upstream/"]
    Home --> Audits["audits/"]

    Foundation --> Scope["Обхват и readiness"]
    Foundation --> Baseline["Baseline overview"]
    Foundation --> Glossary["Речник"]
    Requirements --> ReqCatalogs["Controlled requirements"]
    Requirements --> Acceptance["Acceptance criteria"]
    Architecture --> ComponentView["System, deployment, data and trust views"]
    Architecture --> CapMap["System and component capability crosswalk"]
    Architecture --> ReleaseProfiles["Target and pilot release profiles"]
    Architecture --> TechStack["Canonical V1 synthetic-signing-only technology stack"]
    ComponentSpecs --> Dossiers["Component capabilities and elements"]
    Integrations --> External["External authority and provider boundaries"]
    Architecture --> Interfaces["Contracts и journeys"]
    Architecture --> Security["Signing, QTSP, security и transparency"]
    Delivery --> Assurance["Roadmap и assurance"]
    Delivery --> Packages["Work packages и operations"]
    Governance --> Decisions["Решения"]
    Governance --> Risks["Рискове"]
    Compliance --> Gap["Applicability и gaps"]
    Evidence --> Trace["Traceability и evidence"]
    Upstream --> Catalog["Linked EU and member-state repositories"]
    Audits --> AuditRecord["Dated non-canonical audit records"]

    Sources["../baseline/ — pinned sources"] --> Baseline
    Sources --> Compliance
    Requirements --> Trace
    Compliance --> Trace
```

## Тематични папки

| Папка | Съдържание | Начална страница |
|---|---|---|
| `foundation/` | scope, readiness, baseline overview и речник | [Обхват и цел](foundation/README.md) |
| `requirements/` | controlled requirement groups и acceptance criteria | [Requirements index](requirements/README.md) |
| `architecture/` | system/capability/deployment/data views, implementation technology stack, trust boundaries, contracts, journeys, signing/QES, QTSP, security и transparency | [Архитектура](architecture/README.md) |
| `components/` | канонична функционална и operational спецификация на всеки project component | [Component catalog](components/README.md) |
| `integrations/` | външни системи, authority/trust boundaries и exit assumptions | [Integration catalog](integrations/README.md) |
| `delivery/` | roadmap, assurance, work packages, QTSP implementation plan, operations и resilience | [Изпълнение и assurance](delivery/README.md) |
| `governance/` | decision register и risk register | [Governance index](governance/README.md) |
| `compliance/` | source applicability, conformance status и gap assessment | [Compliance workspace](compliance/README.md) |
| `evidence/` | traceability schema, mappings и бъдещи evidence artefacts | [Evidence workspace](evidence/README.md) |
| `upstream/` | catalog, pins и update workflow за linked EU и member-state repositories | [Upstream repositories](upstream/README.md) |
| `audits/` | dated point-in-time audit reports; findings link back to canonical homes | [Audit records](audits/README.md) |
| `drafts/` | неканонични проучвания и предложения преди формално решение | [Работни драфтове](drafts/README.md) |

## Препоръчани маршрути

### За първо запознаване

1. [Обхват и цел](foundation/README.md)
2. [Архитектура](architecture/README.md)
3. [Потоци и жизнени цикли](architecture/journeys.md)
4. [Сигурност и поверителност](architecture/security-and-privacy.md)
5. [Решения и отворени въпроси](governance/decision-register.md)
6. [Речник](foundation/glossary.md)

### За имплементация

1. [Exact synthetic implementation profile](../baseline/test-profiles/onboarding-synthetic-v1.yaml)
2. [Пинован baseline и change control](../baseline/README.md)
3. [Controlled requirements](requirements/README.md)
4. [Архитектура](architecture/README.md)
5. [System capabilities](architecture/capabilities.md)
6. [System-to-component capability crosswalk](architecture/capability-crosswalk.md)
7. [Release profiles](architecture/release-profiles.md)
8. [Implementation technology stack](architecture/implementation-technology-stack.md)
9. [QTSP target architecture](architecture/qtsp.md)
10. [Component catalog](components/README.md)
11. [Integration catalog](integrations/README.md)
12. [Upstream reuse assessment](upstream/README.md#candidate-component-adoption-map)
13. [Интерфейси и договори](architecture/interfaces.md)
14. [Implementation work packages](delivery/work-packages.md)
15. [Onboarding implementation plan](delivery/onboarding-implementation-plan.md)
16. [QTSP implementation plan](delivery/qtsp-implementation-plan.md)
17. [Agent delivery automation](../automation/README.md)
18. [Acceptance criteria](requirements/acceptance-criteria.md)
19. [Operations и resilience](delivery/operations.md)
20. [Compliance и traceability](compliance/README.md)
21. [Evidence workspace](evidence/README.md)

### За governance, legal и assurance review

1. [Обхват и граници](foundation/README.md)
2. [Регистър на правните източници](../baseline/legal-sources.md)
3. [Candidate conformance profile](../baseline/conformance-profile.md)
4. [Решения](governance/decision-register.md)
5. [Risk register](governance/risks.md)
6. [Compliance gap assessment](compliance/gap-assessment.md)
7. [Traceability и evidence](evidence/README.md)
8. [Latest repository and source audits](audits/README.md)

## Канонични страници

| Предмет | Единствен каноничен дом |
|---|---|
| Scope, target architecture, pilot profile и readiness | [Обхват и цел](foundation/README.md) |
| Legal/technical sources, pins и change control | [`baseline/`](../baseline/README.md) |
| Controlled requirement groups и child-control decomposition | [Requirements index](requirements/README.md) |
| System context, deployment, data и trust boundaries | [Архитектура](architecture/README.md) |
| Target capabilities, component allocation и pilot scope intent | [Capability crosswalk](architecture/capability-crosswalk.md) и [Release profiles](architecture/release-profiles.md) |
| Product families, implementation paved roads и component/integration technology allocation | [Implementation technology stack](architecture/implementation-technology-stack.md) |
| Component capabilities, internal elements и operational contracts | [Component catalog](components/README.md) |
| External authorities, providers and trust dependencies | [Integration catalog](integrations/README.md) |
| Protocol и internal service contracts | [Интерфейси и договори](architecture/interfaces.md) |
| User journeys и lifecycle semantics | [Потоци и жизнени цикли](architecture/journeys.md) |
| Synthetic onboarding, provider admission и promotion gates | [Onboarding implementation plan](delivery/onboarding-implementation-plan.md) |
| Active synthetic signing, future device-AdES/QC и QES authorization invariants | [QES и signing architecture](architecture/qes.md) |
| QTSP ownership, trust-service boundaries и target evolution | [QTSP architecture](architecture/qtsp.md) |
| Data, privacy, threat model и security controls | [Сигурност и поверителност](architecture/security-and-privacy.md) |
| Public commitments, log-gating и witnesses | [Transparency](architecture/transparency.md) |
| Operational SLO targets, pending retention schedule/domain exceptions, resilience и runbooks | [Operations](delivery/operations.md) |
| Verification model, roadmap и evidence pack | [Изпълнение и assurance](delivery/README.md) |
| Exact expected result за всеки `ACC-*` | [Acceptance criteria](requirements/acceptance-criteria.md) |
| Agent ownership и delivery graph | [Implementation work packages](delivery/work-packages.md) |
| QTSP delivery phases, gates и workstream dependencies | [QTSP implementation plan](delivery/qtsp-implementation-plan.md) |
| Agent execution lifecycle, roles, recovery и completion | [`automation/`](../automation/README.md); Backlog.md task state е само в [`backlog/`](../backlog/README.md) |
| `Q-##` briefs и временни defaults | [Решения](governance/decision-register.md) |
| Project risks и mitigations | [Risk register](governance/risks.md) |
| Requirement-to-source/control/test/evidence mapping | [Traceability](evidence/README.md) |
| EUDI source-code pins, reuse assessment и update workflow | [Upstream repositories](upstream/README.md) |
| Термини | [Речник](foundation/glossary.md) |

## Йерархия на източниците

1. Автентичните приложими правни актове имат предимство в своя actor,
   material и temporal scope.
2. [`baseline/`](../baseline/README.md) фиксира source classification, exact
   versions, conformance profile, exceptions и change watch; това не е правно
   становище или certification verdict.
3. [Controlled requirements](requirements/README.md) определят project
   obligations и provenance labels. Domain pages определят архитектурата и
   contracts само в посочения им предмет.
4. [Решенията](governance/decision-register.md) управляват open assumptions.
   Одобрен `DEC-###` може да промени project policy само чрез атомарна промяна
   на засегнатите requirements, baseline, tests и traceability.
5. [`docs/evidence/`](evidence/README.md) свързва source clause, requirement,
   component, control, test, evidence, reviewer и deviation. Status никога не
   надделява над source applicability или нерешен decision gate.

Git историята и release tags пазят предишните версии. Стари копия не се държат
в активното wiki дърво, защото могат да станат неволен източник за човек или
implementation agent.

## Run 2 synthetic overlay

[`DEC-030`](governance/decisions/DEC-030.md) и
[`synthetic-full-v1`](../baseline/test-profiles/synthetic-full-v1.yaml)
определят FULL delta, human demo acceptance, KVM emulator qualification и
internal final engineering review. Канонната промяна разрешава планиране;
implementation start изисква отделно owner указание. Parent profile остава
непроменен, а synthetic engineering не е production/certification approval.
