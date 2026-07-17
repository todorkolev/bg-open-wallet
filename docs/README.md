# Документация

> **Статус:** работна wiki за технически пилот
>
> **Канонична спецификация:** [v0.2](reference/specification-v0.2.md)
>
> **Каноничен регистър на решенията:** [v0.2](reference/open-questions-v0.2.md)
>
> **Дата на подреждане:** 17.07.2026 г.

Тази директория е GitHub-native wiki: всяка страница е обикновен Markdown,
диаграмите са Mermaid, а промените минават през същия review процес като кода.

## Карта на знанието

```mermaid
flowchart TD
    Home[Wiki начало] --> Overview[Обхват и цел]
    Home --> Baseline[Правна и техническа база]
    Home --> Compliance[Compliance workspace]
    Home --> Architecture[Архитектура]
    Architecture --> Journeys[Потоци и lifecycle]
    Architecture --> Security[Security и privacy]
    Journeys --> Delivery[Изпълнение и assurance]
    Security --> Delivery
    Baseline --> Decisions[Отворени решения]
    Baseline --> Sources[Пинован baseline регистър]
    Sources --> Compliance
    Compliance --> Trace[Clause-to-evidence traceability]
    Compliance --> Gaps[Current gap assessment]
    Architecture --> Upstreams[Upstream repositories]
    Delivery --> Spec[Пълна спецификация v0.2]
    Delivery --> Packages[Implementation work packages]
    Delivery --> Evidence[Evidence workspace]
    Decisions --> Register[Пълен decision register]
```

## Препоръчани маршрути

### За първо запознаване

1. [Обхват и цел](overview.md)
2. [Архитектура](architecture.md)
3. [Потоци и жизнени цикли](user-journeys.md)
4. [Решения и отворени въпроси](decisions.md)

### За имплементация

1. [Правна и техническа база](baseline.md)
2. [Пинован baseline и change control](../baseline/README.md)
3. [Compliance и traceability](compliance/README.md)
4. [Архитектура](architecture.md)
5. [Сигурност и поверителност](security-and-privacy.md)
6. [Изпълнение, тестове и evidence](delivery-and-assurance.md)
7. [Implementation work packages](implementation-work-packages.md)
8. [Evidence workspace](evidence/README.md)
9. [Upstream repositories](upstream-repositories.md)
10. [Пълна спецификация v0.2](reference/specification-v0.2.md)

### За governance и институционални решения

1. [Обхват и граници](overview.md)
2. [Baseline и допускания](baseline.md)
3. [Регистър на правните източници](../baseline/legal-sources.md)
4. [Compliance и traceability](compliance/README.md)
5. [Решения](decisions.md)
6. [Пълен decision register](reference/open-questions-v0.2.md)

## Страници

| Страница | Отговаря на въпроса |
|---|---|
| [Обхват и цел](overview.md) | Какво изграждаме и как разбираме, че пилотът е готов? |
| [Правна и техническа база](baseline.md) | Кои правила, версии и временни допускания управляват дизайна? |
| [Пинован baseline](../baseline/README.md) | Кои source версии, profiles, exceptions и промени са фиксирани? |
| [Compliance и traceability](compliance/README.md) | Как legal/ARF изискванията се свързват с controls, tests, evidence и review? |
| [Compliance gap assessment](compliance/gap-assessment-2026-07-17.md) | Кои inconsistencies са коригирани и кои blockers още забраняват compliance claim? |
| [Архитектура](architecture.md) | Кои са компонентите, актьорите и trust boundaries? |
| [Потоци и жизнени цикли](user-journeys.md) | Как протичат activation, PID, presentation, QES и recovery? |
| [Сигурност и поверителност](security-and-privacy.md) | Къде са данните, ключовете и остатъчните рискове? |
| [Изпълнение и assurance](delivery-and-assurance.md) | Как се строи, проверява и предава пилотът? |
| [Implementation work packages](implementation-work-packages.md) | Как specification work се разделя на candidate agent packages и кои gates ги правят `READY`? |
| [Evidence workspace](evidence/README.md) | Къде се индексират test results, reviews, provenance и deviations? |
| [Решения](decisions.md) | Какво още блокира и в какъв ред се решава? |
| [Upstream repositories](upstream-repositories.md) | Кой EUDI код е наличен и как се обновява? |
| [Речник](glossary.md) | Какво означават използваните съкращения? |

## Йерархия на източниците

1. Приетите правни актове и пинованите стандарти имат предимство.
2. Файловете в [`baseline/`](../baseline/README.md) фиксират приложимите
   източници, версии, conformance profile, exceptions и change watch; те не са
   сами по себе си правно становище или доказателство за съответствие.
3. [Спецификация v0.2](reference/specification-v0.2.md) е текущият пълен
   проектен документ.
4. [Decision register v0.2](reference/open-questions-v0.2.md) управлява
   нерешените въпроси и временните стойности.
5. [`docs/compliance/`](compliance/README.md) свързва clause, requirement,
   control, test, evidence, reviewer и deviation; статусът не може да надделее
   над източника или нерешен `DEC`.
6. Topic страниците тук са визуални карти и кратки обяснения. При конфликт се
   поправя topic страницата спрямо каноничния документ.
7. [Спецификация v0.1](archive/specification-v0.1.md) е само исторически архив.

## Маркировки

| Маркер | Значение |
|---|---|
| ✅ | фиксирано проектно решение |
| 🟦 | временна стойност по подразбиране до формално решение |
| ⚠️ | външна зависимост, ограничение или непотвърден факт |
| 🔶 | отворен profile/interop въпрос; не се приема за решен от имплементацията |
| P0 / P1 / P2 | блокиращо / важно / след core MVP |

Маркерът показва project maturity, не източник на норма. Legal, ARF/standard,
contract, project-policy и open-assumption provenance се записват отделно в
[traceability](evidence/README.md).
