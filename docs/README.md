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
    Home --> Architecture[Архитектура]
    Architecture --> Journeys[Потоци и lifecycle]
    Architecture --> Security[Security и privacy]
    Journeys --> Delivery[Изпълнение и assurance]
    Security --> Delivery
    Baseline --> Decisions[Отворени решения]
    Architecture --> Upstreams[Upstream repositories]
    Delivery --> Spec[Пълна спецификация v0.2]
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
2. [Архитектура](architecture.md)
3. [Сигурност и поверителност](security-and-privacy.md)
4. [Изпълнение, тестове и evidence](delivery-and-assurance.md)
5. [Upstream repositories](upstream-repositories.md)
6. [Пълна спецификация v0.2](reference/specification-v0.2.md)

### За governance и институционални решения

1. [Обхват и граници](overview.md)
2. [Baseline и допускания](baseline.md)
3. [Решения](decisions.md)
4. [Пълен decision register](reference/open-questions-v0.2.md)

## Страници

| Страница | Отговаря на въпроса |
|---|---|
| [Обхват и цел](overview.md) | Какво изграждаме и как разбираме, че пилотът е готов? |
| [Правна и техническа база](baseline.md) | Кои правила, версии и временни допускания управляват дизайна? |
| [Архитектура](architecture.md) | Кои са компонентите, актьорите и trust boundaries? |
| [Потоци и жизнени цикли](user-journeys.md) | Как протичат activation, PID, presentation, QES и recovery? |
| [Сигурност и поверителност](security-and-privacy.md) | Къде са данните, ключовете и остатъчните рискове? |
| [Изпълнение и assurance](delivery-and-assurance.md) | Как се строи, проверява и предава пилотът? |
| [Решения](decisions.md) | Какво още блокира и в какъв ред се решава? |
| [Upstream repositories](upstream-repositories.md) | Кой EUDI код е наличен и как се обновява? |
| [Речник](glossary.md) | Какво означават използваните съкращения? |

## Йерархия на източниците

1. Приетите правни актове и пинованите стандарти имат предимство.
2. [Спецификация v0.2](reference/specification-v0.2.md) е текущият пълен
   проектен документ.
3. [Decision register v0.2](reference/open-questions-v0.2.md) управлява
   нерешените въпроси и временните стойности.
4. Topic страниците тук са визуални карти и кратки обяснения. При конфликт се
   поправя topic страницата спрямо каноничния документ.
5. [Спецификация v0.1](archive/specification-v0.1.md) е само исторически архив.

## Маркировки

| Маркер | Значение |
|---|---|
| ✅ | фиксирано проектно решение |
| 🟦 | временна стойност по подразбиране до формално решение |
| ⚠️ | външна зависимост, ограничение или непотвърден факт |
| P0 / P1 / P2 | блокиращо / важно / след core MVP |
