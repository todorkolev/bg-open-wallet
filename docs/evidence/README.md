# Traceability и evidence

> **Статус:** контролирана структура; не е доказателство за сертификация или
> правно съответствие

Тази директория свързва контролираните requirement groups от спецификацията с източника на
нормата, конкретната имплементация, проверката и прегледаното доказателство.
Тя е работният интерфейс между specification, implementation и assurance
агентите.

## Контролирани файлове

| Файл | Роля |
|---|---|
| [`traceability.csv`](traceability.csv) | Един primary ред и всички нужни secondary provenance редове за всяка контролирана `WAL-*`, `SRV-*`, `INC-*`, `GOV-*`, `DAT-*`, `SEC-*`, `SUP-*` или `OPS-*` requirement group. |
| [`../../baseline/legal-sources.md`](../../baseline/legal-sources.md) | Официални правни източници, клаузи и приложимост. |
| [`../../baseline/versions.lock`](../../baseline/versions.lock) | Възпроизводими версии и immutable references. |
| [`../../baseline/conformance-profile.md`](../../baseline/conformance-profile.md) | Активни протоколи, формати, алгоритми и feature flags. |
| [`../../baseline/exceptions.md`](../../baseline/exceptions.md) | Одобрени отклонения, owner, срок и compensating controls. |

## Клас на нормата

`norm_class` приема една от следните стойности:

| Стойност | Значение |
|---|---|
| `EU-LAW` | Приет акт на ЕС; temporal/material/actor applicability се записва отделно в `applicability` и може да е бъдеща. |
| `BG-LAW` | Български закон, подзаконов акт или формално решение. |
| `ARF` | Пиновано изискване от EUDI Architecture and Reference Framework. |
| `EUDI-TS` | Пинована техническа спецификация от EUDI technical-specifications repository; не е закон или външен стандарт. |
| `STANDARD` | Пинован технически стандарт или профил. |
| `TEST-GUIDANCE` | Пинован EUDI conformance-test artefact; доказва test intent, не нормативност или успешен резултат. |
| `PROJECT-POLICY` | По-строго или допълнително проектно решение. |
| `CONTRACT` | Изискване към външен доставчик или QTSP. |
| `OPEN-ASSUMPTION` | Временна стойност, която не е нормативно твърдение. |

Един проектен ред може да има повече от един източник. В такъв случай се
добавят отделни traceability редове със същия `requirement_id` и различен
`source_reference`, но само един ред се маркира като `primary` в `notes`.

## Статуси

```mermaid
stateDiagram-v2
    [*] --> NOT_ASSESSED
    NOT_ASSESSED --> PLANNED
    PLANNED --> IMPLEMENTED
    IMPLEMENTED --> VERIFIED
    VERIFIED --> COMPLIANT: независим review на приложимата норма
    NOT_ASSESSED --> NOT_APPLICABLE: обоснована applicability оценка
    PLANNED --> DEVIATION: одобрено отклонение
    IMPLEMENTED --> DEVIATION: тестът показва несъответствие
    DEVIATION --> PLANNED: remediation е приета
```

| Статус | Минимално условие |
|---|---|
| `NOT_ASSESSED` | Изискването е регистрирано, но mapping-ът не е прегледан. |
| `PLANNED` | Има owner, component/control и планиран test/evidence. |
| `IMPLEMENTED` | Има implementation reference, но независимата проверка не е завършила. |
| `VERIFIED` | Пинованият тест е успешен и evidence artefact-ът е проверим. |
| `COMPLIANT` | Приложимостта и evidence са прегледани от посочен reviewer; това не замества CAB certification. |
| `NOT_APPLICABLE` | Има reviewer и записана правна/архитектурна обосновка. |
| `DEVIATION` | Има `deviation_id`, owner, срок и запис в `baseline/exceptions.md`. |

## Правила за промяна

1. Всеки нормативен ред сочи точна клауза, immutable версия и дата на
   приложимост; заглавие на акт без член/приложение не е достатъчно.
2. `COMPLIANT` и `NOT_APPLICABLE` изискват `reviewer`, `reviewed_at` и поне един
   immutable evidence URI. AI agent може да подготви mapping, но не е reviewer.
3. `VERIFIED` изисква тестов резултат или manual evidence с digest/provenance;
   линк към mutable dashboard не е самостоятелно доказателство.
4. Едно изискване не се скрива в диапазон като `WAL-001–004`. Всеки ID има
   собствен primary ред, test и owner.
5. Правна норма, ARF requirement и проектна policy не се представят като
   взаимозаменяеми. Ако проектната policy е по-строга, тя има отделен source
   reference.
6. Промяна в `baseline/versions.lock` или `legal-sources.md` задейства review на
   засегнатите traceability редове и връща статуса им поне до `PLANNED`.
7. Conjunctive parent group остава най-много `PLANNED`, докато `WP-00` не я
   разбие на независимо оценими child controls. Parent достига `VERIFIED` или
   `COMPLIANT` само когато всички приложими children имат необходимия evidence
   и review; structural validation не доказва atomicity.

## Evidence URI

До създаване на immutable evidence store се използват repo-relative URI към
versioned test fixtures и reports. Production evidence трябва да включва digest,
provenance, environment, build identifier и timestamp и не трябва да съдържа
credential payload или identity-derived identifier.
