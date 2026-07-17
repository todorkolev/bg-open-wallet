# Traceability и evidence

[← Compliance workspace](../compliance/README.md) · [Wiki начало](../README.md) · [Спецификация →](../reference/specification-v0.2.md)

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

`implementation_uri` стои между `control_id` и `test_id`. Полето е празно при
`NOT_ASSESSED`/`PLANNED`, но е задължително за `IMPLEMENTED`, `VERIFIED` и
`COMPLIANT` и сочи точния versioned **file** за code, configuration или
deployment artefact, който реализира control-а. Repository root, директория,
`.`/`..` path segment и URL без immutable locator не са implementation
evidence. Локален `implementation_uri` е под `.github/`, `apps/`, `services/`,
`adapters/`, `packages/`, `infra/`, `integration/`, `tools/` или `scripts/` и
не може да е generic `README.md`; controlled baseline/specification input не се
представя като имплементация.

## Клас на нормата

`norm_class` приема една от следните стойности:

| Стойност | Значение |
|---|---|
| `EU-LAW` | Приет акт на ЕС; temporal/material/actor applicability се записва отделно в `applicability` и може да е бъдеща. |
| `BG-LAW` | Български закон, подзаконов акт или формално решение. |
| `ARF` | Пиновано изискване от EUDI Architecture and Reference Framework. |
| `EUDI-TS` | Пинована техническа спецификация от EUDI technical-specifications repository; не е закон или външен стандарт. |
| `STANDARD` | Пинован технически стандарт или профил; `source_reference` е точно `[[standard]].id` от `versions.lock`. |
| `TEST-GUIDANCE` | Пинован EUDI conformance-test artefact; доказва test intent, не нормативност или успешен резултат. |
| `PROJECT-POLICY` | По-строго или допълнително проектно решение в съществуващ контролиран `docs/` или `baseline/` файл. |
| `CONTRACT` | Изискване към външен доставчик или QTSP с контролиран identifier `CONTRACT-[A-Z0-9-]+`; `CONTRACT-PENDING` е допустим само при `NOT_ASSESSED`/`PLANNED`. |
| `OPEN-ASSUMPTION` | Временна стойност от контролиран `docs/`/`baseline/` файл или регистриран `BG-DRAFT-*` source; не е нормативно твърдение. |

Moved artefact не наследява repository pin мълчаливо. PID Rulebook се
класифицира като `ARF`, защото самият документ е ARF Annex 3.01, но използва
отделния `GUIDE-EU-004` source reference и catalog commit; `GUIDE-EU-001` покрива
само пинования architecture-and-reference-framework repository artefact.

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
    IMPLEMENTED --> PLANNED: failed test + finding + remediation
    IMPLEMENTED --> DEVIATION: независимо одобрено изключение
    DEVIATION --> PLANNED: remediation е приета
```

| Статус | Минимално условие |
|---|---|
| `NOT_ASSESSED` | Изискването е регистрирано, но mapping-ът не е прегледан. |
| `PLANNED` | Има owner, canonical component/selector, control и планиран test/evidence. |
| `IMPLEMENTED` | Има проверим `implementation_uri`, но независимата проверка не е завършила. |
| `VERIFIED` | Има `implementation_uri`, пинованият тест е успешен и evidence artefact-ът е проверим. |
| `COMPLIANT` | Има `implementation_uri`; приложимостта и evidence са прегледани от посочен reviewer. Това не замества CAB certification. |
| `NOT_APPLICABLE` | Има reviewer и записана правна/архитектурна обосновка. |
| `DEVIATION` | Има `APPROVED`, non-expired `deviation_id`, owner, срок и отделни `APPROVED` решения от Architecture, Security, Privacy/DPO, Legal и Certification в `baseline/exceptions.md`; failed test сам по себе си не е deviation. |

## Правила за промяна

1. Всеки нормативен ред сочи точна клауза, immutable версия и дата на
   приложимост; заглавие на акт без член/приложение не е достатъчно.
2. `PLANNED`, `IMPLEMENTED`, `VERIFIED`, `COMPLIANT` и `DEVIATION` изискват
   named owner, canonical non-placeholder `component_id` и non-`PENDING`
   `control_id`. `IMPLEMENTED`, `VERIFIED`, `COMPLIANT` и `DEVIATION` не могат
   да запазят placeholder в clause/applicability/interpretation полетата.
   `IMPLEMENTED`, `VERIFIED` и `COMPLIANT` изискват допълнително точен
   `implementation_uri`.
   component/control label сам по себе си не доказва имплементация.
3. `COMPLIANT` и `NOT_APPLICABLE` изискват `reviewer`, пълна ISO дата или RFC
   3339 timestamp в `reviewed_at` и поне един immutable evidence URI.
   `COMPLIANT` изисква и `APPROVED` legal,
   version и conformance baseline gates. AI agent може да подготви mapping, но
   не е reviewer.
4. `VERIFIED` изисква тестов резултат или manual evidence с digest/provenance;
   линк към mutable dashboard не е самостоятелно доказателство.
5. Едно изискване не се скрива в диапазон като `WAL-001–004`. Всеки ID има
   собствен primary ред, test и owner.
6. Правна норма, ARF requirement и проектна policy не се представят като
   взаимозаменяеми. Ако проектната policy е по-строга, тя има отделен source
   reference.
7. Промяна в `baseline/versions.lock` или `legal-sources.md` задейства review на
   засегнатите traceability редове и връща статуса им поне до `PLANNED`.
8. Conjunctive parent group остава най-много `PLANNED`, докато `WP-00` не я
   разбие на независимо оценими child controls. Parent достига `VERIFIED` или
   `COMPLIANT` само когато всички приложими children имат необходимия evidence
   и review; structural validation не доказва atomicity.
9. Failed test създава finding/nonconformity, блокира `VERIFIED` и връща
   remediation към `PLANNED` при нужда. Той не става `DEVIATION` без независимо
   одобрено, правно допустимо и неизтекло exception.
10. Всеки `ACC-*` acceptance scenario има поне един controlled requirement
   mapping; orphan test не е доказателство за requirement coverage.

## Evidence URI

До създаване на immutable evidence store се използват repo-relative URI към
dedicated versioned artefact под `docs/evidence/`; самите `README.md` и
`traceability.csv` са регистри, не evidence. Външни artefact URI се допускат
само с безопасен allowlist: credential-free `https://` permalink с 40-hex
`/commit/`, content digest, числов `/runs/<id>` или `/artifacts/<id>`;
`urn:sha256:<digest>`; или digest-pinned
`oci://...@sha256:<digest>`. Mutable branch/dashboard URL, `file:`, `data:`,
`javascript:`, непознати schemes и OCI tags без digest се отхвърлят. Production
evidence трябва да включва digest, provenance, environment, build identifier и
timestamp и не трябва да съдържа credential payload или identity-derived
identifier.

Същият URI allowlist важи за колоната `Evidence` на operative exception. Такъв
exception е свързан с traceability ред само ако `Requirement/source` посочва
точния requirement или source identifier и `Scope` съдържа всеки засегнат
component/selector.

## Component selectors

`component_id` използва ID от [каноничния component
catalog](../reference/specification-v0.2.md#61-логически-компоненти) или следния
контролиран selector: `ALL-COMPONENTS`, `ALL-REPOS`, `ALL-SERVICES`,
`ALL-WRITE-PATHS`, `KEY-BEARING-SERVICES`, `STATEFUL-SERVICES`, `CI`, `RELEASE`
или `GOVERNANCE`. Множество стойности се разделят с `;`. Platform/operations
компонентът е `OPS-PLATFORM`; краткото `OPS` не е отделен component ID.
