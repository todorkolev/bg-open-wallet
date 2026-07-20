# Controlled requirements

[← Wiki home](../README.md) · [Acceptance criteria](acceptance-criteria.md)

Тази директория е единственият каноничен и удобен за преглед каталог за 86
controlled requirement group IDs. Формулировката и source label-ите се променят
само тук; останалите wiki страници ги цитират по ID.

## Catalogs

| Catalog | Controlled IDs | Count |
| --- | --- | ---: |
| [Wallet](wallet.md) | `WAL-001`–`WAL-036` | 36 |
| [Services](services.md) | `SRV-001`–`SRV-033` | 33 |
| [Cross-cutting](cross-cutting.md) | `GOV-001`–`GOV-004`, `DAT-001`–`DAT-003`, `SEC-001`, `SUP-001`, `OPS-001` | 10 |
| [Incidents](incidents.md) | `INC-001`–`INC-007` | 7 |
| **Total** |  | **86** |

Validation scenarios are cataloged separately as [`ACC-001`–`ACC-070`](acceptance-criteria.md). Evidence mappings remain in [`docs/evidence/traceability.csv`](../evidence/traceability.csv).

## Controlled-ID decomposition rule

Domain страниците са design elaboration на тези IDs; думата ТРЯБВА извън
controlled таблиците не създава скрито untraced requirement.

Тези 86 ID са coarse controlled requirement groups, а не твърдение, че всяка таблична клетка вече е една независимо имплементируема/оценима норма. `WAL-005`–`WAL-007`, `WAL-009`, `WAL-013`, `WAL-024`, `WAL-028`–`WAL-036`, `SRV-010`, `SRV-012`, `SRV-021`–`SRV-033`, `DAT-001`–`DAT-003`, `SEC-001`, `OPS-001` и всеки друг conjunctive ред се разбиват в child control/requirement IDs в `WP-00`, преди feature задача или parent status над `PLANNED`. Parent може да стане `VERIFIED`/`COMPLIANT` само след всички приложими children. Ако elaboration не може да бъде мапнато без скрит partial status, първо се добавя нов ID/child ID и traceability row.

Child control ID използва формата `<parent>-C<NN>`, например
`WAL-009-C01` или `SRV-021-C03`. Един autonomous implementation control е
валиден само ако canonical traceability row записва точно един accountable
component, parent requirement, приложимите acceptance IDs, test oracle,
baseline inputs и очаквано evidence. `PENDING`, празен `control_id`, повече от
един `component_id`, component selector вместо конкретен accountable component
или липсващ acceptance/test mapping е
`SPEC_FROZEN` blocker. Coarse parent ID не може да замести липсващите child
controls в agent task graph.

## Normative strength

- `ТРЯБВА` / `НЕ ТРЯБВА` са MUST / MUST NOT;
- `СЛЕДВА` е SHOULD: отклонение изисква записана причина, риск и одобрение;
- `МОЖЕ` е MAY и не създава задължителна capability;
- всички service, cross-cutting и incident rows са `ТРЯБВА`, освен ако редът
  изрично не каже друго; wallet catalog показва отделна колона, защото съдържа
  и `СЛЕДВА`.

## Source labels и formal norm classes

`EU`, `BG`, `ARF`, `EUDI-TS`, `STANDARD`, `PROJECT`, `CONTRACT` и `OPEN` са
кратки display labels, не стойности на evidence `norm_class`. Съставен label
показва provenance, но не променя приложимост или precedence. Umbrella label
`ARF/TS` се разлага на точни source mappings в traceability; не се използва като
самостоятелен formal class. Всеки evidence row използва точно една от
[formal norm classes](../evidence/README.md#клас-на-нормата).
