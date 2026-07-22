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

Validation scenarios are cataloged separately as [`ACC-001`–`ACC-070`](acceptance-criteria.md).
Canonical source/applicability and planning mappings remain in
[`docs/evidence/traceability.csv`](../evidence/traceability.csv); campaign test
results are joined through the generated control-plan/result indexes defined by
the [evidence model](../evidence/README.md#implementation-campaign-evidence-layer),
without rewriting the canonical CSV.

## Stage applicability

Controlled requirement-ите описват целевите product и regulatory задължения,
но admission остава stage-specific. За активния `SYNTHETIC_E2E_V1` overlay под
`V1-A_SYNTHETIC_SIGNING_ONLY` приложимият synthetic branch на requirement е
implementable след нормалните G1/G2/DOR gates, когато сочи към
[machine profile](../../baseline/test-profiles/onboarding-synthetic-v1.yaml) и приетия
decision. Изискване за реален actor, personal data, LoA High, certified
WSCA/WSCD, qualified service, national authority, production root или production
operations е promotion gate за съответния stage, а не blocker за отделно
означената synthetic имплементация. Synthetic evidence никога не
удовлетворява този promotion gate и не носи compliance, pilot,
certification или production claim. Executable-disabled capability остава
приложима чрез negative/no-call gate, а не чрез feature implementation.

## Controlled-ID decomposition rule

Domain страниците са design elaboration на тези IDs; думата ТРЯБВА извън
controlled таблиците не създава скрито untraced requirement.

Тези 86 ID са coarse controlled requirement groups, а не твърдение, че всяка
таблична клетка е една независимо имплементируема/оценима норма. Exact
conjunctive-parent registry за този canonical snapshot е: `WAL-001`,
`WAL-005`–`WAL-007`, `WAL-009`, `WAL-013`, `WAL-017`, `WAL-024`,
`WAL-028`–`WAL-036`; `SRV-001`, `SRV-010`, `SRV-012`, `SRV-021`–`SRV-033`;
`DAT-001`–`DAT-003`, `SEC-001` и `OPS-001`. Registry-ът и exact child IDs са
fail-closed invariants в `scripts/check-docs`: добавяне/премахване на parent,
gap в `<parent>-C<NN>` номерацията или child извън собствения parent row
блокира документационния gate. G1 валидира тези children и ги материализира в
executable control plan; не ги създава чрез candidate промяна на
requirements/traceability. Parent може да
стане `VERIFIED`/`COMPLIANT` само след всички приложими children. Ако
elaboration не може да бъде мапнато без скрит partial status, това е external
specification-change blocker: първо се добавя нов ID/child ID и canonical
traceability row чрез отделна human-controlled reviewed промяна, после campaign
plan-ът се пресъздава върху новия snapshot.

Child control ID използва формата `<parent>-C<NN>`, например
`WAL-009-C01` или `SRV-021-C03`. Един autonomous implementation control е
валиден само ако canonical traceability row записва точно един accountable
component, parent requirement, приложимите acceptance IDs, owner и baseline
source. G1 control-plan manifest-ът допълва exact executable test oracle и
expected evidence за същия child и го bind-ва към digest на canonical row и
целия source snapshot. `PENDING`/празен `control_id`, повече от един
`component_id`, component selector вместо concrete accountable component или
липсващ acceptance mapping в canonical child row е `SPEC_FROZEN` blocker.
Canonical `NOT_ASSESSED`/`PLANNED` е нормативен/applicability status и сам по
себе си не отчита campaign implementation progress; той не блокира exact
synthetic task, когато structural child mapping-ът е пълен и accepted overlay
изрично държи pending legal/production claim извън execution scope. Coarse
parent ID не може да замести липсващите child controls в agent task graph.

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
