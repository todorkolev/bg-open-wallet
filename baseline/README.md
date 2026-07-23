# Controlled baseline

Тази директория съдържа контролираните, machine-readable или agent-readable
входове за възпроизводима проектна baseline. Тя **не е декларация за
съответствие**. `DEC-002`/`DEC-003` приемат immutable source snapshot и
`SYNTHETIC_E2E_V1` само за technical implementation; overall pilot/production
baseline остава `PENDING`, а conformity оценките — `NOT_ASSESSED`, докато
actors, real-data, CAB/certification и production evidence не са одобрени.

## Артефакти

| Файл | Роля | Текущ статус |
|---|---|---|
| [`legal-sources.md`](legal-sources.md) | Контролиран register на EU и национални правни източници, applicability и source-of-norm classification | `NOT_ASSESSED` |
| [`versions.lock`](versions.lock) | Product families от [`DEC-028`](../docs/governance/decisions/DEC-028.md), exact source snapshot от [`DEC-002`](../docs/governance/decisions/DEC-002.md) и per-slice lock rules | source snapshot `ADOPTED_FOR_SYNTHETIC_IMPLEMENTATION`; built artefact/production pins `PENDING` |
| [`conformance-profile.md`](conformance-profile.md) | Отделя approved synthetic engineering projection от pilot/production/conformance gates | implementation `APPROVED_SYNTHETIC_ONLY`; approval `PENDING`; assessment `NOT_ASSESSED` |
| [`test-profiles/onboarding-synthetic-v1.yaml`](test-profiles/onboarding-synthetic-v1.yaml) | Exact machine-readable data/execution/admission profile за пълния synthetic onboarding/presentation/recovery slice | `ADOPTED_FOR_IMPLEMENTATION`; `production_use: PROHIBITED` |
| [`change-watch.md`](change-watch.md) | Нормативни и interoperability промени, които изискват impact analysis | `PENDING` |
| [`exceptions.md`](exceptions.md) | Контролиран регистър на одобрени отклонения; в момента няма одобрени изключения | `NOT_ASSESSED` |
| [`eu-digital-identity-wallet-repositories.json`](eu-digital-identity-wallet-repositories.json) | Catalog snapshot на 85 публични upstream repositories към `2026-07-16T22:55:15Z` (17.07.2026 г., Europe/Sofia) | inventory only |

Exact upstream commit-ите в текущото repository са Git gitlinks под
`upstream/eu-digital-identity-wallet/`; техният human-readable каталог е в
[`docs/upstream/README.md`](../docs/upstream/README.md). Catalog
snapshot-ът не избира dependencies за target implementation или pilot release
profile и не заменя `versions.lock`.

## Ред на използване

```mermaid
flowchart LR
    Sources[legal-sources.md] --> Profile[conformance-profile.md]
    Versions[versions.lock] --> Profile
    Watch[change-watch.md] --> Impact[Impact analysis]
    Impact --> Sources
    Impact --> Versions
    Impact --> Profile
    Profile --> Trace[Requirement traceability]
    Exceptions[exceptions.md] --> Trace
    Trace --> Build[Implementation and evidence]
```

1. Потвърждава се приложимият източник и датата му на прилагане.
2. Избраното product family се взема от каноничния
   [implementation technology baseline](../docs/architecture/implementation-technology-stack.md),
   под governing [`DEC-028`](../docs/governance/decisions/DEC-028.md), след
   което `DEC-002` задава source snapshot, а exact implementation slice пинова
   patch version, image digest, contract digest и native dependency lock в
   разрешени owner-local implementation artefacts. `versions.lock` остава
   immutable input за campaign candidates; global built-artefact
   `PENDING_IMPLEMENTATION_LOCKS` не заменя и не обезсилва проверен task-local
   lock. Release closure-ът се изчислява детерминистично от седемте фиксирани
   owner-lock paths и техните indexed schemas, един common component-manifest
   schema, всичките exact 29-active/9-inactive `COMPONENT.yaml` files и
   разпознатите Git-tracked native locks: 53 fixed rows плюс native set. Late
   `BGOW-001.50` release-run-context lock bind-ва Android/iOS/Trivy към един
   bootstrap/run. Trivy използва exact acyclic preactivation projection и
   per-row fresh official-source feed closure; mobile locks са immutable inputs,
   G1 държи shared MobSF request/result schemas, `.02` държи zero-allowlist
   executable policy/tool row, а exact request→result→qualification→native
   evidence DAG и replay closure остават acyclic external outputs.
   Signed manifest/provenance bind-ват целия content-addressed index, а не
   неформален subset.
3. Избира се exact execution stage. `SYNTHETIC_E2E_V1` може да имплементира
   само accepted engineering projection; `PENDING` production/conformance избор
   не се превръща в runtime default.
4. Изискванията, тестовете и evidence се свързват с точни клаузи.
5. Отклонение се допуска само чрез одобрен запис в `exceptions.md`; запис не
   може да отменя законово задължение.

## Контролни правила

- `EU_REGULATION`, `EU_IMPLEMENTING_REGULATION`, `EU_DIRECTIVE`,
  `EU_IMPLEMENTING_DECISION` и `NATIONAL_LAW` са класове правни източници; за
  implementing decision изрично се проверяват addressee, binding effect,
  material и temporal scope. ARF, reference implementations и project policy
  не се представят като закон.
- Консолидираният EUR-Lex текст е удобен за четене, но автентичните актове в
  Official Journal остават правният източник.
- `PENDING` означава, че липсва одобрено решение или pin за съответния посочен
  stage. То не отменя отделно означен `ADOPTED_FOR_SYNTHETIC_IMPLEMENTATION`
  source/profile, но забранява promotion извън него.
- `NOT_ASSESSED` означава, че няма завършена clause-by-clause оценка и evidence.
- Нито един от тези статуси не може да се интерпретира като `COMPLIANT`.
- Register-ът се проверява седмично до M5 и преди всеки release candidate.
