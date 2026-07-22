# Правна и техническа база

[← Обхват](README.md) · [Wiki начало](../README.md) · [Архитектура →](../architecture/README.md)

> [!WARNING]
> Тази страница обобщава контролирания baseline; тя не е правно становище или
> assessment за съответствие. `DEC-002` приема immutable source snapshot
> само за `SYNTHETIC_E2E_V1`; production/conformance candidate versions,
> националните роли и source mappings остават `PENDING`/
> `NOT_ASSESSED` до съответните institutional и human-review gates.

## Слоеве на baseline

```mermaid
flowchart TB
    Law[eIDAS 2.0 и актове за изпълнение] --> Profile[Пинован conformance profile]
    ARF[EUDI ARF] --> Profile
    RI[EUDI Reference Implementation] --> Versions[Exact tags / commit SHAs]
    Standards[OpenID / ISO / ETSI / CSC] --> Profile
    National[Национален закон, роли и схеми] -. неприключени .-> Profile
    Profile --> Build[Build и integration baseline]
    Versions --> Build
    Watch[Change watch] --> Impact[Impact analysis C1 / C2 / C3]
    Impact --> Profile
```

## Контролирани източници на baseline

Тази страница не повтаря version, legal-source или feature-gate tables. Техни
единствени източници на истина са:

- [baseline index](../../baseline/README.md) — статус и ред на използване;
- [legal source register](../../baseline/legal-sources.md) — source class,
  applicability, official URL и national-law status;
- [`versions.lock`](../../baseline/versions.lock) — exact observed commits,
  candidate releases, checksums и approval status;
- [candidate conformance profile](../../baseline/conformance-profile.md) — formats,
  protocols, cryptographic choices и disabled/enabled gates;
- [change watch](../../baseline/change-watch.md) — C1/C2/C3 triggers и impact
  decisions;
- [exceptions register](../../baseline/exceptions.md) — единственият допустим
  запис за formally approved deviation.

PID Rulebook се контролира отделно като `GUIDE-EU-004` от moved Attestation
Rulebooks Catalog. Неговият observed 1.6 commit е записан във
[`versions.lock`](../../baseline/versions.lock), но не се наследява от ARF pin-а и
не е approved production profile. Source classification и приложимостта му са
в [legal source register](../../baseline/legal-sources.md), а release/profile
промените — в [change watch](../../baseline/change-watch.md).

> [!CAUTION]
> Candidate или `Demo` binary не е implementation default. Source reuse е
> допустим само от observed commit-ите по `DEC-002` и след per-slice DoR. Test endpoints,
> trust anchors, sample credentials, default secrets и debug telemetry никога
> не преминават в release profile.

## Национален контекст

Българската публична консултация е регистрирана като `BG-DRAFT-001`, а не като
`BG-LAW`. Точният статус, applicability и official-source evidence се поддържат
в [legal source register](../../baseline/legal-sources.md); adoption,
promulgation и final actor/controller allocation се следят чрез `CW-006` в
[change watch](../../baseline/change-watch.md).

До Q-01 МЕУ остава само sponsor/candidate Wallet Provider за planning цели.
Registration, trust publication, wallet lifecycle, operations и supervision се
моделират като отделни роли; това не е окончателно legal mandate или
controller/processor allocation.

## Change control

Класовете, active watch items, owners и required responses се управляват само
в [change watch](../../baseline/change-watch.md). Прието изменение актуализира
атомарно legal sources, exact pins, conformance profile, traceability и tests;
draft или moving branch не се превръща автоматично в requirement. След M3
protocol baseline се променя само чрез приложимия controlled C1/C2/C3 process.

## Какво още липсва

- окончателно Q-01 разпределение на роли, controllers/processors и legal
  mandates;
- per-slice exact dependency locks, checksums/digests, licence/SBOM review и
  production adoption evidence за всеки реално използван artefact;
- production/conformance approval на [conformance profile](../../baseline/conformance-profile.md) и
  точните OpenID/ISO/ETSI/CSC профили;
- clause-level human review на seed-натата
  [traceability matrix](../evidence/traceability.csv);
- одобрена national certification scheme, TOE boundary и CAB evidence
  expectations;
- DPIA, real-data authority, QTSP contract и production trust/key ceremonies.

Текущият machine-/agent-readable статус е в
[controlled baseline index](../../baseline/README.md). Институционалният модел се затваря чрез
[Q-01](../governance/decision-register.md#q-01), а implementation source/change policy е
приета чрез [Q-02](../governance/decision-register.md#q-02) и `DEC-002`.
