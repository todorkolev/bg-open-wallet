# Правна и техническа база

[← Обхват](overview.md) · [Wiki начало](README.md) · [Архитектура →](architecture.md)

> [!WARNING]
> Тази страница организира твърденията от работната спецификация; тя не е нова
> правна проверка. Временните версии и национални допускания остават временни,
> докато Q-01 и Q-02 не бъдат формално решени.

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

## Работна техническа стойност

| Артефакт | Временна стойност | Правило |
|---|---|---|
| EUDI ARF | 2.9.0 | информативен design baseline; правните актове имат предимство |
| Android RI | `2026.06.38-Demo` | exact commit и dependency lock при kickoff |
| iOS RI | съответстващ `2026.06.38-Demo` | exact commit и dependency resolution |
| Server и библиотеки | взаимно съвместими версии към kickoff | без плаващ `main`; пинове в baseline |
| OpenID/HAIP/ISO/ETSI | профилът на пинования RI и приложимите актове | отклонение само чрез ADR |
| WIA | feature flag | production activation само след приложимо и пиновано изискване |
| Transparency engine | заменяем | стабилен проектен интерфейс, без vendor coupling |

> [!CAUTION]
> `Demo` endpoints, test trust anchors, sample credentials, default secrets и
> debug telemetry никога не преминават в release profile.

## Правни източници, посочени в спецификацията

Работният register включва eIDAS 910/2014, изменен с 2024/1183, актовете
2024/2977, 2024/2979, 2024/2980, 2024/2981, 2024/2982, 2025/846–849,
2025/1567, 2025/1569 и 2026/798. Точните CELEX URL, клаузи, дата на проверка и
applicability трябва да се попълнят в планирания `baseline/legal-sources.md`.

Липсата на този source register е известна документационна празнина, не
основание тези препратки да се приемат за независимо потвърдени.

## Национален контекст

До Q-01 спецификацията използва МЕУ като sponsor/candidate Wallet Provider и
моделира registration, trust publication, wallet lifecycle, operations и
supervision като отделни роли. Това е planning assumption, а не окончателно
правно разпределение.

## Change control

| Клас | Пример | Реакция |
|---|---|---|
| C1 — нормативен blocker | задължителен credential/profile/certification change | незабавен impact analysis; milestone може да спре |
| C2 — interoperability | нов RI release или protocol correction | regression и cross-version tests |
| C3 — maintenance | dependency/security update без protocol change | нормален release процес |

След M3 protocol baseline не се сменя, освен при C1 или Critical security fix.

## Какво още липсва

- `baseline/legal-sources.md` с официални URL и verification dates;
- окончателно Q-01 разпределение на роли и data controllers;
- Q-02 решение и exact release/commit pins;
- conformance profile, change watch и exceptions register;
- одобрени national certification scheme и CAB evidence expectations.

Вижте [пълната нормативна и техническа база](reference/specification-v0.2.md#2-нормативна-и-техническа-база)
и [Q-01/Q-02](decisions.md#p0-блокери).
