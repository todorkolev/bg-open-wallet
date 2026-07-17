# Обхват и цел

[← Wiki начало](README.md) · [Следва: правна и техническа база →](baseline.md)

## Цел

Работещ технически пилот на българска EUDI Wallet екосистема, който демонстрира
две мобилни платформи, PID в два формата, online и proximity представяне,
wallet lifecycle, RP governance, trust/status проверки, един реален или
pre-production rQES път и проверим evidence pack.

```mermaid
mindmap
  root((Технически пилот))
    Wallet
      Android
      iOS
      PID и EAA
      Presentation
      Local history
    Държавни услуги
      PID Provider
      Wallet Provider
      RP Registry
      Trust и Status
      Validation API
    КЕП
      QTSP adapter
      Device authorization
      Signature validation
    Assurance
      Tests
      SBOM и provenance
      Threat models
      Compliance traceability
      Evidence pack
```

## Какво е в MVP

- Android и iOS wallet;
- един PID issuer и един canonical PID attribute set;
- ISO/IEC 18013-5 mdoc и SD-JWT VC по отделно пинованите ARF и PID Rulebook sources;
  съответствието на втория profile с правната W3C VCDM 1.1 референция остава
  неустановено до пинован clause-level mapping и независим review;
- remote presentation по OpenID4VP + пинован ISO/IEC 18013-7 profile и
  proximity presentation по ISO/IEC 18013-5;
- wallet-to-wallet presentation по approved immutable TS9 profile; Q-26 блокира
  M5, а capability остава disabled преди решението;
- TS10 migration/export, disabled до Q-27/DEC-027; final ACC-022 pass изисква
  approved immutable profile, който reconcile-ва ARF Mig_03a с exact TS10
  schema;
- един RP registry и поне два RP use cases;
- Wallet Solution suspension/withdrawal, Wallet Unit terminal revocation,
  отделен project hold, replacement relation и multiple-unit model;
- един real/pre-production QTSP integration path;
- generic validation API;
- binary transparency и request-correlated issuance/signing commitments;
- пълен operations и evidence пакет.

> [!IMPORTANT]
> MVP използва synthetic identities и synthetic authentic-source data, докато
> няма изрично институционално разрешение за реални данни, определени
> controller/processor роли, notices, access controls, incident/support процес
> и одобрена DPIA. Наличието на работещ flow не отменя тази граница.

## Какво не е обещано

- получена сертификация, нотификация или production national rollout;
- окончателно институционално разпределение на ролите;
- собствен HSM, rQSCD, QTSP или криптографски протокол;
- QEAA issuer или QEAA domain в MVP; Q-22 е след стабилен PID/RP/QES vertical
  slice;
- SIM signing, threshold signing или blockchain anchoring в MVP;
- NFC подписване преди Q-19;
- централизирана история на използванията;
- identity-wide detection на всяко паралелно издаване, докато Q-08 не е решен.

## Критерий за готовност

Пилотът е готов само когато функционалният vertical slice, trust/status и lost
device lifecycle, QES потокът, privacy проверките, P0 acceptance тестовете,
reproducible build evidence и независимият security review са едновременно
завършени. Институционалните блокери трябва да са отделени от техническите
резултати без compliance overclaim. Real-data pilot не е „готов“ преди
изричното DPIA/institutional gate по-горе.

Пълният списък `SUC-001`–`SUC-012` е в
[§1.2 на спецификацията](reference/specification-v0.2.md#12-критерий-пилотът-е-готов).

## Водещи принципи

| Принцип | Практическо следствие |
|---|---|
| Reuse before rewrite | EUDI RI и зрели OpenID/ETSI библиотеки се адаптират; не се пише собствена криптография. |
| Ограничена certification-relevant повърхност | Security-critical кодът е малък, изолиран и с по-строг release процес; действителният certification scope се определя от приложимата схема и CAB. |
| Privacy by construction | Няма централен usage graph или hidden analytics; raw PID/business payloads са забранени в logs, а останалите identifiers, commitments и retention се класифицират по Q-14/DPIA. |
| Explicit trust | Trust roots, операторски права и външни зависимости са записани и проверими. |
| Fail closed for trust | Неясен issuer, RP, status или attestation блокира чувствителната операция. |
| Сменяемост | QTSP, registry, log engine, notification и hosting са зад договори и adapters. |
| Evidence as code | Изискване без тест или описано manual evidence не е завършено. |

## Основни роли

```mermaid
flowchart TB
    User[Wallet user] --> Wallet[Wallet unit]
    WP[Wallet Provider] --> Wallet
    PID[PID Provider] --> Wallet
    Wallet --> RP[Relying Party]
    Registrar[RP Registrar] --> RP
    AccessCA[RP Access-Certificate Provider] --> RP
    RegistrationCA[Optional RP Registration-Certificate Provider] --> RP
    Trust[Trust-list operator] --> Wallet
    Status[Status operator] --> Wallet
    Wallet --> QTSP[QTSP / rQES provider]
    CAB[CAB] -. оценява .-> WP
    Supervisor[Supervisory body] -. надзирава .-> WP
    Witness[Independent witness] -. проверява checkpoints .-> TLOG[Transparency Service]
```

Дори една институция да изпълнява няколко роли, ключовете, policies,
deployment identities, approval groups и audit scopes остават разделени.

## Подробности

- [Пълна цел, success criteria и out-of-scope](reference/specification-v0.2.md#1-цел-граници-и-критерий-за-успех)
- [Архитектурни принципи](reference/specification-v0.2.md#3-архитектурни-принципи)
- [Актьори и отговорности](reference/specification-v0.2.md#4-актьори-и-отговорности)
- [MVP profile](reference/specification-v0.2.md#152-mvp-pilot-profile)
