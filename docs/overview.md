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
      Evidence pack
```

## Какво е в MVP

- Android и iOS wallet;
- един PID issuer и един canonical PID attribute set;
- mdoc и SD-JWT VC;
- OpenID4VP online и ISO 18013-5 proximity presentation;
- един RP registry и поне два RP use cases;
- suspension, revocation, replacement и multiple wallet-unit модел;
- един real/pre-production QTSP integration path;
- generic validation API;
- binary transparency и request-correlated issuance commitments;
- пълен operations и evidence пакет.

## Какво не е обещано

- получена сертификация, нотификация или production national rollout;
- окончателно институционално разпределение на ролите;
- собствен HSM, rQSCD, QTSP или криптографски протокол;
- SIM signing, threshold signing или blockchain anchoring в MVP;
- NFC подписване преди Q-19;
- централизирана история на използванията;
- identity-wide detection на всяко паралелно издаване, докато Q-08 не е решен.

## Критерий за готовност

Пилотът е готов само когато функционалният vertical slice, trust/status и lost
device lifecycle, QES потокът, privacy проверките, P0 acceptance тестовете,
reproducible build evidence и независимият security review са едновременно
завършени. Институционалните блокери трябва да са отделени от техническите
резултати без compliance overclaim.

Пълният списък `SUC-001`–`SUC-012` е в
[§1.2 на спецификацията](reference/specification-v0.2.md#12-критерий-пилотът-е-готов).

## Водещи принципи

| Принцип | Практическо следствие |
|---|---|
| Reuse before rewrite | EUDI RI и зрели OpenID/ETSI библиотеки се адаптират; не се пише собствена криптография. |
| Минимално сертифицирано ядро | Security-critical кодът е малък, изолиран и с по-строг release процес. |
| Privacy by construction | Няма централен usage graph, hidden analytics или PII в operational/transparency logs. |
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
    Registrar[RP Registrar / CA] --> RP
    Trust[Trust-list operator] --> Wallet
    Status[Status operator] --> Wallet
    Wallet --> QTSP[QTSP / rQES provider]
    CAB[CAB] -. оценява .-> WP
    Supervisor[Supervisory body] -. надзирава .-> WP
    Witness[Independent witness] -. проверява checkpoints .-> WP
```

Дори една институция да изпълнява няколко роли, ключовете, policies,
deployment identities, approval groups и audit scopes остават разделени.

## Подробности

- [Пълна цел, success criteria и out-of-scope](reference/specification-v0.2.md#1-цел-граници-и-критерий-за-успех)
- [Архитектурни принципи](reference/specification-v0.2.md#3-архитектурни-принципи)
- [Актьори и отговорности](reference/specification-v0.2.md#4-актьори-и-отговорности)
- [MVP profile](reference/specification-v0.2.md#152-mvp-pilot-profile)
