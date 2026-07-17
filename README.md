# Български отворен EUDI Wallet

Работно пространство за технически пилот на българска EUDI Wallet екосистема:
мобилни портфейли, PID издаване, wallet lifecycle, RP регистрация, trust/status
услуги, отдалечен КЕП и evidence pack.

> [!IMPORTANT]
> Проектът е технически пилот. Той не е сертифициран или нотифициран национален
> портфейл и не представя временните институционални допускания като окончателни
> решения. Текущото repository съдържа документация, candidate baseline и
> upstream gitlinks; product implementation още не е започнала, evidence липсва
> и всички controlled requirements са `NOT_ASSESSED`.

```mermaid
flowchart LR
    Citizen[Гражданин] --> Wallet[Android / iOS Wallet]
    Wallet -->|OpenID4VCI| PID[PID Provider]
    Wallet -->|"remote: OpenID4VP + ISO 18013-7<br/>proximity: ISO 18013-5"| RP[Relying Party]
    Wallet -->|CSC API / authorization evidence| QESAdapter[QTSP Adapter]
    QESAdapter --> QTSP[QTSP / rQES]
    Wallet --> WP[Wallet Provider]
    PID --> SourceAdapter[Authentic Source Adapter]
    SourceAdapter --> Sources[Автентични източници]
    RP --> Registry[RP Registry]
    Wallet --> Trust[Trust & Status]
    PID --> TLog[Transparency Log]
    WP --> TLog
    QESAdapter --> TLog
    Release[Release manifest + provenance] --> TLog
    Registry --> Evidence[Private assurance evidence pack]
    TLog --> Evidence
```

## Откъде да започна

| Ако искате да… | Отворете |
|---|---|
| получите 10-минутен обзор | [Wiki начало](docs/README.md) |
| видите системата и границите на доверие | [Архитектура](docs/architecture.md) |
| проследите основните потребителски потоци | [Потоци и жизнени цикли](docs/user-journeys.md) |
| разберете security/privacy модела | [Сигурност и поверителност](docs/security-and-privacy.md) |
| проверите controlled legal/version baseline | [Compliance workspace](docs/compliance/README.md) |
| видите текущите регулаторни и assurance gaps | [Compliance gap assessment](docs/compliance/gap-assessment-2026-07-17.md) |
| видите roadmap, тестове и evidence gates | [Изпълнение и assurance](docs/delivery-and-assurance.md) |
| разделите работата между implementation agents | [Implementation work packages](docs/implementation-work-packages.md) |
| решите блокиращите въпроси | [Решения](docs/decisions.md) |
| прегледате controlled requirement groups и decomposition gate-а | [Requirements index](docs/requirements/README.md) |
| прегледате acceptance критериите и сценариите | [Acceptance criteria](docs/acceptance-criteria.md) |
| проверите термин или съкращение | [Речник](docs/glossary.md) |
| разгледате EUDI upstream кода | [Upstream repositories](docs/upstream-repositories.md) |

## Upstream код

Официалните публични repositories на
[`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet)
са свързани като плитки Git submodules под
`upstream/eu-digital-identity-wallet/`. Главното repository записва само URL и
пинован commit за всяко upstream repository, не неговите файлове.

```bash
# При първо клониране на това repository
./scripts/upstreams init

# Периодично локално обновяване до default branch на всеки upstream
./scripts/upstreams update

# Преглед на пиновете и локалното състояние
./scripts/upstreams status
```

Обновяването премества локалните submodule checkouts. След преглед `git add`
записва новите gitlink пинове; те се commit-ват само когато е желана нова
споделена baseline версия.
