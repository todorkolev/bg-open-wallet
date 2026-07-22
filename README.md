# Български отворен EUDI Wallet

Работно пространство за пълната target architecture на българска EUDI Wallet
екосистема и нейното поетапно изграждане. Архитектурата обхваща Wallet Units,
PID и attestation providers, verifier/RP ecosystem, trust/status, QES и payment
integrations, lifecycle/recovery, regulatory operations и production assurance.
Техническият пилот е първият release profile, а не граница на target системата.

> [!IMPORTANT]
> Target architecture не е сертифициран или нотифициран национален портфейл и
> не представя временните институционални допускания като окончателни решения.
> Product implementation още не е започнала, evidence липсва и всички
> controlled requirements са `NOT_ASSESSED`. Приетият чрез `DEC-003`
> `SYNTHETIC_E2E_V1` profile обаче вече разрешава exact technical campaign
> с generated data и test roots след приложимите DoR; real-data, pilot,
> production и compliance promotion остават блокирани. Release profiles могат да изключат
> capability само чрез изричен disabled/gated state, без да я заличават от
> архитектурата.

```mermaid
flowchart TB
    Holder[Holder / representative] --> Wallet[Android / iOS Wallet]
    Holder --> Selfcare[Independent self-care]

    subgraph Issuance[Wallet provider and issuance]
        WP[Wallet Provider / optional WUS]
        PID[PID Provider]
        Attest[Attestation Provider]
        PReg[Provider Registry]
        Catalog[Rulebook / schema catalogue]
    end

    subgraph Verification[RP and verification]
        Verifier[Reference Verifier / RP SDK]
        RPReg[RP Registry and certificate adapters]
    end

    subgraph Assurance[Trust, status and assurance]
        Trust[Trust + Status]
        Validation[Validation]
        TLog[Transparency + Witness]
        Incident[Incident orchestration]
    end

    subgraph Control[Production control plane]
        Platform[Runtime + IAM + Keys]
        Obs[Observability / security audit]
        Evidence[Assurance evidence]
    end

    External["External sources, proofing, issuers, QTSP/preservation,<br/>RPs/CAs, TS2/TS11, payment, DPA/CIRAS, devices/distribution"]

    Wallet --> WP
    Wallet --> PID
    Wallet --> Attest
    Wallet <--> Verifier
    Selfcare --> WP
    Catalog --> PID
    Catalog --> Attest
    PReg --> Catalog
    Verifier --> RPReg
    Trust --> Wallet
    Trust --> Verifier
    Verifier --> Validation
    WP --> TLog
    PID --> TLog
    Incident --> Trust
    Platform --> Obs --> Incident
    Obs --> Evidence
    External <--> Issuance
    External <--> Verification
    External <--> Assurance
    External <--> Control
```

Диаграмата е ориентационен full-target view. Каноничните component/contract
edges, release state и traceability са съответно в architecture, crosswalk и
release-profile страниците по-долу.

## Откъде да започна

| Ако искате да… | Отворете |
|---|---|
| получите 10-минутен обзор | [Wiki начало](docs/README.md) |
| стартирате development средата | [Development container](.devcontainer/README.md) |
| видите системата и границите на доверие | [Архитектура](docs/architecture/README.md) |
| видите избрания technology stack за active synthetic end-to-end профила | [Implementation technology stack](docs/architecture/implementation-technology-stack.md) |
| проследите всяка системна способност до компонентните функционалности | [Capability crosswalk](docs/architecture/capability-crosswalk.md) |
| видите кое е включено, условно или изключено от пилота | [Release profiles](docs/architecture/release-profiles.md) |
| разгледате спецификацията на всеки компонент | [Component catalog](docs/components/README.md) |
| видите всички външни системи и authority boundaries | [Integrations catalog](docs/integrations/README.md) |
| проследите основните потребителски потоци | [Потоци и жизнени цикли](docs/architecture/journeys.md) |
| разберете security/privacy модела | [Сигурност и поверителност](docs/architecture/security-and-privacy.md) |
| проверите controlled legal/version baseline | [Compliance workspace](docs/compliance/README.md) |
| видите текущите регулаторни и assurance gaps | [Compliance gap assessment](docs/compliance/gap-assessment.md) |
| видите roadmap, тестове и evidence gates | [Изпълнение и assurance](docs/delivery/README.md) |
| видите exact разрешения synthetic implementation profile | [Machine profile](baseline/test-profiles/onboarding-synthetic-v1.yaml) |
| разделите работата между implementation agents | [Implementation work packages](docs/delivery/work-packages.md) |
| видите как coding agents изпълняват вече одобрена работа | [Agent delivery automation](automation/README.md) |
| проверите текущите Markdown задачи и implementation progress | [Agent implementation backlog](backlog/README.md) |
| решите блокиращите въпроси | [Решения](docs/governance/decision-register.md) |
| прегледате controlled requirement groups и decomposition gate-а | [Requirements index](docs/requirements/README.md) |
| прегледате acceptance критериите и сценариите | [Acceptance criteria](docs/requirements/acceptance-criteria.md) |
| проверите термин или съкращение | [Речник](docs/foundation/glossary.md) |
| разгледате EUDI upstream кода | [Upstream repositories](docs/upstream/README.md) |

## Upstream код

Официалните публични repositories на
[`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet)
и конкретните публични member-state implementations/references са свързани
като плитки Git submodules съответно под
`upstream/eu-digital-identity-wallet/` и `upstream/member-states/`; layout-ът и правилата са в
[`upstream/README.md`](upstream/README.md). Главното repository записва само
URL и пинован commit за всяко upstream repository, не неговите файлове.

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
споделена baseline версия. Командите управляват само gitlink-овете от root
каталога и умишлено не инициализират nested submodules, декларирани от външните
repositories.
