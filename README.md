<div align="center">

# BG Open Wallet

**Български отворен EUDI Wallet**

Отворена референтна реализация на българска екосистема за<br/>
Европейски портфейл за цифрова самоличност — eIDAS 2.0 · ARF

<sub>Android · Jetpack Compose &nbsp;·&nbsp; iOS 17 · SwiftUI &nbsp;·&nbsp; Kotlin / JVM 25 &nbsp;·&nbsp; Go &nbsp;·&nbsp; PostgreSQL 18 &nbsp;·&nbsp; Keycloak 26.6.2 &nbsp;·&nbsp; Native Longfellow ZKP</sub>

<sub>[Архитектура](#архитектура-накратко) &nbsp;·&nbsp; [Галерия](#галерия) &nbsp;·&nbsp; [Бърз старт](#бърз-старт) &nbsp;·&nbsp; [Сигурност](#сигурност-и-поверителност) &nbsp;·&nbsp; [Хранилище](#карта-на-хранилището) &nbsp;·&nbsp; [Документация](#откъде-да-започна)</sub>

</div>

<br/>

Работно пространство за пълната target architecture на българска EUDI Wallet
екосистема и нейното поетапно изграждане. Архитектурата обхваща Wallet Units,
PID и attestation providers, verifier/RP ecosystem, trust/status, QES и payment
integrations, lifecycle/recovery, regulatory operations и production assurance.
Техническият пилот е първият release profile, а не граница на target системата.

> [!IMPORTANT]
> **SYNTHETIC TEST / NOT CERTIFIED.** Активният engineering profile е
> [`SYNTHETIC_FULL_V1`](baseline/test-profiles/synthetic-full-v1.yaml): само
> generated data, test roots и synthetic peers. Target architecture не е
> сертифициран или нотифициран национален портфейл и не представя временните
> институционални допускания като окончателни решения. Всички controlled
> requirements остават `NOT_ASSESSED`; приетият чрез `DEC-003`
> [`SYNTHETIC_E2E_V1`](baseline/test-profiles/onboarding-synthetic-v1.yaml)
> profile разрешава exact technical campaign след приложимите DoR, а real-data,
> pilot, production и compliance promotion остават блокирани. Release profiles
> могат да изключат capability само чрез изричен disabled/gated state, без да я
> заличават от архитектурата.

## Архитектура накратко

Демо топологията на `SYNTHETIC_FULL_V1`, както я поднася
[`infra/demo-stack`](infra/demo-stack/README.md). Пунктираните възли са target
компоненти, които демото замества със synthetic material.

```mermaid
flowchart LR
    subgraph Clients["Клиенти"]
        direction TB
        AW["Android Wallet<br/>Jetpack Compose"]
        IW["iOS Wallet<br/>SwiftUI · iOS 17"]
        AV["Android Verifier<br/>ISO 18013-5"]
        WP["Web portals<br/>Verifier · Operator · Self-care"]
    end

    EDGE["Nginx edge<br/>TLS 1.3 only · SNI + Host binding<br/>read-only static UI assets"]
    WAF["OPS-PLATFORM ingress + WAF<br/>external DDoS boundary"]

    subgraph Services["Domain services &amp; Zero-Node BFFs"]
        direction TB
        KT["Kotlin / JVM 25<br/>Wallet Provider + Self-care BFF · Operator BFF<br/>Verifier + BFF · PID · Attestation · Trust · Catalogue"]
        GO["Go<br/>Transparency · Witness"]
        VAL["Validation<br/>isolated Longfellow worker · prlimit"]
    end

    subgraph State["State, identity and keys"]
        direction TB
        PG[("PostgreSQL 18<br/>separate databases · Flyway")]
        KC["Keycloak 26.6.2<br/>workforce realm · MFA gate"]
        KEYS["OPS-KEYS broker"]
    end

    ZKP["libzkp.so<br/>native Longfellow on device"]

    Clients --> EDGE --> KT
    WAF -.-> EDGE
    KT --> PG
    KT --> GO
    KT --> VAL
    KT --> KC
    KC --> PG
    KT -.-> KEYS
    AW --> ZKP
```

<details>
<summary><b>Пълна target architecture</b></summary>
<br/>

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

</details>

## Галерия

Всички екрани са реални кадри от този commit, на български, със synthetic
данни. Android кадрите са от API 37 KVM emulator; web кадрите са от headless
Chromium при 1280 × 860.

### Android Wallet — основни потоци

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/home-setup-bg.png" width="205" alt="Начален екран преди активиране"/><br/><sub><i>Начало · преди активиране</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/home-setup-en.png" width="205" alt="Home screen in English"/><br/><sub><i>Home · English</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/activation-bg.png" width="205" alt="Активиране на портфейла"/><br/><sub><i>Активиране · device key + WebAuthn</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/settings-bg.png" width="205" alt="Настройки"/><br/><sub><i>Настройки · WAL-036 защити</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/home-active-bg.png" width="205" alt="Активен портфейл"/><br/><sub><i>Активен портфейл</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/documents-bg.png" width="205" alt="Документи"/><br/><sub><i>Документи · PID и Proof of Age</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/pid-detail-bg.png" width="205" alt="Данни за PID"/><br/><sub><i>PID · mDoc + SD-JWT VC</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/consent-bg.png" width="205" alt="Съгласие за OpenID4VP заявка"/><br/><sub><i>OpenID4VP · WYSIWYS съгласие</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/signing-bg.png" width="205" alt="Тестов PAdES подпис"/><br/><sub><i>Synthetic PAdES подпис</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/history-bg.png" width="205" alt="Локална история"/><br/><sub><i>Локална история · криптиран експорт</i></sub></td>
    <td></td>
    <td></td>
  </tr>
</table>

### Android Wallet — разширен `SYNTHETIC_FULL_V1` и native Longfellow ZKP

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/full-hub-bg.png" width="205" alt="Разширени FULL функции"/><br/><sub><i>Разширени FULL функции</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/issuer-picker-bg.png" width="205" alt="Каталог на издателите"/><br/><sub><i>Каталог · блокирано трансгранично издаване</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/w2w-proximity-bg.png" width="205" alt="Обмен между портфейли"/><br/><sub><i>Wallet-to-wallet · QR сесия</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/zkp-longfellow-native-bg.png" width="205" alt="Native Longfellow доказателство за 18 години"/><br/><sub><i><code>AgeAtLeast18V1</code> · native Longfellow на устройството</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/payment-sca-bg.png" width="205" alt="Удостоверяване за плащане"/><br/><sub><i>TS12 плащане · два фактора</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/second-device-migration-bg.png" width="205" alt="Второ устройство"/><br/><sub><i>Второ устройство · TS10 миграция</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/zkp-age18-bg.png" width="205" alt="Заявка за праг на възраст"/><br/><sub><i><code>AgeAtLeast18V1</code> · по-ранен fixture lane</i></sub></td>
    <td></td>
  </tr>
</table>

### Android Proximity Verifier — ISO 18013-5

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-verifier/verifier-home-bg.png" width="230" alt="Проверка на място"/><br/><sub><i>Проверка на място · профил 18+</i></sub></td>
    <td align="center"><img src="media/screenshots/android-verifier/verifier-result-bg.png" width="230" alt="Потвърдено пълнолетие"/><br/><sub><i>Потвърдено 18+ · сесията е изтрита</i></sub></td>
    <td align="center"><img src="media/screenshots/android-verifier/verifier-refusal-bg.png" width="230" alt="Отказана проверка"/><br/><sub><i>Чужд ReaderAuth root · отказ и изтриване</i></sub></td>
  </tr>
</table>

### iOS Wallet — SwiftUI

| | |
|---|---|
| Платформа | Native SwiftUI, iOS 17+, Swift 6 без външни Swift packages |
| Обхват | Demo Mode с activation и recovery, PID и Proof of Age, disclosure, signing, rights handoff и седемте разширени потока на Android |
| Проект | [`apps/ios-wallet/BGOpenWallet.xcodeproj`](apps/ios-wallet/BGOpenWallet.xcodeproj), shared scheme **BG Open Wallet** |
| Linux проверка | Swift 6.2.4 в pinned container: `swift build`, `swift test` и parse на 15-те SwiftUI source файла |
| Граници | Longfellow circuit execution и production WebAuthn service са извън iOS fixture lane |

Simulator кадрите изискват macOS с Xcode 26.3+, затова тук няма iOS снимки.
Подробности: [iOS README](apps/ios-wallet/README.md).

### Web портали

<table>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/verifier-home-bg.png" width="420" alt="Референтен проверител"/><br/><sub><i>Verifier · PID заявка с декларирани цел, получател и срок</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/verifier-waiting-bg.png" width="420" alt="Изчакване на портфейла"/><br/><sub><i>Verifier · жива OpenID4VP заявка, same-device линк и QR payload</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/operator-audit-bg.png" width="420" alt="Одитен преглед"/><br/><sub><i>Operator · Audit viewer, изолиран модул (AUDITOR)</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/operator-registrar-bg.png" width="420" alt="Регистър на доверяващите се страни"/><br/><sub><i>Operator · RP Registrar, изолиран модул (REGISTRAR + MAKER)</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/selfcare-home-bg.png" width="420" alt="Независим ключ за възстановяване"/><br/><sub><i>Self-care · независим WebAuthn ключ за възстановяване</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/selfcare-migration-bg.png" width="420" alt="Прехвърляне към ново устройство"/><br/><sub><i>Self-care · TS10 миграция с избран обхват</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/mailbox-viewer-bg.png" width="420" alt="Тестова пощенска кутия"/><br/><sub><i>Synthetic mailbox · известие, прочетено с еднократен 256-bit код</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/psp-demo-bg.png" width="420" alt="Тестова платежна автентикация"/><br/><sub><i>Synthetic TS12 PSP · портфейл, доставчик и сетълмент поотделно</i></sub></td>
  </tr>
</table>

<sub>Operator кадрите са след вход през локалния synthetic OIDC peer. Self-care
кадрите са от реалния портал с `SYNTHETIC_FULL_V1` overlay; операциите му
изискват Wallet Provider authority.</sub>

## Бърз старт

Командите се изпълняват от корена на хранилището.

**Production-topology stack в Docker.** Нужни са Docker Engine с Compose
v2.24+, JDK 25, Node.js 24, Python 3, Bash, GNU tar и OpenSSL 3. Nginx слуша
само на `127.0.0.1:443`; workloads остават във вътрешна Docker мрежа.

```sh
./infra/demo-stack/up.sh
node infra/demo-stack/smoke-live-docker.mjs   # 25 live проверки: TLS 1.3, Zero-Node BFF, Postgres, Keycloak, Go
./infra/demo-stack/down.sh
```

**Локални web портали (dev runner).** Node.js 24.18.0, без `npm install`. Порталите слушат
на `127.0.0.1:4101`–`4105`.

```sh
node scripts/demo/run-synthetic-stack.mjs           # отпечатва адресите, Ctrl+C спира
node scripts/demo/run-synthetic-stack.mjs --smoke   # 29 live HTTP проверки, временни портове
```

**Android Wallet и Verifier.** Temurin 21, Android SDK 37 и Gradle 9.5.0.
Wallet има два compile-time flavor-а (`synthetic` и `production`) с автоматичен DEX
boundary gate (`verifyProductionBinaryBoundary`), който гарантира 0 синтетични
маркери в `production` бинарния файл.

```sh
./scripts/demo/build-android-apks.sh             # synthetic debug, production release + DEX gate, verifier debug и SHA-256
./scripts/demo/build-android-apks.sh --install   # инсталира synthetic wallet и verifier APK на свързано устройство
```

**iOS Wallet.** macOS с Xcode 26.3+ и iOS Simulator runtime.

```sh
open apps/ios-wallet/BGOpenWallet.xcodeproj
```

Пълните инструкции са в [демо ръководството](scripts/demo/README.md),
[Docker stack](infra/demo-stack/README.md) и [iOS README](apps/ios-wallet/README.md).

## Сигурност и поверителност

| Тема | Реализация | Граница в този profile |
|---|---|---|
| Ключове и flavors | Non-exportable Android Keystore / StrongBox и iOS Secure Enclave; compile-time `production` Android flavor с `verifyProductionBinaryBoundary` DEX gate (0 synthetic маркери); `OPS-KEYS` е единственият общ PKCS#11 caller в backend | `synthetic` flavor използва тестови roots и domain-isolated SoftHSM2; `assurance_claim: NONE` |
| Edge | Nginx само с TLS 1.3, SNI и Host binding, TLS 1.2 се отхвърля; read-only static assets и услуги без директна експозиция | Live smoke (25/25) проверява edge-а и Zero-Node BFF топологията в Docker stack |
| WAF и DDoS | Target edge е `OPS-PLATFORM` ingress с WAF и L7 limits плюс външна volumetric-DDoS граница; Kotlin BFF-овете са vendor-agnostic чрез `trustedProxyCidrs` | Външният WAF не е част от локалния Docker stack; виж [deployment](docs/architecture/deployment.md) |
| Runtime | **Zero-Node production портали** в Docker stack: Nginx сервира read-only статични активи за Operator, Verifier и Self-care, а hardened Java 25 Kotlin BFF обработва auth/API | Само synthetic test fixtures (Mailbox, TS12 PSP) и локалният dev runner ползват Node.js 24 |
| WAL-036 | Без OS/cloud backup и platform indexing, защита от заснемане, без clipboard, re-authenticated криптиран експорт | Реализирано в synthetic apps; requirement статусът остава `NOT_ASSESSED` |
| Longfellow ZKP | `AgeAtLeast18V1` чрез native `libzkp.so` на Android; backend проверката е в отделен JVM worker под `prlimit` (512 MiB, 5 s CPU) | Experimental profile без production assurance |
| Unlinkability | PID и attestation отговорите, включително грешките, са padded; proximity verifier изтрива суровите данни от сесията след резултат | Без абсолютна unlinkability claim; виж [модела](docs/architecture/security-and-privacy.md) |

## Карта на хранилището

| Път | Съдържание |
|---|---|
| [`apps/`](apps) | Android и iOS wallet, Android и web verifier, Operator и Self-care портали |
| [`services/`](services) | Kotlin domain services и Go transparency/witness |
| [`adapters/`](adapters) | Адаптери към външни системи: proofing, QTSP, payment SCA, notifications, RP CA |
| [`packages/`](packages) | Contracts, policy model, RP SDK и testkit |
| [`infra/`](infra) | Docker production-topology stack с TLS 1.3 edge |
| [`docs/`](docs/README.md) | Канонична product, architecture и compliance документация |
| [`baseline/`](baseline/README.md) | Controlled legal/version baseline и test profiles |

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

---

<sub>Engineering-оценките в това хранилище са процедурни и не са сертификация,
нотификация или production одобрение. Официален Trust Mark, qualified service
claims и правно действие са извън synthetic профилите.</sub>
