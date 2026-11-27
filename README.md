<div align="center">

<img src="media/diagrams/hero-light.png" width="100%" alt="BG Open Wallet — отворен български EUDI портфейл">

<br/>

**Пълна отворена реализация на българска екосистема за Европейски портфейл за цифрова самоличност.**<br/>
Мобилни портфейли за Android и iOS, издатели на дигитални документи, уеб и мобилни проверители,
операторски и потребителски портали, доверителен слой и криптографски регистър — по стандартите eIDAS 2.0 и ARF.

<sub>[Архитектура](#архитектура) &nbsp;·&nbsp; [Екрани](#екрани-от-системата) &nbsp;·&nbsp; [Бърз старт](#бърз-старт) &nbsp;·&nbsp; [Сигурност](#сигурност-и-поверителност) &nbsp;·&nbsp; [Структура](#структура-на-хранилището) &nbsp;·&nbsp; [Документация](#допълнителна-документация)</sub>

</div>

<br/>

| Мобилни приложения | Стандарти и криптография | Сървърна част и сигурност |
|---|---|---|
| Android · Jetpack Compose (Material 3)<br/>iOS 17 · SwiftUI · Swift 6<br/>Android проверител на място<br/>Keystore / StrongBox · Secure Enclave | ISO/IEC 18013-5 (mDoc)<br/>OpenID4VCI · OpenID4VP · SD-JWT VC<br/>Zero-Knowledge доказателства (Longfellow)<br/>PAdES подпис · прехвърляне · плащания (SCA) | Kotlin / JVM 25 услуги и BFF · Go регистър<br/>PostgreSQL 18 (разделени роли) · Keycloak 26.6.2<br/>Nginx TLS 1.3 · 27/27 live Docker проверки<br/>Отделен `production` Android build с DEX проверка |

<p align="center">
  <img src="media/screenshots/preview-light.png" width="100%" alt="Активен Android портфейл, уеб проверител с QR код, екран за съгласие в портфейла и потвърдено пълнолетие на място">
  <br/>
  <sub><i>Онлайн споделяне на данни за самоличност (активен портфейл → уеб проверител с QR код → избор на полета) и отделна проверка за пълнолетие 18+ на място</i></sub>
</p>

## Архитектура

Системата работи като цялостна многоетажна екосистема. В Docker стека Nginx е
единствената публична входна точка (само TLS 1.3) и сервира статичните уеб
приложения, докато Java 25 / Kotlin BFF услугите обработват автентикацията и
API заявките. Данните са разделени в отделни бази и роли в PostgreSQL 18,
достъпът на операторите минава през Keycloak 26.6.2 с WebAuthn MFA,
криптографските доказателства за възраст (Longfellow) се проверяват в отделен
изолиран процес с лимити за памет и процесор, а издателските събития се
записват в Go услуги за прозрачност и независимо свидетелстване.

<img src="media/diagrams/topology-light.png" width="100%" alt="Runtime и security топология на BG Open Wallet">

<details>
<summary><b>Пълна архитектура на екосистемата</b></summary>
<br/>

<img src="media/diagrams/architecture-light.png" width="100%" alt="Пълна архитектура на екосистемата BG Open Wallet">

</details>

## Екрани от системата

Всички снимки по-долу са реални кадри от работещите приложения в това
хранилище (Android на API 37 емулатор и уеб порталите в Chromium при 1280 × 860).

### Android портфейл — основни екрани

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/home-setup-bg.png" width="205" alt="Начален екран преди активиране"/><br/><sub><i>Начало · преди активиране</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/home-setup-en.png" width="205" alt="Начален екран на английски"/><br/><sub><i>Начален екран на английски</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/activation-bg.png" width="205" alt="Активиране на портфейла"/><br/><sub><i>Активиране и възстановяване</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/settings-bg.png" width="205" alt="Настройки за поверителност"/><br/><sub><i>Защита на данните</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/home-active-bg.png" width="205" alt="Активен портфейл"/><br/><sub><i>Активен портфейл</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/documents-bg.png" width="205" alt="Дигитални документи"/><br/><sub><i>Самоличност и пълнолетие</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/pid-detail-bg.png" width="205" alt="Преглед на лични данни"/><br/><sub><i>Преглед на документ</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/consent-bg.png" width="205" alt="Избор на данни за споделяне"/><br/><sub><i>Избор на данни за споделяне</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/signing-bg.png" width="205" alt="Подписване на PDF документ"/><br/><sub><i>Подписване на PDF</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/history-bg.png" width="205" alt="Локална история и криптиран експорт"/><br/><sub><i>Локална история и експорт</i></sub></td>
    <td></td>
    <td></td>
  </tr>
</table>

### Android портфейл — разширени функции и Zero-Knowledge доказателство

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/full-hub-bg.png" width="205" alt="Разширени функции"/><br/><sub><i>Разширени функции</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/issuer-picker-bg.png" width="205" alt="Каталог на издателите"/><br/><sub><i>Каталог на издателите</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/w2w-proximity-bg.png" width="205" alt="Обмен между портфейли"/><br/><sub><i>Обмен между портфейли (QR)</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/zkp-longfellow-native-bg.png" width="205" alt="Доказателство за пълнолетие без дата на раждане"/><br/><sub><i>Доказателство 18+ без дата на раждане (Longfellow ZKP)</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/payment-sca-bg.png" width="205" alt="Потвърждение на плащане с два фактора"/><br/><sub><i>Потвърждение на плащане (2FA)</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/second-device-migration-bg.png" width="205" alt="Второ устройство и прехвърляне"/><br/><sub><i>Второ устройство и прехвърляне</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/zkp-age18-bg.png" width="205" alt="Заявка за потвърждение на пълнолетие"/><br/><sub><i>Заявка за пълнолетие 18+</i></sub></td>
    <td></td>
  </tr>
</table>

### Android проверител на място (ISO/IEC 18013-5)

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-verifier/verifier-home-bg.png" width="230" alt="Проверка на възраст на място"/><br/><sub><i>Проверка на място · 18+</i></sub></td>
    <td align="center"><img src="media/screenshots/android-verifier/verifier-result-bg.png" width="230" alt="Потвърдено пълнолетие"/><br/><sub><i>Потвърдено 18+ · данните са изтрити</i></sub></td>
    <td align="center"><img src="media/screenshots/android-verifier/verifier-refusal-bg.png" width="230" alt="Отказ поради непознат издател"/><br/><sub><i>Отказ при непознат издател</i></sub></td>
  </tr>
</table>

### iOS портфейл (SwiftUI)

| | |
|---|---|
| Платформа | Native SwiftUI за iOS 17+, чист Swift 6 без външни пакети |
| Функционалност | Активиране и възстановяване, лични данни и пълнолетие, селективно споделяне, PAdES подписване на PDF, локална криптирана история, каталог на издателите, обмен между портфейли, плащания (SCA), второ устройство и прехвърляне |
| Xcode проект | [`apps/ios-wallet/BGOpenWallet.xcodeproj`](apps/ios-wallet/BGOpenWallet.xcodeproj) (scheme **BG Open Wallet**) |
| Проверка | Пълният Swift пакет се компилира и тества в Linux Swift 6.2.4 контейнер (`swift build` и `swift test`), а всички SwiftUI файлове минават синтактична проверка. Скрийншотите от iOS Simulator изискват macOS с Xcode. |

### Уеб портали

<table>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/verifier-home-bg.png" width="420" alt="Уеб проверител — начало"/><br/><sub><i>Уеб проверител · ясни цел, получател и срок за изтриване</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/verifier-waiting-bg.png" width="420" alt="Уеб проверител — QR код"/><br/><sub><i>Уеб проверител · жива заявка с QR код и линк за същото устройство</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/operator-audit-bg.png" width="420" alt="Операторски портал — одитен преглед"/><br/><sub><i>Операторски портал · одитни събития (само за четене)</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/operator-registrar-bg.png" width="420" alt="Операторски портал — регистър на услугите"/><br/><sub><i>Операторски портал · регистър на доверяващите се страни</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/selfcare-home-bg.png" width="420" alt="Управление на портфейла — ключ за възстановяване"/><br/><sub><i>Портал за управление · независим ключ за възстановяване</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/selfcare-migration-bg.png" width="420" alt="Управление на портфейла — прехвърляне"/><br/><sub><i>Портал за управление · прехвърляне към ново устройство</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/mailbox-viewer-bg.png" width="420" alt="Пощенска кутия за известия"/><br/><sub><i>Известия · четене с еднократен 256-битов код</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/psp-demo-bg.png" width="420" alt="Платежна автентикация"/><br/><sub><i>Платежна автентикация · независими статуси за портфейл, доставчик и сетълмент</i></sub></td>
  </tr>
</table>

## Бърз старт

Всички команди се изпълняват от корена на хранилището.

### 1. Пълен Docker стек (TLS 1.3, PostgreSQL 18, Keycloak, Kotlin и Go услуги)

Изисква Docker Compose v2.24+, JDK 25, Node.js 24, Python 3 и OpenSSL 3. Nginx
слуша само локално на `127.0.0.1:443`, а всички вътрешни услуги са изолирани в
частна Docker мрежа.

```sh
./infra/demo-stack/up.sh
node infra/demo-stack/smoke-live-docker.mjs   # 27 проверки от край до край
./infra/demo-stack/down.sh
```

### 2. Локален старт на уеб порталите

Бърз локален преглед на уеб интерфейсите на `127.0.0.1:4101`–`4105` без
допълнителни пакети (`npm install` не е нужен):

```sh
node scripts/demo/run-synthetic-stack.mjs           # отпечатва адресите, Ctrl+C спира
node scripts/demo/run-synthetic-stack.mjs --smoke   # 29 автоматични HTTP проверки
```

### 3. Android приложения (Wallet и Proximity Verifier)

Изисква Temurin JDK 21, Android SDK 37 и Gradle 9.5.0. Портфейлът има два
отделни build варианта (`synthetic` и `production`) с автоматична проверка на
компилирания `production` DEX байткод (`verifyProductionBinaryBoundary`).

```sh
./scripts/demo/build-android-apks.sh             # компилира APK файловете и отпечатва SHA-256
./scripts/demo/build-android-apks.sh --install   # инсталира на свързано Android устройство
```

### 4. iOS приложение (macOS + Xcode)

```sh
open apps/ios-wallet/BGOpenWallet.xcodeproj
```

Подробни инструкции за пускане има в [Docker стека](infra/demo-stack/README.md),
[локалните скриптове](scripts/demo/README.md) и [iOS ръководството](apps/ios-wallet/README.md).

## Сигурност и поверителност

| Област | Как е реализирано |
|---|---|
| **Хардуерни ключове и build изолация** | Неекспортируеми ключове в Android Keystore / StrongBox и iOS Secure Enclave; отделен `production` Android вариант с автоматична DEX проверка, която гарантира 0 тестови класове или маркери в продукционния APK. |
| **Мрежова граница и уеб портали** | Nginx приема само TLS 1.3 (отхвърля TLS 1.2) със строго SNI/Host обвързване и сервира read-only статичните уеб приложения. Всички auth/API заявки минават през Java 25 Kotlin BFF услуги с `HttpOnly; Secure; SameSite` бисквитки, CSRF и origin проверки — без Node.js в продукционните портали. |
| **Изолация на бази данни и роли** | Отделни бази и least-privilege PostgreSQL 18 роли за всяка услуга, отделна роля само за миграциите, и 5 изолирани операторски модула с Keycloak 26.6.2 WebAuthn MFA. |
| **Zero-Knowledge доказателства** | Доказателство за пълнолетие 18+ без разкриване на дата на раждане чрез native Longfellow (`libzkp.so`) на Android; сървърната проверка се изпълнява в отделен изолиран JVM процес под `prlimit` (512 MiB памет, 5 s CPU). |
| **Поверителност на устройството** | Забрана за OS/cloud backup и индексиране, защита от заснемане на екрана (`FLAG_SECURE`), без копиране в клипборда, криптиран експорт на историята и нулиране на временните сесийни буфери след проверка на място. |

## Структура на хранилището

| Директория | Какво съдържа |
|---|---|
| [`apps/`](apps) | Android и iOS портфейли, Android проверител на място, уеб проверител, операторски портал и портал за управление |
| [`services/`](services) | Kotlin микроуслуги (Wallet Provider, PID, Attestation, Verifier, Validation, Catalogue, Trust, Status, Registries, Incidents) и Go услуги (Transparency, Witness) |
| [`adapters/`](adapters) | Адаптери за идентификация, трансгранично съпоставяне, известия, платежна автентикация (SCA) и сертификационни органи |
| [`packages/`](packages) | Споделени контракти, модел на политики, TypeScript SDK за доверяващи се страни (`rp-sdk`) и тестови инструменти |
| [`infra/`](infra) | Docker стек, IAM / Keycloak разширения, управление на ключове, одит и доказателства |
| [`docs/`](docs/README.md) | Архитектурни спецификации, потоци, сигурност и регулаторен анализ |
| [`baseline/`](baseline/README.md) | Референтна нормативна база и тестови профили |

## Допълнителна документация

Ако искате да задълбаете в архитектурните детайли, спецификациите и
регулаторния анализ, всичко е организирано в документацията:

<details>
<summary><b>Пълен указател на документацията</b></summary>
<br/>

| Тема | Връзка |
|---|---|
| Начало на документацията | [docs/README.md](docs/README.md) |
| Среда за разработка | [.devcontainer/README.md](.devcontainer/README.md) |
| Архитектура и граници на доверие | [docs/architecture/README.md](docs/architecture/README.md) |
| Технологичен стек | [docs/architecture/implementation-technology-stack.md](docs/architecture/implementation-technology-stack.md) |
| Карта на способностите и профили | [Capability crosswalk](docs/architecture/capability-crosswalk.md) · [Release profiles](docs/architecture/release-profiles.md) |
| Каталог на компонентите и интеграциите | [Components](docs/components/README.md) · [Integrations](docs/integrations/README.md) |
| Потребителски потоци и сигурност | [Потоци](docs/architecture/journeys.md) · [Сигурност и поверителност](docs/architecture/security-and-privacy.md) |
| Нормативна база и съответствие | [Compliance](docs/compliance/README.md) · [Gap assessment](docs/compliance/gap-assessment.md) · [Baseline](baseline/README.md) |
| План за доставка, тестове и решения | [Delivery](docs/delivery/README.md) · [Work packages](docs/delivery/work-packages.md) · [Decisions](docs/governance/decision-register.md) |
| Изисквания, критерии и речник | [Requirements](docs/requirements/README.md) · [Acceptance criteria](docs/requirements/acceptance-criteria.md) · [Речник](docs/foundation/glossary.md) |
| Upstream EUDI хранилища и процеси | [Upstream](docs/upstream/README.md) · [Layout](upstream/README.md) · [Automation](automation/README.md) · [Backlog](backlog/README.md) |
| Тестови профили | [Full profile](baseline/test-profiles/synthetic-full-v1.yaml) · [Onboarding profile](baseline/test-profiles/onboarding-synthetic-v1.yaml) |

</details>

### Upstream референтни хранилища

Официалните публични хранилища на
[`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet)
и референтни реализации на държави членки са свързани като плитки Git submodules
под `upstream/` (подробности в [`upstream/README.md`](upstream/README.md)):

```bash
./scripts/upstreams init     # инициализиране при първо клониране
./scripts/upstreams status   # преглед на текущите версии
./scripts/upstreams update   # обновяване на локалните checkouts
```

---

<sub>**Статус на проекта:** BG Open Wallet е независим проект с отворен код за
демонстрация и изследване на eIDAS 2.0 / EUDI Wallet архитектурата. Работи с
примерни тестови данни и локални сертификати; не е официално сертифициран или
нотифициран национален портфейл и не е свързан с реални държавни регистри.</sub>
