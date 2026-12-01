<p align="center">
  <img src="media/diagrams/app-icon.png" width="84" height="84" alt="BG Open Wallet">
</p>

<h1 align="center">BG Open Wallet</h1>

<p align="center"><strong>Отворена референтна екосистема за български цифров портфейл по eIDAS 2.0.</strong></p>

<p align="center"><sub>Android (Jetpack Compose) · iOS (Swift 6 / SwiftUI) · Kotlin (JVM 25) · Go · Longfellow ZKP · PostgreSQL 18</sub></p>

<p align="center"><sub><a href="#архитектура-и-потоци-на-данни"><strong>Архитектура</strong></a> &nbsp;·&nbsp; <a href="#екрани-от-системата">Екрани</a> &nbsp;·&nbsp; <a href="#бърз-старт">Бърз старт</a> &nbsp;·&nbsp; <a href="#сигурност-и-поверителност">Сигурност</a> &nbsp;·&nbsp; <a href="docs/README.md">Документация</a></sub></p>

<p align="center">
  <a href="media/screenshots/preview-light.png">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="media/screenshots/preview-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="media/screenshots/preview-light.png">
      <img src="media/screenshots/preview-light.png" width="100%" alt="Активен Android портфейл с лична карта, шофьорска книжка и ЕЗОК, екран за избирателно споделяне и проверка на място">
    </picture>
  </a>
  <br/>
  <sub><i>Портфейл с лична карта, шофьорска книжка и ЕЗОК · Избирателно споделяне със съгласие · Проверка на място без съхранение на данни</i></sub>
</p>

BG Open Wallet е пълна референтна реализация на европейската екосистема за цифрова самоличност — независими участници с ясно разделени граници на доверие: мобилни портфейли за Android и iOS, доставчик на портфейла, издатели на документи, онлайн и офлайн проверители, портали за граждани и оператори, битови статус списъци и публичен криптографски регистър за прозрачност. Ключовете и документите остават на устройството, а гражданинът избира точно кои данни да сподели.

| | | | |
| :---: | :---: | :---: | :---: |
| **39 компонента**<br/><sub>20 дефинирани интеграции</sub> | **Android + iOS**<br/><sub>StrongBox · Secure Enclave · 0 външни зависимости в iOS</sub> | **Нативен Longfellow ZKP**<br/><sub>Анонимно 18+ без дата на раждане и без проследяване</sub> | **Изолация по дизайн**<br/><sub>4 PostgreSQL 18 бази · Go Merkle лог · PKCS#11</sub> |

## Какво включва

- **Мобилни портфейли за Android и iOS.** Jetpack Compose и SwiftUI (Swift 6 без външни зависимости) с неизносими хардуерни ключове в Android Keystore / StrongBox (Android Key Attestation) и iOS Secure Enclave (Apple App Attest).
- **Дигитални документи и избирателно споделяне.** Лична карта (PID — mDoc + SD-JWT VC), шофьорска книжка (ISO/IEC 18013-5 mDL) и Европейска здравна карта (ЕЗОК / EHIC — SD-JWT VC с офлайн преглед) с пълните стандартни полета, продукционна валидация на ЕГН/ЛНЧ и транслитерация по Закона за транслитерацията — издаване през OpenID4VCI, онлайн проверка през OpenID4VP и проверка на място чрез QR код.
- **Анонимна проверка за пълнолетие (18+).** Автоматично подготвяна от личната карта чрез пакет от 30 еднократни `eu.europa.ec.av.1` удостоверения — нативно Longfellow Zero-Knowledge доказателство (`longfellow-libzk-v1`) на Android с изолиран сървърен верификатор и хардуерно защитено P-256 доказателство на iOS.
- **Подписване, плащания и прехвърляне.** Подписване на PDF документи (PAdES), двуфакторно потвърждение на плащания (TS12 SCA чрез системната автентикация на устройството — биометрия, Face ID или заключване на екрана), локална криптирана история и прехвърляне на второ устройство (TS10 JWE).
- **Проверители и уеб портали (WCAG 2.2 AA).** Android проверител на място (ISO/IEC 18013-5), уеб проверител (вход, наем на кола, ЕЗОК, 18+), портал за самообслужване, операторски портал с 5 изолирани модула и пощенска кутия за еднократни известия с реален RFC 5321 SMTP транспорт.
- **Цялостна сървърна инфраструктура.** Домейн услуги на Kotlin (JVM 25), криптографски регистър за прозрачност и свидетел на Go, четири отделни PostgreSQL 18 бази, Keycloak 26 с WebAuthn и изолиран Longfellow ZKP sandbox.

## Архитектура и потоци на данни

Системата не е монолит зад един прокси сървър, а екосистема от **независими участници** — Гражданин (на устройството), Доставчик на портфейла, Издатели на документи, Доверяващи се услуги / Проверители и споделен слой за доверие и прозрачност. Издателите никога не научават къде гражданинът използва документите си, а проверителите получават само изрично одобрените полета.

### 1. Екосистема, независими участници и протоколи

<p align="center">
  <a href="media/diagrams/ecosystem-light.png">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="media/diagrams/ecosystem-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="media/diagrams/ecosystem-light.png">
      <img src="media/diagrams/ecosystem-light.png" width="100%" alt="Екосистема на BG Open Wallet — независими участници, граници на доверие и протоколи">
    </picture>
  </a>
</p>

### 2. Основни потоци на данни (от активиране до ZKP и офлайн проверка)

<p align="center">
  <a href="media/diagrams/workflows-light.png">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="media/diagrams/workflows-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="media/diagrams/workflows-light.png">
      <img src="media/diagrams/workflows-light.png" width="100%" alt="Основни потоци на данни в BG Open Wallet — активиране и издаване, OpenID4VP, Longfellow ZKP 18+, офлайн проверка, PAdES и плащания">
    </picture>
  </a>
</p>

### 3. Компонентна архитектура и защита в дълбочина

<p align="center">
  <a href="media/diagrams/architecture-light.png">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="media/diagrams/architecture-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="media/diagrams/architecture-light.png">
      <img src="media/diagrams/architecture-light.png" width="100%" alt="Пълна компонентна архитектура и технологичен стек на BG Open Wallet (39 компонента, 20 интеграции)">
    </picture>
  </a>
</p>

## Екрани от системата

Всички изображения показват реални екрани от приложенията и уеб порталите в това хранилище.

### Android портфейл и проверител на място

<table>
  <tr>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/home-active-bg.png"><img src="media/screenshots/android-wallet/home-active-bg.png" width="250" alt="Активен портфейл с лична карта, шофьорска книжка и ЕЗОК"/></a><br/><sub><i>Активен портфейл · 3 документа + 18+</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/consent-bg.png"><img src="media/screenshots/android-wallet/consent-bg.png" width="250" alt="Избор на данни за споделяне"/></a><br/><sub><i>Избирателно споделяне на данни</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/zkp-longfellow-native-bg.png"><img src="media/screenshots/android-wallet/zkp-longfellow-native-bg.png" width="250" alt="Анонимна проверка 18+ с Longfellow ZKP"/></a><br/><sub><i>Анонимна проверка 18+ (Longfellow ZKP)</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/signing-bg.png"><img src="media/screenshots/android-wallet/signing-bg.png" width="250" alt="Подписване на PDF документ"/></a><br/><sub><i>Подписване на PDF (PAdES)</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/payment-sca-bg.png"><img src="media/screenshots/android-wallet/payment-sca-bg.png" width="250" alt="Потвърждение на плащане със системната защита на устройството"/></a><br/><sub><i>Потвърждение на плащане (TS12 SCA)</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-verifier/verifier-result-bg.png"><img src="media/screenshots/android-verifier/verifier-result-bg.png" width="250" alt="Потвърдено пълнолетие на място"/></a><br/><sub><i>Проверка на място · 18+ потвърдено</i></sub></td>
  </tr>
</table>

### Уеб портали и демо услуги

<table>
  <tr>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/verifier-home-bg.png"><img src="media/screenshots/web-portals/verifier-home-bg.png" width="100%" alt="Уеб проверител — избор на проверка с ясна цел и срок за изтриване"/></a><br/><sub><i>Уеб проверител · ясни цел, получател и срок за изтриване</i></sub></td>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/operator-audit-bg.png"><img src="media/screenshots/web-portals/operator-audit-bg.png" width="100%" alt="Операторски портал — одитен преглед"/></a><br/><sub><i>Операторски портал · одитен преглед и контрол на ролите</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/selfcare-migration-bg.png"><img src="media/screenshots/web-portals/selfcare-migration-bg.png" width="100%" alt="Портал за самообслужване — възстановяване и прехвърляне"/></a><br/><sub><i>Портал за самообслужване · ключ за възстановяване и замяна</i></sub></td>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/psp-demo-bg.png"><img src="media/screenshots/web-portals/psp-demo-bg.png" width="100%" alt="Потвърждение на плащане в реално време"/></a><br/><sub><i>Потвърждение на плащане · етапи и статус в реално време</i></sub></td>
  </tr>
</table>

<details>
<summary><b>Още екрани — документи, настройки, второ устройство, проверител на място и пощенска кутия</b></summary>
<br/>

#### Android портфейл — документи, активиране и разширени функции

<table>
  <tr>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/documents-bg.png"><img src="media/screenshots/android-wallet/documents-bg.png" width="240" alt="Лична карта, шофьорска книжка и ЕЗОК"/></a><br/><sub><i>Лична карта, шофьорска книжка и ЕЗОК</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/pid-detail-bg.png"><img src="media/screenshots/android-wallet/pid-detail-bg.png" width="240" alt="Преглед на лична карта и статус 18+"/></a><br/><sub><i>Лична карта и анонимно 18+</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/history-bg.png"><img src="media/screenshots/android-wallet/history-bg.png" width="240" alt="Локална история и криптиран експорт"/></a><br/><sub><i>Локална история и експорт</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/full-hub-bg.png"><img src="media/screenshots/android-wallet/full-hub-bg.png" width="240" alt="Разширени функции"/></a><br/><sub><i>Разширени функции</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/second-device-migration-bg.png"><img src="media/screenshots/android-wallet/second-device-migration-bg.png" width="240" alt="Второ устройство и прехвърляне"/></a><br/><sub><i>Второ устройство и прехвърляне</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/w2w-proximity-bg.png"><img src="media/screenshots/android-wallet/w2w-proximity-bg.png" width="240" alt="Обмен между портфейли"/></a><br/><sub><i>Обмен между портфейли (QR)</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/settings-bg.png"><img src="media/screenshots/android-wallet/settings-bg.png" width="240" alt="Настройки за поверителност"/></a><br/><sub><i>Настройки и поверителност</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/activation-bg.png"><img src="media/screenshots/android-wallet/activation-bg.png" width="240" alt="Активиране на портфейла"/></a><br/><sub><i>Активиране и възстановяване</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/issuer-picker-bg.png"><img src="media/screenshots/android-wallet/issuer-picker-bg.png" width="240" alt="Каталог на издателите"/></a><br/><sub><i>Каталог на издателите</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/home-setup-bg.png"><img src="media/screenshots/android-wallet/home-setup-bg.png" width="240" alt="Начален екран преди активиране"/></a><br/><sub><i>Начало · преди активиране</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/home-setup-en.png"><img src="media/screenshots/android-wallet/home-setup-en.png" width="240" alt="Начален екран на английски"/></a><br/><sub><i>Начален екран (English)</i></sub></td>
    <td align="center" width="33%"><a href="media/screenshots/android-wallet/zkp-age18-bg.png"><img src="media/screenshots/android-wallet/zkp-age18-bg.png" width="240" alt="Съгласие за анонимна проверка 18+"/></a><br/><sub><i>Съгласие за проверка 18+</i></sub></td>
  </tr>
</table>

#### Android проверител на място (ISO/IEC 18013-5)

<table>
  <tr>
    <td align="center" width="50%"><a href="media/screenshots/android-verifier/verifier-home-bg.png"><img src="media/screenshots/android-verifier/verifier-home-bg.png" width="250" alt="Проверка на възраст на място"/></a><br/><sub><i>Проверка на място · 18+</i></sub></td>
    <td align="center" width="50%"><a href="media/screenshots/android-verifier/verifier-refusal-bg.png"><img src="media/screenshots/android-verifier/verifier-refusal-bg.png" width="250" alt="Отказ поради непознат издател"/></a><br/><sub><i>Отказ при непознат издател</i></sub></td>
  </tr>
</table>

#### Допълнителни уеб екрани

<table>
  <tr>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/verifier-waiting-bg.png"><img src="media/screenshots/web-portals/verifier-waiting-bg.png" width="100%" alt="Уеб проверител — QR код и връзка за портфейла"/></a><br/><sub><i>Уеб проверител · OpenID4VP заявка с QR код</i></sub></td>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/operator-registrar-bg.png"><img src="media/screenshots/web-portals/operator-registrar-bg.png" width="100%" alt="Операторски портал — регистър на услугите"/></a><br/><sub><i>Операторски портал · регистър на доверяващите се услуги</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/selfcare-home-bg.png"><img src="media/screenshots/web-portals/selfcare-home-bg.png" width="100%" alt="Портал за управление — вход с ключ за достъп"/></a><br/><sub><i>Портал за управление · вход с ключ за достъп</i></sub></td>
    <td align="center" width="50%"><a href="media/screenshots/web-portals/mailbox-viewer-bg.png"><img src="media/screenshots/web-portals/mailbox-viewer-bg.png" width="100%" alt="Пощенска кутия за известия"/></a><br/><sub><i>Известия · достъп с еднократен код и SMTP поддръжка</i></sub></td>
  </tr>
</table>

</details>

### iOS портфейл (SwiftUI)

- **Платформа:** SwiftUI за iOS 17+, написан изцяло на Swift 6 без външни зависимости.
- **Хардуерна сигурност:** Secure Enclave (P-256) за ключовете и Apple App Attest за атестация на устройството.
- **Възможности:** Активиране и възстановяване, лична карта, шофьорска книжка, Европейска здравна карта (ЕЗОК), анонимна проверка 18+, избирателно споделяне, подписване на PDF (PAdES), локална криптирана история, каталог на издателите, обмен между портфейли, потвърждаване на плащания със системна автентикация (Face ID / Touch ID / код на устройството) и прехвърляне на второ устройство.
- **Проект за Xcode:** [`apps/ios-wallet/BGOpenWallet.xcodeproj`](apps/ios-wallet/BGOpenWallet.xcodeproj) — отваря се директно на macOS с Xcode.

## Бърз старт

Всички команди се изпълняват от корена на хранилището.

### 1. Бърз преглед на уеб порталите

За преглед на порталите на `127.0.0.1:4101`–`4105` са нужни Node.js 24 и JDK 25 (`JAVA_HOME` към JDK 25). Не е нужно `npm install`.

```sh
node scripts/demo/run-synthetic-stack.mjs
node scripts/demo/run-synthetic-stack.mjs --smoke   # кратка проверка на услугите
```

### 2. Пълен локален стек с Docker

Стартира цялата сървърна среда — PostgreSQL 18 (4 бази), Keycloak, Kotlin и Go услуги и Nginx с TLS 1.3. Изисква Docker Compose v2.24+, JDK 25, Node.js 24, Python 3, OpenSSL 3, `flock` и GNU `tar`.

```sh
./infra/demo-stack/up.sh
node infra/demo-stack/smoke-live-docker.mjs   # 45 проверки на работещия стек
./infra/demo-stack/down.sh
```

### 3. Android приложения (портфейл и проверител на място)

Нужни са Adoptium JDK 21, Android SDK 37 с Build Tools 37.0.0 и Gradle 9.5.0.

```sh
./scripts/demo/build-android-apks.sh             # компилира APK файловете
./scripts/demo/build-android-apks.sh --install   # инсталира на свързано Android устройство
```

### 4. iOS приложение (macOS и Xcode)

```sh
open apps/ios-wallet/BGOpenWallet.xcodeproj
```

Подробности и настройки има в ръководствата за [Docker стека](infra/demo-stack/README.md), [локалния старт](scripts/demo/README.md) и [iOS приложението](apps/ios-wallet/README.md).

## Сигурност и поверителност

- **Хардуерна защита на ключовете.** Криптографските ключове се генерират и пазят в Android Keystore / StrongBox и iOS Secure Enclave без възможност за изнасяне, с проверка на Android Key Attestation и Apple App Attest на сървъра; продукционната версия на Android портфейла се компилира отделно от тестовата с DEX проверка (`0` тестови маркера).
- **Zero-Knowledge доказателства без проследяване.** На Android Longfellow (`longfellow-libzk-v1`) създава доказателство за пълнолетие (18+) на устройството без разкриване на рождена дата, ЕГН или подпис на издателя. Сървърът го проверява в изолиран процес с ограничени ресурси (512 MiB RAM, 5 s CPU).
- **Разделени данни, права и прозрачност.** PostgreSQL 18 поддържа четири отделни бази (Keycloak, Wallet Provider, ABCA и PID) с изолирани роли; операторският достъп е разделен по роли и защитен с Keycloak WebAuthn; Go услугите поддържат публичен Merkle регистър за прозрачност и независимо свидетелстване.
- **Мрежова граница и уеб портали.** Nginx с TLS 1.3 (TLS 1.2 се отхвърля, `/internal/*` връща `404`), а BFF услугите управляват сесиите със защитени `HttpOnly; Secure; SameSite` бисквитки, строг CSP и защита срещу CSRF.
- **Поверителност на устройството.** Забрана за системни и облачни резервни копия, защита срещу заснемане на екрана, без копиране на чувствителни данни в клипборда, криптиран експорт на историята и незабавно изчистване на временните данни след проверка на място.

## Структура на хранилището

| Директория | Съдържание |
|---|---|
| [`apps/`](apps) | Портфейли за Android и iOS, Android проверител на място, уеб проверител, операторски портал и портал за управление |
| [`services/`](services) | Сървърни услуги на Kotlin (издаване, проверка, валидация, доверителен слой, каталог, регистри и инциденти) и Go услуги за прозрачност |
| [`adapters/`](adapters) | Адаптери за електронна идентификация, трансгранично съпоставяне, известия (вкл. SMTP), плащания и удостоверителни услуги |
| [`packages/`](packages) | Споделени модели и политики, TypeScript SDK за доверяващи се услуги (`rp-sdk`) и помощни инструменти |
| [`infra/`](infra) | Локален Docker стек, настройки за Keycloak, управление на ключове (PKCS#11) и одитна инфраструктура |
| [`docs/`](docs/README.md) | Архитектура, потребителски сценарии, сигурност и нормативен анализ |
| [`baseline/`](baseline/README.md) | Нормативна рамка, версии на стандартите и тестови профили |

## Допълнителна документация

Всичко необходимо за първо запознаване е описано по-горе. Пълната архитектурна, техническа и нормативна документация е организирана в [`docs/`](docs/README.md):

| Тема | Връзка |
|---|---|
| Начало на документацията | [docs/README.md](docs/README.md) |
| Среда за разработка | [.devcontainer/README.md](.devcontainer/README.md) |
| Архитектура и граници на доверие | [Архитектура](docs/architecture/README.md) · [Технологичен стек](docs/architecture/implementation-technology-stack.md) |
| Възможности и профили на изданията | [Карта на възможностите](docs/architecture/capability-crosswalk.md) · [Профили](docs/architecture/release-profiles.md) |
| Компоненти и интеграции | [Компоненти](docs/components/README.md) · [Интеграции](docs/integrations/README.md) |
| Потребителски сценарии и сигурност | [Сценарии](docs/architecture/journeys.md) · [Сигурност и поверителност](docs/architecture/security-and-privacy.md) |
| Нормативна рамка и съответствие | [Съответствие](docs/compliance/README.md) · [Анализ на пропуските](docs/compliance/gap-assessment.md) · [Нормативна база](baseline/README.md) |
| Изисквания, решения и речник | [Изисквания](docs/requirements/README.md) · [Критерии за приемане](docs/requirements/acceptance-criteria.md) · [Решения](docs/governance/decision-register.md) · [Речник](docs/foundation/glossary.md) |
| План за разработка | [Доставка](docs/delivery/README.md) · [Работни пакети](docs/delivery/work-packages.md) |
| Европейски референтни хранилища | [Преглед](docs/upstream/README.md) · [Структура на upstream/](upstream/README.md) |
| Примерни тестови профили | [Пълен профил](baseline/test-profiles/synthetic-full-v1.yaml) · [Начален профил](baseline/test-profiles/onboarding-synthetic-v1.yaml) |

### Европейски референтни хранилища

Официалните публични хранилища на [`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet) и референтни реализации на други държави членки са включени като Git submodules под [`upstream/`](upstream/README.md):

```sh
./scripts/upstreams init     # изтегляне при първо клониране
./scripts/upstreams status   # преглед на текущите версии
./scripts/upstreams update   # обновяване на референтните хранилища
```

## Лиценз

Проектът използва двустепенна схема с отворен код, документирана машинно в [`REUSE.toml`](REUSE.toml) и [`NOTICE`](NOTICE):

| Обхват | Лиценз | Текст |
| --- | --- | --- |
| Приложения, сървърни услуги, адаптери, инфраструктура, инструменти и документация (`apps/`, `services/`, `adapters/`, `infra/`, `scripts/`, `docs/`, `baseline/`) | **EUPL-1.2** | [`LICENSE`](LICENSE) |
| Вграждани клиентски SDK и споделени договори/политики (`packages/rp-sdk`, `packages/contracts`, `packages/policy-model`) | **Apache-2.0** | [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt) |

Адаптираните външни файлове и референтните submodules под `upstream/` запазват оригиналните си лицензи (описани в [`NOTICE`](NOTICE)). Насоките за принос и лицензиране на PR-и са описани в [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

<sub>BG Open Wallet е независим проект с отворен код, вдъхновен от европейската рамка eIDAS 2.0. Работи с примерни данни и локални сертификати и не е официален държавен портфейл.</sub>
