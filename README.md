<p align="center">
  <img src="media/diagrams/app-icon.png" width="84" height="84" alt="BG Open Wallet">
</p>

<h1 align="center">BG Open Wallet</h1>

<p align="center"><strong>Отворен български портфейл за цифрова самоличност по eIDAS 2.0.</strong></p>

<p align="center"><sub>Android · iOS · Kotlin (JVM 25) · Go · Longfellow ZKP</sub></p>

<p align="center"><sub><a href="#бърз-старт"><strong>Бърз старт</strong></a> &nbsp;·&nbsp; <a href="#екрани-от-системата">Екрани</a> &nbsp;·&nbsp; <a href="#архитектура">Архитектура</a> &nbsp;·&nbsp; <a href="docs/README.md">Документация</a></sub></p>

<p align="center">
  <img src="media/screenshots/preview.png" width="100%" alt="Активен Android портфейл, уеб проверител с QR код и екран за избор на данни за споделяне">
  <br/>
  <sub><i>Активен Android портфейл, уеб проверител с OpenID4VP QR код и избирателно споделяне на данни</i></sub>
</p>

BG Open Wallet е референтна реализация на цялата екосистема за цифрова самоличност — мобилни портфейли за Android и iOS, мобилен и уеб проверител, портали за граждани и оператори и сървърна инфраструктура. Ключовете и документите остават на устройството, а потребителят избира точно кои данни да сподели.

## Какво включва

- **Мобилни портфейли за Android и iOS.** Jetpack Compose и SwiftUI с хардуерно защитени ключове без изнасяне в Android Keystore / StrongBox (Android Key Attestation) и iOS Secure Enclave (Apple App Attest).
- **Дигитални документи и избирателно споделяне.** Лична карта (PID), шофьорска книжка (ISO/IEC 18013-5 mDL) и Европейска здравна карта (ЕЗОК / EHIC, SD-JWT VC) — издаване през OpenID4VCI, онлайн проверка през OpenID4VP и проверка на място чрез QR код.
- **Доказателство за пълнолетие (18+) без дата на раждане.** Автоматично подготвяно от личната карта чрез еднократни `eu.europa.ec.av.1` удостоверения — нативно Longfellow Zero-Knowledge доказателство на Android с изолиран сървърен верификатор и хардуерно защитено P-256 доказателство на iOS.
- **Подписване, плащания и прехвърляне.** Подписване на PDF документи (PAdES), двуфакторно потвърждение на плащания, локална криптирана история и прехвърляне на второ устройство.
- **Проверител на място и уеб портали.** Android проверител по ISO/IEC 18013-5, уеб проверител, портал за управление на портфейла, операторски портал и пощенска кутия за известия.
- **Цялостна сървърна инфраструктура.** Услуги на Kotlin (JVM 25) и Go (криптографски регистър за прозрачност), PostgreSQL 18 с четири отделни бази, Keycloak с WebAuthn и Nginx с TLS 1.3.

## Екрани от системата

Всички изображения показват реални екрани от приложенията и уеб порталите в това хранилище.

### Android портфейл и проверител на място

<table>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/home-active-bg.png" width="260" alt="Активен портфейл"/><br/><sub><i>Активен портфейл</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/consent-bg.png" width="260" alt="Избор на данни за споделяне"/><br/><sub><i>Избор на данни за споделяне</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/zkp-longfellow-native-bg.png" width="260" alt="Доказателство 18+ без дата на раждане"/><br/><sub><i>Доказателство 18+ (Longfellow ZKP)</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/signing-bg.png" width="260" alt="Подписване на PDF документ"/><br/><sub><i>Подписване на PDF (PAdES)</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/payment-sca-bg.png" width="260" alt="Потвърждение на плащане с два фактора"/><br/><sub><i>Потвърждение на плащане</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-verifier/verifier-result-bg.png" width="260" alt="Потвърдено пълнолетие на място"/><br/><sub><i>Проверка на място · 18+ потвърдено</i></sub></td>
  </tr>
</table>

### Уеб портали

<p align="center">
  <img src="media/screenshots/web-portals/verifier-waiting-bg.png" width="100%" alt="Уеб проверител — QR код и връзка за портфейла">
  <br/>
  <sub><i>Уеб проверител · OpenID4VP заявка с QR код и връзка за същото устройство</i></sub>
</p>

<p align="center">
  <img src="media/screenshots/web-portals/operator-audit-bg.png" width="100%" alt="Операторски портал — одитен преглед">
  <br/>
  <sub><i>Операторски портал · преглед на одитните събития и регистъра на доверяващите се услуги</i></sub>
</p>

<details>
<summary><b>Още екрани — Android портфейл, проверител на място и уеб портали</b></summary>
<br/>

#### Android портфейл — активиране, документи и настройки

<table>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/home-setup-bg.png" width="260" alt="Начален екран преди активиране"/><br/><sub><i>Начало · преди активиране</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/home-setup-en.png" width="260" alt="Начален екран на английски"/><br/><sub><i>Начален екран на английски</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/activation-bg.png" width="260" alt="Активиране на портфейла"/><br/><sub><i>Активиране и възстановяване</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/settings-bg.png" width="260" alt="Настройки за поверителност"/><br/><sub><i>Защита на данните</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/documents-bg.png" width="260" alt="Дигитални документи"/><br/><sub><i>Лична карта, шофьорска книжка и ЕЗОК</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/pid-detail-bg.png" width="260" alt="Преглед на лични данни"/><br/><sub><i>Преглед на документ</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/history-bg.png" width="260" alt="Локална история и криптиран експорт"/><br/><sub><i>Локална история и експорт</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/full-hub-bg.png" width="260" alt="Разширени функции"/><br/><sub><i>Разширени функции</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/issuer-picker-bg.png" width="260" alt="Каталог на издателите"/><br/><sub><i>Каталог на издателите</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/w2w-proximity-bg.png" width="260" alt="Обмен между портфейли"/><br/><sub><i>Обмен между портфейли (QR)</i></sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/second-device-migration-bg.png" width="260" alt="Второ устройство и прехвърляне"/><br/><sub><i>Второ устройство и прехвърляне</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-wallet/zkp-age18-bg.png" width="260" alt="Заявка за потвърждение на пълнолетие"/><br/><sub><i>Заявка за пълнолетие 18+</i></sub></td>
  </tr>
</table>

#### Android проверител на място (ISO/IEC 18013-5)

<table>
  <tr>
    <td align="center" width="50%"><img src="media/screenshots/android-verifier/verifier-home-bg.png" width="260" alt="Проверка на възраст на място"/><br/><sub><i>Проверка на място · 18+</i></sub></td>
    <td align="center" width="50%"><img src="media/screenshots/android-verifier/verifier-refusal-bg.png" width="260" alt="Отказ поради непознат издател"/><br/><sub><i>Отказ при непознат издател</i></sub></td>
  </tr>
</table>

#### Уеб портали

<p align="center">
  <img src="media/screenshots/web-portals/verifier-home-bg.png" width="100%" alt="Уеб проверител — начало"><br/>
  <sub><i>Уеб проверител · ясни цел, получател и срок за изтриване</i></sub>
</p>
<p align="center">
  <img src="media/screenshots/web-portals/operator-registrar-bg.png" width="100%" alt="Операторски портал — регистър на услугите"><br/>
  <sub><i>Операторски портал · регистър на доверяващите се услуги</i></sub>
</p>
<p align="center">
  <img src="media/screenshots/web-portals/selfcare-home-bg.png" width="100%" alt="Портал за управление — ключ за възстановяване"><br/>
  <sub><i>Портал за управление · независим ключ за възстановяване</i></sub>
</p>
<p align="center">
  <img src="media/screenshots/web-portals/selfcare-migration-bg.png" width="100%" alt="Портал за управление — прехвърляне"><br/>
  <sub><i>Портал за управление · прехвърляне към ново устройство</i></sub>
</p>
<p align="center">
  <img src="media/screenshots/web-portals/mailbox-viewer-bg.png" width="100%" alt="Пощенска кутия за известия"><br/>
  <sub><i>Известия · достъп с еднократен код</i></sub>
</p>
<p align="center">
  <img src="media/screenshots/web-portals/psp-demo-bg.png" width="100%" alt="Потвърждение на плащане"><br/>
  <sub><i>Потвърждение на плащане · проследяване на статуса в реално време</i></sub>
</p>

</details>

### iOS портфейл (SwiftUI)

- **Платформа:** SwiftUI за iOS 17+, написан изцяло на Swift 6 без външни зависимости.
- **Хардуерна сигурност:** Secure Enclave (P-256) за ключовете и Apple App Attest за атестация на устройството.
- **Възможности:** Активиране и възстановяване, лична карта, шофьорска книжка, Европейска здравна карта (ЕЗОК), анонимна проверка 18+, избирателно споделяне, подписване на PDF (PAdES), локална криптирана история, каталог на издателите, обмен между портфейли, потвърждаване на плащания и прехвърляне на второ устройство.
- **Проект за Xcode:** [`apps/ios-wallet/BGOpenWallet.xcodeproj`](apps/ios-wallet/BGOpenWallet.xcodeproj) — отваря се директно на macOS с Xcode.

## Архитектура

Nginx служи като единствена публична входна точка през TLS 1.3 и обслужва статичните уеб портали, докато услугите на Kotlin обработват сесиите, атестацията на устройствата, издаването и проверката на документи. PostgreSQL 18 поддържа четири отделни бази (Keycloak, Wallet Provider, ABCA и PID) с изолирани роли. Сървърната проверка на Longfellow ZKP доказателствата се изпълнява в отделен ресурсно ограничен процес, а услугите на Go поддържат публичен криптографски регистър за прозрачност и независимо свидетелстване.

<p align="center">
  <img src="media/diagrams/topology.png" width="100%" alt="Мрежова и сървърна топология на BG Open Wallet">
</p>

<details>
<summary><b>Пълна архитектура на екосистемата (39 компонента · 20 интеграции)</b></summary>
<br/>

<p align="center">
  <img src="media/diagrams/architecture.png" width="100%" alt="Пълна архитектура на екосистемата BG Open Wallet">
</p>

</details>

## Бърз старт

Всички команди се изпълняват от корена на хранилището.

### 1. Бърз преглед на уеб порталите

За преглед на порталите на `127.0.0.1:4101`–`4105` са нужни Node.js 24 и JDK 25 (`JAVA_HOME` към JDK 25). Не е нужно `npm install`.

```sh
node scripts/demo/run-synthetic-stack.mjs
node scripts/demo/run-synthetic-stack.mjs --smoke   # кратка проверка на услугите
```

### 2. Пълен локален стек с Docker

Стартира цялата сървърна среда — Nginx с TLS 1.3, PostgreSQL 18, Keycloak, Kotlin и Go услуги. Изисква Docker Compose v2.24+, JDK 25, Node.js 24, Python 3, OpenSSL 3, `flock` и GNU `tar`.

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

- **Хардуерна защита на ключовете.** Криптографските ключове се генерират и пазят в Android Keystore / StrongBox и iOS Secure Enclave без възможност за изнасяне, с проверка на Android Key Attestation и Apple App Attest на сървъра; продукционната версия на Android портфейла се компилира отделно от тестовата с DEX проверка.
- **Мрежова граница и уеб портали.** Външният трафик минава единствено през Nginx с TLS 1.3 (TLS 1.2 се отхвърля, `/internal/*` връща `404`), а услугите на Kotlin управляват сесиите със защитени `HttpOnly; Secure; SameSite` бисквитки и защита срещу CSRF.
- **Разделени данни и права.** PostgreSQL 18 поддържа четири отделни бази за Keycloak, Wallet Provider, ABCA и PID с отделни роли с ограничени права. Операторският достъп е разделен по роли и защитен с Keycloak и WebAuthn.
- **Zero-Knowledge доказателства.** На Android Longfellow създава доказателство за пълнолетие (18+) на устройството без разкриване на рождена дата или ЕГН. Сървърът го проверява в изолиран процес с ограничени ресурси. iOS използва хардуерно защитено доказателство за притежание на ключ P-256.
- **Поверителност на устройството.** Забрана за системни и облачни резервни копия, защита срещу заснемане на екрана, без копиране на чувствителни данни в клипборда, криптиран експорт на историята и незабавно изчистване на временните данни след проверка на място.

## Структура на хранилището

| Директория | Съдържание |
|---|---|
| [`apps/`](apps) | Портфейли за Android и iOS, Android проверител на място, уеб проверител, операторски портал и портал за управление |
| [`services/`](services) | Сървърни услуги на Kotlin (издаване, проверка, валидация, доверителен слой, каталог, регистри и инциденти) и Go услуги за прозрачност |
| [`adapters/`](adapters) | Адаптери за електронна идентификация, трансгранично съпоставяне, известия, плащания и удостоверителни услуги |
| [`packages/`](packages) | Споделени модели и политики, TypeScript SDK за доверяващи се услуги (`rp-sdk`) и помощни инструменти |
| [`infra/`](infra) | Локален Docker стек, настройки за Keycloak, управление на ключове и одитна инфраструктура |
| [`docs/`](docs/README.md) | Архитектура, потребителски сценарии, сигурност и нормативен анализ |
| [`baseline/`](baseline/README.md) | Нормативна рамка, версии на стандартите и тестови профили |

## Допълнителна документация

Всичко необходимо за първо запознаване е описано по-горе. Пълната архитектурна, техническа и нормативна документация е организирана в [`docs/`](docs/README.md):

<details>
<summary><b>Пълен указател на документацията</b></summary>
<br/>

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

</details>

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
