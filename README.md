<div align="center">

<img src="media/diagrams/hero-light.png" width="100%" alt="BG Open Wallet — отворен български портфейл за цифрова самоличност">

<br/>

**Отворен български портфейл за цифрова самоличност по стандартите eIDAS 2.0.**<br/>
Мобилни портфейли за Android и iOS, уеб и мобилни проверители, портали за граждани и оператори и сървърна инфраструктура — за съхранение на дигитални документи, доказателство за пълнолетие без разкриване на рождена дата, подписване на PDF документи и потвърждаване на плащания.

<sub>[Архитектура](#архитектура) &nbsp;·&nbsp; [Екрани](#екрани-от-системата) &nbsp;·&nbsp; [Бърз старт](#бърз-старт) &nbsp;·&nbsp; [Сигурност](#сигурност-и-поверителност) &nbsp;·&nbsp; [Структура](#структура-на-хранилището) &nbsp;·&nbsp; [Документация](#допълнителна-документация)</sub>

</div>

<br/>

| Приложения и портали | Възможности и стандарти | Сървърна инфраструктура |
|---|---|---|
| Портфейли за Android (Jetpack Compose) и iOS (SwiftUI)<br/>Android проверител за проверка на място<br/>Уеб проверител, портал за управление и операторски портал<br/>Хардуерна защита с Keystore / StrongBox и Secure Enclave | Дигитални документи по ISO/IEC 18013-5 (mDoc) и SD-JWT VC<br/>Издаване чрез OpenID4VCI, онлайн споделяне чрез OpenID4VP и проверка на място по ISO/IEC 18013-5<br/>Доказателство за пълнолетие (18+) без дата на раждане чрез Longfellow Zero-Knowledge на Android<br/>Хардуерно защитено доказателство за притежание на ключ P-256 на iOS<br/>Подписване на PDF (PAdES), потвърждаване на плащания и прехвърляне на ново устройство | Услуги на Kotlin (JVM 25) и Go с ясно разделени отговорности<br/>PostgreSQL 18 с четири отделни бази за Keycloak, Wallet Provider, ABCA и PID<br/>Keycloak с двуфакторна автентикация (WebAuthn)<br/>Nginx с TLS 1.3 и локален Docker стек за бързо пускане |

<p align="center">
  <img src="media/screenshots/preview-light.png" width="100%" alt="Активен Android портфейл, уеб проверител с QR код, екран за съгласие в портфейла и потвърдено пълнолетие на място">
  <br/>
  <sub><i>Споделяне на данни онлайн (портфейл → уеб проверител с QR код → избор на полета) и проверка за пълнолетие 18+ на място</i></sub>
</p>

## Архитектура

BG Open Wallet е изграден като цялостна, модулна екосистема. Мобилните
портфейли съхраняват ключовете и дигиталните документи директно на устройството,
а потребителят сам решава кои данни да сподели — при онлайн проверка в браузъра
или на живо чрез QR код.

От сървърната страна Nginx служи като единствена входна точка през TLS 1.3 и
обслужва статичните уеб портали, докато услугите на Kotlin обработват сесиите,
издаването и проверката на документи. PostgreSQL 18 поддържа отделни бази за
Keycloak, Wallet Provider, ABCA и PID. Wallet Provider и PID използват отделни
роли с ограничени права. Keycloak защитава достъпа на операторите с WebAuthn.
Сървърната проверка на доказателствата от Longfellow се извършва в отделен
изолиран процес. Услугите на Go поддържат публичен криптографски регистър за
прозрачност и независимо свидетелстване.

<img src="media/diagrams/topology-light.png" width="100%" alt="Мрежова и сървърна топология на BG Open Wallet">

<details>
<summary><b>Пълна архитектура на екосистемата</b></summary>
<br/>

<img src="media/diagrams/architecture-light.png" width="100%" alt="Пълна архитектура на екосистемата BG Open Wallet">

</details>

## Екрани от системата

Всички изображения по-долу показват реални екрани от приложенията и уеб
порталите в това хранилище.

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

### Android портфейл — разширени възможности и Zero-Knowledge

<table>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/full-hub-bg.png" width="205" alt="Разширени функции"/><br/><sub><i>Разширени функции</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/issuer-picker-bg.png" width="205" alt="Каталог на издателите"/><br/><sub><i>Каталог на издателите</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/w2w-proximity-bg.png" width="205" alt="Обмен между портфейли"/><br/><sub><i>Обмен между портфейли (QR)</i></sub></td>
    <td align="center"><img src="media/screenshots/android-wallet/zkp-longfellow-native-bg.png" width="205" alt="Доказателство за пълнолетие без дата на раждане"/><br/><sub><i>Доказателство 18+ без дата на раждане (Longfellow)</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/android-wallet/payment-sca-bg.png" width="205" alt="Потвърждение на плащане с два фактора"/><br/><sub><i>Потвърждение на плащане с два фактора</i></sub></td>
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
| **Платформа** | SwiftUI за iOS 17+, написан изцяло на Swift 6 без външни зависимости |
| **Възможности** | Активиране и възстановяване, лични данни и пълнолетие, избирателно споделяне, подписване на PDF (PAdES), локална криптирана история, каталог на издателите, обмен между портфейли, потвърждаване на плащания, второ устройство и прехвърляне |
| **Проект за Xcode** | [`apps/ios-wallet/BGOpenWallet.xcodeproj`](apps/ios-wallet/BGOpenWallet.xcodeproj) — отваря се директно на macOS с Xcode |

### Уеб портали

<table>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/verifier-home-bg.png" width="420" alt="Уеб проверител — начало"/><br/><sub><i>Уеб проверител · ясни цел, получател и срок за изтриване</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/verifier-waiting-bg.png" width="420" alt="Уеб проверител — QR код"/><br/><sub><i>Уеб проверител · заявка с QR код и връзка за същото устройство</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/operator-audit-bg.png" width="420" alt="Операторски портал — одитен преглед"/><br/><sub><i>Операторски портал · преглед на одитните събития</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/operator-registrar-bg.png" width="420" alt="Операторски портал — регистър на услугите"/><br/><sub><i>Операторски портал · регистър на доверяващите се услуги</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/selfcare-home-bg.png" width="420" alt="Управление на портфейла — ключ за възстановяване"/><br/><sub><i>Портал за управление · независим ключ за възстановяване</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/selfcare-migration-bg.png" width="420" alt="Управление на портфейла — прехвърляне"/><br/><sub><i>Портал за управление · прехвърляне към ново устройство</i></sub></td>
  </tr>
  <tr>
    <td align="center"><img src="media/screenshots/web-portals/mailbox-viewer-bg.png" width="420" alt="Пощенска кутия за известия"/><br/><sub><i>Известия · достъп с еднократен код</i></sub></td>
    <td align="center"><img src="media/screenshots/web-portals/psp-demo-bg.png" width="420" alt="Потвърждение на плащане"/><br/><sub><i>Потвърждение на плащане · проследяване на статуса в реално време</i></sub></td>
  </tr>
</table>

## Бърз старт

Всички команди по-долу се изпълняват от корена на хранилището.

### 1. Бърз преглед на уеб порталите

За преглед на порталите на `127.0.0.1:4101`–`4105` са нужни Node.js 24 и JDK 25.
Задайте `JAVA_HOME` към JDK 25, за да може скриптът да компилира и стартира
локалните услуги на Kotlin. Командата `npm install` може да се пропусне.

```sh
node scripts/demo/run-synthetic-stack.mjs
node scripts/demo/run-synthetic-stack.mjs --smoke   # кратка проверка на услугите
```

### 2. Пълен локален стек с Docker

Пуска цялата сървърна среда — Nginx с TLS 1.3, PostgreSQL 18, Keycloak, Kotlin и
Go услуги. Изисква Docker Compose v2.24+, JDK 25, Node.js 24, Python 3,
OpenSSL 3, `flock` и GNU `tar`. Nginx слуша локално на `127.0.0.1:443`, а
вътрешните услуги остават в частна Docker мрежа.

```sh
./infra/demo-stack/up.sh
node infra/demo-stack/smoke-live-docker.mjs   # проверка на работещия стек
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

Ако търсите повече детайли и настройки, вижте ръководствата за
[Docker стека](infra/demo-stack/README.md), [локалния старт](scripts/demo/README.md)
и [iOS приложението](apps/ios-wallet/README.md).

## Сигурност и поверителност

| Област | Подход |
|---|---|
| **Хардуерна защита на ключовете** | Криптографските ключове се генерират и пазят в Android Keystore / StrongBox и iOS Secure Enclave без възможност за изнасяне, а продукционната версия на Android портфейла се компилира отделно от тестовата. |
| **Мрежова граница и уеб портали** | Външният трафик минава единствено през Nginx с TLS 1.3, който обслужва статичните уеб портали, а услугите на Kotlin управляват сесиите със защитени `HttpOnly; Secure; SameSite` бисквитки и защита срещу CSRF атаки. |
| **Разделени данни и права** | PostgreSQL 18 поддържа четири отделни бази за Keycloak, Wallet Provider, ABCA и PID. Wallet Provider и PID работят с отделни роли с ограничени права. Операторският достъп е разделен по роли и защитен с Keycloak и WebAuthn. |
| **Zero-Knowledge доказателства** | На Android Longfellow създава доказателство за пълнолетие (18+) на самото устройство, без да разкрива рождена дата или ЕГН. Сървърът проверява доказателството в отделен процес с ограничени ресурси. iOS използва хардуерно защитено доказателство за притежание на ключ P-256. |
| **Поверителност на устройството** | Забрана за системни и облачни резервни копия, защита срещу заснемане на екрана, без копиране на чувствителни данни в клипборда, криптиран експорт на историята и незабавно изчистване на временните данни след проверка на място. |

## Структура на хранилището

| Директория | Съдържание |
|---|---|
| [`apps/`](apps) | Портфейли за Android и iOS, Android проверител на място, уеб проверител, операторски портал и портал за управление |
| [`services/`](services) | Сървърни услуги на Kotlin (издаване на документи, проверка, валидация, доверителен слой, каталог, регистри и инциденти) и услуги на Go за прозрачност и свидетелстване |
| [`adapters/`](adapters) | Адаптери за електронна идентификация, трансгранично съпоставяне, известия, потвърждаване на плащания и удостоверителни услуги |
| [`packages/`](packages) | Споделени модели и политики, TypeScript SDK за уеб услуги, които проверяват документи (`rp-sdk`), и помощни инструменти |
| [`infra/`](infra) | Локален Docker стек, настройки за Keycloak, управление на ключове и одитна инфраструктура |
| [`docs/`](docs/README.md) | Архитектура, потребителски сценарии, сигурност и нормативен анализ |
| [`baseline/`](baseline/README.md) | Нормативна рамка, версии на стандартите и тестови профили |

## Допълнителна документация

Всичко необходимо за първо запознаване е описано по-горе. Ако искате да
задълбаете в архитектурните решения, спецификациите или нормативния анализ,
можете да разгледате документацията в [`docs/`](docs/README.md):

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

Официалните публични хранилища на
[`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet)
и референтни реализации на други държави членки са включени като Git submodules
под [`upstream/`](upstream/README.md) за сравнение и справка:

```sh
./scripts/upstreams init     # изтегляне при първо клониране
./scripts/upstreams status   # преглед на текущите версии
./scripts/upstreams update   # обновяване на референтните хранилища
```

---

<sub>BG Open Wallet е независим проект с отворен код, вдъхновен от европейската
рамка eIDAS 2.0. Работи с примерни данни и локални сертификати и не е официален
държавен портфейл.</sub>
