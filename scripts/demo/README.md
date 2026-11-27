# BG Open Wallet · локално синтетично демо / local synthetic demo

**SYNTHETIC TEST / NOT CERTIFIED**

## Стартиране / Start

От корена на хранилището с Node.js **24.18.0**. From the repository root with the pinned Node.js version.

```sh
node scripts/demo/run-synthetic-stack.mjs
node scripts/demo/run-synthetic-stack.mjs --smoke
```

Първата команда отпечатва адресите. Отворете избраната страница в Chromium. Спрете с Ctrl+C. Втората стартира с временни портове, проверява петте повърхности по HTTP и ги спира. `--check-only` е синоним на `--smoke`.

The first command prints the links. Open a surface in Chromium and stop with Ctrl+C. The second command starts the same portals on ephemeral ports, checks them over HTTP, closes the listeners and exits nonzero on failure. SIGTERM also closes the listeners. No npm install is needed.

`--port-base 5100` starts the portals on 5101–5105. Set `BGOW_DEMO_PORT_BASE` for the default base or use `BGOW_DEMO_VERIFIER_PORT`, `BGOW_DEMO_OPERATOR_PORT`, `BGOW_DEMO_SELFCARE_PORT`, `BGOW_DEMO_MAILBOX_PORT` and `BGOW_DEMO_PAYMENT_PORT` for individual overrides. Use 0 for ephemeral ports. Every listener binds to `127.0.0.1`.

## Повърхности / Surfaces

| Повърхност / Surface | Адрес по подразбиране / Default | Данни и потоци / Data and flows |
| --- | --- | --- |
| Проверител / Verifier portal | [4101](http://127.0.0.1:4101/) | E-government login and age-check pages, presentation creation, waiting, cancellation and assisted test UI. The default request fixture leaves results pending. |
| Оператор / Operator portal | [4102](http://127.0.0.1:4102/) | Five isolated module hosts, signed fixture accounts and read-only projections. See the account table. |
| Самообслужване / Self-care portal | [4103](http://127.0.0.1:4103/) | Six bilingual screens and WebAuthn challenge API. Passkey completion needs the canonical HTTPS RP origin and enrolled test credentials. Holder lifecycle actions need the Wallet Provider authority. |
| Тестова пощенска кутия / Synthetic mailbox | [4104](http://127.0.0.1:4104/) | CTR-015 notice, delivery receipt and single-use 256-bit read challenge. |
| Тестови плащания / Synthetic TS12 PSP | [4105](http://127.0.0.1:4105/) | Payment, risk-based login, account access and e-mandate. Wallet authentication, PSP acknowledgement and payment outcome are separate. |
| Android Wallet | On device via ADB | Native Compose app using the bundled synthetic gateway. |
| Android Verifier | On device via ADB | Native Compose app with a bundled synthetic proximity reader exchange. |

Добавете `?lang=en` за английски или `?lang=bg` за български. Operator module links use separate `*.localhost` hosts to scope the portals' Secure cookies. Open the URLs from the index as printed.

### Операторски профили / Operator accounts

В модула натиснете „Вход чрез Keycloak“ и изберете тестов профил. The local OIDC peer signs an ephemeral token for the selected account and the real portal verifies it. The fixture has no passwords and the projections are read-only.

| Тестов профил / Fixture account | Роли / Roles | Разрешени модули / Allowed modules |
| --- | --- | --- |
| `maker` | MAKER | Incident review, approvals |
| `checker` | CHECKER | Incident review, approvals |
| `key-custodian` | KEY_CUSTODIAN | Approvals, read-only |
| `auditor` | AUDITOR | Audit, read-only |
| `registrar` | REGISTRAR + MAKER | RP and provider registrars |
| `registrar-checker` | REGISTRAR + CHECKER | RP and provider registrars |
| `registrar-only` | REGISTRAR | Refused by both registrars |

### Пощенска кутия и PSP / Mailbox and PSP

За ръчен прочит задайте `BGOW_MAILBOX_INGRESS_KEY` преди стартиране с `export BGOW_MAILBOX_INGRESS_KEY="$(node -p 'require("node:crypto").randomBytes(32).toString("base64url")')"`. Use the mailbox sender commands in the [testkit guide](../../packages/testkit/demo/README.md), replacing the sample origin with `http://127.0.0.1:4104` or the printed mailbox origin. Open the mailbox and enter the run, destination and one-time code. If the key is omitted, the runner generates one for its own run.

В PSP изберете операция и потвърдете автентикацията в симулатора. For a payment, acknowledge it as the PSP before selecting settlement or decline. Risk-based login, account access and e-mandate end without settlement.

### Връзка към Kotlin услугата / Connect the Kotlin verifier service

The default Node fixture exercises the real portal and RP SDK through their HTTP interface. It does not issue a signed wallet request object or validate a wallet response. For a provisioned Kotlin `VerifierHttpServer`, set all three variables before launching either command.

- `BGOW_VERIFIER_BACKEND_URL` is the service's bare loopback origin, for example `http://127.0.0.1:4110`.
- `BGOW_VERIFIER_RUN_ID` and `BGOW_VERIFIER_BACKEND_TOKEN` must match the service's synthetic run and bearer configuration.

Стартирайте услугата с нейните подписани синтетични зависимости и допустима RP проекция. The runner uses an isolated temporary Verifier portal session directory in both modes. Catalogue snapshot publication, membership issuance and the CTR-044 device-signing CA require their signed run material and workload listeners. The loopback command has no launch configuration for these services, the Keycloak deployment or the Self-care authority. The default smoke covers the Node web surfaces and their stated fixtures.

## Android APK

Използвайте Temurin 21, Android SDK 37 с Build Tools 37.0.0 и Gradle 9.5.0. С `--install` свържете устройство или стартирайте емулатор. Provisioned defaults are `/android-toolchain/jdk`, `/android-toolchain/sdk` and `/opt/gradle/bin/gradle` when present, with the pinned Gradle wrapper as fallback. Override them with `BGOW_ANDROID_JAVA_HOME`, `BGOW_ANDROID_SDK_ROOT` and `BGOW_ANDROID_GRADLE`.

```sh
./scripts/demo/build-android-apks.sh
./scripts/demo/build-android-apks.sh --install
```

The script runs `:assembleDebug` in each standalone Android project. It prints absolute paths and SHA-256 digests. Set `ANDROID_SERIAL` when multiple devices are attached. The equivalent manual build and install commands, with the same toolchain selected, are:

```sh
./gradlew --no-daemon -p apps/android-wallet/app :assembleDebug
./gradlew --no-daemon -p apps/verifier/android :assembleDebug
adb install -r apps/android-wallet/app/build/outputs/apk/debug/app-debug.apk
adb install -r apps/verifier/android/build/outputs/apk/debug/verifier-android-debug.apk
```

Двете приложения се тестват на устройството чрез вградените синтетични потоци. Both APK manifests omit Android Internet access and web intent filters. You can open a host portal in the device browser via `adb reverse tcp:4101 tcp:4101` and browse to `http://127.0.0.1:4101/`. This forwards browser traffic only. The APKs have no live HTTP portal integration at this commit.

## Граници на демото / Certification gates

The local smoke supplies HTTP behavior evidence with generated data. Formal release and production certification require the profile's sealed build and release evidence, applicable security and accessibility gates, qualified platform and device evidence, authorized trust material and production governance approval. Official Trust Mark rendering, qualified service claims, legal effect, production data, and production issuer, relying-party and PSP integrations are outside this synthetic run. [Profile policy](../../baseline/test-profiles/synthetic-full-v1.yaml)
