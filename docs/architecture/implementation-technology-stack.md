# Конкретен implementation technology stack

[← Архитектура](README.md) ·
[Implementation workflow](../../automation/README.md) ·
[Component catalog](../components/README.md) ·
[Upstream reuse](../upstream/README.md) ·
[DEC-028](../governance/decisions/DEC-028.md) ·
[ADR-001](adr/ADR-001.md) ·
[ADR-002](adr/ADR-002.md) ·
[Wiki home](../README.md)

> **Статус:** GOVERNANCE ADOPTED — CANONICAL V1 TECHNOLOGY BASELINE — UEP_ONLY;
> product stack-ът няма отворен технологичен A/B избор; development container
> configuration-ът е materialized, но exact Codex/Claude client и VPS runtime
> evidence остават operational qualification decision, а implementation,
> production и regulatory activation не се разрешават само от този документ
>
> **Версия:** 1.1
>
> **Snapshot:** 20.07.2026 г.
>
> **Предмет:** един конкретен OSS product stack за всички 38 project-owned
> компонента, project-side технологията за 20 external boundaries и
> development/assurance средата с изрично описана non-OSS AI-tool exception
>
> **Активен release scope:** първата активна версия е само `V1-A UEP_ONLY`.
> External QES е `EXTERNAL_QES_DISABLED`: adapters, routes, credentials и claims
> са executable-disabled; бъдещият `V1-B UEP_EXTERNAL_QTSP` profile не е част от
> активния cut. Бъдеща external-QES activation изисква
> `MIN_ACCEPTED_EXTERNAL_QES_PROVIDERS=2` и `EXPLICIT_USER_PROVIDER_CHOICE`;
> `NO_PRIVILEGED_OR_PRESELECTED_PROVIDER` — няма автоматичен, привилегирован,
> скрит или единствен предварително избран provider
>
> **Извън обхват:** compliance или certification verdict, production provider,
> procurement на HSM/QSCD/QTSP/CA, автоматично приемане на EU reference code и
> промяна на controlled requirements; external-QES activation и future own-QTSP
> `V2`/`V3` component allocation и trust-service technology architecture остават
> отделни gated бъдещи промени (`V2_V3_OWN_QTSP_OUTSIDE_CURRENT_ALLOCATION`)

## 1. Финално предложение

Този каноничен документ не е каталог от product-stack кандидати. За всяка
product, production-runtime и assurance функция е избрана една технология.
Последващите security, licence, compatibility и regulatory gates могат да
блокират версия, upstream commit или release, но не връщат скрито паралелни
продукти в baseline-а. Смяна на избрана product технология изисква ADR с
измерима причина. Provider-neutral manager contract-ът е фиксиран в
[agent-delivery automation](../../automation/README.md); първият очакван manager
е Codex, а Claude използва същия task/review договор. Exact client/model и
наличните toolchains се проверяват при campaign preflight, без отделен
activation control plane.

| Област | Избран baseline |
|---|---|
| Android wallet | fork на EUDI Android wallet; Kotlin 2.4.0, Jetpack Compose, AGP 9.2.1, Gradle 9.5.0, Temurin JDK 21 build/JVM 17 bytecode, compile/target SDK 37 и candidate build constraint minSdk 29; supported-user/device floor remains blocked by Q-04 and may revise this constraint |
| iOS wallet | fork на EUDI iOS wallet; Swift 6 language mode, Swift Package tools 6.2, Xcode 26.4 stable, candidate build constraints iOS 17 app и iOS 26.2 ID-provider extension; supported-user/device floor remains blocked by Q-04 and may revise these constraints |
| Web | React 19, TypeScript 6.0 strict, Node.js 24 LTS build-only, npm 11, Vite 8, React Router 7, TanStack Query 5, React Hook Form, Zod, i18next, Tailwind CSS 4 и Headless UI 2 |
| Backend | Eclipse Temurin JDK/JRE 25, Kotlin 2.4, Gradle Kotlin DSL, Spring Boot 4.1 WebFlux/Security, Kotlin coroutines и R2DBC |
| Един backend server exception | Ktor 3.5.1 server остава само във fork-а на EUDI Wallet Provider; pinned Ktor client остава inherited в избраните EU mobile/backend forks, но не е default за нов код |
| Durable state и async work | PostgreSQL 18, Flyway 12 Community (OSS core), transactional outbox/job tables и `FOR UPDATE SKIP LOCKED`; няма broker, Redis или отделен workflow runtime |
| Contracts | OpenAPI 3.1, AsyncAPI 3 и JSON Schema 2020-12; HTTPS/JSON, OAuth 2/OIDC и mTLS |
| Transparency | Go 1.26, [Sigstore Rekor v2](https://github.com/sigstore/rekor-tiles) и [OmniWitness](https://github.com/transparency-dev/witness/tree/main/omniwitness) |
| Production runtime | Rocky Linux 10 minimal, SELinux enforcing, OCI images, Podman 5.8, Quadlet/systemd, Ansible Core и gVisor за untrusted validation workers; Nginx OSS, ModSecurity 3 и OWASP CRS на edge |
| IAM, secrets и keys | три изолирани Keycloak 26.6.2 deployments, SPIRE, Apache Guacamole, Kotlin IAM-governance controller, OpenBao 2.6.x + pinned `openbao-plugin-kms-pkcs11` и сертифициран външен backend HSM |
| Observability/detection | Linux Audit/auditd, OpenTelemetry, OTel Collector Contrib за metrics/traces, Fluent Bit за journald/audit sources, Prometheus, Alertmanager, Jaeger v2, OpenSearch Alerting, Kotlin detection router и Grafana OSS |
| Evidence | Kotlin evidence service, PostgreSQL metadata, HSM/Cosign-signed DSSE batches, independent verification и Ceph RGW Object Lock |
| Quality и supply chain | language-native gates, Opengrep, Gitleaks, ORT+ScanCode+OSV, Trivy, ZAP, MobSF, zizmor, Cosign и Dependency-Track |
| Source и CI | GitHub, pull requests, GitHub Actions и GHCR; всеки required gate има manifest-owned `make verify` target/replay contract; Linux-capable gates работят локално, а Xcode/device targets dispatch-ват към qualified runner и verify-ват evidence |
| AI development runtime | [ADR-002](adr/ADR-002.md) и [implementation workflow](../../automation/README.md): една main Codex/Claude session работи в canonical privileged devcontainer с embedded Docker Engine 29.6.2 DinD, управлява Backlog.md/Git/worktrees и стартира component-specific inner контейнери; няма sidecar, host Docker socket, custom coordinator, run database, Temporal или GitHub Issues |

### 1.1 Development execution capsule

[`.devcontainer/`](../../.devcontainer/README.md) е единствената канонична
development входна точка за Linux dedicated VPS. Digest-pinned Python 3.13 base,
Node.js 22.22.2 и official `docker-in-docker` Feature създават manager shell с
вътрешен Docker Engine 29.6.2. Feature-ът налага privileged mode, стартира
`dockerd` в същия container и пази `/var/lib/docker` и
`/var/lib/containerd` в собствени persistent volumes. Няма outer Compose
service/sidecar и host `/var/run/docker.sock` не се mount-ва.

Devcontainer-ът е repository/agent foundation, не общ application image.
Всеки component има собствен inner image и dependency lock; бъдещите local
orchestration manifests разделят project name, network и mutable volumes.
Manager/bootstrap управлява DinD lifecycle-а. Native worker/reviewer contexts
споделят `vscode` user-а, така че забраната candidate code да управлява
daemon-а е проверима authorization policy, не OS sandbox твърдение. Inner
application container не получава Docker socket.

Provider client/model/authentication не се bake-ват в image-а и се измерват при
campaign preflight. Static contract-ът се проверява в CI, но exact runtime
остава `PENDING_R0_QUALIFICATION` до frozen-lockfile build, doctor,
inner-container/bind-mount, restart/rebuild и cache-persistence smoke върху
целевия VPS. Development Docker topology не променя production
Rocky Linux/Podman/Quadlet baseline-а.

```mermaid
flowchart LR
    M["EUDI native mobile forks"] --> API["Kotlin services\nSpring WebFlux + one Ktor fork"]
    W["React SPAs\nbundled in Kotlin services"] --> API
    API --> PG["PostgreSQL\nseparate recovery clusters\nstate + jobs + outbox"]
    API --> CE["Ceph RGW\nevidence objects"]
    API --> OT["OpenTelemetry"]
    OT --> PR["Prometheus / Alertmanager"]
    OT --> JA["Jaeger v2"]
    JA --> OS["OpenSearch\nlogs + trace storage"]
    API --> JN["JSON journald logs"]
    JN --> FB["Fluent Bit"]
    FB --> OS
    CI["CI / release controller"] --> TL["SVC-TLOG\napproved CTR-013 release"]
    TL --> WI["SVC-WIT"]
```

### 1.1 Как е намален броят технологии

- Има точно четири application languages: Kotlin за Android/backend,
  Swift за iOS, TypeScript за web и bounded development tooling и Go за
  transparency/SPIRE plugins. Python, Ruby и JavaScript-only production
  runtime не се добавят.
- PostgreSQL поема general application relational state, idempotency,
  nonce/replay state, sessions,
  schedules, queues, state machines, outbox/inbox, audit metadata и bounded
  domain search.
- HTTPS/OpenAPI е единственият project business-API transport между
  wallet-owned application components. AsyncAPI описва durable event/outbox
  договорите, без да предполага message broker; SPIRE Workload API,
  PostgreSQL, OTLP, PKCS#11 и външните institutional protocols са platform,
  storage, telemetry, key или external-boundary interfaces, не паралелен
  business transport.
- Един Kotlin multi-module workspace съдържа новите services, adapters и BFF-и;
  logical component не означава отделен microservice.
- React build artefact-ът се обслужва same-origin от Kotlin service-а. Node.js
  няма production runtime роля.
- OpenSearch изпълнява едновременно operational log search и Jaeger trace
  storage. Не добавяме Loki, Tempo или Elasticsearch.
- Agent campaign-ът използва Markdown + Git и няма отделен workflow runtime.
  Wallet runtime-ът използва explicit PostgreSQL state machines.

Поддържащи upstream основания: Node 24 е LTS линията в
[Node release table](https://nodejs.org/en/about/previous-releases), Vite 8 е
текущият избран build line според
[официалното Vite 8 announcement](https://vite.dev/blog/announcing-vite8), а
[TypeScript 6.0](https://devblogs.microsoft.com/typescript/announcing-typescript-6-0/)
е избраната stable ecosystem/API compatibility линия; TypeScript 7 не влиза в
baseline-а без отделен toolchain ADR. Освен това
[Podman Quadlet](https://docs.podman.io/en/latest/markdown/podman-quadlet.1.html)
управлява declarative containers/pods/volumes/networks през systemd без пълен
cluster orchestrator.

## 2. Authority, статус и version policy

Каноничните responsibilities, requirements и release scope остават в
[component dossiers](../components/README.md),
[capability crosswalk](capability-crosswalk.md),
[interfaces](interfaces.md) и
[release profiles](release-profiles.md). Този документ избира
как да се имплементират; не може да маркира component като `IMPLEMENTED`,
`VERIFIED` или `COMPLIANT`.

Избраните product/framework линии са фиксирани машинно в
[`baseline/versions.lock`](../../baseline/versions.lock) като
`ADOPTED_PRODUCT_FAMILIES`. Exact patch, source commit, image digest и
transitive graph се записват в същия lock, Gradle
version catalog, `package-lock.json`, `Package.resolved` или `go.sum` при
scaffold-а. Security patch update в същата линия не е ново технологично
решение; major/framework смяна е ADR.

Имената на exact versions по-долу са приети target lines/candidates, не твърдение
за вече проверен immutable artifact. Статус `PINNED` е допустим едва когато
`baseline/versions.lock` и съответният native lock съдържат проверими
version/commit/digest/checksum и evidence references. До тогава
`exact_pin_status` остава `PENDING` и implementation/release употребата е
fail-closed по Q-02.

| Статус в този документ | Значение |
|---|---|
| `SELECTED` | Единственият project baseline за нова имплементация. |
| `SELECTED EU FORK` | Форкваме pinned EU application/service и поемаме hardening и maintenance. |
| `SELECTED EU DEPENDENCY` | Консумираме pinned EU library; не копираме source без причина. |
| `REFERENCE ONLY` | Четем code/tests/flows, но не го включваме в production runtime. |
| `EXTERNAL CONTRACT` | Технологията от наша страна е избрана; външната институция/provider остава извън project ownership. |

`Q-02` остава gate за exact EU commit, licence graph, security и production
hardening. Той не означава, че поддържаме резервна собствена реализация на
същата функция.

## 3. EU reuse ядро

От 85-те локални EU repositories приемаме малко adoption ядро. Всички други
остават достъпни като specification, test или implementation reference.

| Роля | Локален EU repository | Решение |
|---|---|---|
| Android application | [`eudi-app-android-wallet-ui`](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui) | `SELECTED EU FORK` |
| Android core/rQES | [`eudi-lib-android-wallet-core`](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core), [`eudi-lib-android-rqes-core`](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core), [`eudi-lib-android-rqes-ui`](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-ui) | `SELECTED EU DEPENDENCY` |
| iOS application | [`eudi-app-ios-wallet-ui`](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui) | `SELECTED EU FORK` |
| iOS core/rQES | [`eudi-lib-ios-wallet-kit`](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit), [`eudi-lib-ios-rqes-kit`](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-kit), [`eudi-lib-ios-rqes-ui`](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-ui), [`eudi-lib-ios-rqes-csc-swift`](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift) | `SELECTED EU DEPENDENCY` |
| Web verifier shell | [`av-web-verifier-ui`](../../upstream/eu-digital-identity-wallet/av-web-verifier-ui) | `SELECTED EU FORK`; миграция от локалния Vite 6/Node 21 build към избрания Vite 8/Node 24 build |
| Android proximity verifier | [`eudi-app-multiplatform-verifier-ui`](../../upstream/eu-digital-identity-wallet/eudi-app-multiplatform-verifier-ui), [`eudi-lib-android-verifier-core`](../../upstream/eu-digital-identity-wallet/eudi-lib-android-verifier-core) | Android path `SELECTED EU FORK/DEPENDENCY`; incomplete iOS path `REFERENCE ONLY` |
| Wallet Provider | [`eudi-srv-wallet-provider`](../../upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider) | `SELECTED EU FORK`; Ktor server exception; inherited Warden Supreme 0.15.0 + Makoto 1.0.1 validates Android Keystore and Apple App Attest evidence; mock defaults се заменят с fail-closed production controls |
| PID и generic attestation issuer | [`eudi-srv-pid-issuer`](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer) | Един `SELECTED EU FORK` с PID и attestation modules, не два forks |
| Verifier endpoint | [`eudi-srv-verifier-endpoint`](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint) | `SELECTED EU FORK` |
| Trust validator core | [`eudi-srv-trust-validator`](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator), [`eudi-lib-kmp-etsi-1196x2`](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2) | validator module `SELECTED EU FORK/DEPENDENCY`; project-owned `SVC-TRUST` добавя fetch, immutable archive, quarantine, signed publication и липсващата LoTE signature verification |
| Credential/status validation | [`eudi-lib-jvm-trust-manager-kt`](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt), [`eudi-lib-kmp-statium`](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-statium) | `SELECTED EU DEPENDENCY` в `SVC-VAL` |
| Issuer ABCA | [`keycloak-client-attestation-auth-ext`](../../upstream/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext) | `SELECTED EU FORK` в issuer authorization-server boundary на `SVC-PID/SVC-ATTEST`; experimental fail-open behavior се премахва |
| EU interoperability tests | [`eudi-itb`](../../upstream/eu-digital-identity-wallet/eudi-itb) | isolated test-only dependency за приложимия EU conformance profile |
| EU test scenarios | [`eudi-doc-testing-application`](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application) | `REFERENCE ONLY`: reuse на feature scenarios/fixtures, без Serenity/Cucumber/Selenium/Appium/BrowserStack runtime или workflow |

Задължителни корекции на погрешни reuse предположения:

- `eudi-lib-jvm-rqes-csc-kt` е Android/Compose library с `minSdk`, въпреки
  името си; използва се само като mobile/reference input, не в `ADP-QTSP`.
- `eudi-lib-jvm-openid4vp-kt` реализира wallet role и не е RP SDK.
- `eudi-lib-jvm-trust-manager-kt` е mdoc/MSO validator и принадлежи на
  `SVC-VAL`, не на trust-list publication.
- Python/Flask EU services, Angular verifier-ът и Java QTSP demos са
  `REFERENCE ONLY`; не въвеждаме Python или Angular production runtime.
- PoDoFo остава transitive mobile-rQES изключение с отделен LGPL/GPL review;
  не се използва в backend-а.
- Android fork-ът запазва доказаната upstream архитектура: Ktor client, Koin,
  Room/DataStore и SQLCipher. Initial fork избира exact upstream alpha exceptions,
  без agent-selected replacement: AndroidX Biometric 1.4.0-alpha07, wallet-core
  biometric-ktx 1.2.0-alpha05, Credentials Registry 1.0.0-alpha04, DataStore
  1.3.0-alpha09 и build-only Baseline Profile plugin 1.5.0-alpha06. Преди
  implementation те получават verified pins в `baseline/versions.lock` и native
  Gradle locks; преди release минават capability/security/API и physical-device
  matrix. Upgrade/replacement е контролиран dependency update с compatibility
  evidence, не неопределена бъдеща stable line.
- Sonar, Fastlane, Firebase distribution и аналогични demo/upstream CI plugins
  се премахват от Android/iOS production build graph-а. Използват се избраните
  project gates и официалните Apple/Google distribution interfaces.
- Thymeleaf demo/form/admin routes в PID issuer, verifier endpoint и trust
  validator fork-овете се изключват и отстраняват от production graph-а.
  OpenAPI, React SPA и protected operational interfaces са единствените им web
  surfaces.
- Wallet Provider fork-ът запазва само PostgreSQL driver-а. H2, MariaDB, MySQL,
  Oracle и MSSQL drivers се премахват, а upstream MySQL Testcontainers тестът се
  пренася към PostgreSQL 18 sidecar с migration, locking и failover fixtures.
- PID issuer fork-ът премахва H2 test runtime-а; database tests и migrations се
  изпълняват срещу същия manifest-declared PostgreSQL 18 test-fixture contract,
  стартиран от approved bootstrap/provider tooling, за да проверяват реалните
  types, constraints и locking semantics.
- Wallet Provider запазва pinned Warden Supreme 0.15.0 + Makoto 1.0.1 attestation
  implementation и го активира mandatory в production. `NoopAttestationService`,
  MOCK mode и unauthenticated JWK/JWK-set issuance routes се премахват от
  production graph-а; unknown/invalid Android Keystore chain или Apple App
  Attest evidence fail-ва issuance.
- Wallet Provider production startup policy отхвърля unlocked/unverified boot,
  ignored certificate/leaf validity, disabled hardware attestation, software-only downgrade,
  Apple sandbox, missing freshness/replay/counter policy и всяка permissive Makoto
  toggle. Signed supported-device profile определя minimum hardware-backed
  Keystore/StrongBox/Apple production tier; unsupported/weak evidence не може да
  получи issuance. Static config и physical-device negative tests са release gates.
- Wallet Provider challenge persistence заменя upstream insert-as-update path-а с
  atomic PostgreSQL `UPDATE ... SET unused=false WHERE value_hash=? AND unused=true AND
  expires_at>? RETURNING ...`, unique constraint и exact TTL cleanup. Exactly-one returned row
  е success; duplicate, expired и race са terminal. Two-node concurrent, restart и
  migration tests доказват single consume.
- PID issuer-ът премахва ROPC/admin username-password достъпа до Keycloak Admin
  API и всички embedded demo credentials. Issuance path-ът няма Keycloak Admin
  client/call; subject/scopes идват от validated authorization token, а authentic-source
  достъпът минава само през isolated typed adapter identity.
- PID не чете Keycloak user attributes като authoritative PID/attestation
  data. Upstream `GetPidDataFromKeyCloak` се заменя с typed, transaction-bound
  project `GetAttestationAttributes` port, който приема само approved
  `ADP-REG`/`ADP-IDPROOF`/`ADP-MATCH` result с provenance. Keycloak дава само
  authenticated subject/scopes; admin user-attribute read и full `UserInfo` logging са absent.
- Random mDL и learning-credential factories/modules/routes/signing keys и default-on config са
  физически изключени от PID production graph/image. Startup fail-ва, ако enabled
  credential configuration няма approved rulebook, authentic-source/matching port,
  signing purpose и lifecycle/status contract. Endpoint/config/SBOM scan и negative startup
  test доказват липсата на demo issuance.
- PID issuer и Wallet Provider fork-овете премахват static `X-API-Key`
  и demo status-list configuration. Вътрешният достъп до `SVC-STATUS`
  използва SPIFFE mTLS workload identity и typed authorization policy; startup
  test отхвърля static API key, shared secret и unauthenticated status client.
- PID DPoP replay protection използва PostgreSQL-backed atomic JTI/nonce store
  с unique constraint и TTL, споделен от всички issuer nodes; Nimbus
  `InMemoryDPoPSingleUseChecker` не влиза в production. Opaque-token
  introspection client-ът използва mTLS client authentication с
  project JCA remote-signer adapter с opaque `OPS-KEYS` key ID, никога
  embedded/static Basic secret или application-visible PKCS#11 handle.
  Cross-node, concurrent и restart replay tests са release gates.
- PID authorization-details/grant state е PostgreSQL record по non-reversible
  token/grant reference, bound към subject, client, credential configuration/profile,
  proof key и exact batch/reuse allowance. Credential nonce и grant allowance се consume-ват
  атомарно с issuance/idempotency transition и unique constraints; scope-only
  authorization, reusable `c_nonce` и repeated issuance с new DPoP JTI се reject-ват.
  Cross-node, concurrent, restart, batch-limit и proof-key mismatch tests са release gates.
- PID issuance е idempotent PostgreSQL saga по request/grant/idempotency key. Status-slot
  reservation, per-batch-key state, signing, encrypted short-TTL result в `issuer-transient`,
  durable payload hash/status reference/outbox и terminal grant count имат изрични
  reconciled states. Retry връща същия persisted result или safe terminal outcome,
  никога нов credential/status slot. Crash tests покриват всяка boundary
  между reserve/sign/persist/outbox/consume и partial-batch reconciliation.
- PID deferred issuance заменя `InMemoryDeferredCredentialRepository` с
  tenant/subject-bounded state в отделен disposable `issuer-transient` PostgreSQL
  cluster с application envelope encryption през `OPS-KEYS`, unique transaction/
  idempotency constraint, exact TTL и one-time consume. Cluster-ът няма pgBackRest,
  WAL archive или provider snapshots; loss прекратява transaction-а и изисква
  safe retry/reissuance. Consume/expiry изтрива logical row-а, а bounded
  clean-cluster rotation копира само live ciphertext и унищожава стария LUKS
  key в рамките на approved physical-retention limit. Durable journal-ът пази
  само identifier/outcome metadata. Cross-node, cluster-loss, restart, duplicate, expiry,
  rotation и canary non-persistence tests са release gates.
- Избраните JVM fork-ове премахват Foojay/Gradle toolchain auto-download.
  Backend application build-ът приема само JDK 25 от pinned Temurin image;
  Android fork-ът използва pinned Temurin JDK 21 с JVM 17 bytecode target, а
  Keycloak/ABCA provider build-ът — bounded JDK 21. Всички проверяват Gradle
  dependency-verification metadata; нито един не auto-download-ва toolchain.
- PID, Wallet Provider и Verifier fork-овете премахват production private-key
  loading от JKS/file/private JWK/Nimbus objects. Project Nimbus/EUDI/JCA remote-signer/
  decrypt adapters подават typed mTLS request с opaque key ID към `OPS-KEYS`;
  application process-ът няма PKCS#11 module, session, PIN или handle. Configuration с
  exported private key fail-ва startup. Public trust-anchor JKS е допустим само като
  signed read-only public bundle без private entries.
- Verifier fork-ът премахва `IsChainTrustedForContextF.Ignored`/trust-all и
  self-signed production profiles. Missing, stale или invalid signed
  `SVC-TRUST` bundle fail-ва startup/readiness и presentation validation;
  self-signed fixtures съществуват само в isolated test profile/image.
- Statium се използва с mandatory project implementation на
  `VerifyStatusListTokenJwtSignature`/`VerifyStatusListTokenCwtSignature`, вързано към
  pinned issuer/status profile и signed `SVC-TRUST` bundle. `Ignore`, no-op и
  caller-omitted signature verification не съществуват в production graph-а;
  missing, invalid или stale issuer key/signature fail-ват startup и validation.
- `status-fetch-worker` е отделна minimized Kotlin image с restricted egress. Той
  приема само issuer/status sources, разрешени от signed catalogue/trust
  policy **и** exact approved producer/mirroring contract; прилага HTTPS source
  allowlist, DNS/IP/redirect/size/timeout/content-type, signature, freshness и
  quarantine controls. Snapshot-ът запазва original external owner, bytes,
  signature, source и freshness; project signature-ът удостоверява само cache
  provenance, никога lifecycle/status authority. Без contract няма mirroring.
  Registry/read API, verifier, ABCA и parser workers нямат direct source egress;
  unsupported external namespace остава explicit `STATUS_UNKNOWN`.
- Hardened ABCA extension-ът не fetch-ва client-attestation status URI и няма
  generic/direct Internet egress. Claimed issuer/status URI трябва да съвпада със
  signed WIA/status namespace и се resolve-ва чрез SPIFFE-mTLS `SVC-STATUS`
  projection. Source/URI/signature/freshness mismatch fail-ва closed; SSRF, redirect,
  DNS/IP, size и timeout negative tests са release gates.
- ABCA challenge-ът се пази в issuer-authorization PostgreSQL schema и се
  consume-ва с един atomic `DELETE ... WHERE realm/client/flow/hash/expiry ... RETURNING`;
  само exactly-one returned row е success. JVM `Mutex`, `contains`+`remove` и
  local/in-memory replay state не участват в security decision. Challenge-ът е
  вързан към realm/client/flow, има exact TTL/cleanup и two-node concurrent,
  restart и expiry replay tests.
- ABCA `client_status` association използва HMAC/SHA-256 token reference с
  purpose-specific `OPS-KEYS` secret и exact TTL, никога full bearer token като
  cache key/dump. Missing association, mapper/cache error или absent mandatory claim блокира
  token issuance/introspection fail-closed; няма `getOrElse` success fallback.
- PID fork-ът премахва `IsTrustedKeyAttestationIssuer.Ignored` и
  trust-presented-root path-а. Wallet Provider/attestation issuer chain-ът се валидира
  само срещу signed/fresh `SVC-TRUST` projection чрез SPIFFE-mTLS validation;
  missing service URL/bundle, stale projection или untrusted chain fail-ват
  startup/readiness и issuance, без trust-all fallback.
- PID revocation/reconciliation job-ът няма direct Ktor fetch и не използва
  Statium `NotValidating`. Той чете само signed/fresh `SVC-STATUS` projection
  с mandatory JWT/CWT signature validation. Missing/stale/error не означава
  `not revoked`: state-ът става explicit `STATUS_UNKNOWN`, affected issuance/use се
  suspend-ва до успешно reconciliation, а finding-ът влиза в incident path.
- EUDI JVM trust-manager-ът не извиква built-in network CRL loader-а и не
  отваря certificate CRL Distribution Point URL. `SVC-VAL` inject-ва project
  offline trust/revocation adapter, който чете само signature- и
  freshness-validated `SVC-TRUST`/`SVC-STATUS` bundles, предварително
  изтеглени от restricted-egress workers. CRL disable-without-replacement,
  SSRF URL, missing или stale revocation material fail-ват validation closed.
- PID, Wallet Provider, Verifier, Trust и останалите HTTP fork-ове изключват
  `enableLoggingRequestDetails(true)`. Structured logging използва field
  allowlist/redaction и automated leakage tests, които отхвърлят token, claim,
  credential, presentation, platform attestation/JWT/cert chain, subject
  identifier или PII в journald/OpenSearch; log-ът съдържа само correlation ID,
  bounded classification и outcome.
- Production profiles изключват self-signed/demo configuration, wildcard CORS,
  disabled hostname verification и unrestricted Actuator. CORS е same-origin
  или exact allowlist, а само health/metrics са достъпни на protected management
  listener; negative startup/config tests отхвърлят permissive стойности.
- React `av-web-verifier-ui` fork-ът никога не получава, CBOR-decode-ва,
  persist-ва или log-ва raw `vp_token`, credential или wallet response в browser
  JavaScript. Callback/response body отива директно в `SVC-VERIFIER`, който
  валидира server-side и връща typed minimal result, disclosed-field allowlist
  и finding/evidence references. Upstream browser token-decoder, raw response
  transaction log и debug routes се премахват. Native Android proximity app
  запазва отделния ephemeral local verifier-core path по offline profile.
- `SVC-VERIFIER` няма generic/direct Internet egress. Credential-provided
  status-list URI и type-metadata URI не се fetch-ват от verifier/parser process;
  resolution и validation са само върху freshness-checked signed projections от
  `SVC-STATUS`/`SVC-CATALOG`/`SVC-TRUST`. Техните restricted-egress workers
  прилагат exact HTTPS source allowlist, DNS/IP/redirect, size, timeout, content-type,
  signature и quarantine controls. Missing/stale projection, untrusted URI/issuer/key/algorithm
  и invalid JWT/CWT signature fail-ват presentation validation; upstream success/no-op
  signature callback се премахва.
- Raw wallet response съществува в `SVC-VERIFIER` само в encrypted,
  RP/tenant-scoped, short-TTL one-time store в отделен disposable
  `verifier-transient` PostgreSQL cluster с application envelope encryption през
  `OPS-KEYS`. Cluster-ът няма pgBackRest, WAL archive или provider snapshots;
  loss прекратява session-а и RP/wallet-ът започват нов transaction.
  Production event/debug API-та и raw-payload event types се премахват;
  durable events съдържат само session/transaction identifier, typed outcome и
  finding/evidence references. Raw payload row-ът се изтрива при consume/expiry;
  bounded clean-cluster rotation копира само live ciphertext и унищожава
  стария LUKS key в approved physical-retention limit. Canary non-persistence,
  cluster-loss/retry, rotation и cross-tenant negative tests са release gates.
- `PresentationInMemoryRepo` се заменя с tenant/RP-bound PostgreSQL verifier
  session state machine в main verifier database: atomic compare-and-set transitions, one
  accepted wallet response, nonce/request binding, exact TTL/idempotency и minimal final result.
  Per-transaction response-decryption key е short-TTL non-exportable `OPS-KEYS` object; main
  database пази само opaque key ID и public JWK. Първият decrypt атомарно
  вързва key operation-а към `(tenant, transaction, ciphertext_digest)`; retry със
  същия digest е idempotent до final-result CAS, а competing/different ciphertext fail-ва.
  След committed final CAS broker-ът destroy-ва key-а; TTL е safety expiry. Raw ciphertext остава само
  в `verifier-transient`. Cross-node, restart, concurrent callback, replay, expiry и broker
  outage tests са release gates; няма static/private JWK persistence.
- Verifier redirect URI/template се canonicalize-ва и трябва да съвпада exactly с
  signed `SVC-RPREG` projection за конкретния RP/tenant и intended-use/request
  policy. Caller-supplied arbitrary HTTPS destination, wildcard host/path и cross-tenant
  redirect се отхвърлят; open-redirect tests са release gate.
- Mobile app/library forks използват project privacy-safe compile-time logging
  facade с allowlisted metadata и redaction. iOS `NetworkManager`, OpenID4VCI,
  OpenID4VP и BLE/QR paths премахват URL body/header, access-token, credential,
  transcript/nonce и QR payload prints и в release, и в debug build; същият gate
  важи за Android. Production app-ът няма unconditional iOS log file, Android
  `DebugTree`/file logger или директно shareable raw diagnostic log. Support
  export се генерира отделно след explicit user authorization, съдържа само allowlisted
  health/config/version metadata и има short retention. Canary token,
  authorization-code, nonce, credential, presentation, QR и PII tests
  инспектират device logs/files, crash reports, support export и telemetry и
  fail-ват при payload leakage.
- Mobile health/crash telemetry използва само Android `ApplicationExitInfo` +
  WorkManager и iOS MetricKit + BGTaskScheduler, с project generated HTTPS/OpenAPI client
  към `operations-service` `mobile-telemetry-ingest` profile. Client queue-тът е encrypted,
  explicit-user-action/policy-bound и с maximum 24-hour TTL; payload allowlist-ът съдържа само
  app/config/OS/device-class version, typed exit/health code и pseudonymous installation-
  rotating correlation, никога credential/claim/request/URL/token/raw crash message.
  Server-ът прави OTel/Prometheus projection. Няма Firebase Crashlytics, Sentry
  или third-party mobile telemetry SDK.
- Android/iOS wallet-core transaction-log persistence се заменя с project
  TS10-derived minimal projection: RP metadata/purpose, requested и presented
  claim **identifiers**, timestamp и typed outcome — никога claim values, raw
  request/response, VP token, CBOR/device response или session transcript.
  Upstream raw log builders/parsers не влизат в production graph-а; migration
  reprojects безопасните metadata и irreversibly deletes legacy raw columns/
  rows. Migration, retention, deletion и canary-value non-persistence tests са
  release gates.
- Android OpenID4VCI fork-ът имплементира encrypted deferred credential
  response key generation, hardware-backed key lifecycle, decryption и zeroization според
  pinned issuer profile, с cross-platform Android/iOS conformance fixtures. Докато този
  path не е qualified, profile/issuer, който изисква encrypted response, е
  disabled fail-closed; няма plaintext downgrade.
- Android/iOS production forks забраняват `IgnoreSigned` issuer metadata.
  Issuer, authorization server, endpoints, algorithms, credential type/docType и keys трябва
  да съвпадат със signed/fresh `SVC-CATALOG`/`SVC-TRUST` production projection;
  unsigned, invalid, stale или mismatched live metadata блокира flow-а, без
  direct metadata fallback. Static/runtime downgrade tests са release gates.
- iOS премахва arbitrary-issuer `autoRegisterVciConfiguration` и fallback-config
  cloning. Normalized issuer URL/profile трябва да има exact signed/fresh
  catalogue/trust entry преди registration. Issued SD-JWT `iss` трябва да съвпада
  exactly с approved transaction issuer, а `x5c`/`kid`/`alg`/docType — с същия
  issuance profile; mismatch се reject-ва, никога warning. Malicious offer,
  redirect/normalization, wrong-issuer и valid-cert-wrong-issuer tests са release gates.
- Mobile status resolution първо мапва issuer + status namespace към
  signed/fresh `SVC-CATALOG`/`SVC-TRUST` policy. Project-owned и contract-approved
  mirrored namespaces четат `SVC-STATUS` projection/cache. External issuer-owned
  namespace без mirroring contract се fetch-ва директно от wallet-а само по
  exact pinned HTTPS source/trust/privacy profile, с ephemeral no-cookie client, без
  redirects, ambient credentials и fallback; arbitrary scheme/host/path, DNS rebinding,
  local-network и tracking source се reject-ват. Unknown namespace/profile е
  `STATUS_UNKNOWN`, не opportunistic fetch. Android verifier-ът anchor-ва whole `x5c`
  chain и issuer/algorithm/profile към signed trust bundle. iOS използва отделен
  status-issuer trust context/anchors, никога WRPAC/reader-access roots, и е production
  `.enforce`, никога `.warning`.
  Invalid/missing/stale/mismatched status trust дава explicit unknown/non-success,
  никога valid. Replacement-token, local-network и source-mismatch tests са gates.
- Production document/presentation/signing key use изисква OS-mediated fresh user
  presence според Q-04 profile: Android BiometricPrompt/Keystore authentication и iOS
  LocalAuthentication/Secure Enclave access control. `userAuthenticationRequired=false`, empty
  access-control flags и silent fallback не съществуват в production; unsupported
  device/capability блокира protected flow. Physical-device cancellation, timeout,
  lockout, background и key-invalidation tests са release gates.
- Mobile secure-area production policy изисква hardware-backed Android
  Keystore/StrongBox и Apple Secure Enclave с non-exportable keys според signed
  supported-device profile. Android software-only attestation и iOS
  `SoftwareSecureArea`/empty Secure Enclave access control не са fallback; unsupported
  hardware блокира protected issuance/presentation/signing capability.
- Android Ktor/Coil и iOS URLSession/SDWebImage paths използват една shared
  hardened protocol-network policy: HTTPS only извън isolated fixtures, ephemeral
  no-cookie/no-ambient-credential client, transport-level connect-time DNS/actual-peer-IP
  validation за всеки request без preflight TOCTOU, deny на loopback/private/
  link-local/metadata addresses, redirect revalidation, 5-second
  timeout и exact content-type/byte limits. OpenID4VP `request_uri` е до 256 KiB и се
  приема само след JAR/client/RP trust binding; не се central-proxy-ва.
  Issuer, RP/verifier logo и всеки remote display asset са само HTTPS origin +
  SHA-256 digest от signed `SVC-CATALOG`/`SVC-RPREG` projection,
  PNG/JPEG/WebP до 1 MiB/4 megapixels с decode-bomb guard; пазят се само
  validated local bytes, а failure показва bundled placeholder и никога remote URL.
  QR/deep-link, LAN/metadata, redirect, oversize, MIME, decompression и tracking tests са gates.
- iOS fork-ът запазва SwiftData, без нов database engine, но production store-ът
  и всички migration/temp files използват `NSFileProtectionComplete`, safe
  app-group attributes и backup exclusion. Credential secrets остават само в
  Keychain/Secure Enclave. SwiftData използва explicit `VersionedSchema`/
  `SchemaMigrationPlan`; store-open failure минава в controlled fail-safe/recovery flow,
  никога `fatalError` или silent reset. Lock-state, backup/restore и migration tests са
  release gates.
- Android Room използва само explicit tested schema migrations;
  `fallbackToDestructiveMigration` не съществува в production. SQLCipher key
  rotation/recovery и migration failure имат controlled fail-safe flow и physical-device
  tests. Sensitive Android screens използват `FLAG_SECURE`; iOS използва
  scene-snapshot privacy overlay и screen-capture detection/response. Screenshot,
  app-switcher, recording и migration negative tests са mobile release gates.
- Android/iOS release build-ът получава signed, versioned production
  configuration/trust bundle от `SVC-CATALOG`/`SVC-TRUST` и го проверява с pinned
  `OPS-KEYS` public key. Demo/dev flavors, `eudiw.dev`, `r45_staging`, test roots,
  mock issuer/WP/QTSP/TSA и embedded demo rQES configuration са изключени
  от production artefact-а. Static release scan доказва липсата им; missing,
  invalid или stale bundle блокира affected flow, без test fallback.

## 4. Един application и data baseline

### 4.1 Mobile build и distribution

Android build-ът използва exact upstream-compatible Kotlin 2.4.0, AGP 9.2.1,
Gradle Wrapper 9.5.0 и Temurin JDK 21, като Java/Kotlin bytecode target-ът е 17.
`compileSdk`/`targetSdk` са 37, `minSdk` е 29. Release-ът е AAB чрез AGP;
JDK `jarsigner`/JCA PKCS#11 AAB upload signing работи като approved one-shot
`OPS-KEYS` job с project upload key. Преди upload `bundletool build-apks`
генерира split/universal APK set от exact AAB, а `apksigner verify` проверява
всеки локален installable artefact. Final app-signing key е в Google Play App
Signing по одобреното platform exception. След staged upload release job-ът
използва Android Publisher `generatedapks.list`/`generatedapks.download`, за да
изтегли Play-generated и Play-re-signed APK set-а. Gate-ът проверява package,
versionCode, edit/bundle reference, source-AAB digest/provenance и pinned SHA-256
digest на Play App Signing сертификата, след което инсталира и тества exact
delivered split set върху physical-device matrix. Upload-ът използва Google Play
Developer API с JIT credential, four-eyes staged-track promotion, receipt/version-code
reconciliation и tested account/upload-key compromise recovery.

iOS build target-ът е Swift 6 language mode, Swift Package tools 6.2 и Xcode
26.4 stable. Exact Xcode build identifier и package graph остават `PENDING`,
докато бъдат проверени и записани в `baseline/versions.lock` и
`Package.resolved`; main app deployment target-ът е iOS 17, а ID-provider
extension target-ът е iOS 26.2. Credential-free self-hosted
macOS 26.4 builder изпълнява tests и `xcodebuild archive CODE_SIGNING_ALLOWED=NO`
от exact source и публикува digest-bound unsigned `.xcarchive`; той няма
production Keychain, PKCS#12, App Store credential или upload право.
Independent verifier проверява source/lock/provenance, bundle/Mach-O layout,
липса на path/symlink escape, bundle IDs, requested entitlements и exact archive
digest. Едва тогава отделен egress-denied macOS release signer получава само
verified archive, pinned provisioning profiles и immutable export manifest —
никога repository, build scripts, DerivedData или package cache — и изпълнява
`xcodebuild -exportArchive`/`codesign` с manual pinned provisioning.

Apple Distribution signing е изрично ограничено platform exception:
RSA-2048 certificate/private-key identity се пази като password-encrypted
PKCS#12 secret в HSM-sealed OpenBao, получава се само с four-eyes one-shot
release credential и се импортира в нов non-synchronizing ephemeral Keychain
с `codesign`-only ACL. След export signer-ът унищожава Keychain, PKCS#12 bytes и
password и доказва cleanup преди да върне signed IPA digest/evidence. Gate-ът
проверява certificate chain, Team ID, validity, pinned SHA-256 fingerprint,
RSA-2048 algorithm, provisioning-profile binding, final entitlements и
`codesign --verify --strict` върху archive и exported IPA. Това exception не
се използва за wallet credential keys, които остават в Secure Enclave.

App Store Connect API `.p8` key-ът се импортира еднократно в purpose-bound
`OPS-KEYS` P-256 partition по ceremony, след което source file-ът се
унищожава. Отделният publisher генерира short-lived ES256 JWT чрез typed broker
API, изтегля pinned profiles преди signing и upload-ва само exact verified IPA
digest; нито builder-ът, нито signer-ът получава `.p8` или upload право.
Recovery е revoke/reissue с отделна certificate ceremony, не копие на active
identity. Four-eyes phased release, build-receipt reconciliation,
certificate/account compromise recovery и physical-device tests са mandatory.
`notarytool` не се
използва за iOS artefacts. Cosign/`CTR-013` доказват project provenance;
те не заместват Android/iOS platform signature.

### 4.2 Backend

Новият Kotlin код използва Eclipse Temurin JDK/JRE 25, Kotlin 2.4, Gradle
Wrapper/Kotlin DSL,
Spring Boot 4.1 WebFlux/Security, Kotlin coroutines, kotlinx.serialization,
R2DBC PostgreSQL и OpenTelemetry. Това следва трите най-ценни EU service
codebases вместо да ги пренаписва към MVC.

Build image-ът е digest-pinned Eclipse Temurin 25 JDK върху Ubuntu Noble, а
runtime image-ът е съответният Temurin 25 JRE. Не използваме Alpine/musl за
JVM services, за да не въвеждаме отделни JNI/crypto compatibility profiles.

Blocking HSM, EU DSS, XML, filesystem или institutional clients работят върху
изрично bounded dispatcher, никога върху Reactor event loop. Flyway изпълнява
migrations през отделен JDBC migration job и credential; normal service
process няма DDL право. Ktor 3.5.1 остава само като backend server framework в
`SVC-WP` fork-а. Pinned Ktor client dependencies в EU mobile, PID, verifier и
trust fork-овете остават inherited implementation detail, но не са project
default HTTP client за нов код и не създават втори backend paved road.

Един Gradle multi-module workspace произвежда няколко OCI images според
exposure, key custody, egress и failure boundary. Adapter-ите използват общ
код, но всеки external credential/egress profile се стартира като отделен
process от същата pinned image.

### 4.3 Web

Единственият web stack е:

- React 19 client-side SPA, без React Server Components или Node server;
- TypeScript 6.0 strict, npm 11/`package-lock.json`/`npm ci` и Vite 8;
- React Router 7, TanStack Query 5, React Hook Form и Zod;
- i18next, Tailwind CSS 4, Headless UI 2 и Heroicons;
- native `fetch` зад генериран OpenAPI TypeScript client;
- общ вътрешен `web-ui` npm workspace package;
- Vitest, React Testing Library, `user-event`, MSW, Playwright и axe-core.

`APP-VERIFIER` започва от EU React shell-а. `APP-SELFCARE` използва същия
paved road. Build artefact-ите се bundle-ват в Kotlin BFF/service и се
обслужват same-origin. Няма Angular, Next.js, Redux, MUI, Storybook, Nx,
Turborepo, Cypress, Jest или production Thymeleaf UI.

### 4.4 State, jobs и events

```mermaid
flowchart LR
    S["Kotlin write owner"] --> DB["Distinct PostgreSQL database + role"]
    S --> O["Transactional outbox / job table"]
    W["Worker process"] -->|"SKIP LOCKED + lease/fencing"| O
    O -. "LISTEN/NOTIFY wake-up only" .-> W
    W --> H["HTTPS/OpenAPI peer"]
    S --> E["Signed evidence batch"]
    E --> C["Ceph RGW Object Lock"]
```

- PostgreSQL 18 се deployment-ва като отделен HA cluster за всяка recovery и
  security boundary: wallet, issuer, verifier, registry, assurance,
  integration, operations, evidence и всеки от трите Keycloak domains. Модули
  вътре в една boundary имат distinct database, role, migrations и logical
  restore artefact. Няма общ national application cluster, cross-owner grants
  или direct reads. `pgBackRest` осигурява cluster PITR, а database-level
  restore се доказва чрез clean-room cluster restore и controlled export/import.
- `issuer-transient` и `verifier-transient` са изрични disposable PostgreSQL
  exceptions за short-TTL encrypted payload state: нямат PITR, pgBackRest, WAL archive
  или provider snapshot. Availability loss е допустим терминален outcome с safe
  protocol restart; scheduled clean-cluster rotation и LUKS key destruction enforce-ват
  physical-retention bound. Те не съдържат authoritative durable metadata.
- Queue/job truth е в PostgreSQL. `LISTEN/NOTIFY` е само latency hint; polling
  и leases гарантират recovery.
- Internal integration е HTTPS/JSON с OpenAPI. SPIFFE ID от взаимния TLS е
  workload authentication, а typed Kotlin/Spring rules са authorization;
  OAuth/OIDC остава за holder, workforce и външни protocol boundaries. Няма
  static service secrets, workload OAuth tokens, NATS, Kafka или друг broker.
- Няма Valkey/Redis. Sessions, nonce/replay и rate counters са bounded
  PostgreSQL records; HTTP cache headers и signed local caches покриват reads.
- Няма wallet-runtime Temporal. Long-running process е explicit persisted
  state machine с idempotent transition и outbox.
- OpenSearch не е domain database. Domain query, когато е нужна, използва
  PostgreSQL indexes/full-text; OpenSearch може да се rebuild-не от telemetry.

### 4.5 Contracts и policy

| Artefact | Единствена технология | Правило |
|---|---|---|
| HTTP API | OpenAPI 3.1 + JSON Schema 2020-12 | source of truth, generated clients и compatibility tests |
| Durable event/outbox payload | AsyncAPI 3 + JSON Schema 2020-12 | producer, consumer, privacy class, ordering, idempotency и retention са explicit; transport е PostgreSQL/HTTPS |
| External EUDI/ETSI/ISO flow | exact pinned official profile | не се преобразува в измислен generic protocol |
| Business/policy model | typed Kotlin + JSON Schema | няма general-purpose OPA/Rego runtime |
| HTTP bindings/models | pinned OpenAPI Generator 7 | deterministic Kotlin, Swift, TypeScript и Go outputs с generator/version/config digest |
| Shared web SDK | generated framework-neutral TypeScript package | React examples не стават SDK dependency |

## 5. Production platform, identity и operations

### 5.1 Runtime platform

Production recommendation-ът е фиксиран host fleet, управляван с Ansible:

- host OS е Rocky Linux 10 minimal от signed exact minor/repository snapshot;
  SELinux е enforcing, cgroup v2 е mandatory, пакетите/ядрото са allowlisted и
  произходът им се записва в `baseline/versions.lock`;
- всички persistent host/PostgreSQL/Ceph volumes са LUKS2/dm-crypt encrypted;
  PostgreSQL и Ceph network links използват TLS, а recovery repository-ът има
  отделен encryption key/ceremony през `OPS-KEYS`;
- application OCI images работят върху Podman 5.8; Quadlet units и systemd
  управляват declarative lifecycle, restart, dependencies и health;
- `SVC-VAL` parser workers използват отделен production host profile с Podman +
  gVisor `runsc`; само `OPS-PLATFORM` управлява predeclared Quadlet worker pools
  с fixed image/command/resources. Validation API няма runtime socket и изпраща
  bounded jobs през mTLS HTTPS/OpenAPI;
- Nginx OSS, ModSecurity 3 и OWASP Core Rule Set изпълняват public TLS
  termination, routing, rate limits и WAF. Отделният internal tier във всяка
  trust zone използва Nginx `stream` само като L4 TLS passthrough: `ssl_preread`
  SNI routing hint, Ansible-generated static upstreams,
  `proxy_next_upstream`/passive health и два ordered zone endpoints. Той не
  terminate-ва и не re-originate-ва workload mTLS. Backend-ът terminate-ва TLS,
  валидира original caller SPIFFE URI SAN срещу expected trust domain и
  авторизира exact caller ID; forwarded identity headers никога не са вход за
  решение. Stable internal DNS records са с 30-second TTL и се обновяват
  атомарно с inventory. Forged identity header, wrong caller/server SVID, SNI
  mismatch, failover и overlapping SVID rotation са mandatory negative/HA gates;
- всеки external-egress profile използва отделен Nginx fixed-upstream proxy.
  Adapter/fetcher-ът няма direct egress; nftables допуска само proxy адреса, а
  proxy-то pin-ва approved DNS answers/CIDRs, SNI, CA bundle и mTLS identity.
  Липса на official address/profile блокира activation, вместо да разреши
  generic Internet egress;
- public edge certificates използват ACME v2 чрез pinned `lego`; OpenSSL 3 с
  `pkcs11-provider` генерира CSR в predeclared one-shot job в `OPS-KEYS` зоната;
  private key остава в dedicated TLS-only backend HSM partition. Edge Nginx е
  един от само два persistent direct-PKCS#11 consumers (заедно със SPIRE
  KeyManager) и използва OpenSSL 3
  `pkcs11-provider` с exact key ID, HSM ACL и без general key-management operations;
  session/partition failover, latency, HSM outage, key rotation и certificate overlap са
  tested. HSM/signing loss fail-ва new TLS handshake closed. Renewal започва 30 дни
  преди expiry,
  warning/incident са на
  21/14 дни, новата chain минава `nginx -t` и synthetic probe, след което се
  активира с atomic reload и overlap; expired/untrusted chain никога не се
  обслужва. SPIRE, а не ACME, издава internal workload SVID-и;
- chrony използва поне три одобрени NTS/NTP източника; max-skew readiness,
  source-loss и step/jump събитията се наблюдават през Prometheus. Host time не
  е qualified timestamp — такъв се получава само през `ADP-QTSP`;
- PostgreSQL използва native synchronous/streaming replication и `pgBackRest`.
  Promotion е забранена, докато старият primary не е независимо power/network/
  storage-fenced, WAL позицията не е проверена и approval/evidence не са
  записани; без provider fencing capability има controlled outage, не
  автоматичен failover;
- Ceph се deployment-ва с `cephadm`, но log, witness, assurance evidence и
  recovery vault използват отделни clusters/admin identities/failure domains:
  dedicated CephFS за Rekor v2, dedicated RGW за project witness archive,
  dedicated RGW/Object Lock за `OPS-EVIDENCE` и отделен recovery RGW;
- recovery RGW приема encrypted `pgBackRest` S3 repositories, OpenBao Raft
  snapshots и secondary copies чрез Ceph RGW multisite/`cephfs-mirror`.
  Git/Ansible е source of truth за non-secret configuration; clean-room restore
  доказва PostgreSQL, Ceph, OpenBao и exact Quadlet reconstruction;
- GitHub Actions използва Moby BuildKit/buildx с protected digest-pinned
  Containerfiles, hermetic/network-off final stages, OCI SBOM/provenance и
  independent rebuild comparison. GHCR съхранява digest-pinned artefacts;
  Ansible promotion използва само approved exact digest;
- задължителен production-runtime parity gate зарежда същия OCI digest в Rocky
  Linux 10/Podman 5.8, renders и валидира Quadlet units и изпълнява health,
  failure, volume, mTLS/network и restart checks. Green Moby/Compose test сам по
  себе си не разрешава production promotion.

За `SVC-TLOG` има точно един active writer за log ID. Старият writer се
power/network/storage-fence-ва преди promotion, PostgreSQL finalization journal
и последният signed checkpoint се сверяват, а новият writer започва само след
записан fencing token. Същият invariant важи за CephFS write path; няма two-
writer recovery или automatic promotion без доказан fence. Exact out-of-band
fencing adapter остава provider contract по `Q-25`, но липсата му блокира HA
activation, не избира по-слаба технология.

Release signing също е Cosign key-based: predeclared one-shot Cosign job в
`OPS-KEYS` зоната получава short-lived purpose/quorum authorization от key broker-а,
отваря exact PKCS#11 key само за approved manifest digest и издава
in-toto/DSSE bundle. `SVC-TLOG` finalizes subject digest и signature reference преди promotion.
Няма file private key, Fulcio/keyless OIDC или public Sigstore availability
dependency; offline root и rotating online signing key имат отделни ceremonies.

Nginx/ModSecurity/CRS и nftables покриват project-side L7/host controls, но не
се представят като volumetric-DDoS защита. Production activation изисква
provider-neutral external upstream scrubbing/routing contract с tested bypass,
failover и origin allowlist по `Q-25`; exact network provider е procurement/
hosting решение, не wallet application technology.

Не използваме Kubernetes, Helm, Argo CD, Cilium, Envoy, cert-manager, service
mesh или OpenTofu в application baseline-а. `Q-25` продължава да определя
provider, sites, zones, data location, capacity и SLO/RTO/RPO; това не оставя
runtime product-а неопределен.

### 5.2 IAM, secrets и cryptographic custody

| Роля | Избрана технология | Граница |
|---|---|---|
| Holder/recovery identity | отделен Keycloak deployment в `SVC-WP` boundary | отделни DB cluster, keys и administrators; не е част от `OPS-IAM` или PID proofing |
| Issuer authorization/ABCA | отделен Keycloak deployment в `SVC-PID/SVC-ATTEST` boundary + hardened EU client-attestation extension | отделни DB cluster/keys/admins; fail-closed issuer trust validation |
| Workforce/operator identity | отделен Keycloak deployment в `OPS-IAM` | phishing-resistant MFA и workforce federation; не authenticates wallet holders |
| Workload identity/mTLS | SPIRE + `java-spiffe`, `go-spiffe` и SPIFFE Helper | short-lived SVIDs; Kotlin/Reactor и Go clients hot-reload-ват bundles, а Nginx/third-party daemons получават file SVID + atomic reload; няма static service passwords |
| PAM session proxy/recording | Apache Guacamole | controlled SSH/RDP session broker; no direct administrator network path |
| SoD, four-eyes, entitlement certification and break-glass | project-owned Kotlin `iam-governance-controller` + PostgreSQL | explicit approval state machine, expiring grants, periodic reviews and immutable references |
| Application secrets | OpenBao 2.6.x integrated Raft + pinned `openbao-plugin-kms-pkcs11` | dynamic/short-lived credentials; external-plugin PKCS#11 auto-unseal |
| Production key operations | project-owned Kotlin `OPS-KEYS` broker + isolated PKCS#11 profiles | application-ите използват typed mTLS API/opaque key ID; predeclared one-shot jobs в key zone получават direct short-lived PKCS#11 access; edge Nginx TLS и SPIRE CA KeyManager са двете narrow persistent exceptions с отделни HSM roles/partitions; backend ключът остава в external certified HSM partition; QTSP rQSCD/QSCD е само зад `ADP-QTSP`/`EXT-QTSP` чрез CSC/SCAL/SAD |
| Keycloak continuous signing | project KeyProvider/SignatureProvider SPI → typed `OPS-KEYS` API | all three derived Keycloak images use non-exportable P-256/ES256 realm keys by opaque ID; no DB/JKS/file private key |
| SPIRE continuous CA signing | project Go KeyManager plugin → direct PKCS#11 CA-only HSM partition | independent bootstrap avoids SVID dependency cycle; offline root + online HSM intermediate, HA leader/failover and bundle overlap; no disk/memory CA key |
| Transparency continuous signing | project Go `crypto.Signer` adapter → typed `OPS-KEYS` API | Rekor/Tessera and OmniWitness wrappers use separate broker/HSM/admin/recovery domains |
| Development HSM contract | SoftHSM2 | synthetic keys only; няма production assurance claim |
| Application authorization | Spring Security + typed Kotlin rules | няма втори policy language/runtime |

`OPS-KEYS` е единствената application-facing key boundary. Kotlin/JVM
consumers получават само opaque key ID, public key/certificate и typed
sign/decrypt/wrap/unwrap/MAC result през SPIFFE mTLS; project Nimbus/EUDI/JCA adapters
превеждат protocol operation-а към този API. PKCS#11 module, HSM network route,
session и PIN не влизат в application image/process.

MAC operation-ът е purpose-bound HMAC-SHA-256 с opaque secret ID, exact input schema,
caller/realm/client authorization, rate budget и audit; secret-ът никога не напуска
broker/HSM boundary. ABCA token reference-ът използва точно този operation.

Ephemeral-key lifecycle API-то има `generateEphemeralKey`, digest-bound idempotent
`bindAndDecrypt` и `destroy`/TTL expiry. Authorization е exact tenant/RP/transaction/purpose,
first bind е atomic, different digest е terminal conflict, а всяка operation е в key audit.
Crash преди/след decrypt и final-result CAS е част от restart qualification.

Cosign и CSR-generation OpenSSL operations, които изискват direct PKCS#11,
работят само като digest-pinned predeclared one-shot jobs в `OPS-KEYS`
зоната. Broker-ът
валидира type, purpose, digest, approval/quorum и budget, издава short-lived
capability за exact key/operation и записва result evidence. Job-ът няма general
ingress/egress, не изнася key material и се унищожава след една operation.

Keycloak използва project-maintained KeyProvider/SignatureProvider SPI във всички
три derived images. Realm OIDC signing е P-256/ES256 с opaque key ID; private key
не се кешира. SPI-то пази само public JWKS и bounded signature-result cache,
batching е забранено, а broker/HSM outage сваля token issuance от readiness;
existing-token verification продължава с pinned public cache. Rotation публикува
old/new JWKS overlap за maximum token TTL + clock skew. Latency, HA, outage, overlap,
no-export и rollback tests са release gates. Realm-level JWE decryption не е enabled в
baseline-а; protocol components използват typed broker decrypt API с exact profile.

SPIRE server-ът използва project Go KeyManager plugin като narrow persistent
direct-PKCS#11 exception към dedicated CA-only HSM partition/role. Така bootstrap-ът
не зависи от още неиздаден SVID. Root-ът е offline, online intermediate-ът е
HSM-backed; плъгинът няма general key operations или export. HSM client
identity/PIN е host-bound encrypted systemd credential, издадено с offline ceremony,
кратка rotation и explicit revocation; няма perpetual shared bootstrap secret.
Cold start, total trust-domain restore, missing/expired/revoked bootstrap credential, HA
leader/failover, intermediate rotation, federation-bundle overlap, HSM outage, no-export и
clean restore са задължителни tests. След SPIRE startup всички останали
workloads, включително broker-ите, преминават към normal SPIFFE SVID.

Rekor/Tessera wrapper-ът и OmniWitness wrapper-ът използват project Go
`crypto.Signer` adapter към същия typed API. Witness signing е в отделен
`key-broker` deployment, HSM partition, administrators/quorum и recovery domain от log
signing; няма shared signing authority. Outage спира нов checkpoint/cosignature,
без unsigned fallback, а public verification остава достъпна. Latency, rotation,
leader failover, broker/HSM outage и independence tests са release gates.

Трите Keycloak deployments използват еднаква 26.6.2 product line, но отделни
databases, keys, administrators и recovery domains. Hardened ABCA extension
и `OPS-KEYS` Keycloak provider fork-овете запазват локалния compatibility
anchor Keycloak 26.6.2/JDK 21/Kotlin 2.3.10; те имат собствен bounded
build toolchain и не се компилират с общия
JDK 25/Kotlin 2.4 application catalog, докато отделен compatibility test не
докаже upgrade. Това е изолирано third-party platform изключение, не втори
backend paved road.

Всеки Keycloak domain има три nodes в отделни failure zones и използва
embedded Infinispan/JGroups TCP с `JDBC_PING` през собствената PostgreSQL
database; distributed cache owner count-ът е 2. Internal Nginx прави non-sticky
round-robin към ready nodes; application session/authentication state не разчита на
proxy affinity. Node loss, cache/session failover, network partition, DB discovery recovery,
KeyProvider outage и one-node-at-a-time rolling upgrade са qualification tests.

SPIRE rotation qualification включва live SVID/bundle rollover за
`java-spiffe`, `go-spiffe`, Nginx/SPIFFE Helper, PostgreSQL clients и
long-running streams. Stale bundle или failed reload премахва workload-а от
readiness. Public edge ACME, RP access/registration CA adapters и QTSP/rQSCD са
различни contracts и не се използват като заместители на SPIFFE identity.

Не пишем собствена cryptography. EUDI libraries изпълняват wallet protocol
roles, EU DSS — избраните ETSI signature/report profiles, а Bouncy Castle —
ниско ниво JCA/JCE parsing/primitives. Всеки runtime path има един authoritative
validation profile; disagreement с независим test engine е fail-closed finding.

### 5.3 Observability и evidence

```mermaid
flowchart LR
    A["Applications"] --> C["OTel Collector\nmetrics + traces"]
    A --> JN["structured JSON\njournald"]
    JN --> FB["Fluent Bit\nallowlist + redaction"]
    FB --> OS["OpenSearch"]
    C --> P["Prometheus"]
    P --> AM["Alertmanager"]
    C --> J["Jaeger v2"]
    J --> OS
    OS --> OA["OpenSearch Alerting"]
    OA --> DR["Kotlin detection router"]
    DR --> INC["SVC-INCIDENT"]
    P --> G["Grafana OSS"]
    OS --> G
    A --> AI["Kotlin audit-ingest\nappend-only PostgreSQL"]
    HA["Rocky auditd + SELinux\nprivileged host actions"] --> AI
    PA["Keycloak / SPIRE / OpenBao / Guacamole\nPostgreSQL / Ceph admin audit"] --> AI
    AI --> AU["HSM/Cosign DSSE\nindependent verification"]
    AU --> EV["OPS-EVIDENCE\nCeph RGW Object Lock"]
```

OpenTelemetry SDK/API е instrumentation API за metrics/traces, а OTel
Collector Contrib е единственият metrics/trace collector. Structured JSON logs
отиват към journald; Fluent Bit има само log allowlist/redaction/shipping роля
и пише в OpenSearch чрез stable output plugin. Така не зависим от alpha OTel
Collector `opensearchexporter`. Prometheus/Alertmanager са metrics и alert
authority. Jaeger v2 е trace UI/query service; OpenSearch съхранява Jaeger
traces чрез официално поддържания
[OpenSearch storage backend](https://www.jaegertracing.io/docs/2.19/storage/opensearch/)
и structured operational logs. Versioned OpenSearch Query DSL monitors в
bundled OSS Alerting plugin-а извършват security correlation; малък Kotlin
`detection-router` deduplicates findings и създава investigation reference в
`SVC-INCIDENT`. Grafana OSS показва dashboards. Няма Alloy, Loki, Tempo,
Elasticsearch, Wazuh, Falco или отделен proprietary SIEM.

Security audit и compliance evidence не се пишат като обикновени logs.
`operations-service` има Kotlin `audit-ingest` profile, който приема `CTR-037`
само от SPIFFE-authenticated producer, валидира schema, authorization,
sequence/idempotency и classification и пише в protected append-only
PostgreSQL audit journal. Отделен `obs-lifecycle` profile прилага
retention, legal hold, approved redaction, recovery и reconciliation с отделна
identity и permissions.

Rocky Linux Audit/auditd е authoritative host-security source за SELinux AVC/policy,
sudo/SSH/PAM, systemd/Quadlet unit, Podman privileged/capability/mount, nftables, key-file,
audit-policy и package/config mutation events. Отделен pinned Fluent Bit audit
pipeline с allowlisted parser и SPIFFE mTLS подава normalized `CTR-037` към
`audit-ingest`; той не претваря audit records в ordinary application logs.
Keycloak admin/security event listener, SPIRE server audit, OpenBao file/socket audit device,
Guacamole session references, PostgreSQL `pgaudit` admin/DDL/role events и Ceph/cephadm/RGW
admin audit използват bounded adapters към същия contract. Missing sequence,
auditd stop/backlog overflow, disabled source и parser rejection са explicit incident и
evidence events, не silent telemetry loss.

Ansible inventory + `baseline/versions.lock` генерират signed SHA-256 manifest за
RPM, kernel, SELinux policy, Quadlet/systemd, Nginx/nftables, audit rules и privileged
configuration. Hourly read-only hash/RPM verification и daily Ansible check-mode comparison
подават drift result към `audit-ingest`/`SVC-INCIDENT`; approved deployment-ът
атомарно обновява manifest-а, а unapproved drift блокира promotion.

Audit journal-ът се затваря на максимум 5 минути или 1000 records в
deterministic in-toto Statement/DSSE batch. Predeclared one-shot Cosign job в
`OPS-KEYS` зоната използва **key-based**, purpose-bound PKCS#11 key; public key bundle-ът е
pinned, root ceremony е offline, а online key се rotation-ва. Няма Fulcio,
keyless OIDC или public Sigstore service dependency. Closed audit manifest-ът и
protected sequence се verify-ват независимо и се подават като `CTR-038`
към `OPS-EVIDENCE`. OpenSearch пази само минимизирана rebuildable operational
projection. Audit/evidence batch-ът не е `CTR-013` event и не се подава в
`SVC-TLOG`; само одобрен `release` manifest може да commit-не digest на
bounded release evidence през вече дефинирания `CTR-013` contract.

Kotlin `evidence-service` приема `CTR-038` само от SPIFFE-authenticated producer
или workforce OIDC reviewer, валидира schema/classification/digest и записва
content-addressed bytes в Ceph RGW Object Lock, а provenance/access/lifecycle metadata
— в PostgreSQL. Ingestion, reviewer access и hold/supersession/export работят като
отделни process profiles с отделни identities и permissions. Evidence custody
journal-ът също се затваря в independently verified DSSE batches и остава
в protected PostgreSQL sequence + Ceph Object Lock custody boundary.

## 6. Матрица на 38-те project-owned компонента

Всички редове са `SELECTED` в рамките на този canonical technology baseline.
Release profile може да остави capability disabled, но не избира втора
технология.

38 logical dossiers не стават 38 microservices. Baseline-ът произвежда 20
application artefact families: три native mobile apps, петнадесет Kotlin OCI images
(`selfcare`, `verifier`, `wallet-provider`, `issuer`, `registry`, `assurance`,
`operations`, `adapter-worker`, `iam-controller`, `key-broker`,
`evidence-service`, `catalog-source-worker`, `trust-fetch-worker`,
`status-fetch-worker`, `validation-worker`) и два Go images (`transparency-log`,
`transparency-witness`). Security-zone images са отделни, но всички Kotlin
application images идват от един Gradle workspace и една JDK 25/Kotlin 2.4
toolchain линия. Три security-critical platform-extension artefacts са
отделно inventory-вани: hardened ABCA JAR, `OPS-KEYS` Keycloak provider JAR и
SPIRE Go KeyManager plugin. Всеки има собствен SBOM/provenance; derived
issuer/holder/workforce Keycloak images са в platform image inventory, а ABCA/Keycloak
provider build-ът е bounded JDK 21/Kotlin 2.3.10. Те не са application images и не
се крият в stock Keycloak/SPIRE inventory. Adapter
profiles използват една image, но отделни credentials/egress/processes.
Platform products остават отделни operational services, не application
codebases.

```mermaid
flowchart TB
    C["38 logical components"] --> M["3 native mobile artefacts"]
    C --> K["15 Kotlin OCI images"]
    C --> G["2 Go OCI images"]
    K --> A["adapter-worker image\nseparate credential profiles"]
    C --> X["3 platform extensions\nABCA + Keycloak signer + SPIRE KeyManager"]
```

### 6.1 Applications и services

| Component | Конкретна имплементация | Execution unit |
|---|---|---|
| [APP-AND](../components/app-and.md) | fork на EUDI Android UI + EUDI Android wallet/rQES dependencies; Kotlin 2.4.0/Compose, AGP 9.2.1, Gradle 9.5, JDK21/JVM17, SDK37/min29; Room/DataStore/WorkManager и hardware-backed Keystore/StrongBox/BiometricPrompt; signed issuer/status/config and shared hardened mobile-network policy; explicit migrations/SQLCipher recovery, no destructive/software fallback, `FLAG_SECURE`; TS10 minimal history; demo/test release exclusion | native Android app |
| [APP-IOS](../components/app-ios.md) | fork на EUDI iOS UI + pinned wallet/OpenID/ISO/rQES Swift packages; Swift 6/SPM tools 6.2/Xcode 26.4, iOS17 + ID-provider26.2; SwiftUI, Keychain/Secure Enclave/CryptoKit with user presence/no software fallback; signed issuer/status/config and shared hardened mobile-network policy; SwiftData migration/file protection/backup exclusion/recovery; capture protection and TS10 minimal history; demo/test release exclusion | native iOS app |
| [APP-SELFCARE](../components/app-selfcare.md) | React SPA + Kotlin/Spring WebFlux BFF, server-side PostgreSQL session и holder/recovery Keycloak в `SVC-WP` boundary | `selfcare-service` image with bundled SPA |
| [APP-VERIFIER](../components/app-verifier.md) | hardened fork на `av-web-verifier-ui`, който вижда само minimal server result и никога raw VP/credential; Android proximity fork с EUDI verifier core остава отделен ephemeral local path | SPA in `verifier-service`; separate native Android verifier app |
| [SVC-WP](../components/svc-wp.md) | fork на EUDI Wallet Provider; Kotlin/Ktor/Exposed-R2DBC/PostgreSQL; pinned Warden Supreme 0.15.0 + Makoto 1.0.1 validates Android Keystore chains and Apple App Attest; Noop/MOCK/JWK-only paths are absent; WIA/signing uses typed mTLS `OPS-KEYS` API with opaque key ID, never file JKS or application PKCS#11 handle; status allocation uses SPIFFE mTLS/typed authorization and static `X-API-Key` fails startup | `wallet-provider` |
| [SVC-WUS](../components/svc-wus.md) | отделен logical Kotlin module в Wallet Provider codebase със собствен database/role, delegated journal, `CTR-025` commands, activation worker и reconciler; state authority остава в `SVC-WP` | при enabled capability: отделен `wallet-unit-services` process profile от същата `wallet-provider` image; това е избраното technology resolution, а canonical boundary adoption остава Q-04/Q-07 gate |
| [SVC-PID](../components/svc-pid.md) | fork на EUDI PID issuer, Spring WebFlux/R2DBC/PostgreSQL; dedicated issuer Keycloak with hardened ABCA extension; issuance/metadata/nonce/introspection signing uses typed mTLS `OPS-KEYS` API/opaque key ID and exported JKS/JWK/static Basic/application PKCS#11 configuration fails startup; durable DPoP JTI/nonce replay uses PostgreSQL atomic TTL/unique-constraint state, while full deferred response uses a separate envelope-encrypted disposable `issuer-transient` PostgreSQL cluster with no backup/archive/snapshot and explicit loss/retry semantics; status calls use SPIFFE mTLS/typed authorization and static `X-API-Key` fails startup | `issuer-service` PID profile |
| [SVC-ATTEST](../components/svc-attest.md) | generic attestation module в същия issuer fork; typed rulebooks/qualification policy and same issuer authorization boundary | `issuer-service` attestation profile |
| [SVC-VERIFIER](../components/svc-verifier.md) | fork на EUDI verifier endpoint; owns raw remote response ingestion and server-side validation, returning only typed minimal result/finding refs; raw response is envelope-encrypted in a tenant-scoped, short-TTL one-time disposable `verifier-transient` PostgreSQL cluster with no backup/archive/snapshot, explicit loss/retry and bounded clean-cluster/LUKS-key rotation, while raw event/debug APIs are absent; redirect URI/template must exactly match the canonical signed `SVC-RPREG` tenant projection; no generic egress or credential-URI fetch — status/type metadata resolve only from signed `SVC-CATALOG`/`SVC-TRUST` and contract-approved `SVC-STATUS` projections with original authority/signature plus mandatory verification; unsupported namespace is `STATUS_UNKNOWN`; hardened auth/tenancy; request signing/decryption uses typed mTLS `OPS-KEYS` API/opaque key ID and application PKCS#11 handles are absent; missing/stale projection fails closed and trust-all/self-signed profiles are test-only | `verifier-service` |
| [SVC-RPREG](../components/svc-rpreg.md) | project Kotlin/Spring module; Python EU service е reference only | `registry-service` |
| [SVC-PREG](../components/svc-preg.md) | project Kotlin/Spring provider-registry module | `registry-service` |
| [SVC-CATALOG](../components/svc-catalog.md) | project Kotlin/Spring signed catalogue module; immutable store/admin/read API have no external egress, while exact source signature/freshness validation runs under a separate restricted-egress identity | `registry-service` plus separately minimized `catalog-source-worker` image from the same Gradle workspace, separate credentials/network policy |
| [SVC-TRUST](../components/svc-trust.md) | project-owned Spring service with isolated fetcher, immutable archive, quarantine and signed read API; forked EUDI validator core + ETSI 1196x2 + LoTE signature/freshness hardening | `assurance-service` trust profile plus separately minimized restricted-egress `trust-fetch-worker` image from the same Gradle workspace |
| [SVC-STATUS](../components/svc-status.md) | project Kotlin/Spring publisher/registry module + Statium with mandatory JWT/CWT signature verifier; `Ignore`/no-op is absent; guarded worker handles project-owned sources and external sources only under exact producer/mirroring contract, preserving original authority/bytes/signature/freshness while project signature attests cache provenance only | `registry-service` status profile + separately minimized `status-fetch-worker` image from the same Gradle workspace |
| [SVC-VAL](../components/svc-val.md) | Kotlin validation API + EUDI mdoc trust manager, Statium with mandatory signature verifier, ETSI library and EU DSS; project offline trust/revocation adapter consumes only signed/fresh `SVC-TRUST`/`SVC-STATUS` bundles and never invokes the EUDI network CRL loader; parser engines run in predeclared Quadlet-managed Podman/`runsc` pools with fixed image/command, read-only root, no egress, seccomp, dropped capabilities, cgroup limits, hard timeout and bounded recycling; API has no runtime socket | `assurance-service` API + separately minimized isolated `validation-worker` image/profiles from the same Gradle workspace |
| [SVC-TLOG](../components/svc-tlog.md) | Go service around Rekor v2 `rekor-tiles` POSIX/Tessera backend; POSIX store is a dedicated separate multi-failure-domain CephFS cluster, never local disk; project admission/finalization journal is PostgreSQL | `transparency-log` active writer/read replicas with mandatory pre-promotion fencing |
| [SVC-WIT](../components/svc-wit.md) | pinned OmniWitness commit provides C2SP consistency/cosigning and embedded SQLite current state; project Go wrapper adds immutable checkpoint/cosignature archive to a dedicated independently administered Ceph RGW cluster, peer-gossip/finding API, signed `SVC-INCIDENT` handoff and restore tests | `transparency-witness`; operator/quorum independence stays under `Q-17` |
| [SVC-INCIDENT](../components/svc-incident.md) | Kotlin/Spring persisted state machine, rules, case/evidence references and outbox jobs | `operations-service` |

### 6.2 Adapters, packages и operations

| Component | Конкретна имплементация | Execution unit |
|---|---|---|
| [ADP-REG](../components/adp-reg.md) | Kotlin/Spring HTTPS/XML/JSON connector, schema/signature validation and PostgreSQL job state | isolated `adapter-worker` profile |
| [ADP-IDPROOF](../components/adp-idproof.md) | Kotlin/Spring OAuth/OIDC/SAML connector with JAR/JARM/mTLS where contract requires | isolated `adapter-worker` profile |
| [ADP-MATCH](../components/adp-match.md) | Kotlin deterministic matching module with explicit review state; no ML runtime | `issuer-service` module |
| [ADP-RP-ACCESS-CA](../components/adp-rp-access-ca.md) | Kotlin EST/CMP/ACME/REST adapter, Bouncy Castle/EU DSS X.509 handling | isolated `adapter-worker` profile |
| [ADP-RP-REGCERT-CA](../components/adp-rp-regcert-ca.md) | same code family, but separate CA identity, credentials and process profile | isolated `adapter-worker` profile |
| [ADP-QTSP](../components/adp-qtsp.md) | project Kotlin CSC/SCAL/SAD and preservation adapter; EU mobile CSC code is reference/test input only | isolated `adapter-worker` profile |
| [ADP-NOTIF](../components/adp-notif.md) | Kotlin SMTP/SMPP/provider-REST plugins with receipt reconciliation | isolated `adapter-worker` profile |
| [ADP-INCIDENT-NOTIF](../components/adp-incident-notif.md) | Kotlin signed authority-notification adapter; no assumed unofficial transport | isolated `adapter-worker` profile |
| [ADP-PROVIDER-NOTIF](../components/adp-provider-notif.md) | Kotlin TS2/provider notification client with idempotency and reconciliation | isolated `adapter-worker` profile |
| [ADP-SUPPORT](../components/adp-support.md) | Kotlin REST adapter; ClamAV scans attachments in a separate scanner process | isolated `adapter-worker` profile |
| [ADP-SCA](../components/adp-sca.md) | Kotlin TS12/OpenID4VP transaction-binding adapter; disabled release profile still uses this implementation | isolated `adapter-worker` profile |
| [PKG-CONTRACTS](../components/pkg-contracts.md) | OpenAPI 3.1, AsyncAPI 3, JSON Schema 2020-12 and OpenAPI Generator 7 outputs for Kotlin/Swift/TypeScript/Go | versioned source/package with generator/config digest |
| [PKG-TESTKIT](../components/pkg-testkit.md) | JUnit 5, Spring Test, WireMock, Playwright/MSW and manifest-declared test fixtures with fixed endpoints, started by approved bootstrap/provider tooling; Testcontainers is forbidden in autonomous candidate code by manager-only DinD authorization policy; EUDI ITB runs only in digest-pinned network-isolated `itb-conformance` Compose profile with its foreign MySQL/Redis dependencies and is destroyed after evidence export; EUDI testing application contributes scenarios/fixtures only | versioned test package/images; ITB foreign stack is test-only and excluded from production artefact count/SBOM |
| [PKG-POLICY](../components/pkg-policy.md) | typed Kotlin rules, JSON Schema and signed versioned policy bundles | versioned Kotlin package/bundle |
| [PKG-RP-SDK](../components/pkg-rp-sdk.md) | generated framework-neutral TypeScript/npm SDK and React example | versioned npm package |
| [OPS-PLATFORM](../components/ops-platform.md) | Rocky Linux 10/SELinux/LUKS2/chrony, Podman/Quadlet/systemd, production gVisor validation profile, Ansible, Nginx edge/internal/egress tiers, nftables, `lego` ACME, SPIRE integration, PostgreSQL/pgBackRest, separated Ceph/cephadm clusters and BuildKit/buildx CI; external fencing, DNS and volumetric-DDoS contracts under `Q-25` | fixed Rocky Linux host fleet plus isolated CI builder |
| [OPS-IAM](../components/ops-iam.md) | workforce Keycloak, SPIRE, Apache Guacamole session proxy/recording and Kotlin IAM-governance controller for SoD/four-eyes/certification/break-glass; no holder or issuer identity ownership | third-party services plus isolated `iam-controller` image |
| [OPS-KEYS](../components/ops-keys.md) | OpenBao 2.6.x + checksum-pinned `openbao-plugin-kms-pkcs11` + Kotlin typed key broker; app-facing opaque-ID sign/decrypt/wrap/MAC/ephemeral-key API, Keycloak SPI and Go `crypto.Signer` adapters; SPIRE uses a separately inventoried CA-only direct-PKCS#11 KeyManager to break bootstrap cycle; SoftHSM2 dev, external certified backend HSM production; no QTSP/rQSCD custody | same isolated `key-broker` image deployed in separately governed application/identity, transparency-log and witness custody domains; Nginx TLS and SPIRE CA-only partitions plus one-shot PKCS#11 jobs are explicit platform profiles |
| [OPS-OBS](../components/ops-obs.md) | Linux Audit/auditd, SELinux/host drift manifest, native Keycloak/SPIRE/OpenBao/Guacamole/PostgreSQL-pgaudit/Ceph admin sources, OTel Collector, Fluent Bit, Prometheus, Alertmanager, Jaeger v2, OpenSearch Alerting and Grafana OSS; Kotlin detection-router, `mobile-telemetry-ingest`, `audit-ingest` and `obs-lifecycle` profiles own allowlisted mobile health projection and the protected PostgreSQL audit journal/DSSE closure into `OPS-EVIDENCE` | host/native bounded audit adapters, third-party services and isolated `operations-service` profiles with separate identities/permissions |
| [OPS-EVIDENCE](../components/ops-evidence.md) | Kotlin protected ingestion/metadata/lifecycle/export service, PostgreSQL evidence index, HSM/Cosign DSSE batches, independent verification and dedicated Ceph RGW Object Lock; no generic SVC-TLOG submission outside the approved release-manifest `CTR-013` contract | isolated `evidence-service` image, database, storage cluster and admin roles |

## 7. Project-side технологии за 20 external boundaries

Външният provider/authority може да налага exact endpoint/profile. Таблицата
фиксира нашия adapter/toolchain, без да твърди ownership върху чуждата система.

| External boundary | Project-side technology |
|---|---|
| [EXT-DEVICE](../integrations/ext-device.md) | Android Keystore/StrongBox/BiometricPrompt/NFC/BLE/QR and Android key-attestation chain; Apple Keychain/Secure Enclave/LocalAuthentication/CoreNFC and App Attest; EUDI secure-area abstractions plus server-side Warden Supreme 0.15.0 + Makoto 1.0.1 validation |
| [EXT-DISTRIBUTION](../integrations/ext-distribution.md) | Android AGP AAB + JCA PKCS#11 `jarsigner`, `bundletool`, `apksigner verify`, Google Play Developer API and Play App Signing; iOS credential-free `xcodebuild archive`, independent archive verification, separate no-source/egress-denied `xcodebuild -exportArchive`/`codesign` signer and distinct App Store Connect API publisher; JIT API authorization, native key custody, four-eyes staged promotion and receipt recovery; Cosign/CTR-013 remain project provenance, not platform signature; no fastlane/Ruby toolchain |
| [EXT-IDPROOF](../integrations/ext-idproof.md) | Kotlin OIDC/OAuth/JAR/JARM client; SAML 2 only in provider adapter; mTLS |
| [EXT-AUTH-SOURCE](../integrations/ext-auth-source.md) | Kotlin REST/SOAP/OOTS/TS11 connector, XML/JSON Schema and XMLDSig/JWS validation |
| [EXT-RP](../integrations/ext-rp.md) | OpenID4VP with pinned HAIP/JAR/DCQL profile; ISO 18013-5/7 and QR/NFC/BLE where applicable |
| [EXT-RP-ACCESS-CA](../integrations/ext-rp-access-ca.md) | Kotlin REST/EST/CMP/ACME adapter, X.509/OCSP/CRL via Bouncy Castle/EU DSS |
| [EXT-RP-REGCERT-CA](../integrations/ext-rp-regcert-ca.md) | same protocol library, separate trust/credential/process profile |
| [EXT-ATTEST-ISSUER](../integrations/ext-attest-issuer.md) | OpenID4VCI and pinned rulebook/schema/status/trust profile |
| [EXT-QTSP](../integrations/ext-qtsp.md) | Kotlin CSC API/SCAL/SAD/preservation adapter; mobile apps use selected EUDI rQES clients |
| [EXT-PAYMENT](../integrations/ext-payment.md) | Kotlin TS12/OpenID4VP/HAIP/JAR adapter; no payment execution or settlement |
| [EXT-NOTIFY](../integrations/ext-notify.md) | Kotlin SMTP, SMPP and provider-REST plugins; APNs/FCM at mobile distribution boundary |
| [EXT-SUPPORT](../integrations/ext-support.md) | Kotlin REST connector and ClamAV attachment scan; case-system implementation remains external |
| [EXT-CIRAS-SPOC](../integrations/ext-ciras-spoc.md) | Kotlin signed report/export adapter; AS4 uses Apache Domibus only when official route requires AS4 |
| [EXT-DPA](../integrations/ext-dpa.md) | local TS8 report generation and user-controlled hand-off; no invented DPA automation |
| [EXT-EU-TRUST](../integrations/ext-eu-trust.md) | ETSI TS 119 612, XMLDSig/XAdES, EUDI ETSI library and EU DSS |
| [EXT-TS2](../integrations/ext-ts2.md) | generated Kotlin JSON Schema/OpenAPI client, mTLS/OAuth, ETag/idempotency/reconciliation |
| [EXT-TS11](../integrations/ext-ts11.md) | generated Kotlin JSON/XML client with signature validation |
| [EXT-CAB-SUPERVISOR](../integrations/ext-cab-supervisor.md) | signed manifest/hashes and PDF/A/ASiC evidence export |
| [EXT-EUDI-WALLET](../integrations/ext-eudi-wallet.md) | pinned EUDI conformance fixtures, EUDI ITB and project testkit |
| [EXT-HSM-KMS](../integrations/ext-hsm-kms.md) | application consumers use typed SPIFFE-mTLS `OPS-KEYS` API with opaque key IDs; direct PKCS#11 exists only in isolated one-shot jobs plus the explicit Nginx TLS-only and SPIRE CA-only persistent platform profiles; KMIP/vendor API stays inside provider-specific adapter |

Slash-separated protocol names в adapter rows са bounded external contract
families, не runtime options. За deployment се генерира и компилира само
официално договореният exact profile/plugin; всички неизползвани clients,
drivers, credentials и routes отсъстват от image/config/SBOM. Ако институцията
не е определила профила, component-ът остава disabled — агентът не имплементира
всички варианти превантивно.

Тази 38+20 матрица е canonical implementation technology baseline, но първият
активен cut е само `V1-A UEP_ONLY`. Той не активира QES или own-QTSP
routes/credentials/claims; AdES/QC/QCP-n sub-profile има отделен exact external
issuer/status dependency, а без него остава non-qualified/test AdES.

`ADP-QTSP`/`EXT-QTSP` и mobile rQES dependencies са запазени като избраната
project-side технология за бъдещия `V1-B UEP_EXTERNAL_QTSP` profile, но в
първата активна версия са `EXTERNAL_QES_DISABLED`. Бъдеща activation е отделна
атомична release промяна и се допуска само при
`MIN_ACCEPTED_EXTERNAL_QES_PROVIDERS=2`, независимо приети exact
provider/service profiles и `EXPLICIT_USER_PROVIDER_CHOICE` при използване;
няма silent routing, автоматичен default или единствен предварително избран
provider. До тогава external-QES entry points, credentials и claims остават
executable-disabled.

Future `V2 OWN_QTSP_CANDIDATE` и `V3 OWN_QTSP_PRODUCTION` се управляват от
[поетапния delivery plan](../delivery/qtsp-implementation-plan.md). Те не са
прикрито покрити от текущите 38 project components или 20 integrations.
`QTSP-00` G0 трябва първо да приеме applicant/service scope и описателното
component/contract/key/data ownership allocation. Едва след това отделна
атомична canonical промяна може да разшири catalog-ите, contracts и checker
invariants. До G0 няма нови stable component IDs, permanent own-QTSP
implementation paths, production credentials или qualified-service claim.

## 8. Quality, security и supply-chain gates

### 8.1 Един non-overlapping assurance stack

```mermaid
flowchart LR
    S["Exact source + locks"] --> L["Native compile / lint / tests"]
    L --> A["Opengrep + Gitleaks"]
    A --> O["ORT + ScanCode + OSV"]
    O --> T["Trivy final OCI/IaC"]
    T --> D["ZAP web/API + MobSF mobile"]
    D --> C["Cosign SBOM/provenance/signature"]
    C --> E["Digest-bound evidence"]
    O --> DT["Dependency-Track monitoring"]
```

| Отговорност | Избран OSS инструмент | Неприпокриваща се роля |
|---|---|---|
| Kotlin/Android quality | warnings-as-errors, Spotless/ktlint, detekt, Android Lint, Kover, JUnit 5/Spring Test | language/compiler correctness |
| Swift/iOS quality | SwiftFormat, SwiftLint, strict concurrency, XCTest/XCUITest, `xccov` | Apple-native correctness |
| TypeScript/web quality | `tsc`, ESLint, Prettier, Vitest/RTL/MSW, Playwright/axe-core | type/UI/accessibility behavior |
| Go quality | `go vet`, staticcheck, race, fuzz and property tests | transparency components |
| Contract compatibility | Spectral, AJV, oasdiff, AsyncAPI CLI and Schemathesis | machine contract changes |
| Cross-language SAST | Opengrep with reviewed pinned rules | source vulnerability patterns |
| Secrets | Gitleaks over tree and Git history | exposed credentials |
| Dependency/licence/source SBOM | OSS Review Toolkit with local ScanCode backend and OSV advisor | dependency graph, licences, NOTICE and CycloneDX 1.6 |
| Final OCI/OS/IaC | Trivy direct pinned CLI/image, secret scanner disabled | built artefact and infrastructure surface |
| Web/API DAST | OWASP ZAP | running HTTP behavior |
| Mobile binary assessment | MobSF | Android/iOS release candidate |
| GitHub workflow security | zizmor | Actions permissions and injection risk |
| Signing/provenance | Cosign built-in in-toto attestations | artefact identity, SBOM and provenance; no separate in-toto CLI |
| Continuous component monitoring | OWASP Dependency-Track | post-build SBOM re-analysis; not the merge gate |
| Production runtime parity | Rocky Linux 10 + Podman 5.8 + rendered Quadlet contract test върху exact OCI digest | production health/failure/volume/mTLS/network/restart behavior |

Текущият root `make verify` проверява документацията и agent automation
contract-а. Всеки implementation slice добавя собствените required
language, build, security и runtime targets към него преди да бъде отблокиран;
липсващ target е fail-closed gate, не подразбиращ се успех. Linux-capable
targets се изпълняват локално; Xcode/iOS и physical-device targets dispatch-ват
през manifest към qualified runner/lab и replay-ват signed, digest-bound
result/evidence. Няма Bazel, SonarQube, Snyk или GitHub Advanced Security
dependency.
GitHub UI/Dependabot може да добавя signal, но не е единственият gate.

Restricted fetch job-ът архивира lock/digest-bound Maven, Gradle, npm, Go,
Swift Package, Android SDK/NDK, Xcode metadata и scanner/tool inputs като immutable OCI
dependency bundles в GHCR. Всеки bundle съдържа source URL, fetched-at,
licence, checksum и file manifest; encrypted secondary copy и restore test са в вече
избрания Ceph recovery RGW. Candidate build и independent verifier монтират
един и същ declared bundle digest без live package-registry egress. Promoted release
bundle-ите се пазят 10 години или по-дълго при legal hold; rejected
candidate bundles — 90 дни.

OSV dataset, Trivy DB и Dependency-Track feed inputs се огледалват от същия
controlled job като immutable dated OCI feed bundles. Candidate и independent verifier
използват един exact snapshot offline и записват source/fetched-at/digest в
evidence. Required security gate fail-ва closed, ако snapshot-ът е над 24 часа
стар при candidate cut; historic replay използва original declared snapshot и не
претендира, че той е current vulnerability verdict.

Trivy се изпълнява само в no-secret sandbox. За потвърдения supply-chain
incident [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
`baseline/versions.lock` denylist-ва засегнатите versions, digests и времеви
интервал; upstream tag, official release, signature или Rekor record сами по
себе си не възстановяват trust, защото са били част от компрометирания publish
path. Избраният known-safe source commit се rebuild-ва в clean independent
builder, source/diff/output се review-ват, artefact-ът се подписва с project
Cosign key и само exact internal-mirror digest влиза в allowlist. Не използваме
`trivy-action`, `setup-trivy`, floating tags или auto-downloaded binary.

### 8.2 Защо няма SonarQube

SonarQube не добавя незаменима gate роля към избрания stack, а части от
analyzer/feature модела не отговарят на изискването ни всичко задължително да е
OSS и без paid edition. Language-native gates плюс Opengrep, ORT, ZAP, MobSF и
Dependency-Track покриват code quality, SAST, SCA/licences, dynamic testing и
portfolio monitoring без платен feature dependency.

## 9. OSS, licence и paid-feature policy

- Приемат се само exact community/OSS editions, pinned source/image/plugin и
  SPDX expression, които ORT distribution/network-use policy е позволил.
- Distributed EUPL mobile/application forks включват complete licence text,
  attribution, modified-file notices и corresponding source access/offer;
  outbound disposition се прави само по EUPL compatibility rules и одобрено
  legal evidence, не чрез общо твърдение „кодът е EU“.
- Apache-2.0 libraries/services запазват NOTICE и attribution. Embedded EU DSS
  (LGPL-2.1) и mobile PoDoFo LGPL path получават relinkability, notices и source
  за използваната/модифицирана library; PoDoFo GPL tools не се ship-ват без
  изрично одобрено distribution решение.
- MobSF (GPL), Opengrep (LGPL), Grafana OSS (AGPL), Ansible и ClamAV се
  disposition-ват по exact edition/use/deployment. Отделният process не отменя
  GPL/AGPL source, modification или network-use obligations; modified source и
  required notices се публикуват/предоставят според приложимия licence profile.
- OpenBao е MPL-2.0. Tailwind UI, Grafana Enterprise/Cloud, proprietary
  OpenSearch plugins и paid scanner feeds не са разрешени dependencies.
- Apache Guacamole, Fluent Bit и OpenSearch Alerting се използват само в
  upstream community/Apache-licensed builds; няма enterprise plugin dependency.
- GitHub/Actions/GHCR и Apple/Google platform/distribution APIs са вече
  одобрени тесни operational/platform exceptions; wallet runtime не зависи от
  техен paid cloud service.
- Одобреният след measured campaign preflight pinned Codex или Claude development-agent
  client и hosted model/auth endpoint са изрично **development-only
  exception**. Exact client licence, credential, prompt/data retention, DPA,
  regional endpoint и budget са controlled external-service policy; нито един
  wallet build/runtime artefact не зависи от agent provider API.
- Сертифициран HSM/QSCD, QTSP и CA може да струват пари, защото са външни
  regulated boundaries. OSS не може да замени изискван сертификат или
  квалифициран статус.

## 10. Изрично неизбрани технологии

| Не се използва | Причина |
|---|---|
| Angular, Next.js и втори web framework | EU React shell дава reuse без паралелен frontend stack |
| Python/Flask production services | EU Python repositories са reference; избягваме втори backend runtime |
| Spring MVC за нов код | WebFlux съвпада с приетите EU PID/verifier/trust forks |
| NATS, Kafka или друг broker | PostgreSQL jobs/outbox + HTTPS покриват нужната семантика |
| Valkey/Redis | PostgreSQL и HTTP/local caching премахват отделен state system |
| Temporal в wallet или baseline development-agent runtime | Wallet-ът използва explicit PostgreSQL state machines, а agent campaign-ът — Markdown + Git; Temporal остава future escalation само при доказана distributed-workflow нужда |
| Kubernetes, Helm, Argo CD, Cilium, Envoy, cert-manager и service mesh | Podman/Quadlet/systemd/Ansible покриват избрания fixed-host model с по-малко control planes |
| OPA/Gatekeeper | typed Kotlin policy + JSON Schema и host/IAM controls |
| Alloy, Loki, Tempo, Elasticsearch, Wazuh, Falco и втори telemetry backend | OTel Collector покрива metrics/traces, Fluent Bit само logs, а OpenSearch + Jaeger са избраните query/storage roles |
| SonarQube, Snyk и paid security suites | избраният OSS assurance chain е възпроизводим и достатъчно разделен |
| Shared PostgreSQL cluster across recovery/security boundaries | нарушава write ownership и independent restore; общ cluster се допуска само за modules в една и съща boundary и пак с distinct databases/roles |
| Microservice за всеки dossier | deployment split следва trust/exposure/egress/failure boundary |
| Blockchain anchoring или custom crypto/Merkle tree | Rekor/Tessera и witness дават reviewed transparency primitives |

## 11. Оставащи решения, които не променят stack-а

Тези въпроси са реални, но не са технологични алтернативи:

| Decision | Какво още трябва да се фиксира |
|---|---|
| EU adoption (`Q-02`) | exact commits, transitive licences, security fixes, fork/update ownership and compatibility evidence |
| Regulatory profiles | exact EUDI/ARF/TS/ETSI/ISO versions, national roles, release applicability and conformance tests |
| Hosting (`Q-25`) | provider, sites/zones, sovereignty, capacity, support/admin access, RTO/RPO and exit contract |
| External institutions | official CA/QTSP/TS2/TS11/CIRAS/DPA/support/notification/payment transports and test tenants |
| Certified custody | exact HSM/QSCD model, certification, partitions, ceremonies, backup and continuity |
| Operations | numeric SLOs, retention, PII telemetry allowlists, escalation and restore cadence |
| Mobile distribution | supported device/OS matrix, store accounts, physical-device labs and signing ceremonies |

Ако approved RTO, scale или institutional contract докаже, че избраният stack
не може да изпълни requirement, промяната се прави чрез ADR с benchmark,
failure test, migration и exit plan — не чрез предварително поддържане на две
технологии.

## 12. Ongoing change policy

Canonical статусът фиксира product family и paved road, но не превръща
непинован artefact в разрешена implementation или production dependency. Всеки
implementation/release cut и всяка промяна на избрана technology линия изисква
review package със:

1. exact source commits, versions, image digests, lockfiles и checksums;
2. ORT licence/NOTICE disposition и CycloneDX SBOM за всеки artefact;
3. security/threat/privacy review и required hardening diff за EU forks;
4. compatibility and conformance fixtures за applicable EUDI profile;
5. resource, HA, backup, restore, upgrade, rollback and exit tests;
6. `make verify`, independent CI verification и Cosign provenance;
7. atomic update на applicable decisions, components, delivery, risks,
   acceptance and traceability.

Technology selection-ът в този документ е завършен за 38+20 catalog-а, но
активният release scope е само `V1-A UEP_ONLY`. External QES остава
`EXTERNAL_QES_DISABLED`, а бъдещият own-QTSP `V2`/`V3` stack не е избран. Този
canonical документ сам по себе си не разрешава AI agent да scaffold-ва
production code или да прави compliance/qualified-service твърдение.

### 12.1 Контролиран change flow

1. Product-family или parallel-runtime промяна следва `DEC-028` и получава нов
   technology ADR с причина, scope, rejected alternatives, migration/rollback
   и owner. Exact implementation/release artefacts остават по Q-02 и бъдещия
   `DEC-002`.
2. Exact versions, source commits, digests и dependency graphs получават
   independently verified записи в `baseline/versions.lock` и native lockfiles.
3. Component-specific hardening и deployment controls се обновяват атомично в
   съответните dossiers, `deployment.md`, delivery gates и acceptance/evidence
   owners, без загуба или дублиране на authority.
4. Всяка catalog промяна запазва exact component/integration matrix invariant и
   обновява navigation, inbound links и machine-checkable guards в същия cut.
5. External-QES activation изисква поне два независимо приети exact
   provider/service profiles (`MIN_ACCEPTED_EXTERNAL_QES_PROVIDERS=2`), изричен
   избор на provider от потребителя (`EXPLICIT_USER_PROVIDER_CHOICE`) и
   отрицателни тестове за silent/default routing.
6. Own-QTSP `V2`/`V3` allocation остава future `QTSP-00`/G0 промяна. Тя добавя
   stable component/contract/key/data ownership само атомично с catalog и
   checker invariants; текущият 38+20 baseline не прикрива own-QTSP
   responsibilities.

Git history пази предишните technology решения. Merge gate за промяна на този
baseline са green `make verify`, независим content/security/licence review и
липса на canonical страница, която твърди несъвместим technology state.
