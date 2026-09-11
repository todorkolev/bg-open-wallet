# Конкретен implementation technology stack

[← Архитектура](README.md) ·
[Implementation workflow](../../automation/README.md) ·
[Component catalog](../components/README.md) ·
[Upstream reuse](../upstream/README.md) ·
[DEC-028](../governance/decisions/DEC-028.md) ·
[ADR-001](adr/ADR-001.md) ·
[ADR-002](adr/ADR-002.md) ·
[Wiki home](../README.md)

> **Статус:** GOVERNANCE ADOPTED — CANONICAL V1 TECHNOLOGY BASELINE — SYNTHETIC_SIGNING_ONLY;
> product stack-ът няма отворен технологичен A/B избор; development container
> configuration-ът е materialized, но exact Codex/Claude client и VPS runtime
> evidence остават operational qualification decision. `DEC-003` плюс explicit
> implementation campaign разрешават `SYNTHETIC_E2E_V1` scaffold/contracts/code; `DEC-030` разрешава и exact `SYNTHETIC_FULL_V1` delta
> след applicable DoR и G1/G2 за feature slices; production и regulatory activation не се разрешават само
> от този документ
>
> **Версия:** 1.2
>
> **Snapshot:** 22.07.2026 г.
>
> **Предмет:** един конкретен OSS product stack за 38 project-owned компонента в `SYNTHETIC_E2E_V1` и 39 в `SYNTHETIC_FULL_V1`,
> project-side технологията за 20 external boundaries и
> development/assurance средата с изрично описана non-OSS AI-tool exception
>
> **Активен release scope:** първата активна версия е само `V1-A SYNTHETIC_SIGNING_ONLY`.
> Enabled signing boundary е generated PDF → PAdES Baseline B-B mechanics с ECDSA
> P-256/SHA-256 и signed-manifest exactly-one lane: physical hardware-backed
> non-exportable key + fresh OS authentication за всяка operation, или
> synthetic-adapter opaque non-exportable-through-contract test-key handle +
> deterministic fresh test authorization, `assurance_claim: NONE` и production
> reject. Runtime lane fallback е забранен. `CTR-044` synthetic non-qualified
> certificate lifecycle и
> final typed validation; няма УЕП/AdES/timestamp/QES/QC/qseal/legal-effect/
> production claim.
> External QES е `EXTERNAL_QES_DISABLED`: adapters, routes, credentials и claims
> са executable-disabled; бъдещият `V1-B EXTERNAL_QES` profile не е част от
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
| Android wallet | fork на EUDI Android wallet; Kotlin 2.4.0, Jetpack Compose, AGP 9.2.1, Gradle 9.5.0, Temurin JDK 21 build/JVM 17 bytecode, compile/target SDK 37 и minSdk 29; active floor е Android 10/API 29+, hardware-backed non-exportable Keystore и StrongBox when available; exact synthetic adapter carries no assurance |
| iOS wallet | fork на EUDI iOS wallet; Swift 6 language mode, Swift Package tools 6.2, Xcode 26.4 stable и iOS 17+ main app; identity-document-provider extension е executable-disabled, Secure Enclave P-256 пази physical-profile keys, App Attest остава separate evidence, а exact synthetic adapter carries no assurance |
| Web | React 19, TypeScript 6.0 strict, Node.js 24 LTS build-only, npm 11, Vite 8, React Router 7, TanStack Query 5, React Hook Form, Zod, i18next, Tailwind CSS 4 и Headless UI 2 |
| Backend | Eclipse Temurin JDK/JRE 25, Kotlin 2.4, Gradle Kotlin DSL, Spring Boot 4.1 WebFlux/Security, Kotlin coroutines и R2DBC |
| Един backend server exception | Ktor 3.5.1 server остава само във fork-а на EUDI Wallet Provider; pinned Ktor client остава inherited в избраните EU mobile/backend forks, но не е default за нов код |
| Durable state и async work | PostgreSQL 18, Flyway 12 Community (OSS core), transactional outbox/job tables и `FOR UPDATE SKIP LOCKED`; няма broker, Redis или отделен workflow runtime |
| Contracts | OpenAPI 3.1, AsyncAPI 3 и JSON Schema 2020-12; HTTPS/JSON, OAuth 2/OIDC и mTLS |
| Transparency | Go 1.26, [Sigstore Rekor v2](https://github.com/sigstore/rekor-tiles) и [OmniWitness](https://github.com/transparency-dev/witness/tree/main/omniwitness) |
| Runtime technology | `SYNTHETIC_E2E_V1`: manager-owned embedded Docker Engine 29.6.2 DinD и repository-owned component Docker Compose profiles; candidate workloads нямат Docker socket. Rocky Linux 10 minimal, SELinux, Podman 5.8, rendered Quadlet/systemd, Ansible, gVisor workers и production edge са отделен Q-25 admission target, не active runtime prerequisite |
| IAM, secrets и keys | три изолирани Keycloak 26.6.2 deployments, SPIRE, Apache Guacamole, Kotlin IAM-governance controller и exact active `synthetic-key-management-v1`: domain-isolated SoftHSM2 и typed Kotlin `OPS-KEYS` broker като единствен general cryptographic direct PKCS#11 caller. Exact exceptions са pinned Nginx/OpenSSL3 read/sign само с isolated single-key `transport-tls-edge-signer` за TLS 1.3 `CertificateVerify` и отделният manager initializer/OpenBao 2.6.x checksum-pinned plugin само за `openbao-seal` auto-unseal/wrapping, никога за general application signing; active SPIRE използва broker-а, direct SPIRE CA PKCS#11 е production-only. Non-export-through-contract, no backup/export/fallback и `assurance_claim: NONE`; external certified HSM/production ceremonies/optional TEE са Q-25 promotion evidence |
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
Всеки component има собствен inner image, dependency lock и repository-owned
Docker Compose profile. Active bootstrap задава отделни Compose project name,
network и named volumes за exact candidate. Manager/bootstrap управлява DinD и
Compose lifecycle-а. Native worker/reviewer contexts
споделят `vscode` user-а, така че забраната candidate code да управлява
daemon-а е проверима authorization policy, не OS sandbox твърдение. Inner
application container не получава Docker socket.

Provider client/model/authentication не се bake-ват в image-а и се измерват при
campaign preflight. Static contract-ът се проверява в CI, но exact runtime
остава `PENDING_R0_QUALIFICATION` до frozen-lockfile build, doctor,
inner-container/bind-mount, restart/rebuild и cache-persistence smoke върху
целевия VPS. Този Docker/Compose topology е каноничният active synthetic
application runtime и е достатъчен за synthetic `DOD-011`; той не е production
evidence. Rocky Linux/Podman/Quadlet/Ansible остава отделен Q-25 promotion
contract.

Active runtime-ът приема exact synthetic run horizon само от verified
`TRUST_SYNTHETIC_RUN_BOOTSTRAP`: bootstrap instant е `generated_at`, run start
е отделното exact `run_start`, planned teardown е exact `expires_at`, всички
RFC 3339 UTC seconds `Z`, с `generated_at < run_start < expires_at` и immutable
run duration `>24 часа` и `≤30` дни. Triple-ът се избира преди всички
keys/certificates/sequence-zero objects. Exact immutable sequence-zero bytes за
RP registry, PID status snapshot и trusted time се staged-ват преди bootstrap
signature с effective `issued_at=run_start`; bootstrap-ът bind-ва трите exact
JWS digests, но current-head visibility/consumer acceptance преди `run_start` е
забранено. Никой workload не пуска
traffic, issuance или current publication преди `run_start`, bootstrap/horizon
verification и initial projection signature. Bootstrap-ът се подписва в exact
`generated_at` само с initial `CURRENT` set и zero `NEXT`; durable
bootstrap-signer destruction/terminal retirement и trust-successor generation/
sole-`NEXT` staging commit-ват строго преди `run_start`. Initial projection се
подписва и издава в exact `run_start`, за cutover at `run_start+24h`. Missed
pre-run deadline или missed exact run-start signature reject-ва run-а без
backdating и изисква new `run_id` и нов triple. Всеки
profile literal за run start/teardown/+24h ползва точно тези bytes,
а local config/clock override и in-run extension fail-ват admission. Early
shutdown изтрива identity/application state и спира issuance веднага, но пази
само anonymous status/trust plane до original final-tombstone horizon и не
пренаписва signed horizons; по-късена дата изисква new run и issuance след planned
teardown е забранено.

Release qualification не използва произволен task-local run. След всички
business/control-plane integration задачи `BGOW-001.50` създава един нов
verified bootstrap, стартира exact release run и commit-ва само bounded
`infra/platform/local/locks/synthetic-release-run-context-v1.lock.json`.
Lock-ът bind-ва exact `run_id`, bootstrap и initial-projection digests,
bootstrap SPKI, transport root, accepted key-provider/transport lock digests и
signed `run_start`/`expires_at`, caller-pinned reviewer trust set, external
handoff-readiness receipt, canonical `.36` teardown-controller closure manifest
и immutable trigger-installation receipt. `BGOW-001.48`, `BGOW-001.49` и final Trivy
activation консумират същия context read-only и записват exact context-lock
digest. Immutable са run identity/bootstrap/horizon, key/transport primitives и
вече accepted owner-lock bytes; `.44` може контролирано да deploy/restart-ва
exact candidate workloads в този context и да извърши единствено декларирания
Trivy `PENDING→ACCEPTED` transition преди index freeze. Нейните teardown suites
работят само в disposable cloned Compose projects и никога не teardown-ват
accepted release run-а. Той остава live през `.45` manifest/transparency/
witness/archive и `.46` evidence-index/release-binding signing. Като first
pre-activation step `.50` резервира fresh `run_id`/horizon, материализира
caller-pinned three-row reviewer trust set и приема точно три five-minute
one-use Ed25519 challenge proof-а, чиито signed projections съдържат отделни
`reserved_run_start`/`reserved_expires_at` и proof `expires_at`; едва тогава
bootstrap-sign-ва същия run. External handoff readiness, trigger installation,
nonce consumption, activation и lock write приключват преди всеки proof да
изтече. Trigger-ът има empty one-way inventory slot и тесен exact-project
fail-safe destroy primitive. `.44` CAS-seal-ва exact final inventory плюс
matching controller digest преди candidate freeze; втори seal или mutation
reject-ва, а unsealed slot пак teardown-ва run-а навреме, но без accepted purge
evidence. Никоя задача не може да го отложи,
backdate-не или extend-не. `.47` е единственият terminal acceptance owner:
след cutover fresh isolated verifier използва само frozen public DNS/TLS static
edge-а без run private key, workload mTLS, dynamic upstream или control-plane
access за exact static GET/HEAD и fixed `GONE` probes. Precommitted automatic
teardown controller-ът използва само one-shot inventory-bounded
delete/inspect/restart/restore adapters, изнася complete ≤24h
purge/non-resurrection receipts към отделен caller-controlled external handoff
store и унищожава internal access-а си; `.47` проверява self-contained bytes
offline. `.47` записва своите static/GONE/archive roots чрез отделна
three-type create-if-absent capability, reverify-ва ги чрез public GET и
унищожава capability-то. Друг
fully offline lane проверява външния D0 archive само от caller anchor и archive
bytes. Четирите finite-inventory-bound content-addressed JCS objects се пазят
извън run-а минимум 180 дни и canonical observation bind-ва exact digest-ите
им във final-review request-а. Трите външни
specialist verdicts подписват request-а със собствени reviewer identities; няма
post-teardown runtime signing или trusted-time refresh. Ако `.45/.46` не
завършат преди horizon-а, run-ът teardown-ва по график, не може да бъде приет и
се повтарят засегнатите `.50/.48/.49/.44/.45/.46/.47`, Trivy lock, index,
build и evidence; стар lock, output или `Done` state не се reuse-ва.

Active Compose runtime-ът използва exact
`synthetic-run-transport-v1`. Digest-locked CoreDNS 1.14.6 обслужва само exact authority list-а на
избрания machine profile в `bg-open-wallet.test` split zone към един run edge.
`SYNTHETIC_E2E_V1` запазва immutable 24-name list-а, а
`SYNTHETIC_FULL_V1` използва explicit inherited-plus-FULL list-а от своя machine
profile. И двата запазват TTL30, authoritative NXDOMAIN за unknown names, без
wildcard, delegation, public fallback или activation-time change. Pinned Nginx +
OpenSSL3 PKCS#11 provider terminates one TCP443 listener. TLS minimum=maximum
1.3, suites са само `TLS_AES_128_GCM_SHA256` и
`TLS_AES_256_GCM_SHA384`, ALPN е `h2,http/1.1`, PoA cover lane е `h2`,
0-RTT и resumption са disabled и всяка new connection прави fresh
server `CertificateVerify`. SNI е exact authority/Host и static upstream route
по SPIFFE mTLS не препраща identity trust.

Separate `TRANSPORT_TLS` domain има един self-signed P-256/SHA-256
pathLen0 root и един direct exact-SAN serverAuth leaf, valid exact
run-start→teardown+31d/max61d. `OPS-KEYS` ги издава pre-run и след
leaf issuance seal-ва root operation. Manager-ът доставя exact
`transport-root.der` out-of-band sidecar с bootstrap JWS, никога по
network discovery. Client-ът първо проверява bootstrap-а с
external signer-SPKI pin и после DER digest/SPKI/validity/logical-key/
purpose/trust-row преди scoped install. Edge-ът използва само
opaque non-exportable `transport-tls-edge-signer` в isolated SoftHSM token
с narrow persistent read/sign ACL и run-scoped `0600` tmpfs PIN secret; няма
PEM/JKS/PKCS12/env/image/volume/backup/evidence copy или file fallback.

At teardown edge-ът атомарно премахва dynamic routes. До
teardown+31d остават само GET/HEAD за exact final status/trust/
time/certification/release/content-addressed history; всичко друго е
fixed `GONE`. В този final instant listener/resolver scope спират и
edge private custody се унищожава; no new connection/private operation
е възможна. Missing/mismatched SAN/SNI/root/provider/token/key/
upstream identity затваря преди HTTP без bypass.

Post-run D0 history използва отделния
`synthetic-release-history-archive-v1`, а не live `.test` edge-а. Strictly
before teardown manager-ът stream-verify-ва и atomically export-ва извън
Compose complete manifest/candidate-cut-record-and-proof/transparency/
trust-capsule/projection closure, после прави second full read. Exact JCS
`release-history-index.jcs` е ≤16MiB с
≤10 000 sorted unique release rows и ≤1 000 000 sorted unique SHA-256 object
digests на release; original bytes са само regular content-addressed files под
`sha256/{first_two_hex}/{remaining_62_hex}`. Caller-held external record bind-ва
profile/release/manifest/bootstrap-SPKI/capsule digests; archive/transport-ът е
untrusted. Mutable alias/delete/overwrite, links/devices, rewrite, oversize,
unreferenced или partial closure reject-ват. Immutable retention е indefinite
и fresh isolated verifier без run private-key, dynamic DNS/TLS route или
control-plane access трябва да reverify-не fresh copy само от external record и
archive bytes; gate-ът не чака отделния 31-day listener/key-destruction horizon.
Иначе completion е blocked. Final 31-day tombstone plane остава отделен, освен
за manifest-referenced object.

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

Избраните product/framework линии, immutable upstream source snapshot-и и
protocol/profile inputs са фиксирани машинно в
[`baseline/versions.lock`](../../baseline/versions.lock) като
`ADOPTED_PRODUCT_FAMILIES` и `ADOPTED_FOR_SYNTHETIC_IMPLEMENTATION`. Този файл
е immutable canonical input за campaign candidate и не е output на feature или
foundation task. Exact implementation patch, binary/module checksum, image
digest и transitive graph се записват от owning task в разрешения
repository-owned implementation lock и в applicable native Gradle/npm/Swift/Go
lock преди първия build или active use. Lock-ът записва и точния digest на
консумирания `baseline/versions.lock`. Security patch update в същата линия е
reviewed task-local lock update; major/framework или canonical source/profile
смяна е отделна baseline/ADR промяна и full replan.

Имената на exact versions по-долу са приети target lines/candidates, не твърдение
за вече проверен immutable artifact. За конкретен executable slice статус
`PINNED` е допустим едва когато неговият owner-local implementation/native lock
съдържа проверими version/commit/digest/checksum, source и evidence references.
Глобалното `exact_pin_status = PENDING_IMPLEMENTATION_LOCKS` в canonical
baseline продължава да означава, че всички built artefact/production pins не са
затворени; то не обезсилва вече resolved и independently verified task-local
synthetic slice. Missing, placeholder или mismatched applicable local lock е
per-slice DoR/build/admission failure.

Release-grade completeness is machine-derived, not self-declared. Exact
`SYNTHETIC_E2E_V1` machine profile-ът фиксира седем owner-lock path-а с отделни producer и
release-acceptance задачи и седем Git-tracked path-specific JSON Schema файла.
Schema файловете са самостоятелни `OWNER_LOCK_SCHEMA` редове в индекса; така
remote verifier-ът не трябва да гадае path-specific полета или да има checkout.
`SYNTHETIC_E2E_V1` registry-то съдържа exact 38 `{component_id,path,activation}` реда: 29 active и
9 inactive. `SYNTHETIC_FULL_V1` има 39 total / 35 active / 4 inactive по explicit delta в [FULL machine profile](../../baseline/test-profiles/synthetic-full-v1.yaml). Всеки избран registry path има точно един tracked regular
`COMPONENT.yaml`, записан като RFC 8785 JCS JSON/YAML-1.2-JSON-subset с точно
петте machine fields и валидиран за exact selected profile/overlay от
`packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json`.
Common schema-ът няма remote refs/extra fields и е отделен
`COMPONENT_MANIFEST_SCHEMA` index row; в `SYNTHETIC_E2E_V1` всичките 38 active и inactive files са
`COMPONENT_MANIFEST` rows. В FULL exact set-ът е 39 manifests; active manifest-ът има `profile_id=synthetic-full-v1`, `execution_overlays=[SYNTHETIC_FULL_V1]` и поне един native lock. В E2E active manifest-ът има `profile_id=onboarding-synthetic-v1`, exact
`execution_overlays=[SYNTHETIC_E2E_V1]` и поне един normalized
`implementation_locks` native-lock ред, а inactive manifest-ът има празни
overlay/lock списъци и profile ID на избрания build. `APP-OPERATOR` is added active; `ADP-MATCH`, `ADP-PROVIDER-NOTIF`, `ADP-SCA`, `SVC-CATALOG` and `SVC-PREG` change to active; `ADP-RP-REGCERT-CA`, `ADP-QTSP`, `ADP-NOTIF` and `SVC-WUS` stay inactive. Missing, unknown, duplicate, mixed-profile или self-activated inactive
component fail-ва closed.

B10 сканира само root direct children и изрично изброените recursive
Git-index prefixes за recognized package-manager/custom lock имена.
`baseline/`, `automation/`, `backlog/`, `docs/`, `upstream/` и `.git/` са
изключени, а седемте fixed owner paths винаги се класифицират само като
`OWNER_IMPLEMENTATION_LOCK`, дори basename-ът им да прилича на native lock.
Final set-ът е exact union на седем owner locks, седем owner schemas, common
component schema, всичките 38 `SYNTHETIC_E2E_V1` component declarations и recognized native
locks: точно 53 fixed rows плюс de-duplicated native set. Ако inherited seven-owner-lock index е приложим към FULL, неговите 39 manifests дават 54 fixed rows; това не връща E2E release tail като FULL UI/final prerequisite. Classification
precedence е owner lock → owner schema → component schema → registry manifest →
native lock. Всеки path е normalized
repository-relative UTF-8, tracked regular file и се среща веднъж с един kind;
symlink, path escape, absent declaration, unregistered lock или conflict
reject-ва. Shared workspace locks се de-duplicate-ват без ambiguous task owner
в release index-а. Owner/schema/component map-ът остава в machine profile-а.

| Статус в този документ | Значение |
|---|---|
| `SELECTED` | Единственият project baseline за нова имплементация. |
| `SELECTED EU FORK` | Форкваме pinned EU application/service и поемаме hardening и maintenance. |
| `SELECTED EU DEPENDENCY` | Консумираме pinned EU library; не копираме source без причина. |
| `REFERENCE ONLY` | Четем code/tests/flows, но не го включваме в production runtime. |
| `EXTERNAL CONTRACT` | Технологията от наша страна е избрана; външната институция/provider остава извън project ownership. |

`Q-02` е решен чрез
[`DEC-002`](../governance/decisions/DEC-002.md): observed exact EU commits са
implementation source baseline-ът, а licence graph, security, native locks и
hardening се затварят за всеки използван slice. Това не означава,
че поддържаме резервна собствена реализация на същата функция или
че source snapshot-ът е production approval.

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
| PID and attestation issuer codebase | [`eudi-srv-pid-issuer`](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer) | Един `SELECTED EU FORK`, не два forks. SYNTHETIC_E2E_V1 modules са PID plus exact narrow PoA `CTR-026`; generic EAA/PuB-EAA/QEAA modules/routes are excluded and retain only schemas/no-route fixtures; FULL DEC-022 adds a separate synthetic-generic-attestation-v1 membership module with immediate/deferred/batch-of-two/reissue and common catalogue, preserving exact PID/PoA branches. Real EAA/PuB-EAA/QEAA authority stays promotion-gated |
| Verifier endpoint | [`eudi-srv-verifier-endpoint`](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint) | `SELECTED EU FORK` |
| Trust validator core | [`eudi-srv-trust-validator`](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator), [`eudi-lib-kmp-etsi-1196x2`](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2) | validator module `SELECTED EU FORK/DEPENDENCY`; active project-owned `SVC-TRUST` добавя generated-root validation, immutable archive and signed publication. External fetch/quarantine/LoTE verification belongs only to a separately promoted source worker and is absent from the active process/image/credential/egress set |
| Credential/status validation | [`eudi-lib-jvm-trust-manager-kt`](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt), [`eudi-lib-kmp-statium`](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-statium) | `SELECTED EU DEPENDENCY` в `SVC-VAL` |
| Issuer ABCA | [`keycloak-client-attestation-auth-ext`](../../upstream/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext) | `SELECTED EU FORK` в issuer authorization-server boundary на `SVC-PID/SVC-ATTEST`; experimental fail-open behavior се премахва |
| EU interoperability tests | [`eudi-itb`](../../upstream/eu-digital-identity-wallet/eudi-itb) | isolated test-only dependency за приложимия EU conformance profile |
| EU test scenarios | [`eudi-doc-testing-application`](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application) | `REFERENCE ONLY`: reuse на feature scenarios/fixtures, без Serenity/Cucumber/Selenium/Appium/BrowserStack runtime или workflow |

Narrow PoA reuse-ът е wrapped от exact project authorization saga, не от
generic issuer refresh semantics. Initial PID authorization създава отделен
protected P-256 DPoP family key и връща rotating refresh token, inactive до PID
pair activation, expiring at teardown and scoped only to PoA. Всеки epoch е
strict ATTEST standard unprotected empty Nonce Endpoint/fresh five-minute
`c_nonce` → fresh WIA plus 30-key-bound KA whose required `nonce` equals that
`c_nonce` → atomic refresh/access-token rotation → PID grant → one standard
ATTEST Credential Endpoint request returning 30 credentials in KA order; daily
добавя STATUS retirement след 120s.
Active request-ът има exactly one `proofs.jwt` entry, signed by
`attested_keys[0]`; protected JOSE header-ът съдържа точно
`alg,typ,jwk,key_attestation`, с `jwk=attested_keys[0]` като exact same
four-member public object само с `crv,kty,x,y` и без `alg,use,key_ops,kid`, и
`key_attestation=<exact KA>`, а body-то съдържа точно `aud,iat,nonce` със същия
`c_nonce` като KA. Missing/different nonce, extra protected/body member или
top-level/separate non-standard KA reject-ва. Non-active attestation-proof lane
следва същото nonce-bound-KA правило. Exact padded body pairs в order са
16KiB/16KiB, 64KiB/64KiB, 64KiB/32KiB, 16KiB/16KiB, 64KiB/1MiB и
32KiB/32KiB. Admitted-true initial normal traffic е five dedicated
one-stream connections, daily е six; false/unknown завършва след grant leg 4 с
four и е извън pool-consumption oracle-а. Nonce/WIA/token/grant ambiguity retry-ва
само на UTC minute boundaries, а retirement — на UTC five-minute boundaries.
Token Endpoint не приема expired WIA/KA; committed result replay-ва само до
earliest first-request+24h, teardown, pre-rotation refresh absolute expiry,
`WIA.exp` и `KA.exp`. Committed Credential body може да replay-не само в first
next UTC-minute slot, докато access token, KA, `c_nonce` и proof (`iat+60s`)
са valid и nonce state е unused или committed само към identical digest, със
fresh mandatory DPoP header. Initial-unsent
connectivity само arm-ва next UTC-five-minute slot; daily няма reconnect
catch-up. Initial per-leg gates са 150/120/90/60/30s преди nonce/WIA/token/
grant/credential; daily са 300/270/240/210/180s и retirement има допълнителен
30s gate. Един authenticated `invalid_nonce` before credential/status/grant
commit позволява точно един full five-leg restart след durable server cleanup и
wallet destruction на old nonce/WIA/KA/access/grant/proof/30 keys; пазят се само
current successor refresh token и dedicated DPoP key. Recovery connections са
извън normal 5/6; second nonce error, друг protocol error, old-material reuse
или липса на 150s initial/300s daily restart window terminates fail-closed.
Start cutoff-ите са strictly teardown−150s/−300s. Credential Endpoint никога
не приема expired access token/KA/nonce/proof; след единствения slot или expiry/
different binding fixed terminal outcome fail-ва run-а, delete-ва raw response
и invalidate-ва committed-unclaimed credentials. Няма recovery endpoint или
24h credential replay; token idempotency не съживява expired WIA/KA. След
teardown няма request/commit/replay и late access е terminal `GONE`.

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
  implementation те получават verified pins в owning Android implementation и
  native Gradle locks, които bind-ват immutable canonical baseline digest;
  преди release минават capability/security/API и physical-device matrix.
  Upgrade/replacement е контролиран dependency update с compatibility evidence,
  не неопределена бъдеща stable line.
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
- Това не премахва отделния `SYNTHETIC_TEST` device adapter от exact
  `SYNTHETIC_E2E_V1` manifest; `SYNTHETIC_FULL_V1` приема същия boundary с SDK 37 x86_64 KVM emulator qualification по `DEC-030`. Той следва същия `CTR-043` state/failure contract,
  carries `assurance_claim: NONE`, не се избира динамично и всяко негово
  присъствие в production artefact/configuration fail-ва admission.
- Wallet Provider production startup policy отхвърля unlocked/unverified boot,
  ignored certificate/leaf validity, disabled hardware attestation, software-only downgrade,
  Apple sandbox, missing freshness/replay/counter policy и всяка permissive Makoto
  toggle. Signed supported-device profile определя minimum hardware-backed
  Android Keystore with StrongBox when available или iOS Secure Enclave P-256
  with separate App Attest tier; unsupported/weak evidence не може да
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
  project `GetAttestationAttributes` port. `SYNTHETIC_E2E_V1` приема само approved `ADP-REG`/`ADP-IDPROOF` result с provenance;
  `SYNTHETIC_FULL_V1` допълнително приема generated `ADP-MATCH` result само по `synthetic-cross-border-match-v1` с exact transaction/profile/provenance binding;
  real matching sources остават promotion-gated; Keycloak дава само
  authenticated subject/scopes; admin user-attribute read и full `UserInfo` logging са absent.
- Random mDL и learning-credential factories/modules/routes/signing keys и default-on config са
  физически изключени от PID production graph/image. Startup fail-ва, ако enabled
  credential configuration няма approved rulebook и authentic-source port
  (`SYNTHETIC_E2E_V1` няма matching runtime; `SYNTHETIC_FULL_V1` допуска generated `ADP-MATCH` result само по `synthetic-cross-border-match-v1`; real matching sources остават promotion-gated),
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
- Ordinary PID използва exactly one still-valid one-process WIA за двете ordered
  formats. Всеки format има отделен fixed subflow: standard PID Nonce Endpoint
  → fresh nonce-bound single-target-key KA за same unissued key → standard
  Credential Endpoint с един exact JWT proof. Protected header-ът е точно
  `alg,typ,jwk,key_attestation`; `jwk=attested_keys[0]` е exact same public object
  само с `crv,kty,x,y` и без `alg,use,key_ops,kid`; body е точно
  `aud,iat,nonce`, и KA/proof nonce са equal. Един `invalid_nonce` рестартира
  само засегнатия three-leg subflow с new nonce/replacement KA/proof, без PAR,
  authorization, token или другия format. Second nonce error, expired WIA/
  access token или failure terminates и прилага partial compensation.
- PID issuance е idempotent PostgreSQL saga по request/grant/idempotency key. Status-slot
  reservation, per-request target-key state, signing, encrypted short-TTL result в `issuer-transient`,
  durable payload hash/status reference/outbox и terminal grant count имат изрични
  reconciled states. Retry връща същия persisted result или safe terminal outcome,
  никога нов credential/status slot. Crash tests покриват всяка boundary
  между reserve/sign/persist/outbox/consume и partial-pair compensation.
- PID deferred issuance е executable-disabled и в `SYNTHETIC_E2E_V1`, и в `SYNTHETIC_FULL_V1`: PID metadata не рекламира endpoint,
  route/process/state/credential/queue липсват и invocation reject-ва преди
  durable state. `InMemoryDeferredCredentialRepository` и server-side deferred
  substitute не влизат в active graph. `issuer-transient` остава само за
  изрично разрешените bounded synchronous payloads; cross-node, cluster-loss,
  restart, duplicate, expiry,
  rotation и canary non-persistence tests са release gates. Само отделният FULL generic domain по `DEC-022` допуска deferred issuance до 15 минути по `synthetic-generic-attestation-v1`, със собствен bounded state; PID/PoA договорите не се променят.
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
- Само бъдещ promoted real external status-mirroring profile може да добави отделен minimized
  `status-fetch-worker` с restricted external egress. `SYNTHETIC_E2E_V1` няма такъв image/process; `SYNTHETIC_FULL_V1` приема internal synthetic generic/PSP/provider status по отделни type/key/namespace policies,
  включително original signed PSP status, без external fetch worker, source credential, external egress или external-source state.
  Бъдещият worker приема само issuer/status sources, разрешени от exact
  promoted catalogue/trust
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
  offline trust/revocation adapter, който в active profile чете само generated
  signature- и freshness-validated `SVC-TRUST`/`SVC-STATUS` bundles. Няма active
  restricted-egress fetch worker; external-source prefetch е допустим само след
  отделна promotion. CRL disable-without-replacement, SSRF URL, missing или
  stale revocation material fail-ват validation closed.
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
  в `SYNTHETIC_E2E_V1` няма `SVC-CATALOG` runtime/source worker и resolution/validation използва само release-bound local
  PID/RP manifests и freshness-checked signed projections от `SVC-STATUS` и
  `SVC-TRUST`. В `SYNTHETIC_FULL_V1` catalogue runtime/source worker използва само exact release-bound internal fixtures, а clients приемат exact digest-bound catalogue snapshots; само external/authoritative source retrieval остава promotion-gated.
  FULL internal-fixture worker-ът прилага същите ограничени source controls; real-source workers остават отделно promotion-gated. Приложими са exact HTTPS source
  allowlist, DNS/IP/redirect, size, timeout, content-type, signature и quarantine
  controls. Missing/stale projection, untrusted URI/issuer/key/algorithm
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
  `DebugTree`/file logger или директно shareable raw diagnostic log. Active
  `SYNTHETIC_E2E_V1` няма support export; такъв може да бъде добавен само от
  бъдещ reviewed non-synthetic profile. Canary token,
  authorization-code, nonce, credential, presentation, QR и PII tests
  инспектират device logs/files, crash reports, support export и telemetry и
  fail-ват при payload leakage.
- Active mobile diagnostics са `synthetic-local-diagnostics-v1`: Android
  `ApplicationExitInfo` и iOS MetricKit могат да бъдат прочетени само локално за
  ephemeral test verdict без raw crash message/payload и се изтриват до 24 часа
  или края на test-а. Няма WorkManager/BGTaskScheduler upload, HTTPS/OpenAPI
  telemetry client, queue, ingest route, manual upload, remote support/export,
  analytics/crash SDK или stable installation correlation; active manifest,
  dependency/SBOM и packet/DNS tests доказват нула mobile diagnostic endpoints.
  Synthetic backend services продължават да изпращат отделни allowlisted
  operational signals в изолирания `OPS-OBS`. Бъдещ mobile ingest изисква нов
  Q-14 privacy/admission profile и не е скрит inactive runtime branch.
- Android/iOS wallet-core transaction-log persistence се заменя с project
  TS10-derived minimal projection: RP metadata/purpose, requested и presented
  claim **identifiers**, timestamp и typed outcome — никога claim values, raw
  request/response, VP token, CBOR/device response или session transcript.
  Upstream raw log builders/parsers не влизат в production graph-а; migration
  reprojects безопасните metadata и irreversibly deletes legacy raw columns/
  rows. Migration, retention, deletion и canary-value non-persistence tests са
  release gates.
- Android OpenID4VCI fork-ът запазва encrypted deferred-credential target
  design-а за real promotion. В `SYNTHETIC_E2E_V1` route-ът и capability
  implementation-ът са executable-disabled и извън campaign feature scope;
  допустими са само contract/schema model и negative no-route fixture/stub.
  FULL DEC-022 admits only synthetic-generic-attestation-v1 deferred ≤15m/no-backup state with pinned response-key lifecycle,
  decryption, zeroization and cross-platform fixtures before its G1 build; emulator key evidence is not hardware assurance. Until that branch is ready, an issuer/profile
  requiring deferred response fails closed without plaintext downgrade; real-provider deferred profiles remain promotion-gated.
- Android/iOS production forks забраняват `IgnoreSigned` issuer metadata. В `SYNTHETIC_E2E_V1` metadata resolution използва local manifests, без `SVC-CATALOG` runtime/source worker.
  В `SYNTHETIC_FULL_V1` clients приемат exact digest-bound catalogue snapshots; и в двата profiles issuer, authorization server, endpoints,
  algorithms, credential type/docType и keys трябва да съвпадат с exact
  release-bound local manifest за inherited E2E lane или exact FULL snapshot и signed/fresh `SVC-TRUST` projection.
  В `SYNTHETIC_E2E_V1` няма `SVC-CATALOG` runtime/source worker; в `SYNTHETIC_FULL_V1` той използва само exact release-bound internal fixtures. Само external/authoritative source retrieval остава promotion-gated;
  unsigned, invalid, stale или mismatched live metadata блокира flow-а, без
  direct metadata fallback. Static/runtime downgrade tests са release gates.
- iOS премахва arbitrary-issuer `autoRegisterVciConfiguration` и fallback-config cloning. В `SYNTHETIC_E2E_V1` няма `SVC-CATALOG` runtime/source worker и registration използва local manifests.
  В `SYNTHETIC_FULL_V1` catalogue runtime/source worker използва само exact release-bound internal fixtures, а clients приемат exact digest-bound catalogue snapshots. Normalized issuer URL/profile трябва да съвпада с
  exact release-bound unsigned local-profile manifest за inherited E2E lane или exact FULL snapshot и signed/fresh
  `SVC-TRUST` projection преди registration; FULL snapshot-ът е digest-bound към existing signed release manifest, без independent catalogue signer.
  Само external/authoritative source retrieval остава promotion-gated. Issued SD-JWT `iss` трябва да съвпада
  exactly с approved transaction issuer, а `x5c`/`kid`/`alg`/docType — с същия
  issuance profile; mismatch се reject-ва, никога warning. Malicious offer,
  redirect/normalization, wrong-issuer и valid-cert-wrong-issuer tests са release gates.
- Mobile status resolution в `SYNTHETIC_E2E_V1` използва local manifests, без `SVC-CATALOG` runtime/source worker; първо мапва issuer + status namespace към
  release-bound local manifest и signed/fresh `SVC-TRUST` policy. В `SYNTHETIC_FULL_V1` catalogue runtime/source worker използва само exact release-bound internal fixtures,
  а clients приемат exact digest-bound catalogue snapshots; само external/authoritative source retrieval остава promotion-gated. Project-owned и contract-approved
  mirrored namespaces четат `SVC-STATUS` projection/cache с type-separated generic/PSP/provider policies и original signed PSP status. Само future promoted real
  external-issuer profile може да разреши direct wallet fetch за namespace без mirroring contract, и то по
  exact pinned HTTPS source/trust/privacy profile, с ephemeral no-cookie client, без
  redirects, ambient credentials и fallback; arbitrary scheme/host/path, DNS rebinding,
  local-network и tracking source се reject-ват. Unknown namespace/profile е
  `STATUS_UNKNOWN`, не opportunistic fetch. Android verifier-ът anchor-ва whole `x5c`
  chain и issuer/algorithm/profile към signed trust bundle. iOS използва отделен
  status-issuer trust context/anchors, никога WRPAC/reader-access roots, и е production
  `.enforce`, никога `.warning`.
  Invalid/missing/stale/mismatched status trust дава explicit unknown/non-success,
  никога valid. Replacement-token, local-network и source-mismatch tests са gates.
- Physical-profile document/presentation/signing key use изисква OS-mediated fresh user
  presence според `DEC-004`/`DEC-023`: Android BiometricPrompt/Keystore authentication и iOS
  LocalAuthentication/Secure Enclave access control. `userAuthenticationRequired=false`, empty
  access-control flags и silent fallback не съществуват в production; unsupported
  device/capability блокира protected flow. Physical-device cancellation, timeout,
  lockout, background и key-invalidation tests са release gates.
- Mobile secure-area physical policy изисква hardware-backed Android Keystore,
  StrongBox когато е наличен, или Apple Secure Enclave P-256 с non-exportable
  keys според signed supported-device profile. Android software-only attestation и iOS
  `SoftwareSecureArea`/empty Secure Enclave access control не са fallback; unsupported
  hardware блокира protected issuance/presentation/signing capability.
- Active synthetic device signing използва generated PDF → PAdES Baseline B-B
  with ECDSA P-256/SHA-256 и отделен key от Wallet Unit/PID keys. Signed manifest
  избира точно една lane: physical-device hardware-backed non-exportable key с
  fresh OS authentication за всяка operation и само test-evidence assurance,
  или synthetic-adapter opaque non-exportable-through-contract test-key handle
  с deterministic fresh test authorization, `assurance_claim: NONE` и
  production reject. Runtime lane fallback е забранен. `CTR-044` управлява
  fresh-key CSR/PoP чрез one-time 256-bit challenge с TTL 5 минути и exact
  `bgow-project-wire-v1` target-key compact JWS binding към domain,
  `profile_id`, raw-DER `csr_sha256`, `request_id`, `run_id` и
  `certificate_challenge`; replay state е 24 часа, same binding
  връща same result, а conflicting binding се reject-ва. То управлява и
  identity-free ≤30-day leaf, fresh-key renewal, revocation and signed CRL. Synthetic
  certificate/root е non-qualified и final
  `SVC-VAL` result не може да бъде relabel-нат като timestamp, QES/QC, qseal,
  legal-effect или production claim.
  Rotation drill-ът stages fresh key/CSR/verified certificate as non-selectable,
  blocks new operations и waits maximum 120 s for all predecessor work to
  become terminal. Timeout destroys the staged key and sends an idempotent orphan
  revocation command when a certificate was issued, without partial cutover. One
  wallet-local atomic commit leaves exactly one successor handle plus a
  predecessor-certificate revocation-command outbox, then destroys/verifies
  absence of the old private handle. `PKG-TESTKIT` consumes predecessor/orphan
  commands idempotently, commits durable revocation plus its own CRL outbox, and
  completion evidence waits for a verified fresh CRL containing the predecessor
  serial. Selectable-handle/private-operation overlap is zero, but certificate-
  status convergence is bounded to 15 minutes: a prior unexpired cache may
  temporarily validate the predecessor until the fresh CRL. Because B-B has no
  trusted timestamp, validation after that CRL is `INVALID_REVOKED`, never an
  inferred pre-revocation signing-time success. Retry/crash recovery replays key
  deletion, revocation command and CA CRL work.
- Android Ktor/Coil и iOS URLSession/SDWebImage paths използват една shared
  hardened protocol-network policy: HTTPS only извън isolated fixtures, ephemeral
  no-cookie/no-ambient-credential client, transport-level connect-time DNS/actual-peer-IP
  validation за всеки request без preflight TOCTOU, deny на loopback/private/
  link-local/metadata addresses, redirect revalidation, 5-second
  timeout и exact content-type/byte limits. OpenID4VP `request_uri` е до 256 KiB и се
  приема само след JAR/client/RP trust binding; не се central-proxy-ва.
  Active synthetic profile не визуализира изображения от issuer metadata и не
  извлича issuer/RP/verifier logo/display ресурс: route-ът за metadata images
  чрез Coil/SDWebImage отсъства, а UI показва само вградения неутрален графичен
  заместител. Точният SHA-256 хеш на ресурса е посочен в точния неподписан
  локален PID/RP манифест, сериализиран по RFC 8785 JCS в UTF-8 без BOM, а
  SHA-256 хешът на точните байтове на самия вграден манифест е обвързан в
  подписания манифест на изданието. В `SYNTHETIC_E2E_V1` няма активна каталогова услуга/source worker и clients използват local manifests; в `SYNTHETIC_FULL_V1` catalogue runtime/source worker използва само exact release-bound internal fixtures, а clients приемат exact digest-bound catalogue snapshots.
  Само external/authoritative source retrieval остава promotion-gated; няма independent каталогов подписващ компонент или ключ и в двата profiles. Packet test-ът изисква zero image fetch for
  `https:`, `data:` и embedded metadata values. Бъдещо image rendering изисква
  отделен reviewed HAIP profile, който покрива целия разрешен SVG+PNG и
  `data:`+`https:` surface с origin/digest, SVG active-content/external-reference,
  MIME/size/dimension/decompression/redirect/DNS/IP и tracking controls; частичен
  PNG/JPEG/WebP-only path не се активира. QR/deep-link, LAN/metadata и redirect
  negative tests остават gates за останалите разрешени protocol fetches.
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
- Android/iOS build-ът в `SYNTHETIC_E2E_V1` получава exact release-bound local PID/RP
  configuration manifest, без `SVC-CATALOG` runtime/source worker; в `SYNTHETIC_FULL_V1` clients приемат exact digest-bound catalogue snapshots от runtime/source worker само с exact release-bound internal fixtures.
  И двата profiles проверяват signed, versioned `SVC-TRUST` bundle с pinned `OPS-KEYS` public key и unsigned manifest/snapshot digest чрез signed release manifest, без нов catalogue signer.
  Само external/authoritative catalogue source retrieval остава promotion-gated. Demo/dev flavors, `eudiw.dev`, `r45_staging`, test roots,
  mock issuer/WP/QTSP/TSA и embedded demo rQES configuration са изключени
  от production artefact-а. Static release scan доказва липсата им; missing,
  invalid или stale bundle блокира affected flow, без test fallback.

## 4. Един application и data baseline

### 4.1 Mobile build и distribution

Активният `SYNTHETIC_E2E_V1` distribution profile е
`synthetic-release-manifest-v1` и не зависи от mobile store:

- Android pipeline-ът произвежда exact APK и го подписва чрез digest-bound
  one-shot `apksigner` operation с run-scoped P-256
  `android-synthetic-apk-signer` key от `synthetic-key-provider-v1`. Harness-ът проверява
  digest, application ID, `versionCode` и signer continuity, след което прави
  clean install и in-place upgrade с `adb`. Compatible rollback се изпълнява
  само за exact manifest-listed non-blocked version със същия signer.
- iOS pipeline-ът на qualified macOS/Xcode runner произвежда exact deterministic
  uncompressed POSIX ustar `.app.tar` bytes. Harness-ът проверява artifact
  digest, normalized ustar headers/order/modes, safe paths/symlinks, extracted
  tree, bundle/version/build/architecture/entitlements и чак след safe extraction
  в new empty directory подава verified app root към `simctl`. Отделната
  physical-device lane използва exact Xcode-exported `.ipa` bytes,
  development/ad-hoc signed с exact Apple-issued certificate/provisioning
  profile в ephemeral non-synchronizing runner Keychain, и проверява one
  `Payload/*.app`, safe paths, nested code, device scope и entitlements преди
  install. Simulator ustar path encoding допуска name≤100 UTF-8 bytes и
  prefix≤155, избира unique longest valid prefix преди slash (иначе rejects) и
  завършва с точно два 512-octet zero blocks без trailing bytes. Нито една lane
  няма App Store/TestFlight семантика.
- Run-specific `run_suffix` е всички 32 lowercase-hex nybbles на decoded
  16-octet `run_id`; application-ID segment-ът го prefix-ва с `r`. Android IDs са
  `bg.openwallet.synthetic.r{run_suffix}.wallet` и `.verifier`, а iOS bundle ID е
  `.wallet`. Version е strict numeric `major.minor.patch` (components 0–999,
  canonical no-leading-zero grammar), build ID е canonical decimal
  1–2,100,000,000. Cross-run in-place upgrade/rollback е забранен.
- Claimed HTTPS OAuth callbacks са exact
  `https://wallet.bg-open-wallet.test/oauth2/android/callback` и
  `/oauth2/ios/callback`, със release-digest-bound `assetlinks.json`/AASA.
  Android manifest-ът има exact exported `autoVerify=true` filter. Преди OAuth
  manager-ът инсталира verified synthetic transport root в OS trust store на
  dedicated emulator/managed test device, конфигурира run split DNS, рестартира
  domain-verification service, изпълнява
  `adb shell pm verify-app-links --re-verify <exact-run-package>` и допуска flow
  само ако `adb shell pm get-app-links <exact-run-package>` е `verified` за exact
  host. Generated app Network Security Config не е trust за OS domain verifier.
  iOS entitlement-ът е exact
  `applinks:wallet.bg-open-wallet.test?mode=developer`; app-ът е development-
  signed, Developer Mode е enabled и AASA се fetch-ва direct от origin без Apple
  CDN. Manager-ът provision-ва същия root в simulator/managed-device system
  trust store и run split DNS и изисква successful OS associated-domain fetch и
  open към exact app преди OAuth. App-level `SecTrust` custom anchor не е trust
  за OS AASA fetch. Association response-ите са unauthenticated GET 200/no-
  redirect exact bytes, а teardown премахва OS CA, split DNS, domain-verification
  state, developer-mode test profile и app (или унищожава ephemeral device).
- Android/iOS owner locks са immutable stable pre-build/pre-sign inputs и се
  freeze-ват преди първия platform build/sign operation. Единственият
  authoritative MobSF row идва от accepted `.02`
  `scripts/build/toolchains.lock.json` и pin-ва exact image, policy, config,
  no-shell command, rule-data и normalized-result schema; двата mobile locks го
  копират JCS byte-identically, без зависимост помежду си. Final APK/IPA bytes,
  randomized native signatures, findings, install/test/cleanup evidence и
  source commit никога не влизат в тези locks. `.45` ги генерира наново от exact
  candidate C и издава отделни content-addressed DSSE qualification results,
  които native signature evidence bind-ва.
- Android pre-build lock-ът bind-ва точно два source-tree objects:
  `ANDROID_VERIFIER→apps/verifier` и
  `ANDROID_WALLET→apps/android-wallet`. Всеки object е exact JCS
  `{domain,source_id,root_path,entries}` върху Git-index regular files с
  normalized relative path, mode `100644|100755` и file digest; symlink,
  submodule, untracked input или swapped root reject-ва. Lock-ът налага exact
  Kotlin `2.4.0`, AGP `9.2.1`, Gradle `9.5.0`, Temurin JDK `21`, JVM target
  `17`, SDK 37/37/min29 и accepted `.02` distribution/tool digests. Qualified
  runner row сочи fixed Git paths
  `integration/mobile/android-qualification/qualification-harness-v1` и
  `device-policy-v1.jcs.json`, exact runner OCI closure и physical managed
  device; всички bytes се retrieval-ват по digest преди signer/device access.
  Final-C assessment първо издава независим raw
  `android-apksigner-verification-report-v1`, после Android DSSE qualification
  result, а накрая native signature evidence, което сочи result-а. Result-ът
  никога не сочи последното evidence и затова digest graph-ът е ацикличен.
- MobSF normalized-result schema е G1 contract в
  `packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json`,
  а отделният G1 request schema е
  `packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json`.
  `.02` не ги дублира, а pin-ва двата exact path/digest чифта редом със своите
  policy, config, command и rule-data files. Config-ът има exact Android/IPA artifact
  map, explicit raw→normalized severity rows, all-pinned-rules enabled,
  zero disabled rules и bounded byte/finding/1800s limits. Command-ът е exact
  no-shell `/opt/bgow/bin/mobsf-offline-assess` argv върху read-only rootfs,
  empty environment, network-none/loopback-only и fixed read-only artifact,
  assessment-request, accepted qualification lock, toolchains lock и
  trusted-time-proof inputs, write-only empty output и tmpfs work dirs. Request-ът
  bind-ва exact run/platform/artifact filename+digest, двата lock digests и
  authenticated `assessed_at`; wrapper-ът валидира всичко и копира digest-натия
  input в tmpfs с allowlisted `.apk`/`.ipa` extension преди local scan. Rule-data pin-ва всеки container
  rule file и explicit rule/platform/severity row. `SYNTHETIC_E2E_V1` допуска
  zero allowlist rows: всеки Critical/High/Medium/Unknown finding fail-ва,
  вместо post-scan exception. Normalization има exact platform/artifact map,
  request digest, byte-identical authoritative MobSF row от accepted platform
  и toolchains locks, structured location object, domain-separated finding ID,
  recomputed counts, literal `outcome=PASS` и separate acyclic redaction
  evidence; wrong tool row или non-PASS никога не стига до platform DSSE/native
  evidence, а raw report bytes се унищожават преди publication.
  Manifest/config/all layers на MobSF image-а,
  статичните input files и за всеки от трите release artifacts exact request,
  time proof, normalized result и redaction evidence се публикуват
  content-addressed и се пазят indefinite за offline replay. Самата physical
  IPA остава само на protected mTLS path.
- signed `.test` manifest-ът bind-ва `source_commit`, един
  `artifact_set_digest`, `implementation_lock_index_digest` и
  `candidate_cut_record_digest` за exact
  content-addressed pre-RC lock index, monotonic sequence, minimum/blocked
  versions и exact compatible rollback set. Candidate-cut record-ът се създава
  едва след като exact C съществува, с нов trusted-time proof, и bind-ва C,
  accepted run context, frozen index и exact fresh vulnerability-feed bundle.
  Нито record/manifest bytes влизат в C, нито record-ът сочи manifest-а, така че
  няма Git или digest self-reference. Index row-ът е само exact
  `path`,`sha256`,`lock_kind`; fixed owner/schema map, exact component registry
  и Git-tracked discovery доказват пълнотата repository-side. Exact baseline,
  owner schemas и всички indexed lock bytes се публикуват на същия
  digest-addressed object endpoint. Всяко artifact provenance има точно два
  ordered SLSA ResourceDescriptor реда с exact fields `{uri,digest}`: първо
  `git+https://github.com/todorkolev/bg-open-wallet.git@{source_commit}` с
  exactly `{gitCommit}`, после
  `https://updates.bg-open-wallet.test/objects/sha256/{implementation_lock_index_digest}`
  с exactly `{sha256}`. `name`, `content`, `downloadLocation`, `mediaType` и
  `annotations` са забранени; няма implementation-defined “relevant” subset.
  Unsigned RFC
  8785 JCS artifact
  set-ът има exact 21
  UTF-8-ordered rows за 20 active families; всеки row bind-ва exact stored
  artifact, CycloneDX SBOM, DSSE provenance и signature-evidence bytes. Всеки OCI
  row bind-ва точно един top-level single-platform
  `application/vnd.oci.image.manifest.v1+json` descriptor и complete digest-only
  closure от точно един config и всички негови layers. Image index и nested
  child manifest са забранени; manifest-ът е schema 2 без `artifactType`/`subject`.
  Config descriptor-ът е exact `application/vnd.oci.image.config.v1+json` и
  duplicate JSON member се reject-ва. Config-ът pin-ва linux/amd64 без variant,
  user `65532:65532`, exactly-one entrypoint `/opt/bgow/bin/entrypoint`, empty
  `Cmd`, working directory `/opt/bgow`, empty `Env`/history, no other runtime
  member и exact four labels for source revision, version, artifact ID и active
  local-profile digest. `rootfs.diff_ids` има exactly one ordered SHA-256 на
  exact uncompressed tar stream за всеки manifest layer. Stream
  decompression-ът прилага per-layer/closure bounds и проверява safe
  ordered OCI changeset: only relative UTF-8 paths/standard in-root whiteouts,
  no escape, conflicting duplicate/type, special file, setuid/setgid или
  world-writable entry. Entrypoint-ът е root-owned regular 0555 non-symlink,
  а byte-identical unsigned RFC 8785 JCS active local profile manifest-ът е
  root-owned regular 0444 non-symlink в
  `/opt/bgow/profile/active-local-profile-manifest.json`. Manifest-ът,
  config-ът и всеки layer се проверяват по `sha256`, declared size, allowed media
  type и exact response bytes, а tag, foreign/non-digest URL и missing/extra/
  unlisted blob се reject-ват.
  Wallet-ът валидира и прилага policy-то, но harness/OS извършва installation;
  endpoint/manifest-ът не е store, package transport или self-update mechanism.
  Unsigned/stale/chain-broken manifest, digest/signer/profile mismatch,
  below-minimum/blocked version и unlisted rollback fail-ват closed.
  Всеки от петте current signed chain heads (RP registry, trust, release,
  PID status snapshot и trusted time) има exact 24-hour signed validity и
  current compact-JWS response limit 262,144 bytes. Unchanged release policy
  still publishes a normal chained successor ≤720 min
  with the same version/build/source-commit/artifact-set/implementation-lock-
  index/candidate-cut-record identity, but only after a new Rekor checkpoint
  binding and new 2-of-3
  witness bindings. Missed heartbeat never reuses or
  extends old bytes; clients reject at expiry and recover through the exact
  expired head. RP registry/trust/PID snapshot/trusted-time use the same contract
  with ≤15-minute heartbeat and immediate authorized-content-change successor.

  Преди подписването на всеки manifest sequence publisher-ът създава една
  immutable content-addressed RFC 8785 JCS
  `release_verification_trust_capsule` (≤1 MiB). Тя съдържа само exact
  bootstrap JWS, неговия SPKI digest, exact initial trust projection, exact
  required-head sequence/digest/compact JWS, следните девет
  UTF-8-ordered exact
  release key IDs — `release-manifest-signer`,
  `transparency-log-c2sp-note-signer`, `transparency-log-signer`,
  `witness-audit`, `witness-audit-c2sp`, `witness-independent-review`,
  `witness-independent-review-c2sp`, `witness-release-operator` и
  `witness-release-operator-c2sp` — и
  `created_at=manifest.issued_at`. Всеки intervening trust projection е отделен
  immutable content-addressed compact-JWS object≤262 144 bytes, изтеглян
  назад по `previous_digest` и проверяван напред от sequence zero до
  required head; никога не се embed-ва целият chain в capsule-а. Manifest-ът и
  transparency bundle-ът bind-ват
  SHA-256 на exact capsule octets. Verifier-ът приема trust anchor само като
  independently durable expected bootstrap-signer SPKI digest от caller-а —
  capsule content или unauthenticated discovery никога не е self-authenticating.
  Expired bootstrap/projection material в capsule-а служи само за historical
  signature/namespace/sequence/digest/signed-time key-interval verification и
  никога за current install/update/policy/runtime decision.

  Status root/четирите WIA/KA/PID/PoA leaves и trust/time public key
  history са exact-valid `run_start`→planned teardown+31d, maximum61d.
  Status JWT е `exp=iat+2678400` с `ttl=900`; TTL е refresh authority, а
  LOW/ELEVATED 24h/1h presentation freshness е отделна. В exact
  teardown second SVC-STATUS/SVC-TRUST freeze-ват allocation/issuance/
  reactivation, build/sign/persist/expose-ват all-invalid final lists с
  unchanged decoys, one PID snapshot и one trusted-time anchor, след което
  един final trust-projection successor bind-ва всеки digest. Всички
  final `iat`/`issued_at` са exact teardown и всички `exp`/`expires_at`
  са teardown+31d. One CAS from exact predecessor е единственият
  public atomic commit и се допуска само след като всички references са
  durable/fetchable. Consumer-ът commit-ва complete projection-bound set
  или пази prior complete unexpired state. След commit няма successor,
  status mutation, signing, allocation, issuance, reactivation или nonidentical
  republication; exact stored bytes replay-ват под policy-sealed custody, която
  се унищожава at expiry. Identity mappings се изтриват до 24h. Early
  shutdown пази само anonymous prepare/sign/publish plane до original
  horizon; partial/missed exact-second CAS fail-ва closed без backdating.

  Всеки recovered release-manifest sequence, including unchanged heartbeat и
  compatible rollback target, има един immutable exact RFC 8785 JCS
  transparency bundle at
  `/synthetic-e2e-v1/{run_id}/transparency/by-manifest-sha256/{sha256-of-exact-compact-manifest}.json`.
  Bundle-ът е ≤4 MiB, digest-bind-ва exact recovered compact JWS и съдържа
  exact project checkpoint JWS, external Rekor C2SP note/inclusion proof и 2 или
  3 UTF-8-ordered unique witness rows от allowlisted domains. Всеки row
  bind-ва project witness JWS и external OmniWitness cosignature; поне 2
  distinct valid domains са mandatory. External note използва отделния
  `transparency-log-c2sp-note-signer`, C2SP type `0x02` ECDSA P-256/SHA-256 и
  exact run-scoped checkpoint key name; трите external witness keys са
  `witness-{domain}-c2sp`, C2SP type `0x04` timestamped Ed25519, с exact
  run/domain key names. Те са различни logical keys/private objects от project
  checkpoint/witness JWS signers и се resolve-ват от exact trust-projection key
  version, valid respectively at signed `integrated_at`/`witnessed_at`; exact
  signed-note/checkpoint/cosignature revisions and hashes са pinned в machine
  profile-а.

  Verifier-ът parse-ва exact note origin, canonical tree size и root hash и ги
  сравнява с project checkpoint JWS; всяка cosignature е върху същите exact note
  bytes и нейният uint64 timestamp е равен на project `witnessed_at`. Прилага се
  `manifest.issued_at ≤ integrated_at ≤ every counted witnessed_at ≤
  manifest.expires_at`; всяко external/project signed time е вътре в exact
  inclusive/exclusive key-version signing interval и в run horizon-а. Complete
  two-domain quorum и immutable bundle трябва да са durably stored не по-късно
  от `manifest.issued_at+15m` и винаги преди expiry; publisher CAS-advance-ва
  current release head само след това. Missing intermediate bundle, wrong path/
  manifest/external-byte/key-name/key-ID/time digest or binding, duplicate domain
  или quorum failure rejects цялата recovered chain без accepted-history/head
  advance.
  Successor tuple semantics са XOR: policy-only successor пази exact prior
  `(version,build_id,source_commit,artifact_set_digest,
  implementation_lock_index_digest)`, а artifact-changing successor променя
  artifact digest-а, bind-ва exact source/lock index и задължително increment-ва
  strictly и version, и build ID; source-only, lock-only, version/build-only и
  друг partial change reject. Compatible rollback resolve-ва complete tuple-а
  към най-ранната accepted origin sequence — sequence zero или exact
  artifact-changing successor — и нейния original verified transparency bundle;
  по-късен policy-only/heartbeat със същия tuple е само chain/policy evidence и
  никога не става втори artifact origin или bundle selector. Valid signature/chain/time/profile/run/
  transparency/schema приема policy head-а отделно от artifact
  admissibility. Затова valid policy-only head може изрично да block-не
  current version или да зададе future minimum; client-ът приема head-а,
  но влиза в explicit `KILLED` state и блокира install/update/run,
  докато later valid policy-only restore или admissible artifact successor не
  възстанови policy-то. Kill/restore никога не е unsigned/local override.

  Complete content-addressed closure — implementation-lock index, exact
  baseline, всички indexed lock bytes, artifact set, всеки transitive artifact,
  SBOM, provenance, signature evidence, OCI config и layer — остава
  byte-identical и retrievable докато unexpired accepted manifest сочи head или
  compatible rollback tuple. Delete може да започне само след по-късния от
  planned teardown+31d и maximum expiry на всички accepted referencing
  manifests, и след като нито current head, нито rollback policy сочи tuple-а.
  Cache-Control не е retention authority; partial/early garbage collection е
  забранен, а public manifest/checkpoint/proof/cosignature и bound
  release-verification trust-capsule D0 history се пази byte-identical и
  retrievable безсрочно.

Тези lanes дават само synthetic engineering evidence и не твърдят Google Play,
Play App Signing, App Store, TestFlight или production distribution. Следващият
production design остава promotion-only и не блокира feature implementation:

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
докато BGOW-001.49 ги провери и запише в
`integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json`
и `Package.resolved`, bind-нати към immutable canonical baseline digest; main
app deployment target-ът е iOS 17. Upstream
identity-document-provider extension code може да остане source reference, но
target/entitlement/entry point са executable-disabled и отсъстват от active
archive по `DEC-023`. Credential-free self-hosted
macOS 26.4 builder изпълнява tests и `xcodebuild archive CODE_SIGNING_ALLOWED=NO`
от exact source и публикува digest-bound unsigned `.xcarchive`; той няма
production Keychain, PKCS#12, App Store credential или upload право.
Independent verifier проверява source/lock/provenance, bundle/Mach-O layout,
липса на path/symlink escape, bundle IDs, requested entitlements и exact archive
digest. Едва тогава отделен egress-denied macOS release signer получава само
verified archive, pinned provisioning profiles и immutable export manifest —
никога repository, build scripts, DerivedData или package cache — и изпълнява
`xcodebuild -exportArchive`/`codesign` с manual pinned provisioning.

Apple Distribution signing е изрично ограничено platform exception. G1
материализира schema, required fields, owner и fail-closed rejection за
неразрешен Apple signing input, но не твърди, че несъществуващ issued artifact е
пинован или подписан. BGOW-001.49 е applicable qualification gate: exact
Apple-issued certificate public-key algorithm/parameters и certificate
signature algorithm се resolve-ват от реалния issued certificate и заедно с
DER/chain/EKU/Team ID/bundle/provisioning/entitlements binding се записват в
task-owned qualification lock. Project-assumed P-256, RSA или друг substituted
algorithm е забранен.

Този iOS qualification lock е exact RFC 8785 JCS≤1 MiB, без BOM/trailing
bytes, unknown/duplicate/null/float/empty/placeholder values. Той съдържа
canonical `run_id` и exact accepted release-run-context lock digest, fixed
profile/overlay/owner/status, current baseline digest,
точните toolchain и `Package.resolved` bytes, и exactly UTF-8-sorted
`codesign`, `otool`, `plutil`, `security`, `xcodebuild`, `xcrun` verifier rows,
плюс byte-identical authoritative `.02` `MOBSF` static-assessment row с exact
top-level OCI manifest, policy/config/command/rule-data/result-schema digests.
MobSF не се представя като Apple host verifier tool и не може runtime да
download-ва или подменя policy/feed.
Всички SHA-256 стойности са 64 lowercase hex; времената са RFC 3339 UTC
seconds `Z`. Certificate AlgorithmIdentifier се записва като dotted-decimal OID
и exact DER parameters (`ABSENT` или lowercase hex TLV); outer certificate и
TBS signature AlgorithmIdentifier bytes трябва да са identical. Qualification
lock-ът съдържа digest на independently reviewed, content-addressed official
Apple PKI source bundle и отделна DSSE review attestation. Bundle-ът включва
official-source URI/object digest и exact canonical-base64 DER bytes/digests/
SPKI/interval за bounded ordered anchors, retrieval-ва се content-addressed и се
пази indefinite; runtime network, runner-local или custom root discovery е
забранено. Публичната indefinite review DSSE съдържа само двете роли, fresh
review/bundle-scoped random opaque approval references, времена, protected
mapping digest и signed `distinct_approvers_verified=true`; тя никога не
съдържа устойчив hash или друг производен идентификатор на служител. Exact
issuer/subject mapping-ът се пази encrypted и access-controlled само в
`OPS-EVIDENCE` security-audit namespace за 180 дни, след което metadata,
ciphertext и per-object key се crypto-erase-ват. Code-signing chain-ът и
mobileprovision CMS signer/chain-ът завършват
в exact bundle anchor. Mobileprovision е embedded CMS `SignedData` с
`eContentType=data`, точно един `SignerInfo`, unique DER signed attributes и
задължителни `contentType`/`messageDigest`; lock-ът bind-ва exact CMS,
encapsulated plist, SignerInfo, signer и ordered chain digests.

Lock-ът bind-ва code-signing EKU, exactly-one equal
`TeamIdentifier`/`ApplicationIdentifierPrefix`, run-derived bundle ID, exact CMS
mobileprovision bytes, type/UUID/`CreationDate`/`ExpirationDate`, CMS signer и
chain. Тъй като explicit run-derived profile се provision-ва след като `.50`
вече е разкрил `run_id`, lock-ът съдържа `input_qualified_at` и digest на exact
trusted-time proof, чийто server time е равен на тази стойност. Profile
`CreationDate` и `notBefore` на всеки избран сертификат са
`<= input_qualified_at`, а profile, leaf, всички intermediates и anchor
покриват целия remaining accepted interval
`[input_qualified_at, context.expires_at]`; не се изисква невъзможното profile
да предхожда `.50 run_start` и lock-ът не съдържа guessed signing time.
За code-signing и CMS path-а verifier-ът приема точно една ordered, unique
leaf/signer-first верига до един reviewed anchor: всеки DER digest, child
issuer/parent subject и child signature съвпадат; leaf/signing key има
`digitalSignature` и code leaf има code-signing EKU; всеки intermediate е
`CA=true`, има `keyCertSign` и валиден path length; последният anchor е exact
reviewed self-signed root. Runner trust-store или alternate path не участва.
`DEVELOPMENT` означава
`get-task-allow=true` плюс nonempty `ProvisionedDevices`; `AD_HOC` означава
false, при двете `ProvisionsAllDevices` е absent/false. Device-scope JCS е exact
`{domain,run_id,device_ids_sha256:[...]}`; всеки device digest е SHA-256 на
exact JCS `{domain,run_id,device_id}` transient preimage, така че не е linkable
между runs. Array-ът е sorted one-to-one проекция на всички unique signed
`ProvisionedDevices`, без omission/addition, а отделният
`qualified_device_id_sha256` е member-ът за exact физическото устройство и
трябва да съвпадне с final install evidence. Profile entitlement digest
използва exact `{domain,entitlements}`, а всеки code-object digest —
`{domain,relative_path,entitlements}`; projection-ът допуска само NFC strings,
booleans, JSON-safe integers, arrays и dictionaries. Complete unsigned
`.xcarchive` code-object set под `Products/Applications/` се проектира
one-to-one към IPA paths чрез единствена замяна на leading prefix с `Payload/`;
остатъкът и case се пазят byte-for-byte, а unsafe/symlink/unmapped/duplicate path
reject-ва. Lock-ът съхранява sorted projected IPA paths и expected entitlement
digests; main path е точно `Payload/BGOpenWallet.app`.
Main app изисква exact application/team identifiers, `get-task-allow`,
keychain groups и един
`applinks:wallet.bg-open-wallet.test?mode=developer`; terminal wildcard се
разширява само за application/keychain prefix, effective arrays са
duplicate-free и се сравняват по описаната machine-profile set/order семантика,
а nested code няма profile-scoped/debug entitlements. Unknown effective key,
неочакван code object или authorization mismatch reject-ва. Private key,
PKCS#12, password, profile bytes и raw device IDs никога не се записват.
Exact development/ad-hoc IPA обаче е protected personal-security artefact,
защото embedded mobileprovision съдържа signed `ProvisionedDevices`. Plaintext
IPA никога не се публикува на `/objects/sha256/` и не влиза в public D0
release-history archive. Той се пази само като per-object encrypted protected
content-addressed object в `OPS-EVIDENCE`, достъпен през TLS 1.3 SPIFFE mTLS
единствено за exact iOS qualification runner/reviewer, с matching
run/digest/purpose, `private,no-store`, без CDN/shared/browser/disk cache,
plaintext temp, backup, export или hold extension. След по-късния от
teardown+31 дни и последния referencing manifest expiry ciphertext, metadata и
wrapped DEK се изтриват и crypto-erase-ват. Публични и indefinite остават само
IPA digest, SBOM, provenance и redacted signed qualification/native evidence;
public lookup на IPA digest връща същия constant-not-found като неизвестен
digest, без existence oracle.
Certificate/private-key identity се пази като password-encrypted
PKCS#12 secret в HSM-sealed OpenBao, получава се само с four-eyes one-shot
release credential и се импортира в нов non-synchronizing ephemeral Keychain
с `codesign`-only ACL. След export signer-ът унищожава Keychain, PKCS#12 bytes и
password и доказва cleanup преди да върне signed IPA digest/evidence. Gate-ът
проверява certificate chain, Team ID, validity, pinned SHA-256 fingerprint,
exact pinned issued public-key/signature algorithms, provisioning-profile
binding, final entitlements и
`codesign --verify --strict` върху archive и exported IPA. Това exception не
се използва за wallet credential keys, които остават в Secure Enclave.
След final-C signing `.45` издава отделен DSSE result, bind-ващ input-lock и
context digests, C, unsigned archive, exported IPA, verified in-run trusted-time
proof, exact qualified-device hash, complete sorted per-code-object
CodeDirectory/SuperBlob/leaf/entitlement rows, MobSF PASS, install/test и
cleanup digests. Native artifact evidence сочи
точно този result digest; output факт никога не се backfill-ва в pre-sign lock-а.

App Store Connect API `.p8` key-ът се импортира еднократно в purpose-bound
`OPS-KEYS` P-256 partition по ceremony, след което source file-ът се
унищожава. Отделният publisher генерира short-lived ES256 JWT чрез typed broker
API, изтегля pinned profiles преди signing и upload-ва само exact verified IPA
digest; нито builder-ът, нито signer-ът получава `.p8` или upload право.
Recovery е revoke/reissue с отделна certificate ceremony, не копие на active
identity. Four-eyes phased release, build-receipt reconciliation,
certificate/account compromise recovery и physical-device tests са mandatory
само за production promotion.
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

`APP-VERIFIER` започва от EU React shell-а. `APP-SELFCARE` и FULL-only `APP-OPERATOR` използват същия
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
  произходът им се записва в signed production deployment lock/manifest след
  applicable promotion, без feature task да променя canonical baseline;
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
  е qualified timestamp. Active profile не издава такъв и връща
  `UNSUPPORTED`; qualified timestamp може да се получава само през отделно
  promoted `ADP-QTSP`/QTSA profile;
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

Production release signing също е Cosign key-based: predeclared one-shot Cosign job в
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
| Application secrets | OpenBao 2.6.x integrated Raft + pinned `openbao-plugin-kms-pkcs11` | dynamic/short-lived credentials; plugin-ът е само за PKCS#11 auto-unseal/wrapping и няма general sign/CA/MAC/derive/encrypt/decrypt route |
| Active synthetic key operations | `synthetic-key-management-v1` selects `synthetic-key-provider-v1`: domain-isolated SoftHSM2 plus typed Kotlin `OPS-KEYS` broker; OpenBao 2.6.x/pinned plugin остава само seal/wrapping control | `OPS-KEYS` broker е единственият general cryptographic process, който load-ва PKCS#11 module и директно извиква exact non-seal domain token. Exact narrow persistent exception е pinned Nginx/OpenSSL3, който read/sign-ва само с isolated single-key `transport-tls-edge-signer` за TLS 1.3 `CertificateVerify`; отделният manager initializer/OpenBao exception достъпва само `openbao-seal`. Applications, wrappers и one-shot jobs имат само SPIFFE-mTLS typed opaque operations, без module/slot/token/PIN/private handle; active SPIRE използва broker-а и direct SPIRE CA PKCS#11 е production-only. Edge PIN-ът е отделен `0600` tmpfs secret само за edge process-а. P-256, Ed25519/`CKM_EDDSA`, ECDH и AES-GCM са purpose-bound; `CKA_EXTRACTABLE=false`, backup/export/snapshot/fallback prohibited, `assurance_claim: NONE` |
| Production key operations | project-owned Kotlin `OPS-KEYS` broker + isolated PKCS#11 profiles | application-ите използват typed mTLS API/opaque key ID; predeclared one-shot jobs в key zone получават direct short-lived PKCS#11 access; edge Nginx TLS и SPIRE CA KeyManager са двете narrow persistent exceptions с отделни HSM roles/partitions; backend ключът остава в external certified HSM partition; QTSP rQSCD/QSCD е само зад `ADP-QTSP`/`EXT-QTSP` чрез CSC/SCAL/SAD |
| Keycloak continuous signing | project KeyProvider/SignatureProvider SPI → typed `OPS-KEYS` API | all three derived Keycloak images use non-exportable P-256/ES256 realm keys by opaque ID; no DB/JKS/file private key |
| SPIRE continuous CA signing | project Go KeyManager plugin → exact profile-selected `OPS-KEYS` CA bootstrap boundary | active uses only `spire-upstream-ca` in the `workload-identity` SoftHSM token with run-scoped bootstrap; production/Q-25 replaces that provider with direct CA-only certified-HSM partition, offline root, HA/failover and bundle overlap; no disk/memory CA key |
| Transparency continuous signing | project Go `crypto.Signer` adapter → typed `OPS-KEYS` API | Project checkpoint/witness JWS keys are P-256; external C2SP note key is distinct P-256 type `0x02`, and three distinct external witness keys are Ed25519/`CKM_EDDSA` type `0x04`. Rekor/Tessera and each OmniWitness domain use separate exact broker/HSM/policy/admin boundaries |
| Application authorization | Spring Security + typed Kotlin rules | няма втори policy language/runtime |

Active `SYNTHETIC_E2E_V1` key behavior е напълно материализирано в
[`OPS-KEYS`](../components/ops-keys.md): P-256/ES256 CA/signing/time/projection/
release/transparency/witness/evidence keys, P-256 ECDH transaction keys и
AES-256-GCM domain/record encryption keys имат exact owner, token, lifetime,
rotation overlap, revocation, destruction и recovery behavior. Crypto keys се
генерират само от OS CSPRNG; deterministic scenario seed никога не влиза в key,
nonce или salt generation. Загубен private/symmetric synthetic key не се
restore-ва: key/domain се заменя или run-ът се rebuild-ва. Certified HSM,
production roots/partitions, private-key backup/continuity и formal ceremony са
само Q-25 admission и не блокират synthetic engineering.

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

В active synthetic profile Cosign, Android APK, transparency wrappers и CSR
operations са digest-pinned predeclared one-shot calls през същия typed
`OPS-KEYS` broker и не могат да load-ват SoftHSM module, enumerate-ват
slot/token или да получат PIN/private handle. OpenBao plugin-ът няма general
sign/CA/MAC/derive/encrypt/decrypt API. Direct PKCS#11 one-shot job е допустим
само в отделния production/Q-25 profile. Broker-ът валидира type, purpose,
digest, approval/quorum и budget, изпълнява exact operation и записва result
evidence. Job-ът няма general
ingress/egress, не изнася key material и се унищожава след една operation.

Keycloak използва project-maintained KeyProvider/SignatureProvider SPI във всички
три derived images. Realm OIDC signing е P-256/ES256 с opaque key ID; private key
не се кешира. SPI-то пази само public JWKS и bounded signature-result cache,
batching е забранено, а broker/HSM outage сваля token issuance от readiness;
existing-token verification продължава с pinned public cache. Rotation публикува
old/new JWKS overlap за maximum token TTL + clock skew. Latency, HA, outage, overlap,
no-export и rollback tests са release gates. Realm-level JWE decryption не е enabled в
baseline-а; protocol components използват typed broker decrypt API с exact profile.

В active synthetic profile SPIRE server-ът използва project Go KeyManager
plugin към dedicated `workload-identity`/`spire-upstream-ca` bootstrap endpoint/token; manager-issued
run-scoped bootstrap credential е bound само към CA operations и се унищожава
след първия SVID. Synthetic root/intermediate са SoftHSM objects по exact
`OPS-KEYS` lifecycle и нямат assurance/offline-ceremony claim. Само production
Q-25 profile превключва същия narrow plugin към direct-PKCS#11 CA-only certified
HSM partition, offline root и host-bound encrypted systemd credential, издаден
с formal ceremony. И двата profiles нямат perpetual shared bootstrap secret.
Cold start, total trust-domain restore, missing/expired/revoked bootstrap credential, HA
leader/failover, intermediate rotation, federation-bundle overlap, HSM outage, no-export и
clean restore са задължителни tests. След SPIRE startup всички останали
workloads, включително broker-ите, преминават към normal SPIFFE SVID.

Rekor/Tessera wrapper-ът и OmniWitness wrapper-ът използват project Go
`crypto.Signer` adapter към същия typed API. Log domain-ът има различни private
objects за project checkpoint JWS и external C2SP note; всеки witness domain
има различни project P-256 JWS и external Ed25519 C2SP keys, без reuse между
двата artefact-а или между domains. Witness signing е в отделен `key-broker`
deployment, HSM partition, exact workload policy, administrators/quorum и
recovery domain от log signing; няма shared signing authority. Outage спира нов checkpoint/cosignature,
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
`OPS-KEYS` зоната използва **key-based**, purpose-bound key. Active synthetic
операцията е с `audit-dsse-signer` през typed `OPS-KEYS` broker, който единствен
извиква domain SoftHSM PKCS#11; OpenBao остава извън signing route-а: една `CURRENT`
version през run-а, без scheduled in-run replacement; compromise/expiry
invalidates/reseeds run-а. Bundle-ът е pinned. Единственият scheduled
online-signer rotation drill е за `trust-projection-signer`: sequence-zero
prepublish-ва единствения `NEXT` в exact `run_start`, а atomic zero-overlap
cutover е exact `run_start+24h` с nonzero successor interval преди teardown;
injected clock може да ускори test execution, но не компресира и не променя
authenticated signed timestamps. Offline root ceremony се изисква
само от production Q-25 profile. Няма Fulcio,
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
в protected PostgreSQL sequence + Ceph Object Lock custody boundary. Exact
physical iOS IPA е отделен protected object class, не public release object:
per-object AES-256-GCM DEK се wrap-ва само през typed `OPS-KEYS`, purpose-bound
mTLS access се одитира без profile/device bytes и retention controller-ът
извършва exact bounded delete + crypto-erasure. Същият protected boundary пази
180-дневния actual-workforce mapping зад unlinkable public Apple trust-review
approval references.

## 6. Матрица на project-owned компонентите — 38 в SYNTHETIC_E2E_V1, 39 в SYNTHETIC_FULL_V1

Всички редове са `SELECTED` в рамките на този canonical technology baseline.
Release profile може да остави capability disabled, но не избира втора
технология.

39 logical dossiers не стават 39 microservices. Бъдещият production target inventory, описан към parent `SYNTHETIC_E2E_V1`,
съдържа 20 application artefact families: три native mobile apps, петнадесет Kotlin OCI images
(`selfcare`, `verifier`, `wallet-provider`, `issuer`, `registry`, `assurance`,
`operations`, `adapter-worker`, `iam-controller`, `key-broker`,
`evidence-service`, `catalog-source-worker`, `trust-fetch-worker`,
`status-fetch-worker`, `validation-worker`) и два Go images (`transparency-log`,
`transparency-witness`). Това не е active build list. `SYNTHETIC_FULL_V1` вече активира internal-fixture `catalog-source-worker` и своите admitted modules/portal artefacts; само real external-source worker profiles остават promotion-gated.

Active `SYNTHETIC_E2E_V1` set е точно 17 families: същите три native apps,
дванадесет Kotlin OCI images (`selfcare`, `verifier`, `wallet-provider`,
`issuer`, `registry`, `assurance`, `operations`, `adapter-worker`,
`iam-controller`, `key-broker`, `evidence-service`, `validation-worker`) и
двата Go images. `catalog-source-worker`, `trust-fetch-worker` и
`status-fetch-worker` са изключени. Shared `registry`/`assurance`/
`adapter-worker` images включват само SYNTHETIC_E2E_V1 profiles от редовете по-долу;
SYNTHETIC_E2E_V1-disabled `SVC-PREG`, `SVC-CATALOG` runtime, `ADP-RP-REGCERT-CA`, `ADP-QTSP`,
`ADP-PROVIDER-NOTIF` и real `ADP-NOTIF` не добавят process profile, route,
credential, egress или state в `SYNTHETIC_E2E_V1`. `SYNTHETIC_FULL_V1` добавя active `APP-OPERATOR` и активира `ADP-MATCH`, `SVC-PREG`, `SVC-CATALOG`, `ADP-PROVIDER-NOTIF` и `ADP-SCA` само с internal synthetic peers по `DEC-030`.
Build/admission tooling derivира set-а чрез deduplication на execution-unit имената от active rows на exact selected overlay и fail-ва, ако
inactive row за този overlay materialise-не image или process profile; FULL delta не наследява E2E no-route disposition на активираните components.

`SYNTHETIC_E2E_V1` release artifact set-ът има различна byte-level cardinality: exact 20 active
release families са тези 17 application families плюс трите platform-extension
families (ABCA JAR, Keycloak `OPS-KEYS` provider JAR и SPIRE KeyManager plugin).
Те дават exact 21 ordered rows, защото единствено `ios-wallet` има два
channel-specific stored artifacts — simulator `.app.tar` и physical `.ipa`;
всички останали E2E families имат по един row. В `SYNTHETIC_E2E_V1` трите source-worker families остават inactive.
`SYNTHETIC_FULL_V1` активира `catalog-source-worker` само с exact release-bound internal fixtures и digest-bound snapshots, плюс admitted module/portal artefacts; FULL set-ът се derivира от неговите active rows/owner locks, без E2E 21-row ceiling. Real external catalogue/trust/status source retrieval остава promotion-gated.

Security-zone images са отделни, но всички Kotlin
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
    C["SYNTHETIC_E2E_V1: 38 total / 29 active / 9 inactive\nSYNTHETIC_FULL_V1: 39 total / 35 active / 4 inactive"] --> M["E2E: 3 native mobile families\n4 distribution artifact rows"]
    C --> K["E2E: 12 Kotlin OCI images\nFULL: internal catalogue worker + admitted modules"]
    C --> G["E2E: 2 Go OCI images"]
    C -. real external-source promotion only .-> F["3 external-source workers\ncatalog / trust / status"]
    K --> A["active adapter-worker image\nactive profiles only"]
    C --> X["3 platform extensions\nABCA + Keycloak signer + SPIRE KeyManager"]
```

### 6.1 Applications и services

| Component | Конкретна имплементация | Execution unit |
|---|---|---|
| [APP-AND](../components/app-and.md) | fork на EUDI Android UI + EUDI Android wallet/rQES dependencies; Kotlin 2.4.0/Compose, AGP 9.2.1, Gradle 9.5, JDK21/JVM17, SDK37/min29/Android10+; Room/DataStore/WorkManager and physical-lane hardware-backed non-exportable Keystore/StrongBox-when-available + fresh BiometricPrompt authorization; active generated-PDF PAdES Baseline B-B mechanics use signed-manifest exactly one lane, while the synthetic adapter exposes only an opaque non-exportable-through-contract handle with deterministic fresh test authorization, `NONE` assurance and production reject; `CTR-044` test-certificate lifecycle; no runtime fallback; SYNTHETIC_E2E_V1 CAP-001 is exact synthetic-signed APK verified/installed/upgraded by `adb` with `.test` manifest policy and no Play/store/self-update claim; exact release-bound unsigned local PID/RP profile plus signed issuer/trust/status artefacts and hardened network policy; explicit migrations/SQLCipher recovery, no destructive/software fallback, `FLAG_SECURE` | native Android app; SYNTHETIC_FULL_V1 uses SDK 37 x86_64 KVM emulator qualification, exact digest-bound internal catalogue snapshots and the DEC-013/DEC-022/DEC-026/DEC-027/DEC-030 admitted flows, without hardware/platform assurance |
| [APP-IOS](../components/app-ios.md) | fork на EUDI iOS UI + pinned wallet/OpenID/ISO/rQES Swift packages; Swift 6/SPM tools 6.2/Xcode 26.4 and iOS17+ main app; identity-document-provider extension disabled; SwiftUI, Keychain/Secure Enclave P-256 with separate App Attest and fresh LocalAuthentication in the physical lane; active generated-PDF PAdES Baseline B-B mechanics use signed-manifest exactly one lane, while the synthetic adapter exposes only an opaque non-exportable-through-contract handle with deterministic fresh test authorization, `NONE` assurance and production reject; `CTR-044` test-certificate lifecycle; no runtime fallback; SYNTHETIC_E2E_V1 CAP-001 is exact deterministic simulator `.app.tar` safely verified/extracted before `simctl` plus exact qualified-runner development/ad-hoc `.ipa` bytes, with `.test` artifact-set policy and no App Store/TestFlight/self-update claim; exact release-bound unsigned local PID/RP profile plus signed issuer/trust/status artefacts and hardened network policy; SwiftData migration/file protection/backup exclusion/recovery | SYNTHETIC_E2E_V1 native iOS app; SYNTHETIC_FULL_V1 core plus web rendering of SwiftUI screens, exact digest-bound internal catalogue snapshots and no native/platform claim |
| [APP-SELFCARE](../components/app-selfcare.md) | React SPA + Kotlin/Spring WebFlux BFF, server-side PostgreSQL session and WebAuthn holder/recovery boundary in `SVC-WP`; RP ID/origin/user-verification/one-use/short-expiry, anti-enumeration and rate limits; SYNTHETIC_E2E_V1 one operational unit and one-for-one successor only after terminal revocation; SYNTHETIC_FULL_V1 DEC-013 permits at most two independent units, each with fresh activation/keys and separate lifecycle, with replacement still terminal one-for-one and no SVC-WUS | `selfcare-service` image with bundled SPA |
| [APP-OPERATOR](../components/app-operator.md) | FULL-only React/TypeScript SPA + Kotlin/Spring WebFlux BFF modules behind Keycloak 26.6.2/OPS-IAM; five isolated module sessions/audiences, no shared business data, exact MAKER/CHECKER JWS and AUDITOR read-only | operator portal modules under `apps/operator-portal/`, WP-80; per-module identities/stores, no superadmin |
| [APP-VERIFIER](../components/app-verifier.md) | hardened fork на `av-web-verifier-ui`, който вижда само minimal server result и никога raw VP/credential; Android proximity fork с EUDI verifier core остава отделен ephemeral local path | SPA in `verifier-service`; separate native Android verifier app |
| [SVC-WP](../components/svc-wp.md) | fork на EUDI Wallet Provider; Kotlin/Ktor/Exposed-R2DBC/PostgreSQL; random opaque 128-bit account + WebAuthn bootstrap; activation verifies keystore/user-control and authorizes future attestation capability without issuing WIA/KA; exact TS3 1.5.2 ES256 15-minute one-process WIA and nonce-bound one-use KA are issued only inside later target-issuer-nonce-bound issuance; physical path uses pinned Warden Supreme 0.15.0 + Makoto 1.0.1 for Android Keystore/Apple App Attest; upstream Noop/MOCK/JWK-only runtime paths are absent, while a dedicated manifest-selected `SYNTHETIC_TEST` adapter implements the same contract with no assurance and is rejected outside synthetic profile; signing uses typed mTLS `OPS-KEYS`, never file JKS/application PKCS#11 | `wallet-provider` |
| [SVC-WUS](../components/svc-wus.md) | future delegated Wallet Unit Service target; active synthetic retains only contract schema/models and negative `CTR-025` no-route fixture | no active module/process profile, image endpoint, database/role, credential, queue/journal or state; future isolated profile only after separate promotion |
| [SVC-PID](../components/svc-pid.md) | fork на EUDI PID issuer, Spring WebFlux/R2DBC/PostgreSQL; owns `CTR-002` request-/credential-/wallet-key-bound activation and sends no account confirmation to `SVC-WP`; mdoc MSO signed/validFrom pins the one run-scoped DS-version activation timestamp with no in-run replacement; active source/proofing adapters are `synthetic-registry-v1`/`synthetic-proofing-v1` with `SYNTHETIC_ONLY` and no LoA claim; dedicated issuer Keycloak/ABCA; typed mTLS `OPS-KEYS`; durable DPoP replay state plus ≤15m encrypted/no-backup transient store; exported JKS/JWK/static Basic/application PKCS#11 and static `X-API-Key` fail startup | `issuer-service` PID profile |
| [SVC-ATTEST](../components/svc-attest.md) | SYNTHETIC_E2E_V1 executable scope is only exact `synthetic-proof-of-age-mdoc-v1` `CTR-026` in the issuer image. It issues a fresh five-minute `c_nonce` before the wallet obtains fresh WIA and 30-key KA whose required nonce equals it. The one standard Credential Endpoint request has exactly one `proofs.jwt` signed by `attested_keys[0]`; protected JOSE header exact `alg,typ,jwk,key_attestation` binds `jwk=attested_keys[0]` as the exact same four-member `crv,kty,x,y` public object with no `alg,use,key_ops,kid`, and the exact KA, body exact `aud,iat,nonce` binds the same nonce, and no top-level/separate KA is accepted. Exact profile/run/grant/ordered-30-key binding persists prepared credential/status/padded-response bytes, waits durable status association, then atomically commits the 30-credential set+grant consumption; same committed body replays byte-identically only in the first next UTC-minute slot while access token, KA, `c_nonce` and proof (`iat+60s`) remain valid and nonce state is unused or identical-digest committed. A later slot, expiry or conflict returns the fixed terminal outcome, fails the run, invalidates committed-unclaimed credentials and deletes raw response; there is no recovery endpoint or 24-hour credential replay. One authenticated precommit `invalid_nonce` permits at most one all-fresh five-leg restart after old request/grant/WIA/KA terminalization; second/other error fails closed. False/unknown stops after grant without a Credential Endpoint request. In SYNTHETIC_E2E_V1 every generic EAA/PuB-EAA/QEAA route retains only schema/models and negative no-route fixtures | SYNTHETIC_E2E_V1 narrow PoA issuer-service only, no generic runtime. FULL DEC-022 adds isolated non-qualified membership immediate/deferred/batch-of-two/reissue and catalogue/status branches under synthetic-generic-attestation-v1, with separate state/type/key and no real issuer authority |
| [SVC-VERIFIER](../components/svc-verifier.md) | fork на EUDI verifier endpoint; SYNTHETIC_E2E_V1 online SD-JWT VC path is `RP-SYN-EGOV-LOGIN`, while proximity mdoc `RP-SYN-AGE-CHECK` accepts only `age_over_18=true`; SYNTHETIC_FULL_V1 adds exact synthetic-browser-intermediary-v1 browser/DC-API, combined minimal PID+membership and named-intermediary branches with separate actor/request bindings and no intermediary persistence/outbox/retry; real RP/intermediary authority stays promotion-gated. In both profiles it owns raw remote response ingestion and returns typed minimal results; raw response is one-time/envelope-encrypted/≤15m/no-backup; signed RP projection is mandatory and no generic egress/credential URL fetch exists; offline LOW accepts signed cached material ≤24h with trusted time ±5m, hard-rejects stale/unknown and performs zero network/telemetry calls; request signing/decryption uses typed mTLS `OPS-KEYS`; trust-all/self-signed profiles are test-only | `verifier-service` |
| [SVC-RPREG](../components/svc-rpreg.md) | project Kotlin/Spring module; SYNTHETIC_E2E_V1 owns the signed/versioned/cacheable two-RP projection; SYNTHETIC_FULL_V1 extends it only with DEC-022 membership RPs and DEC-030 synthetic browser/combined/named-intermediary/TS12 payment-RP records, exact actor/purpose/attribute-or-predicate policy and registrar lifecycle/MAKER-CHECKER approvals. SUSPENDED blocks admission in both profiles; `NOT_APPLICABLE_SYNTHETIC` remains a test marker without legal approval; separate access CA, registration certificate disabled; Python EU service is reference only | `registry-service` |
| [SVC-PREG](../components/svc-preg.md) | FULL DEC-030 synthetic registrar/lifecycle/discovery/provider-status; SYNTHETIC_E2E_V1 retains only schema/no-route fixture | FULL isolated registry-service profile behind APP-OPERATOR/OPS-IAM with synthetic store/outbox; E2E no process/state; real national authority remains promotion-gated |
| [SVC-CATALOG](../components/svc-catalog.md) | FULL DEC-022/DEC-030 common namespaced catalogue snapshots with exact JCS/digest release binding; SYNTHETIC_E2E_V1 retains only unsigned embedded PID/RP manifests and no-route fixtures | FULL registry-service and isolated catalog-source-worker use only internal fixtures/authenticated provider projection; E2E no runtime/cache; no new signer/CTR-036 or authoritative TS11 source in either synthetic profile |
| [SVC-TRUST](../components/svc-trust.md) | active project-owned synthetic trust/time publisher, validator, archive and signed read projection; immediate content-change/≤15m heartbeat, durable single-writer due/chain recovery and exact one-use bootstrap signer terminal lifecycle; forked EUDI validator core + ETSI 1196x2; real Commission/national ingestion is promotion-only | active `assurance-service` trust profile; no active external-fetch process, image, credential or egress; isolated `trust-fetch-worker` exists only after promotion |
| [SVC-STATUS](../components/svc-status.md) | active project Kotlin/Spring synthetic owner-publish/read service + mandatory JWT/CWT verifier; each 16,384-entry list reserves exact 4,096 fixed decoys, allocates only among 12,288 UNUSED via random CAS and rolls over exactly at 9,216 assignments. PID publisher immediately or at ≤15m heartbeat exposes both complete new-epoch format-list sets then CAS-advances exact signed `STATUS_PID_PAIR_SNAPSHOT`; exact URI/JWS digests bind membership and consumers atomically commit only a complete equal-epoch snapshot/list/trust/CRL candidate. PoA retirement durably binds profile/run/generation/ordered 30 refs and atomically commits 30 invalidations+outbox+exact response; binding/bytes may remain internally through confirmation+24h, but HTTP replay is allowed only strictly before teardown and at/after teardown returns fixed padded terminal-gone without mutation. Presentation/later generations remain blocked until confirmation. Producer key is `CURRENT`; verifier also permits time-valid/fresh `RETIRED_VALIDATION_ONLY`; external mirroring is promotion-only | active `registry-service` status profile with durable retirement journal; no active external-fetch process, image, credential or egress; isolated `status-fetch-worker` exists only after promotion |
| [SVC-VAL](../components/svc-val.md) | Kotlin validation API + EUDI mdoc trust manager, Statium mandatory verifier, ETSI library and EU DSS; exact unsigned compiled/embedded validation policy is digest-bound by the signed release manifest; returns transient authenticated/request-bound `VALID`/`INVALID`/`INDETERMINATE`/`UNSUPPORTED` `CTR-011` reports for PID mdoc/SD-JWT VC, WIA, KA, trust/status, release evidence and active synthetic-signing PAdES Baseline B-B mechanics/`CTR-044` chain+CRL; SYNTHETIC_FULL_V1 additionally validates type-separated synthetic generic/PSP/provider status and the exact Multipaz/Longfellow AgeAtLeast18V1 proof profile, with immutable startup circuit cache and unresolved holder/status yielding INDETERMINATE/NON_PRODUCTION, never business-RP success; no signed validation projection, report cache or policy signer; QES/qseal/timestamp/preservation unsupported; no caller URL fetch/default report storage; ≤15m encrypted/no-backup large-job input | `assurance-service` API + separately minimized isolated `validation-worker` image/profiles from the same Gradle workspace |
| [SVC-TLOG](../components/svc-tlog.md) | Go service around Rekor v2 `rekor-tiles` POSIX/Tessera backend; active schema accepts only exact binary `release` manifest commitments. Every identity-adjacent type/call/queue/precomputation is absent by `DEC-008`; POSIX store is dedicated CephFS and admission/finalization journal is PostgreSQL | `transparency-log` active writer/read replicas with mandatory pre-promotion fencing |
| [SVC-WIT](../components/svc-wit.md) | pinned OmniWitness commit provides C2SP consistency/cosigning and embedded SQLite current state; wrapper enforces 2-of-3 distinct key/tenant/process domains, checkpoint ≤15m, duplicate-domain rejection and hard block on missing quorum/stale key/inconsistency/split view without emergency bypass; archive/gossip/finding and incident handoff remain independently testable | `transparency-witness`; synthetic domains prove mechanism, real organisations remain promotion evidence |
| [SVC-INCIDENT](../components/svc-incident.md) | Kotlin/Spring persisted state machine, rules, case/evidence references and outbox jobs | `operations-service` |

### 6.2 Adapters, packages и operations

| Component | Конкретна имплементация | Execution unit |
|---|---|---|
| [ADP-REG](../components/adp-reg.md) | Kotlin/Spring HTTPS/XML/JSON connector, schema/signature validation and PostgreSQL job state | isolated `adapter-worker` profile |
| [ADP-IDPROOF](../components/adp-idproof.md) | production-shaped Kotlin/Spring contract with active deterministic `synthetic-proofing-v1` adapter and `SYNTHETIC_ONLY` result; future real OAuth/OIDC/JAR/JARM/mTLS/SAML provider plug-ins remain G4/G5 admission | isolated `adapter-worker` profile |
| [ADP-MATCH](../components/adp-match.md) | FULL DEC-030 deterministic generated country-pair matching; SYNTHETIC_E2E_V1 only schema/no-route fixture | FULL isolated issuer-service module, exact MATCH only, no manual outcome/merge, bounded raw/replay state; E2E no runtime; real matching only after promotion |
| [ADP-RP-ACCESS-CA](../components/adp-rp-access-ca.md) | Kotlin EST/CMP/ACME/REST adapter, Bouncy Castle/EU DSS X.509 handling | isolated `adapter-worker` profile |
| [ADP-RP-REGCERT-CA](../components/adp-rp-regcert-ca.md) | future optional registration-certificate adapter; active synthetic retains only contract schema/models and negative `CTR-007` no-route fixture | no active process, image, endpoint, CA identity, credential, egress, cache or state; future isolated adapter only after promotion |
| [ADP-QTSP](../components/adp-qtsp.md) | future CSC/SCAL/SAD and preservation adapter target; active synthetic retains only contract schema/models and negative `CTR-012`/`CTR-041` no-route fixtures; EU mobile CSC code is reference/test input only | no active process, image, endpoint, provider credential, egress, queue or state; future isolated adapter only after `V1-B` promotion |
| [ADP-NOTIF](../components/adp-notif.md) | active contract is implemented only by the `PKG-TESTKIT` isolated `.test` synthetic mailbox; real SMTP/SMPP/e-mail/SMS/push/provider-REST plug-ins are future | no active `ADP-NOTIF` process/image/endpoint/provider credential or external queue; active queue/state belongs only to the bounded `PKG-TESTKIT` fixture |
| [ADP-INCIDENT-NOTIF](../components/adp-incident-notif.md) | Kotlin signed authority-notification adapter; no assumed unofficial transport | isolated `adapter-worker` profile |
| [ADP-PROVIDER-NOTIF](../components/adp-provider-notif.md) | FULL DEC-030 pinned synthetic TS2 client/ETag/idempotency/reconciliation; SYNTHETIC_E2E_V1 only schema/no-route fixture | FULL isolated adapter-worker with own identity/outbox and internal PKG-TESTKIT receiver; E2E no runtime/state; real Commission endpoints/credentials remain promotion-gated |
| [ADP-SUPPORT](../components/adp-support.md) | Kotlin REST adapter; ClamAV scans attachments in a separate scanner process | isolated `adapter-worker` profile |
| [ADP-SCA](../components/adp-sca.md) | FULL DEC-030 Kotlin TS12/OpenID4VP/HAIP/JAR synthetic-ts12-sca-v1; SYNTHETIC_E2E_V1 only schema/no-route fixture | FULL isolated adapter-worker and separate internal ASPSP/payment-RP peers; E2E no runtime; original signed PSP status, four schemas and emulator factor isolation; real financial/platform authority only after promotion |
| [PKG-CONTRACTS](../components/pkg-contracts.md) | OpenAPI 3.1, AsyncAPI 3, JSON Schema 2020-12 and OpenAPI Generator 7 outputs for Kotlin/Swift/TypeScript/Go | versioned source/package with generator/config digest |
| [PKG-TESTKIT](../components/pkg-testkit.md) | JUnit 5, Spring Test, WireMock, Playwright/MSW and manifest-declared test fixtures with fixed endpoints, started by approved bootstrap/provider tooling; Testcontainers is forbidden in autonomous candidate code by manager-only DinD authorization policy; EUDI ITB runs only in digest-pinned network-isolated `itb-conformance` Compose profile with its foreign MySQL/Redis dependencies and is destroyed after evidence export; EUDI testing application contributes scenarios/fixtures only | versioned test package/images; ITB foreign stack is test-only and excluded from production artefact count/SBOM |
| [PKG-POLICY](../components/pkg-policy.md) | typed Kotlin rules and exact unsigned RFC 8785 JCS/JSON Schema policy-profile bytes; their digests are bound by the signed release manifest, without an independent policy signer/JWS | versioned Kotlin package/bundle with exact digest pin |
| [PKG-RP-SDK](../components/pkg-rp-sdk.md) | generated framework-neutral TypeScript/npm SDK and React example | versioned npm package |
| [OPS-PLATFORM](../components/ops-platform.md) | active manager-owned embedded Docker Engine 29.6.2 DinD with repository-owned, isolated component Docker Compose profiles and no workload Docker socket; production-target Rocky Linux/SELinux/LUKS2/chrony, Podman 5.8, rendered Quadlet/Ansible, gVisor, Nginx tiers, SPIRE, PostgreSQL, Ceph and HA/DR remain separate Q-25 promotion | active synthetic Compose projects inside the canonical devcontainer; fixed production fleet only after admission |
| [OPS-IAM](../components/ops-iam.md) | workforce Keycloak, SPIRE, Apache Guacamole session proxy/recording and Kotlin IAM-governance controller for SoD/four-eyes/certification/break-glass; no holder or issuer identity ownership | third-party services plus isolated `iam-controller` image |
| [OPS-KEYS](../components/ops-keys.md) | exact `synthetic-key-management-v1` selects `synthetic-key-provider-v1`: domain-isolated SoftHSM2 and Kotlin typed key broker as sole general cryptographic direct PKCS#11 caller. Exact active exceptions are pinned Nginx/OpenSSL3 read/sign only with the isolated single-key `transport-tls-edge-signer` for TLS 1.3 `CertificateVerify`, plus the separate manager initializer/OpenBao 2.6.x pinned plugin accessing only `openbao-seal` for auto-unseal/wrapping. Active SPIRE uses the broker; direct SPIRE CA PKCS#11 is production-only. Complete active P-256/ES256, Ed25519/`CKM_EDDSA` C2SP witness, P-256 ECDH and AES-256-GCM catalogue, opaque-ID API, no private backup/export/fallback and `NONE` assurance. Applications/wrappers/one-shot jobs never load PKCS#11 or receive token/PIN/private handle; external/project transparency keys and all witness domains are distinct. External certified HSM, production roots/ceremonies and optional TEE are Q-25 admission only; no QTSP/rQSCD custody | active isolated broker/SoftHSM token profiles in distinct application/identity, projection, release, transparency-log, three witness and evidence domains; isolated transport-edge token/PIN/ACL permits only TLS 1.3 `CertificateVerify`; OpenBao control is separate from operation route; no synthetic-to-production or TEE fallback |
| [OPS-OBS](../components/ops-obs.md) | Linux Audit/auditd, SELinux/host drift manifest, native Keycloak/SPIRE/OpenBao/Guacamole/PostgreSQL-pgaudit/Ceph admin sources, OTel Collector, Fluent Bit, Prometheus, Alertmanager, Jaeger v2, OpenSearch Alerting and Grafana OSS; Kotlin `detection-router`, `audit-ingest` and `obs-lifecycle` profiles own allowlisted backend operational signals and the protected PostgreSQL audit journal/DSSE closure into `OPS-EVIDENCE`; `mobile-telemetry-ingest` is absent from `SYNTHETIC_E2E_V1` | host/native bounded audit adapters, third-party services and isolated `operations-service` profiles with separate identities/permissions |
| [OPS-EVIDENCE](../components/ops-evidence.md) | Kotlin protected ingestion/metadata/lifecycle/export service, PostgreSQL evidence index, HSM/Cosign DSSE batches, independent verification and dedicated Ceph RGW Object Lock; no generic SVC-TLOG submission outside the approved release-manifest `CTR-013` contract | isolated `evidence-service` image, database, storage cluster and admin roles |

## 7. Project-side технологии за 20 external boundaries

Външният provider/authority може да налага exact endpoint/profile. Таблицата
фиксира нашия adapter/toolchain, без да твърди ownership върху чуждата система.

| External boundary | Project-side technology |
|---|---|
| [EXT-DEVICE](../integrations/ext-device.md) | Android API29+ hardware-backed Keystore, StrongBox when available, BiometricPrompt/NFC/BLE/QR and key-attestation chain; iOS17+ Keychain/Secure Enclave P-256/LocalAuthentication/CoreNFC with separate App Attest; identity-document-provider extension disabled; exact `SYNTHETIC_TEST` adapter follows `CTR-043`, carries no assurance and is never runtime fallback; SYNTHETIC_FULL_V1 additionally accepts pinned SDK 37 x86_64 KVM emulator qualification/run-context input, with iOS core+web ceiling and no hardware/native-platform assurance |
| [EXT-DISTRIBUTION](../integrations/ext-distribution.md) | SYNTHETIC_E2E_V1 Android exact synthetic-signed APK verified/installed/upgraded by `adb`; active iOS uses exact deterministic simulator `.app.tar` bytes safely verified/extracted before `simctl` plus exact development/ad-hoc `.ipa` bytes on the qualified physical-device runner. `synthetic-release-manifest-v1` at `.test` binds the exact 21-row/20-family artifact set and enforces minimum/blocked/compatible rollback, but is not a store/transport/self-update mechanism. SYNTHETIC_FULL_V1 uses Android SDK 37 x86_64 KVM emulator and iOS core+web rendering with its admitted artefact set; the E2E 21-row/native-iOS qualification tail is not a FULL UI/final prerequisite. Play/App Store/TestFlight tooling, accounts, signing and receipts remain production-promotion-only; Cosign/CTR-013 are project provenance, not platform signatures |
| [EXT-IDPROOF](../integrations/ext-idproof.md) | active `synthetic-proofing-v1` deterministic adapter; future real provider technology is Kotlin OIDC/OAuth/JAR/JARM/mTLS with SAML only in provider-specific profile |
| [EXT-AUTH-SOURCE](../integrations/ext-auth-source.md) | active `synthetic-registry-v1`; replaceable production Kotlin REST/SOAP/OOTS/TS11 connector with XML/JSON Schema and XMLDSig/JWS validation |
| [EXT-RP](../integrations/ext-rp.md) | SYNTHETIC_E2E_V1 `RP-SYN-EGOV-LOGIN` uses online OpenID4VP/SD-JWT VC; `RP-SYN-AGE-CHECK` uses proximity ISO 18013-5 mdoc and only `age_over_18=true`; signed projection and separate synthetic access CA, no registration certificate. SYNTHETIC_FULL_V1 adds synthetic-browser-intermediary-v1 browser/DC-API, minimal PID+membership combined and named-intermediary actors with exact separate request/origin/audience/nonce bindings and no intermediary persistence/outbox/retry; real actors remain promotion-gated |
| [EXT-RP-ACCESS-CA](../integrations/ext-rp-access-ca.md) | Kotlin REST/EST/CMP/ACME adapter, X.509/OCSP/CRL via Bouncy Castle/EU DSS |
| [EXT-RP-REGCERT-CA](../integrations/ext-rp-regcert-ca.md) | future-only: same protocol library, separate trust/credential/process profile; active profile has no adapter/client/credential/route |
| [EXT-ATTEST-ISSUER](../integrations/ext-attest-issuer.md) | SYNTHETIC_E2E_V1 external issuer route is no-route. FULL DEC-030 reuses pinned OpenID4VCI for the internal synthetic ASPSP actor; DEC-022 generic membership remains internal CTR-026. Real external EAA/PuB-EAA/QEAA issuer trust/qualification is promotion-gated |
| [EXT-QTSP](../integrations/ext-qtsp.md) | future-only: Kotlin CSC API/SCAL/SAD/preservation adapter and selected EUDI rQES clients; active profile has no adapter/client/provider credential/route/state |
| [EXT-PAYMENT](../integrations/ext-payment.md) | SYNTHETIC_E2E_V1 SCA is no-route. FULL DEC-030 uses Kotlin TS12/OpenID4VP/HAIP/JAR against internal synthetic ASPSP/payment-RP fixtures; real financial authority, payment execution/settlement and PSD2/platform assurance remain promotion-gated |
| [EXT-NOTIFY](../integrations/ext-notify.md) | future-only real-provider technology: Kotlin SMTP/SMPP/provider-REST and APNs/FCM plugins. Active lifecycle notice terminates only at the isolated `PKG-TESTKIT` `.test` mailbox and has no notification adapter process/plugin/provider credential/external queue |
| [EXT-SUPPORT](../integrations/ext-support.md) | Kotlin REST connector and ClamAV attachment scan; case-system implementation remains external |
| [EXT-CIRAS-SPOC](../integrations/ext-ciras-spoc.md) | Kotlin signed report/export adapter; AS4 uses Apache Domibus only when official route requires AS4 |
| [EXT-DPA](../integrations/ext-dpa.md) | local TS8 report generation and user-controlled hand-off to a versioned synthetic recipient/contact adapter; real competent-authority publication remains promotion evidence and no real delivery/action is claimed |
| [EXT-EU-TRUST](../integrations/ext-eu-trust.md) | future external-source worker technology: ETSI TS 119 612, XMLDSig/XAdES, EUDI ETSI library and EU DSS; active `SVC-TRUST` uses generated roots and has no fetch worker/credential/egress |
| [EXT-TS2](../integrations/ext-ts2.md) | SYNTHETIC_E2E_V1 TS2 is no-route. FULL DEC-030 generated Kotlin JSON Schema/OpenAPI client with workload authentication, ETag/idempotency/reconciliation calls only the internal synthetic receiver; real Commission endpoint/credential/official publication remains promotion-gated |
| [EXT-TS11](../integrations/ext-ts11.md) | SYNTHETIC_E2E_V1 only embedded local manifest/no-route fixture. FULL DEC-022/DEC-030 uses an isolated internal-fixture worker and exact release-bound common catalogue; external TS11/XML/signature-authority profiles remain promotion-gated, with no new FULL catalogue signer |
| [EXT-CAB-SUPERVISOR](../integrations/ext-cab-supervisor.md) | signed manifest/hashes and PDF/A/ASiC evidence export |
| [EXT-EUDI-WALLET](../integrations/ext-eudi-wallet.md) | pinned EUDI conformance fixtures, EUDI ITB and project testkit |
| [EXT-HSM-KMS](../integrations/ext-hsm-kms.md) | application consumers, wrappers and one-shot jobs use typed SPIFFE-mTLS `OPS-KEYS` operations with opaque key IDs. In active synthetic the domain broker is the sole general cryptographic direct SoftHSM2 PKCS#11 caller. Exact exceptions are pinned Nginx/OpenSSL3 read/sign only with the isolated single-key edge token for TLS 1.3 `CertificateVerify`, plus the separate manager initializer/OpenBao plugin accessing only `openbao-seal` for auto-unseal/wrapping; no other process receives module/slot/token/PIN/private handle. Active SPIRE uses the broker. Direct SPIRE CA PKCS#11, broader Nginx/provider profiles and KMIP/vendor API exist only inside the separately admitted production provider adapter |

Slash-separated protocol names в adapter rows са bounded external contract
families, не runtime options. За external deployment се генерира и компилира само
официално договореният exact profile/plugin; всички неизползвани clients,
drivers, credentials и routes отсъстват от image/config/SBOM. Ако институцията
не е определила профила, real external route остава promotion-gated. `SYNTHETIC_E2E_V1` пази своите no-route boundaries; `SYNTHETIC_FULL_V1` активира само приетите synthetic matching/catalogue/provider/TS2/SCA/browser/intermediary routes с exact internal peers по `DEC-022`/`DEC-030`.
Нито един synthetic profile не разрешава институционален default или превантивна имплементация на всички real external варианти.

Тази 39+20 матрица е canonical implementation technology baseline, но първият
активен cut е само `V1-A SYNTHETIC_SIGNING_ONLY`. Той не активира QES или own-QTSP
routes/credentials/claims. Active `SYNTHETIC_E2E_V1` signing subprofile е
generated PDF, PAdES Baseline B-B и ECDSA P-256/SHA-256. Signed manifest избира
exactly one lane без runtime fallback: physical hardware-backed non-exportable
key + fresh OS authentication за всяка operation, или synthetic-adapter opaque
non-exportable-through-contract test-key handle + deterministic fresh test
authorization, `assurance_claim: NONE` и production reject. `CTR-044` прилага
256-bit/5-minute exact `bgow-project-wire-v1` target-key compact JWS challenge,
`domain+profile_id+csr_sha256+request_id+run_id+certificate_challenge` binding,
24-hour replay state,
same-binding/same-result и conflicting-binding/reject semantics. Certificate/root
са synthetic non-qualified и final typed validation е mandatory. Няма timestamp, QC/QCP-n, qseal,
УЕП/AdES, legal-effect, qualified-service или production claim. Certificate
lifecycle е `CTR-044`, не external QTSP/production CA.

`ADP-QTSP`/`EXT-QTSP` и mobile rQES dependencies са запазени като избраната
project-side технология за бъдещия `V1-B EXTERNAL_QES` profile, но в
първата активна версия са `EXTERNAL_QES_DISABLED`. Бъдеща activation е отделна
атомична release промяна и се допуска само при
`MIN_ACCEPTED_EXTERNAL_QES_PROVIDERS=2`, независимо приети exact
provider/service profiles и `EXPLICIT_USER_PROVIDER_CHOICE` при използване;
няма silent routing, автоматичен default или единствен предварително избран
provider. До тогава external-QES entry points, credentials и claims остават
executable-disabled.

Future `V2 OWN_QTSP_CANDIDATE` и `V3 OWN_QTSP_PRODUCTION` се управляват от
[поетапния delivery plan](../delivery/qtsp-implementation-plan.md). Те не са
прикрито покрити от текущите 39 project components или 20 integrations.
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
| Active synthetic runtime | embedded Docker Engine 29.6.2 DinD + repository-owned component Docker Compose profile върху exact OCI digest | manager ownership, isolated project/network/volumes, health/failure/restart/mTLS behavior, no workload Docker socket and deterministic teardown |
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

Release gate-ът има точно три official feed реда: OSV
`https://storage.googleapis.com/osv-vulnerabilities/all.zip`, Trivy DB
`oci://ghcr.io/aquasecurity/trivy-db:2` и Trivy Java DB
`oci://ghcr.io/aquasecurity/trivy-java-db:1`. Dependency-Track остава
post-build monitoring consumer, но не е четвърти release feed и не замества
Java DB. Restricted job-ът fetch-ва трите реда в ≤15-minute window с отделни
trusted-time proofs и публикува един exact JCS bundle плюс всички transitive
bytes; scan-ът е изцяло offline.

OSV ZIP-ът се приема само ако всеки regular `.json` entry валидира срещу exact
official `ossf/osv-schema` `v1.8.0` bytes от commit
`b4f3e11785fd0e13636bcff3884766866d6dc8c6`,
`validation/schema.json`, 16 751 bytes,
SHA-256 `c57d4dbbed4351e44b70c9dc959d4234e3806a7100bdec24fabeb0aaf74a8531`.
Schema-ът е Draft 2020-12, допуска само local fragment refs и самият той е
indefinite content-addressed closure object. Trivy двата tag-а се resolve-ват
веднъж в същото GHCR repository и после се fetch-ват само by digest. Exact OCI
manifest е schema 2,
`application/vnd.oci.image.manifest.v1+json`, artifact type
`application/vnd.aquasec.trivy.config.v1+json`, exact embedded `{}` config
descriptor и точно един layer: DB използва
`application/vnd.aquasec.trivy.db.layer.v1.tar+gzip`/`db.tar.gz`, Java DB —
`application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip`/`javadb.tar.gz`.
Descriptor size/digest се verify-ват преди parse; one-member gzip/tar допуска
само regular `metadata.json` и съответно `trivy.db` или `trivy-java.db`, без
links/devices/path escape/duplicates, с bounded streaming extraction.

Candidate и independent verifier използват един exact snapshot offline и
записват trusted source/fetched-at/time-proof/digest във evidence. Required
security gate fail-ва closed, ако който и да е от трите feed реда е на 24 или
повече часа при candidate cut или manifest issuance; historic replay използва
original declared snapshot и не претендира, че той е current vulnerability
verdict.

Trivy се изпълнява само в no-secret sandbox. За потвърдения supply-chain
incident [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
`baseline/versions.lock` избира Trivy tool family с
`exact_pin_status = "PENDING"`, а този canonical раздел фиксира incident
policy; нито един от тях не измисля future implementation digest. Exact
denylist на засегнатите versions, digests и времеви интервали, known-safe
source commit, clean-build recipe, review evidence, project signature и
internal-mirror allowlist се материализират по `DOR-009` във versioned
repository-owned `scripts/release/supply-chain/trivy-trust-lock.json`, преди
Trivy да стане release gate. Upstream tag, official release, signature или
Rekor record сами по себе си не възстановяват release trust, защото са били
част от компрометирания publish path.

Release-tooling slice-ът материализира denylist-а, clean independent rebuild-а,
review evidence, lock schema и signature verifier-а, но докато `OPS-KEYS` не е
готов, може да ги изпитва само с generated non-release fixture key и оставя
lock-а в `PENDING_PROJECT_SIGNATURE`. Fixture key/signature/digest никога не
влиза в internal mirror allowlist и не създава release-trust claim. След
реалната key-custody интеграция избраният known-safe source commit се rebuild-ва
в clean independent builder, source/diff/output се review-ват и
two-distinct-role approval разрешава само typed `OPS-KEYS` операция
`RELEASE_SUPPLY_CHAIN_TOOL_IMAGE` чрез отделния
`supply-chain-tool-signer` в domain `supply-chain-tooling`. Project Cosign
signature/attestation bind-ва exact internal-mirror image digest, source commit,
rebuild/review evidence, един exact offline OSV/Trivy/Trivy-Java feed bundle и
authenticated `activated_at`; final lock-ът bind-ва exact signature bundle и
допуска само този digest. Feed bundle-ът е exact RFC 8785 JCS с
`schema_version`, authenticated `generated_at`,
`generated_at_time_proof_jws_sha256` и точно три sorted реда. Всеки ред има
exact `feed_id`, canonical `source_uri`, `fetched_at`, matching trusted-time
proof digest и offline object digest. Трите fetch времена са в прозорец
`<=15m`; `generated_at` е между най-късния fetch и него плюс пет минути.

Източниците не са произволни URL-и. `OSV` идва само от официалния
[`all.zip`](https://storage.googleapis.com/osv-vulnerabilities/all.zip), без
redirect/content transformation, и минава streaming bounded safe-ZIP:
compressed body≤4 GiB, ≤2 000 000 entries, всеки entry≤64 MiB и total
uncompressed≤16 GiB, без encrypted/link/device/absolute/`..`/duplicate/non-UTF8
entry, след което всеки regular `.json` валидира срещу pinned OSV schema.
Лимитът 16 GiB умишлено побира текущия official archive, но остава hard
parser/resource boundary. `TRIVY_DB` идва само от
`oci://ghcr.io/aquasecurity/trivy-db:2`, а `TRIVY_JAVA_DB` — само от
`oci://ghcr.io/aquasecurity/trivy-java-db:1`, съгласно
[официалните Trivy database locations](https://trivy.dev/docs/latest/configuration/db/).
Всеки tag се resolve-ва точно веднъж през TLS към digest в същото repository;
след това manifest/config/layers се fetch-ват само по digest и минават exact
media-type/descriptor/safe-tar validation. Mirror fallback, redirect,
unknown/foreign descriptor, network при scan или подмяна след freeze са
забранени. Bundle-ът, feed bytes, OCI closure и всички time-proof JWS bytes се
публикуват content-addressed и се пазят indefinite. Това е supporting
supply-chain admission evidence, а не допълнителен ред в exact 21-row/20-family
product artefact set и не е release-verification-capsule key.

Executable wire contract-ът е
`key_management.supply_chain_tool_signing` в machine profile-а. Cosign DSSE
envelope-ът съдържа exact RFC 8785 JCS in-toto Statement v1 с точно
`_type`, `subject`, `predicateType`, `predicate`, exact
`_type=https://in-toto.io/Statement/v1` и един subject с точно `name` и
`digest.sha256` — bare lowercase SHA-256 върху exact OCI image-manifest bytes —
и predicate type
`urn:bg-open-wallet:supply-chain-tool-trust:v1`. Predicate-ът
има точно `schema_version`, `profile_id`, `execution_overlay`, `run_id`,
`release_run_context_lock_sha256`, `tool_id`, `source_commit`, `image_digest`,
`preactivation_digest`, `rebuild_recipe_digest`, `source_diff_digest`,
`review_evidence_digest`, `vulnerability_feed_bundle_digest`,
`vulnerability_feed_snapshot_at` и `activated_at`;
`profile_id=onboarding-synthetic-v1`,
`execution_overlay=SYNTHETIC_E2E_V1`, а `run_id` е base64url-no-padding върху
точно 16 OS-CSPRNG octets и заедно с context-lock digest съвпада с accepted
`BGOW-001.50` release run;
`activated_at` е RFC 3339 UTC seconds `Z` и е authenticated signed-time source.
Predicate `image_digest` и final-lock `image_digest` са точно
`sha256:` плюс единствения bare subject digest. `preactivation_digest` е
`sha256:` плюс SHA-256 върху exact RFC 8785 JCS
`application/vnd.bg-open-wallet.trivy-preactivation.v1+jcs` object. Той
проектира точно final-pending стойностите за
`schema_version/profile_id/execution_overlay/owner_task`,
`baseline_versions_lock_sha256/tool_id/source_commit/image_digest`,
`rebuild_recipe_digest/source_diff_digest/review_evidence_digest`,
`vulnerability_feed_bundle_digest/vulnerability_feed_snapshot_at` и изключва
`status`, самия `preactivation_digest` и всички accepted-only полета. Така
digest-ът е еднозначно recomputable и няма self-reference.
`signature_bundle_digest` е `sha256:` плюс SHA-256 върху exact stored Cosign
bundle bytes.
Path-specific schema е exact `oneOf`: `PENDING_PROJECT_SIGNATURE` има common
owner envelope плюс baseline/tool/source/image/preactivation/rebuild/diff/
review/feed fields и няма run/signature claim; `ACCEPTED_RELEASE_TRUST_INPUT`
променя само `status`, запазва byte-identical стойностите на всички останали
pending полета и добавя exact run/context, signature-bundle, immutable
key-version и `activated_at`. `.44`
може първо да refresh-не feed-а и да повтори clean rebuild/review, но след като
избере final pending candidate, transition-ът не променя неговите 14
transition-stable field values или digest-addressed preactivation bytes;
verifier-ът recompute-ва exact projection и всички връзки.
Така няма self-reference между lock и attestation, а wrong subject, digest,
Candidate-cut trusted-time proof и manifest `issued_at` са, за всеки от трите
реда, `fetched_at <= time < fetched_at+24h`; стар, недоказан или
неавторитетен feed reopen-ва `.44` и всяка started `.45`, вместо нов
unindexed fetch.
Exact image manifest и transitive OCI config/layers, preactivation object,
rebuild recipe, source diff, review evidence, feed bundle/objects/time proofs и
Cosign bundle се публикуват по content-addressed object endpoint-а и се пазят
indefinite за release history. Липсващ/oversize object или
digest/OCI/feed-closure mismatch прави activation-а
непроверим и release-ът се reject-ва.

Преди този release-grade lock да е готов, `WP-10 build-foundation READY` може
да използва само отделен `FOUNDATION_DIAGNOSTIC` върху exact official
`v0.69.3` при source commit
`6fb20c8edd70745d6b34bff0387b53b03c8a760a`; advisory-то определя версията
като unaffected, а official immutable release я свързва с този exact commit.
Foundation lock-ът записва exact platform-image digest, advisory digest, DB
source/fetched-at/digest и scanner configuration. Manager fetch-ва
scanner/feed без source или secret mount, а самият scan е offline, без
secrets, network, capabilities или Docker socket.
Този bounded signal може да fail-не B10 при unresolved Critical/High, но не
възстановява project release trust, не се reuse-ва като release verdict и
трябва да бъде заменен от independently rebuilt/project-signed internal image
при завършване на integrated release pipeline-а, строго преди release-candidate
cut. Не използваме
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
| EU slice materialisation (`Q-02`/`DEC-002`) | source snapshot is accepted; each executable slice still records transitive licences, native locks, applicable security fixes, fork/update ownership and compatibility evidence before first build |
| Regulatory profiles | exact EUDI/ARF/TS/ETSI/ISO versions, national roles, release applicability and conformance tests |
| Hosting (`Q-25`) | provider, sites/zones, sovereignty, capacity, support/admin access, RTO/RPO and exit contract |
| External institutions | official CA/QTSP/TS2/TS11/CIRAS/DPA/support/notification/payment transports and test tenants |
| Certified custody | active SoftHSM catalogue/typed-broker operation path and separate OpenBao auto-unseal/wrapping control are fixed and carry no assurance; exact production HSM/QSCD model, certification, partitions, ceremonies, backup and continuity remain Q-25 only |
| Operations | numeric SLOs, retention, PII telemetry allowlists, escalation and restore cadence |
| Mobile distribution | SYNTHETIC_E2E_V1 engineering is fixed at APK/`adb`, exact deterministic simulator `.app.tar` verification/safe extraction/`simctl`, exact qualified-runner development/ad-hoc physical `.ipa`, and a signed `.test` policy manifest binding the exact 21-row/20-family artifact set; SYNTHETIC_FULL_V1 uses Android SDK 37 x86_64 KVM emulator qualification and iOS core+web rendering with no native/platform claim or E2E 21-row ceiling; store accounts, Play/App Store/TestFlight, broader production device matrix and production signing ceremonies remain promotion evidence |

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

Technology selection-ът в този документ е завършен за 39+20 catalog-а, но
активният release scope е само `V1-A SYNTHETIC_SIGNING_ONLY`. External QES остава
`EXTERNAL_QES_DISABLED`, а бъдещият own-QTSP `V2`/`V3` stack не е избран. Този
canonical документ сам по себе си не разрешава production или
compliance/qualified-service твърдение. Accepted `DEC-002`/`DEC-003`, explicit
implementation campaign и applicable task DoR разрешават scaffold, contracts,
testkit и production-shaped source code в `SYNTHETIC_E2E_V1`, а `DEC-030` и scoped decisions — exact `SYNTHETIC_FULL_V1` delta; per-slice locks са
build gate, не основание за ново product decision.

### 12.1 Контролиран change flow

1. Product-family или parallel-runtime промяна следва `DEC-028` и получава нов
   technology ADR с причина, scope, rejected alternatives, migration/rollback
   и owner. Exact implementation/release artefacts следват приетия
   `Q-02`/`DEC-002` source snapshot и per-slice lock process.
2. Canonical product family/source/protocol/profile промяна обновява
   `baseline/versions.lock` само като отделен reviewed specification cut.
   Exact implementation versions, source commits, binary/image digests и
   dependency graphs получават independently verified записи в owner-local и
   native lockfiles, които bind-ват immutable `baseline/versions.lock` digest;
   task никога не изисква implementation pin да бъде добавен в canonical
   baseline.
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
   checker invariants; текущият 39+20 baseline не прикрива own-QTSP
   responsibilities.

Git history пази предишните technology решения. Merge gate за промяна на този
baseline са green `make verify`, независим content/security/licence review и
липса на canonical страница, която твърди несъвместим technology state.

## SYNTHETIC_FULL_V1 technology delta

`DEC-030` adds the APP-OPERATOR React/TypeScript + Kotlin/Spring WebFlux
portal behind Keycloak 26.6.2; five modules share authentication only.
SVC-PREG, SVC-CATALOG runtime/source worker and ADP-PROVIDER-NOTIF are
active-synthetic in FULL, with the same registry-service paved road and
separate .test identities. The catalogue serves digest-pinned namespaced
fixtures and authenticated provider projections, without a new catalogue
signer or authoritative TS11 claim. PKG-TESTKIT owns active mailbox
receiver/viewer. E2E future-only allocations above remain E2E-specific.

The FULL Android lane uses pinned SDK 37 x86_64 KVM emulator qualification;
iOS delivery is core plus web rendering without platform claim. Source
versions in versions.lock do not replace native owner locks or binary digests
required before the first dependent hermetic build. The existing Run 1
`COMPONENT.yaml` and 38-manifest/29-active/9-inactive literals describe `SYNTHETIC_E2E_V1` historical
implementation inputs; first Run 2 tasks materialise the explicit FULL delta: 39 total / 35 active / 4 inactive, FULL manifest profile/overlay bindings and schema/registry equality, without editing the parent profile.

`AgeAtLeast18V1` ползва само Multipaz `multipaz-longfellow` 0.100.0
Android/JVM adapters върху Longfellow v0.9/circuits v7; iOS wrapper v0.15.0
е future native input. Project owner е pre-1.0 fork-and-own owner по
`DEC-030`; language/runtime/datastore families не се заменят. Допълнителните
SDK, image и Keycloak selections са bounded version inputs в versions.lock,
със статус `PENDING` за липсващите immutable binaries и owner-lock evidence.
