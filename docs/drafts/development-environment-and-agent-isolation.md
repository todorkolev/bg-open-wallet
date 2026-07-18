# Development среда и изолация на implementation агенти

[← Работни драфтове](README.md) ·
[Technology stack](implementation-technology-stack.md) ·
[Agent-driven имплементация](agent-implementation-and-automation-plan.md) ·
[Wiki home](../README.md)

> **Статус:** CONCRETE RECOMMENDATION — NOT ADOPTED; не е runtime
> configuration и не разрешава unattended execution
>
> **Версия:** 0.3
>
> **Snapshot:** 18.07.2026 г.
>
> **Предмет:** конкретна development среда върху предоставен контейнер в
> Rocky Linux host, task-local execution, agent isolation, reproducibility и
> независима проверка
>
> **Извън обхват:** production deployment архитектурата, production
> credentials/данни/ключове, сертификационният TOE, правен или compliance
> verdict и автоматичното приемане на изброените технологии

## 1. Избрана среда, която трябва да квалифицираме

Предложеният practical baseline е:

1. provider-ът управлява Rocky Linux host-а и ни дава SSH достъп до един
   outer container;
2. outer container-ът използва **Ubuntu 24.04 LTS userspace**, pinned като
   image digest, но продължава да споделя Rocky host kernel-а;
3. trusted coordinator управлява отделен dedicated rootful
   **Moby/Docker Engine** daemon
   и **Docker Compose v2** проекти за задачите;
4. autonomous worker контейнерите използват **gVisor `runsc` със `systrap`**;
   provider preflight и реалните build натоварвания трябва да го квалифицират;
5. ако gVisor не работи, unattended untrusted execution е блокиран; `runc` се
   допуска само за human-triggered trusted verification/tool containers;
6. worker-ът няма reusable external credentials, SSH/GitHub/model token,
   Docker socket, outer root, shared `.git` или production secret; допуска се
   само disposable task-scoped credential за synthetic sidecar;
7. локален clean replay проверява възпроизводимостта; **независимата** проверка
   се изпълнява в GitHub-hosted runner върху точния публикуван commit;
8. iOS/Xcode и Android device/instrumentation тестовете се изнасят към
   подходящи външни runners.

Технологиите са избрани, но средата не е приета. Unattended режим се активира
само след qualification matrix-а в
[раздел 14](#14-provider-preflight-и-qualification); failed mandatory control
блокира режима, вместо да избере по-слаб runtime.

## 2. Потвърден substrate и неизвестни условия

### 2.1 Потвърдено

| Факт | Архитектурно следствие |
|---|---|
| Host OS е Rocky Linux и не се управлява от проекта | Host administrator-ът и host kernel-ът остават част от trusted computing base. |
| Достъпът е само чрез SSH до предоставен outer container | Нямаме самостоятелен host remediation, reboot или kernel-control канал. |
| Outer container-ът може да получи нужните privileges | Това може да позволи nested runtime, но не създава VM-grade изолация. |
| `/dev/kvm` не е наличен | Firecracker, Kata Containers, Unikraft VM profiles и nested KVM/QEMU не са baseline. |
| Разработката ще е на Linux server, не на macOS | Пълният iOS/Xcode pipeline изисква отделен macOS runner. |

### 2.2 Неизвестно до preflight

Не приемаме предварително, че outer container-ът има:

- cgroup v2 delegation и работещи CPU, memory, PID и I/O limits;
- syscall/runtime features required by the selected rootful-Moby+`runsc`
  combination;
- `/dev/fuse` и избрания Moby `fuse-overlayfs` storage driver върху dedicated
  persistent volume с enforceable byte/inode quota;
- нужните seccomp, AppArmor/SELinux и mount namespace възможности;
- разрешение за nested `dockerd`, `runsc`, egress filtering и локални ports;
- persistence след outer-container recreation или provider maintenance;
- snapshot, backup, host-restart или incident-response договор с оператора.

Тези свойства се измерват и записват. Неуспешният резултат понижава допустимото
ниво на автономност; не се превръща в скрито допускане.

## 3. Цели и непроменими правила

Средата трябва да дава:

- възпроизводим build от exact source commit, lockfiles и image digests;
- отделен writable workspace, cache, network и resource budget за всяка задача;
- deterministic allowed/forbidden-path проверка преди публикация;
- clean-workspace/state-independent replay без state от implementation worker-а;
- recoverable coordinator state, който не зависи от SSH сесия;
- доказателства за toolchain, policy, inputs и outputs;
- минимален blast radius при грешен или злонамерен agent output.

Следните правила са задължителни независимо от избрания runtime:

1. В средата няма production PII, wallet content, signing keys, HSM/QTSP
   credentials или production endpoints с write достъп.
2. Agent worker не получава GitHub push/merge/model credentials или SSH agent
   forwarding; model access минава през отделен bounded gateway.
3. Worker не получава container-runtime socket и не може да променя protected
   Compose/Containerfile/policy artefacts.
4. Една задача пише само в собствен clone/volume и declared paths.
5. Publisher и verifier са различни роли от implementation worker-а.
6. Local replay не се нарича independent verification.
7. Outer-container isolation не се представя като production isolation,
   QSCD/TEE evidence или compliance доказателство.

## 4. Trust boundaries

```mermaid
flowchart TB
    subgraph P["Provider trust domain"]
        H["Rocky Linux host\nprovider admin + shared kernel"]
        subgraph O["Project outer container — Ubuntu 24.04 userspace"]
            SSH["SSH endpoint\nhuman / trusted operator"]
            C["Trusted coordinator\ntask state client"]
            TS["Temporal service\ncoordinator-only"]
            TP["PostgreSQL\ndurable workflow DB"]
            RP["Pinned Codex Responses API proxy\nAPI key via stdin, strict /v1/responses"]
            D["Coordinator-owned nested runtime"]
            PUB["Deterministic publisher\nsole push credential"]
            R["Local clean replay"]
            subgraph T["Per-task Compose project"]
                W["Codex SDK + CLI task worker\nno API key/runtime socket"]
                S["Bounded sidecars\nPostgreSQL, Ceph fixture, mocks"]
                OUT["Patch + test + evidence outbox"]
            end
        end
    end

    H --> O
    SSH --> C
    C --> TS
    TS --> TP
    C --> RP
    C --> D
    D --> W
    D --> S
    W -->|"strict Responses call\ntask-isolated network"| RP
    RP -->|"allowlisted model egress"| MODEL["External model endpoint\ndevelopment-only trust boundary"]
    W --> OUT
    S --> W
    OUT --> R
    R --> PUB
    PUB --> PR["Draft PR / exact commit"]
    PR --> IV["Independent verifier\nGitHub-hosted runner"]
```

Provider-ът и host administrator-ът могат технически да наблюдават или променят
outer container-а. Нито gVisor, нито nested Compose премахва тази зависимост.
Затова средата е подходяща за synthetic development data и source code, но не
за production secrets или самостоятелно доказване на containment.

## 5. Избрани технологии

| Слой | Избрана технология | Роля и ограничение | Статус в този драфт |
|---|---|---|---|
| Outer userspace | Ubuntu 24.04 LTS image, pinned by digest | Единна Linux toolchain база; не сменя Rocky kernel-а. | `SELECTED` |
| Nested runtime | Moby Engine + Compose v2 CLI/plugin | Без Docker Desktop и без worker socket. | `SELECTED` |
| Daemon mode | Dedicated coordinator-owned rootful daemon | Максимална nested-runtime compatibility; daemon socket остава само в coordinator boundary. | `SELECTED` |
| Autonomous worker runtime | gVisor `runsc`/`systrap` | Mandatory syscall boundary без KVM; incompatibility блокира unattended profile-а. | `SELECTED / QUALIFICATION REQUIRED` |
| Trusted-tool runtime | OCI `runc` | Само human-triggered verifier/tool containers; не е autonomous fallback. | `SELECTED BOUNDED ROLE` |
| Service topology | Per-task Docker Compose project | Стартира само нужните PostgreSQL/Ceph-fixture/mock/test sidecars; не е durable scheduler. | `SELECTED` |
| Environment metadata | OCI Containerfiles | Reproducible image е authoritative; няма втори Dev Container configuration source. | `SELECTED` |
| Coordinator | Node.js 24 + TypeScript + Temporal TypeScript SDK | Durable orchestration client; не въвеждаме Kotlin/JSON-RPC bridge. | `SELECTED` |
| Agent runtime | `@openai/codex-sdk` TypeScript + pinned Codex CLI | SDK управлява threads и JSONL events вътре в task-local `runsc` worker. | `SELECTED EXTERNAL DEVELOPMENT TOOL` |
| Model credential boundary | pinned `codex-responses-api-proxy` from `openai/codex` | Strict `/v1/responses` proxy; API key влиза през stdin и не присъства в worker environment. | `SELECTED EXTERNAL DEVELOPMENT TOOL` |
| Development secret broker | OpenBao 2.6.x integrated Raft + checksum-pinned `openbao-plugin-kms-pkcs11` + SoftHSM2 | JIT proxy/GitHub App credentials; няма production secret или shared production trust domain. | `SELECTED` |
| Workflow persistence | self-hosted Temporal + dedicated PostgreSQL | Единствен mutable task/run state; provider-backed persistent volume. | `SELECTED` |
| Source and CI | GitHub, pull requests, Actions and repository protections | Required gates остават CLI-reproducible. | `SELECTED` |
| Independent verification | GitHub-hosted runner | Проверява exact commit от protected base policy. | `SELECTED EXTERNAL` |
| Production-runtime parity | dedicated ephemeral Rocky Linux 10 runner with Podman 5.8/Quadlet | Проверява exact OCI digest; Ubuntu/Moby test не е production evidence. | `SELECTED EXTERNAL` |
| Full iOS verification | Dedicated self-hosted macOS 26.4 runner с Xcode 26.4 stable, Swift 6 language mode/SPM tools 6.2 и iOS 17/26.2 SDK targets | Apple platform prerequisite; няма Linux substitute за release build/signing. | `SELECTED EXTERNAL` |
| Android device verification | Dedicated physical-device runner | Без KVM локално има build/unit/static gates, не hardware/device assurance. | `SELECTED EXTERNAL` |

### Изрично неизбрани за този substrate

| Технология | Причина |
|---|---|
| [Unikraft VM/unikernel execution](https://unikraft.com/blog/1m-vms-single-box) | Density experiment-ът използва VM platform и силно модифициран Firecracker; интересен е за VM-capable infrastructure, но не решава текущия no-KVM SSH container substrate. |
| Firecracker | Изисква KVM и отделен VM lifecycle. |
| Kata Containers | Основният isolation model изисква hardware virtualization/VM runtime. |
| Nested QEMU/TCG VM | Отделният guest kernel е допълнителна boundary, но без KVM е твърде бавен/сложен за този workflow, не е квалифициран срещу outer-container/provider threats и не оправдава operational burden-а. |
| Kubernetes-in-container като dev scheduler | Добавя control-plane сложност, без да поправя shared-kernel trust boundary; production recommendation-ът също използва Podman/Quadlet, не nested Kubernetes. |

## 6. Роли и права

| Роля | Има достъп до | Няма достъп до |
|---|---|---|
| Human/operator през SSH | coordinator status, approved admin commands, emergency stop | production secrets/keys/PII в тази environment |
| Coordinator | task ledger, exact source refs, nested runtime API, policy manifests | право да променя frozen product decisions |
| Codex task worker | approved prompt/context, task-local source clone, synthetic fixtures, approved tools, task proxy endpoint и disposable sidecar credentials | API key, SSH/GitHub credentials, common `.git`, runtime socket, other workspaces и production network |
| Responses API proxy | OpenBao-delivered OpenAI API key on stdin, one task-isolated listener and allowlisted model endpoint | source tree, publisher/GitHub credential, runtime socket, production data и arbitrary upstream paths |
| Publisher | validated untrusted outbox, clean source clone, JIT push credential, allowed-path policy | implementation prompt autonomy, runtime API или право да заобикаля failed gate |
| Local replay verifier | clean clone, exact worker output, pinned verification images | worker caches/state и push credential |
| Independent verifier | exact published commit, immutable manifest and required test inputs | coordinator private state и untrusted worker filesystem |
| Rocky parity verifier | exact signed OCI digest, protected Quadlet manifest and production contract suite | source mutation, model/API key, publisher credential и production secrets |

SSH е control channel само за trusted operator/coordinator. Забранени са
`SSH_AUTH_SOCK` forwarding, mount на user home, копиране на private keys в
worker image и наследяване на coordinator environment variables.

### 6.1 Model access и agent controller

Task worker-ът използва pinned `@openai/codex-sdk` TypeScript и pinned Codex CLI.
SDK/CLI process-ът работи като unprivileged UID в task-local `runsc` container и
получава само source snapshot, frozen prompt/policy и proxy base URL.

За всяка задача trusted bootstrap стартира отделен pinned
`codex-responses-api-proxy` от OSS `openai/codex` source. OpenBao предава
dedicated OpenAI API key само по proxy stdin, след което environment-ът се
изчиства; proxy-то приема единствено `POST /v1/responses`, премахва incoming
Authorization, добавя upstream credential и няма source/GitHub/runtime достъп.
`dump-dir` е disabled. Worker-ът и proxy-то са единствените peers в task network,
а nftables позволява egress само proxy → approved exact OpenAI endpoint.

Temporal coordinator-ът налага request/token/cost/wall-time budget, записва
model/provider/version, prompt-policy digest и sent-data class и прекратява
worker/proxy при task end или policy violation. Worker-ът никога не получава API
key или reusable bearer token; proxy compromise остава explicit
development-only external-service risk. Publisher и GitHub credential са в
друга process/network boundary.

Model provider-ът е OpenAI и остава development-time non-OSS trust/cost
exception, не runtime dependency на wallet solution-а. Exact approved
endpoint/account, model allowlist, data-use/retention terms, region, DPA и
budget изискват controlled service policy, но не преотварят избора на agent
platform.

## 7. Task execution flow

```mermaid
sequenceDiagram
    participant C as Coordinator
    participant F as Fetch stage
    participant X as Responses API proxy
    participant W as Codex SDK/CLI worker
    participant R as Local replay
    participant P as Publisher
    participant I as Independent verifier

    C->>F: exact base SHA + task manifest
    F->>F: fetch pinned dependencies and scanner DBs
    F-->>C: input manifest + digests
    C->>W: approved prompt/policy + task-local clone + proxy URL
    W->>X: strict /v1/responses call; no API key
    X-->>W: streamed model response
    Note over W: network frozen when task permits
    W-->>C: patch/commit + claimed test/evidence refs
    C->>R: clean clone + untrusted patch + protected manifest
    R-->>C: regenerated tests/SBOM/scans + policy result
    C->>P: approved output + allowed-path manifest
    P->>P: deterministic diff and credential scan
    P-->>I: draft PR / exact commit
    I-->>C: VERIFIED or REWORK
```

Подробният task/run lifecycle, risk classes и human gates остават в
[agent automation draft-а](agent-implementation-and-automation-plan.md). Тук
се определя само execution substrate-ът. Compose не заменя durable leases,
retries, reconciliation или orchestration state.

## 8. Workspace и Git boundary

За worker се създава отделен task-local clone или source snapshot от exact
commit. Не се mount-ва coordinator worktree, common Git directory или главният
repository checkout. Причината е, че обикновеният Git worktree споделя Git
metadata и е удобна concurrency boundary, но не е security sandbox.

Минималният publish contract съдържа:

- `run_id`, `task_id`, `attempt_id`, `base_sha` и policy digest;
- declared writable и forbidden paths;
- patch или constrained commit bundle без credentials;
- Conventional Commit message, което описва task output-а;
- references към immutable task-manifest verification commands, плюс
  worker-claimed result digests и environment facts, маркирани `UNTRUSTED`;
- dependency/network exceptions и техния owner/expiry;
- explicit `BLOCKED` резултат вместо частична публикация като успех.

Outbox-ът е untrusted data и минава през schema, size, object-count, path,
encoding, symlink/hardlink, special-file, submodule/gitlink и ancestry checks.
Worker-ът не може да подаде shell command, hook, workflow или test command,
който trusted publisher да изпълни. Verification командите идват само от
protected immutable task/policy manifest и се изпълняват в credential-free
worker-grade replay sandbox, не в publisher process.

Единствено publisher-ът притежава краткоживеещо GitHub App credential и отваря
draft PR. Той е отделен UID/process/container без runtime API; coordinator-ът,
worker-ът и replay verifier-ът не могат да четат token-а. Преди push publisher-ът
прилага patch-а като data в clean clone, проверява diff/path/secret policy,
exact base ancestry, current expected remote SHA, lease/fencing token и
idempotency key `(run_id, task_id, attempt_id)`. Той не изпълнява code, hooks
или workflow от patch-а. Path проверката canonicalize-ва всеки target и
отхвърля escape, case-normalization collision или неразрешена промяна на
gitlink/submodule, `.gitmodules`, `.gitattributes` filters, hooks/config и
workflow/action files. Такива Git/CI surfaces се променят само като explicit
higher-risk owned scope и никога не се self-approve-ват.

## 9. Compose contract

Protected `compose.yaml`, Containerfiles и sandbox policy се поддържат от
platform/security owner, не от feature worker. Всеки task получава уникални:

- Compose project name, bridge network, volumes и service names;
- writable source volume и non-shared writable dependency caches;
- CPU, memory, PID, disk и wall-clock budget;
- synthetic fixture namespace и database credentials;
- log/evidence directory с bounded retention.

Compose resource декларация сама по себе си не гарантира disk quota. Disk
budget-ът се счита enforceable само при доказан filesystem/project quota или
отделен bounded volume; coordinator ledger/reserve е извън worker-controlled
quota.

Worker-controlled source не се използва като Docker/BuildKit definition или
неограничен image build context към coordinator-owned daemon. Worker images са
предварително построени от protected, pinned Containerfiles. Промяна на image,
Containerfile, Compose или runtime policy е отделна infrastructure задача с
по-висок risk class и изолиран builder/verifier.

Предлагаме Compose profiles, които се комбинират според task manifest-а:

| Profile | Съдържание |
|---|---|
| `contracts` | OpenAPI/AsyncAPI/JSON Schema validators и generators |
| `jvm` | Eclipse Temurin JDK 25, Kotlin 2.4 и protected Gradle Wrapper/Kotlin DSL за backend unit/component tests |
| `keycloak-ext` | Eclipse Temurin JDK 21, Kotlin 2.3.10 и Keycloak 26.6.2 за bounded ABCA/OPS-KEYS provider compatibility build |
| `android` | Eclipse Temurin JDK 21, Kotlin 2.4.0, AGP 9.2.1, Gradle 9.5.0, JVM 17 bytecode, Android compile/target SDK 37 и minSdk 29 build/static/unit tools; без локален emulator claim |
| `web` | Node.js 24 LTS, npm, React/TypeScript/Vite, Vitest/RTL/MSW и headless Playwright с browser sandbox |
| `go` | Go 1.26 за `SVC-TLOG`, `SVC-WIT` и SPIRE KeyManager/remote-signer adapters |
| `swift-portable` | Swift 6.2 package toolchain само за Linux-compatible packages/static checks; никога iOS application verification |
| `integration` | PostgreSQL, bounded Ceph RGW/S3 contract fixture и controlled mock services само при acceptance-test нужда |
| `security` | SAST, secret, dependency, image, SBOM и licence scanners |

Browser, Android/Swift SDK, scanner database и tool inputs се изграждат в
controlled fetch/build pipeline и се публикуват като lock-bound immutable OCI
bundles в GHCR с encrypted secondary copy в Ceph recovery RGW. Candidate и verifier
монтират един и същ declared digest offline; verification не стартира ad-hoc
Playwright browser, Android SDK, package-registry или scanner downloader.

Full-system topology не се стартира за всяка задача. Sidecar се добавя само ако
acceptance test-ът го изисква.

Забранени по подразбиране са:

- `privileged: true` за worker;
- host PID, IPC или network namespace;
- arbitrary host bind mounts, devices и `/var/run/docker.sock`;
- writable root filesystem извън declared task volumes;
- shared mutable cache между едновременно недоверени задачи;
- inbound host exposure без explicit owner и port allowlist.

## 10. Worker sandbox policy

Всеки worker profile започва с:

- non-root UID/GID;
- `cap_drop: [ALL]` и `no-new-privileges`;
- read-only root filesystem и bounded `tmpfs`;
- task-only writable source/outbox volumes;
- seccomp/runtime policy, resource limits и hard timeout;
- network deny по подразбиране след controlled fetch;
- без runtime socket, host devices и coordinator secrets;
- fresh process/container за local replay.

Runtime или build изключение има machine-readable record с reason, owner,
allowed task class, expiry и evidence. Ако даден profile работи само с `runc`
или допълнителни capabilities, това намалява допустимата автономност; не се
скрива зад общо „containerized“ твърдение.

Playwright/Chromium compatibility не се „поправя“ мълчаливо с
`--no-sandbox`. Browser sandbox/capability exception е explicit policy record,
изисква отделен runner/profile и понижава environment grade.

## 11. Network и dependencies

Execution-ът се разделя на два режима:

1. **Controlled fetch:** allowlisted registries/repositories, TLS validation,
   pinned lockfiles, checksums и recorded scanner-database/tool digests.
2. **Build/verify:** `network_mode: none`, когато task-ът не изисква protocol
   integration; иначе egress proxy допуска само task-specific destinations и
   пази sanitized connection evidence.

Fetch stage-ът също е disposable sandbox, а не trusted shell в coordinator-а.
Той няма publisher/model credentials; ако private registry е unavoidable,
получава read-only, path-scoped, short-lived registry credential. Package-
manager lifecycle/install scripts се забраняват при fetch, когато ecosystem-ът
го позволява, и се изпълняват едва offline в worker-а. Промяна на Gradle
plugin, package-manager hook, build image или друга dependency, която изпълнява
код още при resolution, получава по-висок risk class и отделна clean-builder
проверка. Fetch output-ът е content-addressed и checksum/SBOM verified.

Egress enforcement се прилага извън untrusted worker namespace и fail-closed
тества IPv4/IPv6, TCP/UDP/DNS, redirects, proxy bypass и metadata endpoints.
Model API egress е отделен gateway channel; никога не се отваря като общ
worker internet access.

Забранени са production endpoints, real user data, arbitrary package install
по време на verification и downloads без записан digest. Cache hit никога не
заменя lockfile/SBOM проверка.

## 12. Persistence, restart и recovery

SSH сесията не е lifecycle manager. Service supervisor/PID 1 възстановява
coordinator process само докато outer container-ът съществува; не е recovery
механизъм при recreation.

Mutable task ledger, claims, leases, fencing tokens и transitions използват
self-hosted Temporal с отделна PostgreSQL database. Temporal е единственият
durable coordinator state model; project task/result schemas остават
versioned и exportable, за да няма dependency върху dashboard state.
Temporal и PostgreSQL се стартират в coordinator-only Compose project без
worker network/access и използват provider-backed persistent volume, който
оцелява при outer-container recreation и е извън worker disk quotas. Ако
provider-ът не предоставя такава persistence semantics, multi-day R4 остава
блокиран.

Отделният development OpenBao 2.6.x използва integrated Raft и checksum-pinned
`openbao-plugin-kms-pkcs11` със SoftHSM2 wrapping key за auto-unseal в
coordinator-only Compose project. Raft data, SoftHSM token
и encrypted Raft snapshots са в три отделни provider-backed volumes; snapshot
и HSM-token generation се записват като една restore tuple. При recreation
bootstrap-ът първо проверява tuple/digests, restore-ва и auto-unseal-ва OpenBao,
revokes всички незавършени task credentials и издава нов proxy/GitHub App
credential. Missing/mismatched snapshot, token или seal key блокира dispatch;
няма software/manual-unseal fallback за unattended mode. Този instance никога
не съдържа production secrets или production trust roots.

Digest-addressed object storage е само за immutable checkpoints, manifests и
evidence и не замества transactional workflow state. Ако provider-ът не дава
persistent external state извън outer-container lifecycle-а, multi-day R4 е
блокиран.

Outer image-ът има immutable bootstrap, което при recreation валидира policy,
свързва се с transactional ledger-а, reconciles fenced tasks и едва тогава
активира нов dispatch. Coordinator state/service има отделен resource reserve,
който worker quotas и disk pressure не могат да изчерпят.

Qualification tests трябва да докажат:

- worker kill/restart без двойна публикация;
- coordinator process restart и deterministic reconciliation;
- nested daemon restart и възстановяване/изчистване на task projects;
- outer-container recreation от immutable image плюс external checkpoint;
- atomic claim/CAS, unique idempotency и fencing при concurrent/replayed event;
- disk/PID exhaustion handling и bounded cleanup;
- duplicate dispatch, stale lease и fencing rejection.

Rocky **host restart** не може да бъде гарантиран или самостоятелно тестван от
проекта. Той изисква provider contract, maintenance notification, storage
semantics и предоставено recovery evidence.

## 13. Verification и environment evidence

Всеки run/attempt записва поне:

| Поле | Примерно съдържание |
|---|---|
| Source | exact base/final commit и clean/dirty state |
| Outer environment | outer image digest, Ubuntu release, Rocky kernel/architecture, capabilities, mounts, cgroup namespace/delegation and LSM/seccomp profile |
| Runtime | Engine, Compose, `runsc`/`runc` versions и configuration digest |
| Worker | image digest, UID, capabilities, seccomp/runtime, resource and network mode |
| Inputs | lockfile digests, upstream refs, fixture and scanner DB versions |
| Policy | task manifest, allowed paths, egress and assurance policy digests |
| Time and trust | provider clock source/skew, timezone, DNS resolver/configuration, CA trust-bundle digest and TLS policy |
| Results | отделно worker claims (`UNTRUSTED`), local-replay results и verifier-owned signed results, всеки с commands, exit codes, artefact digests and timestamps |
| Exceptions | owner, reason, risk class, expiry and compensating verification |

Local clean replay доказва, че резултатът може да се възпроизведе без worker
state. Worker-generated logs/tests са claims, не trusted evidence. Replay и
external verifier генерират собствени results/attestations върху exact SHA,
immutable task policy и verifier-owned contract/security tests от protected
ref. Candidate diff не може сам да промени и одобри verification workflow,
commands, policy или required test oracle.

Replay-ът изхвърля worker-claimed pass/fail logs, създава fresh workspace,
изпълнява manifest-owned commands с pinned verifier images, регенерира tests,
SBOM/scans и сравнява source/output digests. Claimed artefact може да помогне за
diagnostics, но не се promote-ва без verifier-generated result.

Различаваме три вида независимост:

| Вид | Минимално доказателство |
|---|---|
| Clean execution independence | Fresh filesystem/process/cache и credential-free replay; може да е на същия host. |
| Host/kernel/admin independence | Различен host и administrator/account trust domain. Втори container при същия provider/host не е достатъчен. |
| Reviewer/identity independence | Separate verifier policy/identity, без worker/publisher role и без self-approval. |

GitHub-hosted verifier е избраната host/admin separation от development
provider-а. Workflow и policy идват от protected base ref, third-party Actions
са pinned към full commit SHA, job images/tools са pinned по digest, token-ът е
read-only, няма PR-controlled secrets/shared writable cache и не се
използва `pull_request_target` за untrusted code. Result-ът е подписан и
обвързан с exact tested SHA и workflow/policy digest. GitHub-hosted base image
не винаги е digest-pinnable; pin-ваме job container/toolchains, където можем,
а иначе записваме runner image, OS, Xcode/SDK и provider provenance identity.

External verification не доказва постфактум, че worker containment е
предотвратил всяка exfiltration; това остава свойство на qualification,
monitoring и provider trust-а.

## 14. Provider preflight и qualification

Преди пилот се попълва подписан capability manifest с exact outer
capabilities, mounts, devices, namespace/cgroup delegation, storage driver,
kernel/LSM/seccomp state и network path. `Privileged` outer container не се
приема мълчаливо. LSM enforcement е свойство на Rocky host kernel/configuration;
Ubuntu userspace не може сам да избере AppArmor вместо host SELinux policy.

| Проверка | Минимален положителен резултат | При неуспех |
|---|---|---|
| cgroup v2/delegation | Реално наложени CPU, memory, PID и I/O limits | Ограничаване до serial interactive tasks или отказ |
| Rootful Moby prerequisites | Selected daemon starts inside the outer container; socket remains coordinator-only; no worker gains daemon or outer-root path | Environment activation е блокирано |
| Storage driver | Moby използва само `fuse-overlayfs` върху dedicated persistent volume; `/dev/fuse`, byte/inode quota, crash cleanup и outer-recreation restore са доказани | Autonomous environment activation е блокирано; няма runtime fallback към `overlay2` или agent-selected volume layout |
| Seccomp/host LSM | Host-controlled policy се прилага и violation се вижда | Няма unattended untrusted worker |
| Nested Engine/Compose | Start/stop/reconcile без privileged worker | Unattended campaign е блокиран |
| Runtime combinations | Rootful Moby + `runsc/systrap` се проверява за всеки autonomous worker/sidecar; rootful Moby + `runc` се проверява отделно само за trusted manual tools | Autonomous profile се активира само при green `runsc` combination |
| gVisor `systrap` workloads | JVM, Android build, Node/browser, PostgreSQL, Ceph fixture и scanners минават real compatibility tests под rootful-Moby+`runsc` | Unattended untrusted execution е блокиран; `runc` остава само trusted manual profile |
| Codex SDK/proxy boundary | Pinned SDK/CLI работят под `runsc`; proxy приема само `/v1/responses`; API key липсва от worker env/fs/proc/logs; budget kill и proxy teardown са доказани | Agent execution е блокирано |
| Egress control | Enforcement извън worker namespace; deny tests за IPv4/IPv6, TCP/UDP/DNS, redirects, proxy bypass и metadata endpoints | Само offline/pre-fetched tasks |
| Time/DNS/CA trust | Measured host clock source/skew, resolver and CA-bundle identity; TLS/time-skew failure tests fail closed | Няма certificate/profile or timestamp-sensitive verification claims |
| Persistence | Outer recreation възстановява transactional ledger + immutable checkpoint и fences stale work | Само кратки recoverable tasks |
| OpenBao recovery | Raft snapshot + matching SoftHSM2 token restore, PKCS#11 auto-unseal, stale credential revocation и new task credential issuance минават след outer recreation | Agent/model/publisher credential issuance е блокирано |
| Resource exhaustion | Disk/PID/memory pressure fail closed и cleanup работи | Намален parallelism или отказ |
| Exposure | Няма неразрешени host ports/mounts/devices | Блокиране на environment activation |
| Production parity runner | Exact OCI digest стартира върху dedicated Rocky Linux 10/Podman 5.8; rendered Quadlet health/failure/volume/mTLS/network/restart suite е green | Deployable task не може да стане `COMPLETE`/promotable |

Qualification workload-ът включва real Gradle/Kotlin service build, Android
build/unit tests, React/npm/Vite/Playwright тест, PostgreSQL и Ceph RGW fixture,
security scanners, network/model-channel freeze, restart/recovery и
disk-pressure сценарии.
Малък hello-world smoke test не е достатъчен.

## 15. Platform-specific runners

### Android

Linux worker-ът изпълнява Gradle build, lint, unit tests, dependency/SBOM и
static analysis. Без KVM не твърдим надежден local emulator/instrumentation
pipeline. Compose UI/instrumentation може да работи на dedicated emulator,
но hardware-backed Keystore/StrongBox, BiometricPrompt и NFC/BLE се проверяват
на подходящ physical device. Development pipeline-ът прави unsigned/release
build и отделно test-key signing. Production signing е различен human/HSM-
controlled release authority и никога не получава key material от agent
environment-а.

### iOS

Linux може да проверява преносими artefacts, schemas и евентуално ограничени
Swift packages, но не заменя Xcode toolchain-а. Credential-free dedicated
macOS builder изпълнява full app build, XCTest/XCUITest и unsigned archive без
production key, App Store credential или upload право. Independent verifier
предава само digest-bound archive и immutable export manifest към отделен
no-source, no-build-script, egress-denied macOS signer; signer-ът получава
one-shot production identity, export-ва/проверява artefact-а и унищожава
ephemeral Keychain, PKCS#12 bytes и password. Трети publisher има App Store API
право и приема само verified signed IPA digest. Apple toolchain-ът е необходима
platform dependency, не избран cross-platform backend vendor. Secure
Enclave/Keychain assurance използва physical device; test signing, production
build, code-signing и publishing authorities остават разделени.

## 16. Основни заплахи и fail-closed реакции

| Заплаха/грешка | Контрол | Fail-closed резултат |
|---|---|---|
| Worker получава SSH/GitHub/OpenAI API credential | API key съществува само в task-local Responses proxy memory; publisher separation и secret scan | Task/campaign се прекратява, proxy-то се унищожава и всички засегнати credentials се отнемат/ротират |
| Outbox задава command/hook на trusted role | Immutable verifier commands; outbox is schema-bounded data; publisher не изпълнява code | Output quarantine и `SCOPE_OR_SECURITY_VIOLATION` |
| Docker socket или privileged escape path | Няма socket/device/privileged worker; protected Compose | Environment qualification се отнема |
| Злонамерена промяна на sandbox/Compose policy | Forbidden paths + CODEOWNERS + publisher diff gate | PR не се публикува/интегрира |
| Shared-kernel/container escape | gVisor qualification, minimal privileges, no production secrets | Quarantine на целия outer substrate; token revocation, evidence preservation, provider notification, fresh rebuild и invalidation/replay на всички outputs след last-known-good point |
| Dependency/cache poisoning | Lock/checksum/SBOM, task-local caches, controlled fetch | Build се блокира при mismatch |
| Network exfiltration | Fetch/verify phases, deny-by-default egress | Task се блокира при недекларирана мрежа |
| Stale base или evidence mismatch | Exact SHA/digest tuple и clean replay | `REWORK`, не частичен успех |
| Outer container се пресъздава | Immutable image + external checkpoints | Възстановяване или explicit `BLOCKED` |
| Disk/PID/memory exhaustion | Доказани filesystem/project quotas, watchdog, coordinator reserve и label/ownership-based cleanup; забранен broad `docker system prune` | Worker kill; transactional coordinator state се запазва |
| Provider/host observation | Provider trust declaration; synthetic-only data | Никакви production secrets/PII в substrate-а |

## 17. Sandbox grades и rollout

| Grade | Условия | Максимална начална употреба |
|---|---|---|
| `A` | gVisor-qualified profiles, enforceable limits/egress, persistent recovery и external verifier | Постепенно L0/L1 unattended pilot; по-висок риск само по отделна policy |
| `B` | Работи само hardened `runc`, но limits/egress/recovery са доказани | Само human-triggered trusted verifier/tool containers; няма autonomous implementation worker и R4 е забранен |
| `C` | Няма nested runtime или enforceable controls | Отделни Unix workspaces/processes само за supervised задачи |
| `FAIL` | Credential, storage, egress или containment control не може да се наложи | Средата не се активира за agent implementation |

Pilot-ът започва с synthetic, нискорискови contract/test задачи. Promotion към
следващ grade/risk class изисква измерени escape attempts, restart/recovery,
reproducibility, false-negative/false-positive и external-verifier резултати.
Rollback-ът е връщане към human-owned branch/PR workflow, не отслабване на
controls.

## 18. Отворени решения и promotion path

| ID | Въпрос | Блокира |
|---|---|---|
| `DEV-ENV-01` | Какъв exact capability/persistence/SLA contract дава provider-ът? | Environment activation |
| `DEV-ENV-02` | Provider capability позволява ли избрания dedicated rootful Moby daemon, без socket/outer-root path към worker? | Sandbox activation |
| `DEV-ENV-03` | Кои profiles минават под gVisor `systrap` без недопустими exceptions? | Unattended scope |
| `DEV-ENV-04` | Provider-backed volumes за Temporal/PostgreSQL и OpenBao/SoftHSM2 доказано оцеляват ли при outer recreation и имат ли backup/restore SLA? | Multi-day recovery и credential issuance |
| `DEV-ENV-05` | Provider network доказано налага ли избрания task-isolated `codex-responses-api-proxy` path и deny-by-default worker egress без bypass? | Tasks with network |
| `DEV-ENV-06` | Кои GitHub-hosted runner image, protected workflow, permissions и provenance policy доказват exact-commit host/reviewer independence без secrets за untrusted code? | Integration gate |
| `DEV-ENV-07` | Кой macOS и Android device runner е достъпен и как се изолира? | Mobile release gates |
| `DEV-ENV-08` | Какви retention, backup и incident-response правила важат за source/evidence? | Operational acceptance |
| `DEV-ENV-09` | Кои approved OpenAI endpoint/account/model allowlist, JIT credential, prompt/data retention, DPA, budget и kill-switch правила важат за избрания Codex integration? | Agent execution |
| `DEV-ENV-10` | Кой dedicated ephemeral Rocky Linux 10 runner изпълнява избрания Podman 5.8/Quadlet production parity gate? | Deployable completion/promotion |

При приемане решенията се пренасят атомарно в:

- конкретен ADR/DEC и applicable risk records;
- versioned Containerfiles, Compose/policy schemas и capability manifest;
- [agent automation](agent-implementation-and-automation-plan.md) task/run
  controls;
- [implementation work packages](../delivery/work-packages.md), CI gates,
  runbooks и evidence contracts;
- production docs **само** ако отделно production решение го изисква.

До тогава този документ е concrete recommendation, не runtime authorization.
Той не активира gVisor, rootful
Docker, autonomous agents, external runners или production deployment.
