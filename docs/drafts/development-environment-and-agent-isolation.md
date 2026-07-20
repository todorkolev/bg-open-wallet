# Development среда и изолация на implementation агенти

[← Работни драфтове](README.md) ·
[Canonical technology stack](../architecture/implementation-technology-stack.md) ·
[Agent-driven имплементация](agent-implementation-and-automation-plan.md) ·
[Wiki home](../README.md)

> **Статус:** MATERIALIZED AS R0 CANDIDATE — GOVERNANCE ADOPTION PENDING;
> design history and rationale only
>
> **Версия:** 0.7
>
> **Snapshot:** 20.07.2026 г.
>
> **Предмет:** една development машина с един implementation container,
> Markdown/Git recovery, local Git worktrees, process boundaries,
> reproducibility и независима проверка
>
> **Извън обхват:** production deployment архитектурата, production
> credentials/данни/ключове, сертификационният TOE, правен или compliance
> verdict и автоматичното активиране на описаната среда

Този document пази design rationale. Материализираният R0 environment/recovery
candidate, както и explicit `UNQUALIFIED`/activation-lock status, са в
[`automation/environment/`](../../automation/environment/README.md) и
[`automation/spec/`](../../automation/spec/environment-and-recovery.md).
Формалното governance adoption остава pending.

Activation-locked provider-neutral manager core вече материализира exact
committed Git reads/fact composition, local `flock`, atomic primitive,
checkpoint-before-invocation interface и read-only reconciliation/recovery
planning. Това е implementation precursor, не измерено environment evidence:
production write/checkpoint/push/integration, Codex/Claude invocation,
relaunch и authenticated activation остават липсващи и lock-нати.

## 1. Избрана среда, която трябва да квалифицираме

Practical baseline-ът е:

1. provider-ът управлява Rocky Linux host-а и ни дава SSH достъп до един
   implementation container;
2. container-ът използва pinned Linux userspace image и съдържа само
   необходимите build, test и agent toolchains;
3. repository checkout-ът, Git worktrees, retention-controlled caches и local
   evidence workspace са върху persistent bind mount или volume;
4. точно един Codex или Claude manager е единственият authorized writer на
   Markdown task/run state и campaign branch;
5. worker и reviewer agents са bounded local sessions/processes в отделни Git
   worktrees и branches в същия container;
6. frozen system input е content-addressed `backlog/snapshots/*.json` плюс
   reviewed BOOTSTRAP/RELEASE scope;
   readiness/result/review/evidence/task-DoD-gate records,
   task/run Markdown и Git facts са единственото campaign state; няма GitHub
   Issues, database или external scheduler;
7. deterministic validators и clean-worktree replay проверяват exact candidate
   commits преди manager integration;
8. предпочитано native agent/container lifecycle, а при липса на такава
   функция малък stateless lifecycle wrapper, възстановява process liveness;
   automatic relaunch е задължителен за R4, но не пази campaign state;
9. Git remote е off-container checkpoint; remote CI не е task state или
   tracker, но става задължителен за manifest gate, който изисква Rocky parity,
   macOS, physical device или друга нелокална verification среда; един финален
   campaign PR остава optional publication/review механизъм.

Този baseline не включва nested Moby/Docker daemon, per-task Compose scheduler,
gVisor, Temporal, coordinator PostgreSQL, OpenBao/SoftHSM за development-agent
credentials, custom model proxy, publisher service или stateful task
supervisor. Product OpenBao/SoftHSM решението не е предмет на тази редукция.
Native lifecycle е
предпочитан; thin stateless wrapper може само да supervise-ва manager process
liveness/backoff, без queue, leases или task state. Отложените технологии не
се въвеждат без измерен проблем и отделен ADR.

## 2. Потвърден substrate и неизвестни условия

### 2.1 Потвърдено

| Факт | Архитектурно следствие |
|---|---|
| Host OS е Rocky Linux и не се управлява от проекта | Host administrator-ът и host kernel-ът остават част от trusted computing base. |
| Достъпът е само чрез SSH до предоставен implementation container | Нямаме самостоятелен host remediation, reboot или kernel-control канал. |
| Всички implementation agents работят в един container | Няма security isolation между manager и worker, освен реално наложените OS process/user controls. |
| `/dev/kvm` не е наличен | Firecracker, Kata Containers и nested hardware-virtualized workers не са baseline. |
| Разработката ще е на Linux server, не на macOS | Пълният iOS/Xcode pipeline изисква отделен macOS runner. |

### 2.2 Неизвестно до preflight

Преди activation трябва да измерим:

- кой exact container image, UID/GID, capabilities, mounts и resource limits
  дава provider-ът;
- дали persistent path преживява container recreation и как се backup-ва;
- дали native/container lifecycle може автоматично да стартира manager-а и
  дали изобщо е нужен thin wrapper;
- наличните CPU, memory, PID, disk/inode и wall-time budgets;
- Git worktree/branch concurrency и filesystem semantics;
- достъпа до Git remote, approved model endpoint, package registries и required
  verification services;
- точните toolchain версии, lockfiles, caches и offline/replay възможности;
- clock, DNS, CA trust, maintenance и host-restart semantics;
- retention и incident-response договора за source, prompts, logs и evidence.

Неуспешен preflight намалява допустимата автономност или блокира R4; не се
превръща в скрито допускане.

## 3. Канонично състояние и непроменими правила

Единственото durable task/run state е:

```text
backlog/tasks/*.md       task contract + current durable state
backlog/runs/*.md        immutable manifest section + mutable run state
backlog/snapshots/*.json immutable system-spec input, addressed by digest
backlog/scopes/*.json    immutable READY RELEASE scope
backlog/bootstrap-plans/*.json   immutable reviewed preparation plan
backlog/bootstrap-scopes/*.json  immutable READY BOOTSTRAP scope
backlog/records/*        readiness/result/review/evidence/task-DoD-gate records
Git commits/branches     candidate и integration facts
```

Всеки run файл записва exact `campaign_branch`. Immutable section-ът съдържа
run tuple, task-contract digests, dependency/scope closure, maximum budgets и
assurance policy; `manifest_digest` покрива canonical serialization само на
тази section, без собственото digest поле. Mutable task/run state и текущото
budget usage не участват. Всички `backlog/**` runtime файлове за run-а се
четат/пишат на този campaign branch, включително след restart.

Automatic lifecycle-ът получава exact `(remote, run_id, campaign_branch)` като
bootstrap locator, fetch-ва branch-а и проверява tuple/digest-а в run файла.
Този locator не съдържа queue или task state и не е втори tracker.

Persistent filesystem ускорява restart, а pushed Git commits осигуряват
off-container recovery. PID, process handle, session ID, worktree path, live
queue, timer и heartbeat са disposable process state.

Задължителни правила:

1. В средата няма production PII, wallet content, signing keys, HSM/QTSP
   credentials или production endpoints с write достъп.
2. Само manager-ът е authorized да променя mutable `backlog/**` state и
   campaign branch; immutable manifest section не се променя след activation.
3. Worker-ът е authorized да пише само в task branch/worktree и declared
   `owned_paths`; candidate с промяна в `backlog/**`, campaign refs или
   forbidden paths се отхвърля.
4. Worker-ът връща candidate commit и claims; claim-ът му не може да установи
   reviewer verdict `PASS` или state `DONE`, нито да причини `COMPLIANT` claim
   или да промени acceptance criteria.
5. Reviewer-ът проверява immutable candidate commit в clean context/worktree и
   не поправя същата работа.
6. Manager-ът интегрира само current attempt след deterministic path, ancestry,
   test и evidence gates.
7. Local process/file lock допуска точно един manager в container-а.
8. Worktree е concurrency/reproducibility boundary, не hostile-code sandbox.
9. Local clean replay не се нарича host-independent verification.
10. Outer-container isolation не се представя като production isolation,
    QSCD/TEE evidence или compliance доказателство.

Тези manager/worker права са acceptance protocol в shared OS/Git trust domain,
не containment срещу hostile process. Forbidden/non-current result се
отхвърля; branch protection и credential separation са hard boundary само ако
са реално конфигурирани. По-силна гаранция изисква отделен UID/credential,
clone/container или VM.

## 4. Trust boundaries

```mermaid
flowchart TB
    subgraph P["Provider trust domain"]
        H["Rocky Linux host\nprovider admin + shared kernel"]
        subgraph C["Един implementation container"]
            OP["Human/operator\nSSH + emergency stop"]
            M["Codex/Claude manager\nsole authorized state/campaign writer"]
            FS["Persistent workspace\nrepo + worktrees + cache + evidence"]
            MD["Markdown tasks/runs + records\nfrozen scopes + Git history"]
            W1["Worker A\nworktree + branch"]
            W2["Worker B\nworktree + branch"]
            R["Independent reviewer session\nclean worktree + validators"]
            CB["Campaign branch\nreviewed results + integration commits"]
        end
    end

    OP --> M
    M --> MD
    MD --> FS
    M --> W1
    M --> W2
    W1 --> R
    W2 --> R
    R --> M
    M --> CB
    CB --> G["Git remote\noff-container checkpoint"]
    G --> CI["Manifest-selected remote CI<br/>optional final PR"]
    CB --> E["Applicable external runners\nRocky parity, macOS, devices"]
```

Provider-ът и host administrator-ът могат технически да наблюдават или променят
всички manager/worker процеси и файлове. Local worktrees не променят тази trust
зависимост. Средата е подходяща за source code, synthetic fixtures и
development credentials, но не за production secrets или доказване на
containment срещу злонамерен agent process.

## 5. Избрани технологии и отложени escalation options

| Слой | Избран baseline | Роля и ограничение |
|---|---|---|
| Host/substrate | Provider-managed Rocky Linux host + един implementation container | Общият kernel/provider остава trusted boundary. |
| Container userspace | Pinned Linux image, exact digest преди activation | Единна build/test/agent toolchain база. |
| Persistent workspace | Provider volume или bind mount | Пази checkout, worktrees, retention-controlled cache и local evidence при container recreation. |
| Task/run state | Markdown front matter + Git | Единствен каноничен durable campaign state. |
| Manager | Един pinned Codex или Claude runtime | Логическа manager роля, не custom service. |
| Worker/reviewer | Native subagents, CLI или SDK sessions според избрания runtime | Bounded процеси в local Git worktrees. |
| Workspace isolation | Git branches + worktrees | Предотвратява normal write collisions; не е security sandbox. |
| Deterministic controls | Repo schemas, validators, build/test commands и completion oracle | Enforcement извън LLM judgement. |
| Lifecycle | Native automatic relaunch/container restart или, ако липсва, thin stateless lifecycle wrapper | Required за R4; възстановява manager process, не task state. |
| Recovery | Persistent workspace + pushed campaign/state commits | Container restart и off-container reconstruction. |
| Remote checkpoint | Git remote | Required за R4 off-container task/campaign state и малко authoritative evidence. |
| Manifest-selected remote assurance | CI, immutable artifact store и един final campaign PR | External gate/store е required само когато manifest-ът го изисква; final PR е optional; няма Issues и per-task PR requirement. |
| Platform assurance | Rocky parity, macOS и physical-device runners само за приложимите claims | Не са част от task tracking или manager persistence. |

Не са избрани за baseline:

| Технология/модел | Причина и trigger за преразглеждане |
|---|---|
| GitHub Issues/Projects или independently mutable tracker | Markdown е единственият tracker; UI/CLI е допустим само ако работи директно върху същите canonical files без собствен state. |
| Custom Node/TypeScript coordinator | Codex/Claude изпълнява manager ролята; stateless validators покриват deterministic правилата. |
| Temporal + dedicated PostgreSQL | Няма multiple managers, multi-host execution, distributed timers/locks или recovery SLA отвъд task retry. |
| OpenBao, Raft, PKCS#11 plugin и SoftHSM за development agents | Няма production secrets или multi-domain dynamic credential estate. |
| Per-task Responses proxy | Native approved agent authentication е baseline; proxy се добавя само при доказана credential-boundary нужда. |
| Nested Moby/Compose scheduler + gVisor workers | Един container/process model е приет; nested runtime не решава provider/shared-kernel trust-а. |
| Stateful task supervisor | Codex/Claude manager-ът управлява задачите, а business state остава в Git; thin lifecycle wrapper е допустим само за process relaunch/backoff. |
| Firecracker/Kata/nested VM | Няма KVM и няма текущ hostile-worker isolation requirement. |
| Kubernetes-in-container | Добавя control-plane сложност без необходимост на една машина. |

PostgreSQL, Ceph или друг service може да се стартира като application test
fixture само ако конкретен acceptance contract го изисква. Той не е
coordinator state и не става задължителна част от всеки task.

## 6. Роли, права и model access

| Роля | Има право да | Няма право да |
|---|---|---|
| Human/operator | preflight, activation, emergency stop и final promotion | въвежда production secrets в environment-а |
| Codex/Claude manager | чете frozen scope; единствен authorized writer е на mutable Markdown state; създава attempts/worktrees; стартира workers/reviewers; интегрира current verified result | променя frozen decisions или приема резултат без gates |
| Worker | имплементира task envelope в собствен branch/worktree и връща candidate commit | пише по протокола в `backlog/**`, campaign branch, `main` или извън owned paths |
| Independent reviewer | проверява exact candidate commit в clean worktree и връща verdict/evidence | поправя candidate-а или променя task/run state |
| Deterministic validators/CI | schema, graph, diff/path, test, evidence и completion checks | измисля requirements или променя scope |
| External platform verifier | проверява exact commit/artefact за приложимата OS/mobile/device boundary | променя source или използва production signing authority в implementation run-а |

### 6.1 Model access и agent controller

Избраният Codex или Claude client/CLI/SDK се pin-ва преди activation и използва
поддържания от provider-а authentication mechanism. Manager-ът получава само
необходимите development model/Git права. Production credentials, signing keys
и user data не присъстват в container-а.

Task envelope-ът задава model, time, token/cost, tool, path и attempt budgets.
Hard baseline са concurrency cap, wall-time timeout и process-group
cancellation. Per-process cgroup CPU/memory/PID limits и disk/inode quotas са
hard само след provider qualification. Token/cost budget е accounting/circuit
breaker и е hard kill само ако избраният runtime предоставя навременна usage
telemetry и cancellation. Prompt/data retention, account, region, DPA, model
allowlist и cost policy остават controlled external-service решение.

Няма custom model proxy в baseline-а. Понеже manager и workers са в един OS
trust domain, не твърдим cryptographic credential isolation между тях. Ако
threat model-ът изисква worker-ът физически да не може да прочете reusable
credential, това е trigger за отделен UID/container/proxy/VM ADR, а не скрито
свойство на worktree модела.

## 7. Task execution flow

```mermaid
sequenceDiagram
    participant M as Codex/Claude manager
    participant S as Markdown + Git state
    participant W as Worker worktree
    participant R as Reviewer clean worktree
    participant V as Deterministic validators
    participant G as Campaign branch / remote Git

    M->>S: reconcile и избери READY task
    M->>S: commit/push RUNNING + attempt + base SHA
    M->>W: frozen task envelope
    W-->>M: candidate commit + claimed evidence
    M->>S: commit/push VERIFYING + candidate SHA
    M->>R: exact candidate + frozen acceptance
    R->>V: clean replay, tests, path/evidence checks
    V-->>R: structured pass/fail/error evidence
    R-->>M: independent verdict
    alt PASS и current attempt
        M->>G: apply candidate; record resulting integration SHA
        M->>S: commit/push DONE + integration/evidence refs
    else REWORK
        M->>S: bounded new attempt
    else BLOCKED
        M->>S: BLOCKED + exact residual reason
    end
```

Manager-ът може да работи като една продължителна сесия или като поредица от
bounded sessions. След всяко ново стартиране първата стъпка е reconciliation,
не доверяване на предишен chat summary.

## 8. Workspace и Git boundary

Всеки active attempt получава отделен local Git worktree и branch от exact
campaign base commit. Manager-ът не стартира паралелни tasks с припокриващи се
owned paths. Shared root/build/contract files имат изричен owner и се променят
последователно.

Worker result contract-ът съдържа поне:

```yaml
run_id: BGOW-RUN-001
task_id: BGOW-001
attempt: 2
attempt_id: BGOW-001-A2
base_commit: <exact campaign SHA>
candidate_commit: <exact worker SHA>
changed_paths: []
verification_claims: []
evidence_refs: []
requested_outcome: READY_FOR_VERIFICATION
```

`requested_outcome` е claim, не state transition. Manager-ът проверява current
attempt, ancestry, changed paths, forbidden surfaces, credential scan,
verification result и reviewer verdict. Само тогава candidate-ът се
cherry-pick-ва или merge-ва в campaign branch, resulting `integration_commit`
се записва и приложимите integration gates се изпълняват преди `DONE`.

Worker-ът не е authorized да push-ва campaign branch или `main`; candidate с
такава промяна се отхвърля. Remote branch protection/no-force policy е hard
boundary само ако реално е конфигурирана. По време на R4 не се изисква per-task
PR или human merge. Git remote се използва за checkpoint; по желание след
final verification се отваря един campaign PR към protected `main`.

Worktree споделя Git metadata с основния checkout. Това е приемливо за trusted
development concurrency, но не защитава manager-а от hostile worker. High-risk
untrusted-code task може да изисква отделен clone/container/VM чрез бъдещ ADR.

## 9. Task workspace и toolchain contract

Примерен persistent layout:

```text
/workspace/
├── repo/                  manager checkout + campaign branch
├── worktrees/             един directory за active attempt
├── cache/                 retention-controlled, toolchain-scoped caches
├── evidence/              local staging за durable/regenerable evidence
└── state/                 само ephemeral lock/lifecycle metadata
```

Всеки attempt има:

- exact base SHA, branch и worktree;
- declared writable/forbidden paths;
- hard concurrency/wall-time budget и, само ако са квалифицирани, per-process
  CPU, memory, PID и disk/inode limits;
- task-local output и cache namespace, когато toolchain-ът го позволява;
- synthetic fixtures и no-production-data rule;
- pinned verification commands от frozen task/manifest;
- cleanup policy след accepted, blocked или superseded attempt.

Toolchain/test classes се активират само според task manifest-а:

| Клас | Примерно съдържание |
|---|---|
| `contracts` | OpenAPI/AsyncAPI/JSON Schema validators и generators |
| `jvm` | pinned JDK/Kotlin/Gradle wrapper за backend tests |
| `android` | pinned JDK/Kotlin/AGP/Android SDK build, lint, static и unit tools |
| `web` | pinned Node/npm/TypeScript/Vite/Vitest/Playwright tools |
| `go` | pinned Go toolchain за приложимите components |
| `swift-portable` | Linux-compatible Swift packages/static checks; не iOS app verification |
| `integration` | application PostgreSQL/Ceph/mock fixtures само при изрична acceptance нужда |
| `security` | SAST, secret, dependency, image, SBOM и licence scanners |

Lockfiles, checksums, toolchain manifests и image digests са authoritative.
Няма mandatory nested Compose topology; actual project build/test tooling
определя как се стартира приложим fixture.

## 10. Worker process и worktree policy

Worker/reviewer процесите използват най-малките practically available права в
implementation container-а:

- non-root user, когато provider image-ът го позволява;
- отделен worktree и bounded child-process group;
- hard per-attempt timeout/concurrency cap и qualified resource limits;
- без host-admin commands, SSH agent forwarding и production endpoints;
- без authorization за write към `backlog/**`, campaign branch и protected
  `main`; такива candidate diffs се отхвърлят;
- fail-closed allowed/forbidden-path validation;
- clean reviewer worktree без reliance върху worker process/cache state;
- process-group cleanup при cancellation/restart.

Това е operational separation, не containment срещу arbitrary hostile code.
Ако agent трябва да изпълнява недоверени binaries/dependencies с threat към
manager-а или host-а, този baseline е недостатъчен и task-ът остава `BLOCKED`
до отделно sandbox решение.

## 11. Network, dependencies и credentials

Dependency operations използват pinned lockfiles, checksums и approved
registries/repositories. Verification работи offline, когато ecosystem-ът го
позволява. Недекларирана промяна на build image, plugin, package hook или
dependency, която изпълнява код при resolution, получава отделен higher-risk
review.

Container-level egress allowlist може да ограничи достъпа до:

- approved model endpoint;
- Git remote;
- approved package/tool registries;
- task-specific synthetic integration endpoints.

Тази network policy е желана provider capability, но не се представя като
per-worker isolation, когато всички agents споделят container network
namespace. Забранени са production endpoints, real user data, uncontrolled
downloads и credentials в Markdown, Git history, prompts или logs.

Model/Git credentials се подават чрез поддържан platform/container secret
mechanism и се ограничават по scope и lifetime, доколкото provider-ът го
позволява. Ако worker credential separation е задължителна, се активира отделен
security design, не OpenBao cluster по подразбиране.

## 12. Persistence, restart и recovery

Markdown + Git са единственото канонично task/run state. Persistent volume-ът
пази local checkout/worktrees/cache, а remote Git пази pushed state/campaign
commits извън container lifecycle-а.

Durable transitions са:

1. run activation;
2. `READY → RUNNING` с монотонен attempt, base SHA и branch;
3. `RUNNING → VERIFYING` с immutable candidate SHA;
4. reviewer verdict и rework/block решение;
5. exact integration commit;
6. `DONE` и campaign terminal state.

За P2/P3 всеки transition се commit-ва и push-ва преди следващия външен
effect: `RUNNING` преди worker dispatch, `VERIFYING` преди reviewer dispatch и
integration/`DONE`/terminal state преди следващо task решение. При Git outage
нов dispatch и integration pause-ват; могат да продължат само локални,
безопасно повторими проверки. P0/P1 могат изрично да приемат local-only
checkpoint и повторение при host loss. Heartbeats, PID-ове, process handles и
session state не са durable.

За P2/P3 qualified automatic relaunch е задължителен. Предпочита се native
agent lifecycle или standard container restart policy. Само ако те не могат да
рестартират manager-а, thin stateless lifecycle wrapper изпълнява следното;
manual restart блокира P2/P3 и R4:

1. придобива OS-held advisory lock (`flock` или equivalent), а не разчита на
   наличието на stale lock file;
2. fetch-ва и check-out-ва записания campaign branch и чете terminal state от
   съответния `backlog/runs/<run_id>.md`;
3. ако run-ът не е terminal, стартира fresh Codex/Claude manager; resume е
   optional optimization;
4. при exit прилага bounded backoff и budget;
5. не пази queue, dependencies или retry state извън Git.

След restart manager-ът:

1. зарежда immutable manifest и Markdown task states;
2. проверява campaign/worktree branches, candidate commits и evidence;
3. продължава валиден `VERIFYING` result или създава нов attempt;
4. отхвърля candidate от стар `attempt_id`;
5. преизчислява `READY` graph-а;
6. продължава до `COMPLETE`, `BLOCKED` или `ABORTED`.

Crash може да повтори bounded attempt, но не трябва да доведе до duplicate
integration. Ако persistent volume е загубен, pushed Git е recovery point;
неpush-нати changes се считат за загубени и се изпълняват отново.

Required evidence следва същата durability граница. Малки authoritative
verdicts/attestations се commit-ват и push-ват. Големи artefacts са или
reproducibly regenerable от exact commit, или се съхраняват в qualified
immutable off-container artifact store с digest. Local-only evidence не може
да поддържа `DONE`; ако required evidence липсва при recovery, task-ът се връща
във `VERIFYING` или нов attempt.

Qualification tests покриват поне:

- worker kill и cleanup;
- manager exit/restart;
- container recreation с persistent volume;
- recovery само от pushed Git;
- crash между state commit и worker dispatch;
- candidate commit, намерен след restart;
- stale-attempt rejection;
- temporary Git/model outage;
- disk/PID/memory pressure и bounded cleanup;
- clean-worktree replay на accepted result.

Checked-in manager tests симулират част от тези failure classes само в
temporary repositories с deterministic fake adapters и local remotes. Те не
демонстрират real process/container recreation, provider credentials,
off-container storage или selected runtime и не покриват P0/P2/P3 gate.

Rocky host restart не може да бъде гарантиран само от проекта. Той изисква
provider contract, storage semantics и измеримо recovery evidence.

## 13. Verification и environment evidence

Всеки run/attempt записва поне:

| Поле | Примерно съдържание |
|---|---|
| Source | exact frozen, base, candidate, integration и final commit |
| Container | image digest, OS/kernel/architecture, UID, capabilities и mounts |
| Agent runtime | provider/client/version, role, model policy и task prompt digest |
| Workspace | task/run/attempt IDs, branch, worktree generation и dirty-state check |
| Toolchains | lockfile/tool/image/checksum versions |
| Policy | task contract digest, owned paths, budgets и verification commands |
| Results | worker claims отделно от reviewer/validator-owned results |
| Evidence | commands, exit codes, artefact digests, timestamps и exact SHA |
| Exceptions | owner, reason, risk class, expiry и compensating verification |

Clean replay изхвърля worker-claimed pass/fail logs, създава fresh worktree и
изпълнява manifest-owned commands. Candidate diff не може сам да променя и
одобрява verification workflow, commands, policy или required test oracle.

Различаваме:

| Вид | Минимално доказателство |
|---|---|
| Clean context/workspace independence | Separate reviewer session, fresh worktree/process/cache и exact immutable candidate. |
| Host/kernel/admin independence | Различен host и administrator/account trust domain чрез remote CI/platform runner, когато assurance policy го изисква. |
| Review context/role independence | Separate reviewer session, clean worktree, separate prompt/policy и без worker self-approval. |
| Model/provider/human independence | Distinct reviewer model, provider, identity или human reviewer само когато assurance policy го изисква. |

Remote CI не е tracker или runtime state. То е optional additional assurance
за локално възпроизводими gates, но е задължително, когато manifest-ът изисква
нелокален gate. Mobile/production-runtime claims изискват приложимите external
runners дори когато local clean replay е зелен.

## 14. Provider preflight и qualification

| Проверка | Минимален положителен резултат | При неуспех |
|---|---|---|
| Persistent workspace | Checkout/worktrees survive container recreation; backup/retention са известни | Само кратки supervised tasks или блокиране |
| Git recovery | State/campaign commits се push-ват и clean checkout реконструира run-а | Няма multi-day unattended run |
| Standard restart | Container/lifecycle wrapper рестартира manager и спазва terminal/budget state | Само manual restart; P2/P3 и R4 са блокирани |
| Single-manager lock | Втори lifecycle instance не може да стартира concurrent manager | Environment activation е блокирано |
| Resource controls | Measured CPU, memory, PID, disk/inode и timeout budgets | Намален parallelism или отказ |
| Worktree concurrency | Parallel non-overlapping tasks не замърсяват checkout/branch state | Serial pilot само |
| Agent runtime | Pinned Codex/Claude client стартира worker/reviewer sessions и връща exact results | Agent execution е блокирано |
| Model/Git access | Approved auth, endpoints, rate/cost limits и outage behavior са доказани | Offline tasks или блокиране |
| Task/run validation | Schema, graph, path, attempt и completion checks fail closed | Няма autonomous transition/integration |
| Recovery drill | Worker/manager kill и container recreation не губят committed state или интегрират stale result | Няма R4 |
| Secret/data scan | Няма production credential/PII в env, workspace, prompts, Git или logs | Незабавно блокиране и rotation/incident response |
| Clean replay | Reviewer възпроизвежда exact candidate от fresh worktree | Task не става `DONE` |
| Platform runners | macOS/device/Rocky runners са налични за съответния claim | Само непокритите platform claims остават `BLOCKED` |

Първият P0 qualification workload е ограничен до 5–10 малки durable-package
задачи в `PKG-CONTRACTS`, `PKG-TESTKIT` и `PKG-POLICY`, със synthetic fixtures
и deliberate interruption/stale/overlap/evidence failure scenarios. Приетите
contracts, fixtures, validators и tests остават; branches, worktrees, sessions,
injected failures и generated data са disposable. Representative JVM,
Android, web, Go, multi-worktree и restart/recovery workloads се добавят при
по-късните приложими qualification levels. Hello-world smoke test сам по себе
си не е достатъчен за никое ниво.

## 15. Platform-specific runners

### Android

Linux container-ът изпълнява Gradle build, lint, unit tests, dependency/SBOM и
static analysis. Без KVM не твърдим надежден local emulator/instrumentation
pipeline. Jetpack Compose UI/instrumentation може да работи на dedicated
emulator, а hardware-backed Keystore/StrongBox, BiometricPrompt и NFC/BLE се
проверяват на подходящ physical device. Development pipeline-ът не получава
production signing key.

### iOS

Linux може да проверява преносими artefacts, schemas и ограничени
Linux-compatible Swift packages, но не заменя Xcode. Credential-free dedicated
macOS runner изпълнява full app build, XCTest/XCUITest и unsigned/test-signed
artefact според release policy. Secure Enclave/Keychain assurance използва
physical device. Production signing и App Store publication са отделни
human/HSM-controlled authorities и са извън agent implementation campaign-а.

### Production-runtime parity

Task, който твърди deployable Rocky/Podman/Quadlet artefact, се проверява върху
exact commit/OCI digest в отделния production-parity runner. Това е product
assurance gate, не причина development manager-ът да използва nested Podman,
Moby или gVisor.

## 16. Основни заплахи и fail-closed реакции

| Заплаха/грешка | Контрол | Fail-closed резултат |
|---|---|---|
| Worker променя `backlog/**` или frozen task contract | Manager-only state rule + diff/path validator | Candidate quarantine и `SCOPE_OR_SECURITY_VIOLATION` |
| Worker се самообявява за successful | Independent reviewer + deterministic gates | Claim остава untrusted; task не става `DONE` |
| Закъснял стар attempt връща result | Current monotonic integer `attempt` + derived `attempt_id` check | Candidate се отхвърля като stale |
| Два manager-а се стартират | Local process/file lock + no-force Git policy | Вторият process прекратява работа |
| Spec/baseline drift | Immutable refs + task contract digest | `state: BLOCKED` + `failure_class: SPEC_AMBIGUITY|SPEC_CONTRADICTION` и pause на засегнатия graph |
| Out-of-scope или malicious diff | Owned/forbidden paths, ancestry и secret scan | Quarantine; няма integration |
| Manager/container crash | Durable Markdown/Git transitions + persistent workspace/restart | Reconcile и retry от task boundary |
| Host/persistent-volume loss | Pushed Git checkpoints | Recovery до last pushed state или explicit `BLOCKED` |
| Dependency/cache poisoning | Locks, checksums, clean replay и recorded toolchain | Build/verification се блокира при mismatch |
| Production secret/PII exposure | Synthetic-only policy + scans + least privilege | Campaign abort/quarantine, rotation и incident response |
| Worker изпълнява hostile code в shared container | Baseline изрично не обещава containment | Task остава blocked до separate sandbox ADR; при инцидент целият container се rebuild-ва |
| Provider/host observation | Provider trust declaration; synthetic-only data | Никакви production secrets/PII в substrate-а |

## 17. Qualification levels и rollout

| Ниво | Условия | Максимална употреба |
|---|---|---|
| `P0` | Manual manager start, schema/path checks и serial clean replay | 5–10 low-risk pilot tasks |
| `P1` | Worktree concurrency, current-attempt rejection и independent reviewer са доказани | Bounded parallel pilot |
| `P2` | Automatic relaunch, manager/worker restart, container recreation и Git-only recovery са доказани | Overnight unattended campaign |
| `P3` | Multi-day soak, budgets и declared failure-injection suite са изпълнени; няма false `COMPLETE` в qualification corpus и oracle-ът fail-ва при всеки injected residual defect | Bounded R4 campaign |
| `PLATFORM` | Приложимите Rocky/macOS/device runners са квалифицирани | Съответните deployable/mobile completion claims |
| `FAIL` | State, path, recovery, credential или verification control не може да се наложи | Няма autonomous implementation |

Promotion изисква измерени recovery, stale-result, scope-violation,
reproducibility, intervention, retry, cost и elapsed-time резултати. Rollback е
спиране на manager-а и human-owned branch workflow, не отслабване на controls.

## 18. Отворени решения и promotion path

| ID | Въпрос | Блокира |
|---|---|---|
| `DEV-ENV-01` | Какъв exact persistence/restart/host-recovery contract дава provider-ът? | Multi-day recovery |
| `DEV-ENV-02` | Кои pinned container image, UID/capabilities, resource limits и toolchains използваме? | Environment activation |
| `DEV-ENV-03` | Codex или Claude е manager runtime-ът и как се pin-ват client/model/invocation rules? | Agent activation |
| `DEV-ENV-04` | Provider-neutral locked core вече има committed-fact composition, local lock/atomic primitives, dispatch interface и read-only recovery plan; как се имплементират authenticated manager-only mutation, checkpoint/push/integration, real provider dispatch и relaunch? | Operational state |
| `DEV-ENV-05` | Какви са max parallelism, owned-path и cleanup budgets? | Parallel workers |
| `DEV-ENV-06` | Кога се push-ват checkpoints и използваме ли remote CI/един final PR? | Off-container recovery/publication |
| `DEV-ENV-07` | Какви model/Git credentials, endpoints, retention, DPA, cost и kill-switch правила важат? | Agent/model access |
| `DEV-ENV-08` | Кои macOS, Android device и Rocky parity runners са достъпни? | Platform-specific claims |
| `DEV-ENV-09` | Какви retention, backup и incident-response правила важат за prompts/logs/evidence? | Operational acceptance |
| `DEV-ENV-10` | Кои пилотни failure injections и exit metrics активират/отнемат P2/P3? | R4 promotion |

При приемане решенията се пренасят атомарно в:

- конкретен ADR/DEC и applicable risk records;
- versioned implementation container definition и provider capability manifest;
- Markdown task/run templates, schemas и validators;
- root `AGENTS.md`, optional `CLAUDE.md` и shared role workflows;
- thin bootstrap/recovery lifecycle wrapper само ако native runtime lifecycle
  не е достатъчен;
- [implementation work packages](../delivery/work-packages.md), verification
  commands, external-runner contracts и evidence rules;
- production docs само ако отделно production решение го изисква.

До тогава този документ е concrete recommendation, не runtime authorization.
Той не създава backlog, не конфигурира container lifecycle и не стартира
autonomous agents или feature implementation.
