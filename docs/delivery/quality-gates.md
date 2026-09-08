# Definition of Ready и Definition of Done

[← Изпълнение и assurance](README.md) ·
[Implementation work packages](work-packages.md) ·
[Wiki начало](../README.md)

Тази страница е единственият каноничен каталог на project delivery gates.
Идентификаторите са устойчиви и се реферират директно от Backlog.md задачите;
промяна на смисъла на gate изисква reviewed промяна на този каталог, а не
редакция на конкретна задача.

## Definition of Ready

С изключение на foundation `WP-00`, work package или independently testable
slice е `READY` само когато всички приложими gate-ове са изпълнени.

| ID | Gate |
|---|---|
| <a id="dor-001"></a>`DOR-001` | Има requirement IDs и acceptance IDs; coarse parent groups са разбити така, че една задача/status да не скрива независимо задължение, provenance или partial implementation. |
| <a id="dor-002"></a>`DOR-002` | Има ясни входове, изходи и owner на всяко поле. |
| <a id="dor-003"></a>`DOR-003` | Има test oracle, включително positive, negative, privacy и failure-path acceptance tests. |
| <a id="dor-004"></a>`DOR-004` | Има synthetic fixtures; active `SYNTHETIC_E2E_V1` приема само generated non-personal data от reserved namespaces. Реални или production-derived данни се използват единствено след нов approved DPIA/legal-authority profile. |
| <a id="dor-005"></a>`DOR-005` | Зависимостите са известни и необходимият simulator е наличен по същия reviewed contract, visibly synthetic profile и deterministic manifest; той заменя само external adapter boundary. Production exclusion и забраната за runtime fallback са част от oracle-а. |
| <a id="dor-006"></a>`DOR-006` | Security и privacy constraints са изрично записани. |
| <a id="dor-007"></a>`DOR-007` | Migration и backward-compatibility очакванията са изрично записани. |
| <a id="dor-008"></a>`DOR-008` | Всяка open institutional dependency, приложима към task stage/capability, има owner. Production-only dependency може да е неприложима към exact synthetic task само ако accepted profile я държи извън execution path и регистърът посочва promotion trigger. |
| <a id="dor-009"></a>`DOR-009` | Source-of-norm и exact implementation snapshot са записани в controlled baseline, който е immutable input за campaign candidates; executable slice е материализирал resolved protocol/contract/source и direct/transitive dependency versions/checksums в разрешен implementation lock/manifest преди първия build commit. Drift или необходима canonical промяна спира task-а и изисква отделна reviewed baseline/specification промяна и full replan. |
| <a id="dor-010"></a>`DOR-010` | Всички решения, които блокират exact task stage/capability, са `DECIDED` и имат linked accepted `DEC-###`. Accepted scoped `SYNTHETIC_E2E_V1` decision е governing profile, не substitute; произволен default/simulator без такова решение остава допустим само във foundation `WP-00` и не отключва feature package. |
| <a id="dor-011"></a>`DOR-011` | Allowed/forbidden paths не се застъпват с друг active implementation owner. |
| <a id="dor-012"></a>`DOR-012` | Очакваните evidence artefacts и reviewer role са известни. |

`WP-00` може да подготвя executable schemas, contracts, locks и isolated
synthetic fixtures в implementation paths преди всички feature gates, но не
може да редактира canonical `docs/`, `baseline/`, `.gitmodules`, upstream
gitlinks или repository-owned upstream inventory files в
campaign candidate. Това изключение не прави зависим feature slice `READY`.
Под `SYNTHETIC_E2E_V1` feature slice става ready едва когато неговите accepted
decisions, independently verified actual G1/B10/G2 artefacts, contract tests и
всички други приложими DOR са зелени.

## Definition of Done

Промяна е `DONE` само когато всички приложими gate-ове са изпълнени.

| ID | Gate |
|---|---|
| <a id="dod-001"></a>`DOD-001` | Кодът и contract-ите са актуализирани. |
| <a id="dod-002"></a>`DOD-002` | Positive, negative, replay, malformed и authorization tests са зелени. |
| <a id="dod-003"></a>`DOD-003` | Threat model и data inventory са проверени. |
| <a id="dod-004"></a>`DOD-004` | Няма нов Critical/High vulnerability без одобрено exception. |
| <a id="dod-005"></a>`DOD-005` | SBOM и provenance са генерирани. |
| <a id="dod-006"></a>`DOD-006` | Implementation-owned README/runbook/verification artefacts са актуализирани. Ако резултатът изисква semantic промяна на canonical docs/baseline, task-ът не е `DONE`: той се спира до отделна human-controlled reviewed промяна и последващ full replan. |
| <a id="dod-007"></a>`DOD-007` | Задължителният canonical unsigned index `docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json` се създава чрез manager-owned `controlled-change` и свързва exact canonical control/test IDs, input snapshot, accepted lineage и immutable evidence. Exact RC commit C съществува преди external candidate-cut record/proof, distributables, SBOM, provenance и manifest с `source_commit=C`; transparency/witness, pre-teardown archive и fresh RC review bind-ват C без source-bound bytes в tree C. INDEX candidate-ът преди immutable horizon променя точно canonical index, detached index DSSE и release-binding DSSE; manifest-ът не сочи по-късния index/binding. При `.50` exactly three pairwise-distinct external institutional-role Ed25519 keys минават five-minute one-use challenge preflight, чийто signed projection съдържа exact `run_id`, `reserved_run_start` и `reserved_expires_at`, отделно от proof `expires_at`. Caller pin, handoff readiness, bootstrap signing, immutable controller-trigger installation, nonce consumption, activation и context-lock write са завършени преди всеки proof да изтече. `.50` инсталира empty one-way inventory slot и exact-project fail-safe primitive; `.44` seal-ва final inventory/controller digest преди freeze. Unsealed run пак teardown-ва exact навреме, но е неприемлив. След INDEX Done fresh verifier използва frozen public edge само за static/GONE; controller-ът изнася self-contained purge/non-resurrection root през отделна purge-only capability, унищожава internal access-а и capability-то, а `.47` проверява purge и archive offline. `.47` качва само static/GONE/archive roots през distinct three-type create-if-absent capability и я унищожава след read-back. Четирите roots са external immutable content-addressed D0 evidence за минимум 180 дни; handoff authority-то не е run DNS/TLS/`OPS-EVIDENCE` endpoint. FINAL candidate-ът променя точно `real-teardown-observation.json` и `final-review-request.json`. Request-ът bind-ва profile/overlay/run/source и exact manifest/index/index-DSSE/binding/observation/trust-set digests и иска ordered `PRIVACY`/`SECURITY`/`TECHNICAL`, без future SHA/verdict; post-teardown runtime signing/time refresh е забранено. След commit един current external `FINAL_REVIEW_VERDICT_DSSE_V1` с една matching signature за всеки scope bind-ва exact request/candidate; runtime/shared/cross-scope key и missing/extra/duplicate/stale/different-candidate/`FAIL` reject-ват, а три `PASS` са prerequisite за FINAL Done. Няма друг post-RC source/non-listed change; `docs/evidence/traceability.csv` остава непроменен и external completion review предхожда campaign state-only Done. |
| <a id="dod-008"></a>`DOD-008` | Integration CI е зелен на Android и iOS consumers, когато contract-ът ги засяга. |
| <a id="dod-009"></a>`DOD-009` | Отделният synthetic deployment artefact/configuration е clearly labelled и може да съдържа само profile-declared test material. Няма secrets, PII fixtures, debug endpoints, runtime mock fallback, test roots/credentials или synthetic endpoints/provider IDs в production artefact/configuration; startup/admission rejection evidence е приложено. |
| <a id="dod-010"></a>`DOD-010` | Security-critical кодът е review-нат от различен owner. |
| <a id="dod-011"></a>`DOD-011` | За active `SYNTHETIC_E2E_V1` exact deployable OCI digest минава component contract/smoke suite в manager-owned embedded Docker Engine 29.6.2 DinD чрез repository-owned component Docker Compose profile; inner workload не получава Docker socket и друг daemon/orchestrator не е допустим. Това е достатъчно synthetic engineering runtime evidence. Само production/Q-25 admission добавя отделен parity gate върху Rocky Linux 10, Podman 5.8 и rendered Quadlet/Ansible; Docker/Compose green не се представя като production-runtime evidence и липсващият production gate не блокира synthetic `DONE`. |

`DONE` е engineering state. То не установява `COMPLIANT`, certification,
notification или институционално приемане.

Simulator availability удовлетворява само test dependency. То не затваря
governing decision, production provider admission или real-data gate и никога
не променя `BLOCKED` contract на `READY` без reviewed artifact/profile/tests.

## SYNTHETIC_FULL_V1 — приложимост на delivery gates

[`DEC-030`](../governance/decisions/DEC-030.md) и
[delta profile](../../baseline/test-profiles/synthetic-full-v1.yaml) управляват
само изрично избран `SYNTHETIC_FULL_V1`. Всички DOR остават приложими към
точния slice; scoped decisions и реални reviewed contract/schema/test inputs
са нужни преди feature work. E2E profile и неговите резултати не се променят.

| Gate / дейност | FULL правило |
|---|---|
| `DOD-001`–`DOD-004`, `DOD-006`, `DOD-009`–`DOD-011` | Domain/security/privacy correctness, hermetic sealed build, unit/integration и negative tests остават mandatory; всеки task има AC „потокът се изпълнява от човек в демо средата“ плюс един automated smoke drive. |
| `DOD-005` | Dependency pins, SBOM и build provenance остават; за UI task provenance не изисква DSSE evidence chain. |
| `DOD-007` | За FULL UI task няма qualification-lock, MobSF, DSSE или implementation-evidence-index prerequisite. FULL финалът използва internal fresh native technical/security/privacy review на exact candidate с label `synthetic engineering only`; E2E external-keyholder RC/INDEX/FINAL chain не е зависимост на този финал. |
| `DOD-008` | Android core/UI integration и KVM emulator SDK 37 x86_64 qualification са валиден run-context input. iOS core плюс web rendering минават integration/smoke и web axe; native Apple platform/physical-device result не се твърди. |
| Accessibility | Web axe е mandatory за всяка web повърхност; Android Compose semantics/Espresso и осемте critical flows са demo/smoke обхват. Няма human-subject pilot или legal conformance claim. |

Не-UI задачите пазят своите приложими security/domain evidence controls.
Освобождаването на UI/final acceptance от E2E release tail не изключва
защитите, които продуктът изпълнява: signatures, role separation, replay,
retention, status, test-material exclusion и no-runtime-fallback. Task review
посочва exact inputs/command/result и човешкия demo резултат. Непроведено демо
или непроверен emulator не може да бъде маркиран PASS.
