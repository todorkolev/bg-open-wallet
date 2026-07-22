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
| <a id="dod-007"></a>`DOD-007` | Задължителният canonical unsigned index `docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json` се създава чрез manager-owned `controlled-change` и свързва exact canonical atomic control/test IDs, versioned canonical input-set snapshot, prior accepted implementation lineage и immutable test evidence. Преди index task-а exact RC commit C вече е създаден; external/content-addressed distributables, SBOM, provenance и manifest с `source_commit=C`, post-manifest transparency/witness evidence и fresh RC review/Done bind-ват C, без source-bound bytes в tree C. INDEX candidate-ът променя точно canonical index, detached `implementation-evidence-index.dsse.json` върху exact index bytes и `implementation-evidence-release-binding.dsse.json` върху exact manifest/index/index-DSSE digests; release manifest-ът не сочи index/binding. След fresh INDEX review/Done FINAL candidate-ът променя точно `final-review-request.json`, който bind-ва profile/overlay/run/source и четирите exact manifest/index/index-DSSE/binding digests и иска ordered `PRIVACY`/`SECURITY`/`TECHNICAL`, без future candidate SHA/verdict. След commit точно един current external DSSE verdict от distinct verified identity за всеки scope bind-ва exact request-file SHA-256 и exact FINAL candidate; три `PASS` са prerequisite за FINAL Done, `FAIL` връща Rework, а missing/extra/duplicate/stale/different-candidate evidence reject-ва. Няма друг post-RC или source/non-listed file change. Каноничният `docs/evidence/traceability.csv` остава непроменен; external completion review предхожда campaign state-only Done. |
| <a id="dod-008"></a>`DOD-008` | Integration CI е зелен на Android и iOS consumers, когато contract-ът ги засяга. |
| <a id="dod-009"></a>`DOD-009` | Отделният synthetic deployment artefact/configuration е clearly labelled и може да съдържа само profile-declared test material. Няма secrets, PII fixtures, debug endpoints, runtime mock fallback, test roots/credentials или synthetic endpoints/provider IDs в production artefact/configuration; startup/admission rejection evidence е приложено. |
| <a id="dod-010"></a>`DOD-010` | Security-critical кодът е review-нат от различен owner. |
| <a id="dod-011"></a>`DOD-011` | За active `SYNTHETIC_E2E_V1` exact deployable OCI digest минава component contract/smoke suite в manager-owned embedded Docker Engine 29.6.2 DinD чрез repository-owned component Docker Compose profile; inner workload не получава Docker socket и друг daemon/orchestrator не е допустим. Това е достатъчно synthetic engineering runtime evidence. Само production/Q-25 admission добавя отделен parity gate върху Rocky Linux 10, Podman 5.8 и rendered Quadlet/Ansible; Docker/Compose green не се представя като production-runtime evidence и липсващият production gate не блокира synthetic `DONE`. |

`DONE` е engineering state. То не установява `COMPLIANT`, certification,
notification или институционално приемане.

Simulator availability удовлетворява само test dependency. То не затваря
governing decision, production provider admission или real-data gate и никога
не променя `BLOCKED` contract на `READY` без reviewed artifact/profile/tests.
