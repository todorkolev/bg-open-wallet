# Definition of Ready и Definition of Done

[← Изпълнение и assurance](README.md) ·
[Implementation work packages](work-packages.md) ·
[Wiki начало](../README.md)

Тази страница е единственият каноничен каталог на project delivery gates.
Идентификаторите са устойчиви и могат да бъдат включвани в immutable delivery
snapshots; промяна на смисъла на gate изисква reviewed промяна на този каталог,
а не редакция на конкретна задача.

## Definition of Ready

С изключение на bootstrap `WP-00`, work package или independently testable
slice е `READY` само когато всички приложими gate-ове са изпълнени.

| ID | Gate |
|---|---|
| <a id="dor-001"></a>`DOR-001` | Има requirement IDs и acceptance IDs; coarse parent groups са разбити така, че една задача/status да не скрива независимо задължение, provenance или partial implementation. |
| <a id="dor-002"></a>`DOR-002` | Има ясни входове, изходи и owner на всяко поле. |
| <a id="dor-003"></a>`DOR-003` | Има test oracle, включително positive, negative, privacy и failure-path acceptance tests. |
| <a id="dor-004"></a>`DOR-004` | Има synthetic fixtures; реални данни се използват само когато DPIA и legal authority изрично го разрешават. |
| <a id="dor-005"></a>`DOR-005` | Зависимостите са известни и необходимият mock/simulator е наличен по същия reviewed contract, visibly synthetic profile и deterministic manifest; production exclusion/fallback behavior е част от oracle-а. |
| <a id="dor-006"></a>`DOR-006` | Security и privacy constraints са изрично записани. |
| <a id="dor-007"></a>`DOR-007` | Migration и backward-compatibility очакванията са изрично записани. |
| <a id="dor-008"></a>`DOR-008` | Всяка open institutional dependency има owner. |
| <a id="dor-009"></a>`DOR-009` | Source-of-norm и exact versions са записани в controlled baseline. |
| <a id="dor-010"></a>`DOR-010` | Blocking decisions са `DECIDED` и имат linked accepted `DEC-###`; synthetic substitute е допустим само в bootstrap `WP-00` и не отключва feature package. |
| <a id="dor-011"></a>`DOR-011` | Allowed/forbidden paths не се застъпват с друг active implementation owner. |
| <a id="dor-012"></a>`DOR-012` | Очакваните evidence artefacts и reviewer role са известни. |

`WP-00` може да подготвя controlled documentation, schemas, contracts и
isolated synthetic fixtures преди всички feature gates, но това изключение не
прави зависим feature slice `READY`.

## Definition of Done

Промяна е `DONE` само когато всички приложими gate-ове са изпълнени.

| ID | Gate |
|---|---|
| <a id="dod-001"></a>`DOD-001` | Кодът и contract-ите са актуализирани. |
| <a id="dod-002"></a>`DOD-002` | Positive, negative, replay, malformed и authorization tests са зелени. |
| <a id="dod-003"></a>`DOD-003` | Threat model и data inventory са проверени. |
| <a id="dod-004"></a>`DOD-004` | Няма нов Critical/High vulnerability без одобрено exception. |
| <a id="dod-005"></a>`DOD-005` | SBOM и provenance са генерирани. |
| <a id="dod-006"></a>`DOD-006` | Приложимите docs и runbook са актуализирани. |
| <a id="dod-007"></a>`DOD-007` | Traceability matrix сочи exact test evidence. |
| <a id="dod-008"></a>`DOD-008` | Integration CI е зелен на Android и iOS consumers, когато contract-ът ги засяга. |
| <a id="dod-009"></a>`DOD-009` | Няма secrets, PII fixtures, debug endpoints, runtime mock fallback, test roots/credentials или synthetic endpoints/provider IDs в production artefact/configuration; startup/admission rejection evidence е приложено. |
| <a id="dod-010"></a>`DOD-010` | Security-critical кодът е review-нат от различен owner. |
| <a id="dod-011"></a>`DOD-011` | Deployable OCI digest минава contract suite върху adopted production runtime/units; каноничният technology baseline изисква Rocky Linux 10, Podman 5.8 и rendered Quadlet, а Moby/Compose green не е production-runtime evidence. |

`DONE` е engineering state. То не установява `COMPLIANT`, certification,
notification или институционално приемане.

Simulator availability удовлетворява само test dependency. То не затваря
governing decision, production provider admission или real-data gate и никога
не променя `BLOCKED` contract на `READY` без reviewed artifact/profile/tests.
