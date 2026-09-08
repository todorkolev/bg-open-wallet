# Адопция на third-party wallet компоненти

> **Статус:** WORKING DRAFT — NOT ADOPTED
>
> **Версия:** 0.1
>
> **Дата:** 26.07.2026 г.
>
> **Norm class:** `PROJECT-POLICY PROPOSAL`; няма правно, certification или
> qualified-service заключение и не активира dependency

[← Работни драфтове](README.md) ·
[Canonical adoption map](../upstream/README.md) ·
[Implementation technology stack](../architecture/implementation-technology-stack.md) ·
[ADR-001](../architecture/adr/ADR-001.md) ·
[Регистър на решенията](../governance/decision-register.md) ·
[Wiki начало](../README.md)

## 1. Защо съществува този draft

[Adoption map-ът](../upstream/README.md) покрива EC каталога
`eu-digital-identity-wallet`, а
[member-state каталогът](../../upstream/member-states/README.md) — националните
реализации. И двата имат класове за употреба, adoption gate и source audit.

За източници извън тези два каталога — OpenWallet Foundation, walt.id,
Sphereon, Procivis и подобни — няма записано правило. Последицата е
процедурна: всяко предложение „а защо не използваме X“ отваря наново
[`ADR-001`](../architecture/adr/ADR-001.md) и product-family решението, вместо
да се оцени срещу фиксиран критерий.

Този draft предлага такъв критерий. Той **не** приема нито един компонент.

## 2. Обхват

| В обхват | Извън обхват |
|---|---|
| Компоненти от OSS foundations (OWF/Linux Foundation и подобни) | EC каталогът — той има собствен adoption map |
| Компоненти от vendor-и с open-core модел (walt.id, Procivis, MATTR) | Национални реализации — те имат собствен каталог и source audit |
| Единични библиотеки, SDK-та и middleware | Commercial closed-source продукти — отделен procurement път |
| | Промяна на product family, език или runtime — това остава ADR територия |

Draft-ът не променя съществуващите класове за употреба. Той добавя **source
class** пред тях и **admission критерии**, специфични за third-party
произход.

## 3. Принципи

**P1 — Source class не е adoption class.**
Това, че компонент е Apache-2.0, hosted от Linux Foundation или дарен от
голяма компания, не му дава adoption клас. Класът се определя от fit към
target boundary, не от произхода.

**P2 — Каноничният stack не се променя от компонент.**
[`ADR-001`](../architecture/adr/ADR-001.md) остава единственият
product-allocation authority. Third-party компонент, който изисква нов език,
нов backend runtime, нов datastore или нов policy engine, не е кандидат — той
е предложение за ADR и се разглежда като такова.

**P3 — Trust-family филтър.**
ARF trust моделът е mdoc + SD-JWT VC + OpenID4VC + X.509/ETSI trusted lists.
Компоненти от DIDComm/AnonCreds/Indy/DID-peer линията решават друг проблем с
други допускания. Те са извън обхват независимо от зрелостта си и независимо
дали са `Impact` stage.

**P4 — Приема се slice, не платформа.**
Adoption обектът е именуван модул с описана граница. „Използваме X“ не е
adoption решение. Пълен стек не се приема цял при никакви обстоятелства.

**P5 — Без втора имплементация на вече избран слой.**
Ако adoption map-ът вече има кандидат за даден target компонент, third-party
алтернатива изисква писмен displacement case: какво конкретно не работи в
избрания кандидат, каква е цената на замяната и каква е цената на
паралелното поддържане на двата.

**P6 — Key custody не е предмет на преговори.**
Компонент, който държи, изнася, wrap-ва или persist-ва private key material
извън `OPS-KEYS` брокера или hardware secure area, не се приема в никакъв
slice. Вградени KMS backends (in-memory, cloud KMS, external vault) се
изключват или компонентът отпада.

## 4. Source класове

| Клас | Значение | Каталог |
|---|---|---|
| `EC-CATALOGUE` | EC reference implementation | [adoption map](../upstream/README.md) |
| `MEMBER-STATE` | Национална реализация или прототип | [member-state каталог](../../upstream/member-states/README.md) |
| `FOUNDATION-OSS` | Neutral-host OSS проект с публична governance | предложен от този draft |
| `VENDOR-OPEN-CORE` | OSS ядро с търговско издание над него | предложен от този draft |

Adoption класовете (`DEPENDENCY CANDIDATE`, `FORK CANDIDATE`,
`PARTIAL IMPLEMENTATION CANDIDATE`, `REFERENCE ONLY` и останалите) остават
непроменени и се използват както са дефинирани в adoption map-а.

## 5. Admission критерии

Тези критерии са **в допълнение** към шестте точки на Q-02/WP-00, не вместо
тях. Всяка е fail-closed.

| ID | Критерий | Fail условие |
|---|---|---|
| `TPA-01` | **Governance и непрекъснатост** — идентифициран legal host, поне двама независими maintainer-и или организации, публична release cadence, security disclosure policy | Единствен maintainer, липсваща disclosure policy, или archive/EOL сигнал |
| `TPA-02` | **Licence** — root licence text, transitive graph, binary/LFS payloads, NOTICE disposition | Липсващ root licence; metadata-only декларация; payload без licence |
| `TPA-03` | **Open-core граница** — нужната функционалност е изцяло в OSS изданието | Каквато и да е необходима capability зад commercial edition, telemetry callback или registration requirement |
| `TPA-04` | **Зрялост** — стабилен release за компоненти в trust boundary | `Labs`/experimental stage в trust boundary; pre-1.0 без назначен fork-and-own owner |
| `TPA-05` | **Stack conformance** — език в четирите канонични; без нов backend runtime, datastore или policy runtime; reproducible build под BGOW provenance | Всяко от изброените |
| `TPA-06` | **Protocol conformance** — exact spec версия, mapping към [conformance profile](../../baseline/conformance-profile.md), negative тестове | Неопределена или движеща се spec версия |
| `TPA-07` | **Key и crypto** — съответствие с P6; изключени вградени KMS backends | Всяко задържане или export на private key material |
| `TPA-08` | **Exit** — fork policy, vendored fallback, оценена цена на премахване | Липсваща exit стратегия за компонент в trust boundary |

## 6. Процедура

Четири състояния. Всяко е записано на точно едно място и има точно едно
условие за преход.

```mermaid
flowchart LR
    O["OBSERVED<br/>change-watch ред"] --> E["EVALUATED<br/>pinned submodule + audit"]
    E --> C["CANDIDATE<br/>ред в adoption map"]
    C --> A["ADOPTED<br/>per-slice, versions.lock"]
    E -.-> R["REJECTED<br/>записана причина"]
    C -.-> R
```

| Състояние | Записва се в | Изисква | Не означава |
|---|---|---|---|
| `OBSERVED` | ред в [`baseline/change-watch.md`](../../baseline/change-watch.md), клас `C2` или `C3` | нищо освен owner и trigger | наличие в repo-то |
| `EVALUATED` | pinned shallow submodule под `upstream/third-party/<org>/<repo>` плюс запис в source audit | преглед на URL, licence, commit | dependency или право на reuse |
| `CANDIDATE` | ред в [adoption map-а](../upstream/README.md) с adoption клас и remaining gate | `TPA-01`…`TPA-08` затворени; ADR или DEC, ако се докосва product family | одобрение за build |
| `ADOPTED` | per-slice, запис в [`baseline/versions.lock`](../../baseline/versions.lock) | пълният Q-02/WP-00 evidence пакет за конкретния slice | одобрение за други slice-ове |

Преходът `OBSERVED → EVALUATED` е евтин и обратим — това е правилното
първо действие за всеки интересен компонент. Преходът `CANDIDATE → ADOPTED`
е per-slice и не се наследява: приемането на компонент за един target не го
прави приет за втори.

`REJECTED` също се записва. Причината има стойност — тя предотвратява
повторното отваряне на същия въпрос след шест месеца.

## 7. Прилагане към конкретните източници

Оценка към snapshot 26.07.2026 г. по публично достъпни източници. Не е
conformance assessment и не е security review.

| Компонент | Източник | Предложено състояние | Основание |
|---|---|---|---|
| [Multipaz](https://github.com/openwallet-foundation/multipaz) | `FOUNDATION-OSS` | `CANDIDATE` за `multipaz-longfellow` 0.100.0, само `DEC-030` synthetic slice | Kotlin Multiplatform; mdoc + SD-JWT VC; вече транзитивно присъства през EC каталога; EC Android wallet-core го ползва опционално за `SecureArea`/`Storage`. Единственият компонент, който минава `TPA-05` без изключение. `TPA-04` pre-1.0: Project owner е bounded fork-and-own owner; exact source/native payload/circuit digests и licence/SBOM graph остават преди build. Scoped authority и adoption-map row са описани по-долу |
| [EUDIPLO](https://github.com/openwallet-foundation/eudiplo) | `FOUNDATION-OSS` | `OBSERVED` | OID4VCI/OID4VP/SD-JWT VC/mdoc middleware, Apache-2.0. Пада на `TPA-05` (Node backend runtime) и `TPA-04` (early development). Полезен като reference за API дизайн на RP integration слоя |
| [walt.id](https://github.com/walt-id/waltid-identity) | `VENDOR-OPEN-CORE` | `OBSERVED` | Apache-2.0 Kotlin, но припокрива слой с вече избран EC кандидат → `TPA-P5` displacement case липсва. `TPA-03` не е проверен. Вградената KMS абстракция се сблъсква с P6 |
| [Credo](https://openwallet.foundation/projects/credo/) | `FOUNDATION-OSS` | `OBSERVED` | TypeScript; замества вече избран слой; извън backend paved road |
| SD-JWT JS reference | `FOUNDATION-OSS` | `OBSERVED` | Проектът вече има Kotlin и Swift SD-JWT библиотеки. Евентуална употреба само в testkit/browser контекст |
| TRS, Tuvali, VC-API | `FOUNDATION-OSS` | извън обхват | Различен trust модел или различна спецификация от приетия профил (P3) |
| ACA-Py, VCX, DIDComm Mediator | `FOUNDATION-OSS` | извън обхват | Aries/Indy/AnonCreds линия (P3) |
| Sphereon, Procivis One, MATTR | `VENDOR-OPEN-CORE` | извън обхват засега | Същият припокриващ слой; няма displacement case |

Отделно предложение, независимо от горните: OWF release линията заслужава
`OBSERVED` ред в change-watch регистъра като клас `C2`. Промени там могат да
засегнат pinned EC библиотеки надолу по веригата — конкретно през
опционалната Android `SecureArea`/`Storage` зависимост.

## 8. Какво този draft не прави

1. Не приема компонент и не създава dependency.
2. Не променя [`ADR-001`](../architecture/adr/ADR-001.md),
   [`DEC-028`](../governance/decisions/DEC-028.md) или
   [`DEC-002`](../governance/decisions/DEC-002.md).
3. Не променя [adoption map-а](../upstream/README.md) и не добавя submodules.
4. Не създава Backlog.md задачи и не влиза в task graph-а.
5. Не е licence clearance, security assessment или conformance твърдение за
   нито един изброен компонент.

## 9. Отворени въпроси

| # | Въпрос | Кой решава |
|---|---|---|
| 1 | Приема ли се `upstream/third-party/` като отделен път, или third-party submodules влизат в съществуващ каталог | Architecture |
| 2 | Приемливо ли е pre-1.0 в trust boundary при назначен fork-and-own owner, или `TPA-04` е абсолютен | Security + Architecture |
| 3 | Кой е owner-ът на third-party watch items в change-watch регистъра | PENDING |
| 4 | Трябва ли `TPA-03` да изисква писмено потвърждение от vendor-а, или source inspection е достатъчен | Legal + Procurement |
| 5 | Този draft самостоятелен DEC ли става, или се влива в разширение на Q-02 | Governance |

## 10. Промотиране

Ако предложението се приеме, промяната е атомарна и обхваща:

1. нов `DEC` или разширение на Q-02 в
   [регистъра на решенията](../governance/decision-register.md);
2. секция за source класове и `TPA-01`…`TPA-08` в
   [adoption map-а](../upstream/README.md);
3. watch item за OWF release линията в
   [`baseline/change-watch.md`](../../baseline/change-watch.md);
4. маркиране на този draft като `ADOPTED BY <DEC>`.

Всяко от тези е промяна на каноничен вход и струва регенерация на
оставащия план. По тази причина точки 1–3 се правят заедно или не се правят.

## SYNTHETIC_FULL_V1 scoped candidate decision

[`DEC-030`](../governance/decisions/DEC-030.md) приема само
`multipaz-longfellow` 0.100.0 като `CANDIDATE` за Android local prover и JVM
verifier в `SVC-VAL`; точният ред е в [canonical adoption map](../upstream/README.md).
Longfellow v0.9, circuits v7 и libzk draft-02 са source selections в
[`versions.lock`](../../baseline/versions.lock), не оценка на построени binaries.
Snapshot-ът назовава release-а, но не съдържа immutable Multipaz commit или
circuit/native payload checksums; първата зависима задача ги затваря преди
hermetic build, заедно с transitive licence/SBOM graph и compatibility suite.

Това е изрично scoped изключение от предложеното в §6 изискване всички
`TPA-01`…`TPA-08` да са затворени още при `CANDIDATE`. Не се отбелязват като
изпълнени липсващи audits. Project owner поема fork-and-own ownership за
pre-1.0 slice; exit е изключване на `AgeAtLeast18V1` и запазване на независимите
`ProofEngine`/verifier interfaces. Няма паралелен wallet stack, нов backend
runtime или включен Multipaz KMS/custody path. Native crypto binding е
bounded dependency payload по съществуващия mobile/JVM път, не нов service.
Exact sources, licence/security/maintenance review и negative suite остават
per-slice build/admission gates. Submodule не се добавя от това решение.
Общата third-party policy и останалите кандидати остават draft; записът тук
отразява външния приет DEC, не приема целия draft.
