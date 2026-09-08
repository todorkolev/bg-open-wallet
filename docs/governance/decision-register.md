# Решения и отворени въпроси

[← Изпълнение](../delivery/README.md) · [Governance index](README.md) · [Wiki начало](../README.md) · [Compliance](../compliance/README.md) · [Upstreams →](../upstream/README.md)

> [!IMPORTANT]
> Приетият чрез `DEC-003` engineering overlay `SYNTHETIC_E2E_V1` разрешава
> production-shaped source-code и integration implementation върху генерирани
> данни и synthetic external-role adapters след нормалните contract, testkit и
> Definition of Ready gates. Той не разрешава реални/production-like лични
> данни, production trust roots/endpoints, официален pilot, regulatory dispatch,
> certification/compliance/LoA/qualified-service claim или runtime simulator
> fallback. Open production-promotion въпрос не блокира задача само когато тя
> изрично е в този exact overlay и не упражнява зависимата capability.
>
> Временен default извън приет `DEC` продължава да разрешава само `WP-00`
> documentation, schema, contract и isolated fixture work. Default не е
> институционално решение и не отключва feature package.
>
> **Каноничен регистър:** тази страница е единственият live регистър за
> Q-01…Q-30, техните временни defaults и връзките към приетите или бъдещите
> `DEC-###` записи.
>
> **Свързани каталози:** [Controlled requirements](../requirements/README.md) и
> [acceptance criteria](../requirements/acceptance-criteria.md)
>
> **Последен преглед:** 21.07.2026 г.

Всеки brief носи lifecycle metadata само при собственото си `Q-##`:

- `Статус`: `OPEN`, `READY`, `DECIDED` или `SUPERSEDED`;
- `Отговорник`: accountable човек или институционална роля;
- `Decision record`: link към приетия `DEC-###`, когато съществува;
- `Срок / следващ преглед`: ISO date или milestone.

`UNASSIGNED` и `UNSCHEDULED` са видими governance gaps, не подразбиращо се
разрешение за implementation agent. Приоритетът се тълкува за **най-ранния
приложим admission stage**, а не като global source-code stop:

- P0 — blocker за active technical implementation profile;
- P1 — нужен преди provider/real-data/production/certification handoff;
- P2 — gates само disabled/optional capability след core profile.

P1/P2 не премахват capability от target architecture. Backlog task декларира
точните си `Blocking decisions`; open P1/P2 остава blocker, ако task-ът реално
активира неговия stage/capability.

## Ред на решенията

```mermaid
flowchart LR
    A[Q-01..03, Q-14<br/>owner, baseline, pilot, privacy authority] --> B[Q-04..07, Q-29<br/>device, account/recovery, PID and WUA profiles]
    A --> C[Q-10..12<br/>RP, QTSP, certification]
    B --> D[Q-08, Q-09, Q-20<br/>transparency, TEE, signing authorization]
    C --> D
    D --> E[Q-13, Q-15..18, Q-21, Q-23..25<br/>lifecycle and operations]
    E --> F[Q-19, Q-22, Q-26, Q-27<br/>disabled/future profiles after the first pilot]
```

За active `SYNTHETIC_E2E_V1` са приети Q-02–Q-10, Q-14, Q-15, Q-17, Q-21,
Q-23, Q-28 и Q-29 в точния им scoped обхват. Това разрешава G0/WP-00 и WP-10
веднага; feature slice се разрешава едва след G1/G2, `READY` contract-и и всички
приложими DOR. Симулаторът е test dependency по същия contract, не substitute
за липсващо решение или shortcut към conformance `PASS`.

Q-01, Q-12, Q-16 и Q-25 остават explicit promotion gates за реални actors,
CAB/certification, production operations и hosting. Q-11/Q-18/Q-20 остават
gates за бъдещия disabled external-QES profile. Q-13, Q-19, Q-22, Q-24, Q-26 и
Q-27 не блокират E2E active core, докато зависимите capabilities остават
`CONDITIONAL`/`DISABLED` и имат зелен negative gate. Всяко бъдещо enablement
изисква съответния accepted decision и пълния acceptance profile.

### Admission stages

| Stage | Какво е разрешено | Какво остава блокирано |
|---|---|---|
| `SYNTHETIC_IMPLEMENTATION` | Пълен source code, contracts, simulators, local/CI deployments и evidence върху exact `SYNTHETIC_E2E_V1` | Всякакви реални данни/roots/providers/claims; G3 чака G1/G2/DOR |
| `PROVIDER_SANDBOX` | Само accepted G4 provider package със synthetic identities и същата portable suite | Real data, institutional и production claim |
| `REAL_DATA_PREPRODUCTION` | Само нов scoped Q-01/Q-03/Q-14/Q-16/Q-25 package и писмена authority | Production release и certification claim |
| `PRODUCTION_CERTIFICATION` | Само exact approved actors, baseline, CAB/scheme, operations, roots и release evidence | Нищо не се наследява автоматично от synthetic/sandbox success |

## Компактен индекс

Индексът повтаря само заглавията за навигация. Приоритетът, blocker-ът,
временният default и evidence се поддържат еднократно в съответния brief.

| ID | Въпрос |
|---|---|
| [Q-01](#q-01) | Национален институционален модел |
| [Q-02](#q-02) | Пинован baseline и change control |
| [Q-03](#q-03) | Официален pilot cohort и use cases |
| [Q-04](#q-04) | Поддържани устройства, WSCD и attestation policy |
| [Q-05](#q-05) | Автентични източници и canonical PID mapping |
| [Q-06](#q-06) | LoA High PID identification, delivery/activation и роля на еАвтентикация |
| [Q-07](#q-07) | WUA профил: WIA и KA по ARF 2.9/TS3 |
| [Q-08](#q-08) | Identity-wide transparency без linkability |
| [Q-09](#q-09) | TEE/attestation инфраструктура и hosting profile |
| [Q-10](#q-10) | RP Registry, access/registration certificates и policy approval |
| [Q-11](#q-11) | QTSP участие, free-QES модел и технически профил |
| [Q-12](#q-12) | Национална certification scheme и CAB evidence |
| [Q-13](#q-13) | Multiple wallet units и free-QES entitlement |
| [Q-14](#q-14) | Privacy governance, DPIA, lawful bases, retention и transfers |
| [Q-15](#q-15) | Offline freshness и risk policy |
| [Q-16](#q-16) | Production operator, SLO, budget и incident authority |
| [Q-17](#q-17) | Witnesses и measurement governance |
| [Q-18](#q-18) | Договорен пакет към QTSP |
| [Q-19](#q-19) | NFC подписване с българската лична карта |
| [Q-20](#q-20) | Стандартизиран signature/seal authorization и evidence profile |
| [Q-21](#q-21) | SVC-VAL validation service и ЦАИС ЕОП |
| [Q-22](#q-22) | QEAA pilot domain |
| [Q-23](#q-23) | iOS assurance и компенсаторни мерки |
| [Q-24](#q-24) | Смърт, настойничество, корекция на идентичност и недееспособност |
| [Q-25](#q-25) | Production hosting, sovereignty и disaster recovery |
| [Q-26](#q-26) | Wallet-to-wallet verifier authentication profile |
| [Q-27](#q-27) | TS10 Migration Object representability |
| [Q-28](#q-28) | V1 technology product-family baseline |
| [Q-29](#q-29) | Holder account authentication, recovery bootstrap и PID/account binding |
| [Q-30](#q-30) | SYNTHETIC_FULL_V1 superset engineering overlay |

## Decision process

За всеки въпрос се създава `DEC-###` запис със:

```text
Decision ID:
Question ID:
Date:
Decision owner:
Consulted parties:
Source labels (EU/BG/ARF/EUDI-TS/STANDARD/PROJECT/CONTRACT/OPEN):
Formal norm classes and source references:
Normative references and clauses:
Decision:
Scope:
Effective milestone:
Evidence:
Rejected alternatives:
Consequences:
Required controlled-document changes:
Expiry/review date:
```

Правила:

1. Един decision record отговаря на един въпрос.
2. Решение без named owner и evidence е временно допускане.
3. Всяко временно допускане има expiry date.
4. Всяко решение маркира отделно кое е `EU`/`BG` норма, кое е `ARF`, `EUDI-TS` или външен `STANDARD`, кое е `PROJECT`/`CONTRACT` policy и кое остава `OPEN`; umbrella `ARF/TS` се използва само за още непинована алтернатива. Ако решението променя правен/криптографски/trust profile, се актуализират baseline, threat model и traceability.
5. „Ще се уточни при имплементация“ не е допустим отговор за P0 въпрос.
6. Докато няма `DECIDED` въпрос с приет `DEC-###`, **предложената стойност по подразбиране** може да се използва само от `WP-00` за documentation, schema/contract design и isolated synthetic fixtures. Тя не отключва feature work package и не се представя като окончателна институционална позиция. Accepted scoped decision може да разреши feature work само в точния си profile/stage; това не решава оставащия real-data/production admission.

### DEC срещу ADR

| Запис | Управлява | Не може да прави | Целеви път |
|---|---|---|---|
| `DEC-###` | Отговор на `Q-##`: legal/institutional ownership, trust или cryptographic profile, scope и policy | да бъде заместен от implementation избор на агент | `docs/governance/decisions/DEC-###.md` |
| `ADR-###` | Техническа реализация вътре в вече одобрен baseline, contracts и trust boundaries | да затвори `Q-##`, да тълкува закон или да override-не `DEC` | `docs/architecture/adr/ADR-###.md` |

`DEC` е governing record; зависимите ADR-и го цитират. Ако ADR открие нужда от
промяна на trust boundary, legal interpretation, public cryptographic profile
или certification assumption, той остава proposed и отваря/връща `DEC` за
решение. `docs/governance/decisions/` и `docs/architecture/adr/` са целеви
record директории и се създават при първия одобрен запис; тази страница остава
индексът.

## Подробни decision briefs

---

<a id="q-01"></a>

## Q-01 — Национален институционален модел

- **Приоритет:** P1
- **Blocker:** legal authority, production ownership, key ownership, certification
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди G4 или включване на реален actor/provider/data source

### Решение, което е нужно

Коя институция/организация изпълнява всяка от следните роли:

- Wallet Provider;
- PID Provider;
- RP Registrar, RP access-certificate provider и optional RP registration-certificate provider;
- national trust-list/notification operator;
- operational hosting/SOC/on-call;
- supervisory body;
- owner на national certification scheme;
- DPO/privacy-governance authority и data-subject-rights owner;
- controller, joint-controller и processor allocation **за всяка processing
  activity и purpose**, не само един label за цялата услуга;
- кой сключва и контролира Article 26/28 arrangements, subprocessor changes и
  Chapter V transfer mechanism, когато е приложим;
- кой взема и документира отделните GDPR Articles 33–34 и wallet-regulation
  breach/notification decisions.

### Предложена стойност по подразбиране

МЕУ е sponsor и candidate Wallet Provider. Ролите остават логически и криптографски разделени, дори ако МЕУ или подчинена структура изпълнява няколко от тях. Supervisory/CAB roles не се сливат с product release authority.

### Защо не може да остане неясно

Решението определя правното основание за достъп до регистри, ownership на
signing keys, controller notices, data-subject-rights route, incident authority,
processor/transfer instruments, procurement и certification applicant. Q-01
не може да се затвори само с institution-level org chart: per-processing role
map-ът и DPO mandate-ът от Q-14, както и hosting/support/subprocessor boundary
от Q-25, са explicit dependencies. Това не приема предварително кой actor ще
изпълнява ролите.

### Необходими доказателства

- приет закон/подзаконов акт или писмено институционално решение;
- RACI с Wallet/PID/RP/certificate/status/support/incident/privacy роли;
- per-processing controller/joint-controller/processor map и purpose owner;
- DPO/privacy-governance mandate и named rights/breach contacts;
- Article 26/28 instruments и approved transfer/subprocessor decision, когато
  са приложими;
- key-ownership и operational mandate.

### Минимален изход

```text
Wallet Provider = …
PID Provider = …
RP Registrar = …
RP Access-Certificate Provider = …
RP Registration-Certificate Provider (if used) = …
Trust operator = …
Production operator = …
Supervisory body = …
Certification scheme owner = …
DPO/privacy governance = …
Controller/joint controller/processor per processing = …
Data-subject-rights owner = …
GDPR breach-decision owner = …
```

---

<a id="q-02"></a>

## Q-02 — Пинован baseline и change control

- **Приоритет:** P0
- **Blocker:** exact source/profile baseline за implementation; built artefact pins за всеки slice
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-002`](decisions/DEC-002.md)
- **Срок / следващ преглед:** При source update, security advisory или post-G3 protocol change

### Обхват на приетото решение

[`DEC-028`](decisions/DEC-028.md) фиксира product-family baseline-а, а
[`DEC-002`](decisions/DEC-002.md) приема локално наличния immutable source
snapshot и per-slice change-control policy за `SYNTHETIC_E2E_V1`. Production
approval остава отделен evidence state; той не връща Q-02 в неясен design избор.

Трябва да се потвърдят:

- ARF версия;
- EUDI Android/iOS tags и exact commit SHA;
- exact server/library versions, source commits, checksums и image digests;
- exact per-component upstream repository/tag/commit и окончателен reuse
  disposition в рамките на приетия `dependency`, `fork`, `reference` или
  `project-owned` class спрямо target boundary от component catalog-а;
- root и transitive licences/notices, SBOM, distribution obligations,
  maintenance posture и допустим upstream update strategy;
- bounded feature/security/operations delta между candidate code и target
  dossier-а, включително изрично изключване на demo/mock/placeholder paths;
- OpenID/HAIP/ISO/ETSI profiles;
- пинована TS3 версия и WIA/KA formats, claims, status и privacy options в WUA профила;
- cut-off дата за protocol changes.

### Приет implementation baseline

Използват се exact observed gitlink commits от
`baseline/versions.lock#implementation_source_baseline`, включително TS3 1.5.2
и PID Rulebook 1.6. Непроверените candidate tags остават само watch/reference
metadata. Всеки executable slice пинова native/transitive locks, checksums,
licences и SBOM inputs преди първия си build commit; protocol freeze е след G3.
[Upstream reuse assessment-ът](../upstream/README.md#candidate-component-adoption-map)
и canonical technology stack-ът ограничават допустимите candidates чрез
`DEC-028`. Source adoption разрешава engineering work, но не production,
licence/conformity claim или built artefact без task-local evidence.

### Алтернативи

- по-нова версия преди M0, ако има доказана взаимна съвместимост;
- по-стар стабилен tag, ако latest demo release има blocking regression.

### Необходими доказателства

- compatibility matrix;
- target-component/repository adoption matrix с bounded reuse scope и named
  owner за всеки fork/dependency;
- local tag/object verification срещу recorded candidate commit;
- release notes/security deltas;
- root/transitive licence and notice review, dependency/SBOM scan и
  maintenance/security posture;
- production-hardening gap list срещу component dossier, включително
  mock/demo defaults, missing IAM/state/key custody/HA и unsupported profiles;
- clean build results;
- legal-source review.

### Минимален изход

Пълен `baseline/versions.lock`, reviewed upstream adoption matrix и подписан
`DEC` с feature, licence, compatibility и hardening disposition.

---

<a id="q-03"></a>

## Q-03 — Официален pilot cohort и use cases

- **Приоритет:** P0
- **Blocker:** technical cohort/use cases; real-data cohort е отделен promotion gate
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-003`](decisions/DEC-003.md)
- **Срок / следващ преглед:** Преди G4, use-case change или non-synthetic input

### Обхват на приетото решение

- кои потребители участват и колко са;
- реални или synthetic identities;
- кои две RP use cases са задължителни;
- дали пилотът обработва real QES и real PID;
- environment boundaries и support model.

### Приет implementation profile

Няма човешки cohort. Има 100 deterministic generated personas и capacity
profile до 10 000 Wallet Units. Use cases са direct online synthetic
e-government login чрез SD-JWT VC и direct proximity synthetic age check чрез
mdoc само с issuer-derived `age_over_18=true`; raw `birth_date` нито се
заявява, нито се освобождава. QES и реален ЦАИС ЕОП не участват. Точният profile е
[`onboarding-synthetic-v1`](../../baseline/test-profiles/onboarding-synthetic-v1.yaml).

### Ключов избор

Пилот с реални лични данни изисква controller notices, DPIA, incident process, access control и production-grade support още преди functional testing.

### Минимален изход

One-page Pilot Charter: cohort, use cases, data class, environments, support, entry/exit criteria.

---

<a id="q-04"></a>

## Q-04 — Поддържани устройства, WSCD и attestation policy

- **Приоритет:** P0
- **Blocker:** mobile/device contract; certified device evidence е promotion gate
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-004`](decisions/DEC-004.md)
- **Срок / следващ преглед:** При OS/keystore change или production device admission

### Обхват на приетото решение

- minimum Android/iOS versions;
- задължителен ли е StrongBox/Secure Enclave;
- кои device/key attestation roots и verdicts се приемат;
- кое evidence доказва приложимата LoA-High certification на поне един
  WSCA/WSCD и как се пинова security level за всеки допълнителен keystore;
- как се доказват per-keystore KA coverage и private-key protection/user
  control; holder-account/recovery method semantics и независимостта им от
  Wallet Unit/device се решават отделно по [Q-29](#q-29);
- policy за rooted/jailbroken/debug devices;
- fallback за устройства без необходимия hardware profile;
- supported device list или capability tiers.

### Приет implementation profile

Android 10/API 29+ и iOS 17+ са core targets. Physical profile използва
non-exportable hardware-backed Keystore/StrongBox-when-available или Secure
Enclave P-256; липсващо изисквано evidence отказва PID flow без software
fallback. Emulator/simulator има отделен `SYNTHETIC_TEST` adapter без assurance
claim и е забранен в production artefact/configuration.

Hardware-backed, StrongBox или Secure Enclave не са сами по себе си доказателство за certified WSCA/WSCD или за приемливост по националната certification scheme. Tier A е pilot capability label до изрично CAB/scheme mapping.

### Необходими доказателства

Device matrix, WSCA/WSCD certification mapping, per-keystore security-level and
KA fixtures, independent-recovery negative tests, key-attestation samples, OS
support lifetime and independent mobile assurance review.

---

<a id="q-05"></a>

## Q-05 — Автентични източници и canonical PID mapping

- **Приоритет:** P0
- **Blocker:** canonical model/cross-format consistency; real source е promotion package
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-005`](decisions/DEC-005.md)
- **Срок / следващ преглед:** При PID profile update или real authentic-source admission

### Обхват на приетото решение

- кой е authoritative source за всеки PID attribute;
- RegiX/direct API/друг достъп;
- matching key и ambiguity handling;
- transliteration и historical-name policy;
- update/reissuance triggers;
- canonical schema и mapping към ISO/IEC 18013-5 mdoc и пинования SD-JWT VC профил;
- clause-level обосновка как SD-JWT VC профилът изпълнява правната референция към W3C VCDM 1.1, без да се приема съответствие преди pin/review.

### Приет implementation profile

Един canonical PID record, изграден от versioned adapters; ISO/IEC 18013-5
mdoc и SD-JWT VC по отделно пинованите ARF и PID Rulebook sources се генерират
от същата versioned snapshot. `synthetic-registry-v1` е active adapter;
reserved `SYN-` identifiers не имитират ЕГН/ЛНЧ. Ambiguous/partial match,
cross-format divergence или missing mandatory field блокира issuance. Няма
free-text manual override. Real Bulgarian source е G4/G5 admission package.

### Необходими доказателства

Data-owner approval, attribute provenance table, example records, error/remediation flows, 2025/846 matching tests.

### Минимален изход

`canonical-pid-schema.json`, mapping table, source RACI и test fixtures.

---

<a id="q-06"></a>

## Q-06 — LoA High PID identification, delivery/activation и роля на еАвтентикация

- **Приоритет:** P0
- **Blocker:** PID issuance/activation
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-006`](decisions/DEC-006.md)
- **Срок / следващ преглед:** При production proofing route, еАвтентикация integration или LoA claim

### Обхват на приетото решение

Кои methods и evidence са валидни за LoA High PID subject identification,
delivery и activation при:

- първо PID issuance;
- replacement Wallet Unit и PID reissuance;
- approved ordinary user/issuer/policy reissuance triggers и binding към current
  canonical record, predecessor credential, new key и provenance;
- high-risk recovery;
- foreign/cross-border user;
- assisted/on-site fallback.

Решението определя и exact activation owner/endpoint, request/result contract,
idempotency, replay, timeout/outage и retry behavior. Ако `SVC-PID` е activation
endpoint, операцията се пинова в `CTR-002`; ако е `SVC-WP` или външна authority
boundary, преди implementation се регистрира отделен contract. Всеки допустим
account/PID activation link е opaque, purpose-/transaction-bound и съвместим с
Q-29; PID attributes и reusable authentic-source identifier не се копират в
Wallet Provider account по подразбиране.

Това решение е отделно от Wallet Unit activation, която установява
Wallet-Provider/Wallet-Instance trust и WIA/KA, без автоматично да доказва civil
identity. Трябва да се реши дали еАвтентикация е identity-proofing bridge,
authentication channel, fallback или извън пилота.

### Приет implementation profile

`SVC-PID` е activation owner чрез `CTR-002`; няма PID/account confirmation към
`SVC-WP`. `synthetic-proofing-v1` упражнява пълната state/replay/outage/binding
логика с `assurance_claim: SYNTHETIC_ONLY`. еАвтентикация не е active route.
Всяко бъдещо LoA High или еАвтентикация включване изисква exact provider/profile
и end-to-end evidence, без промяна на core state machine.

### Необходими доказателства

LoA mapping, activation owner/contract and retry matrix, ordinary-reissuance
trigger/idempotency matrix, fraud controls, liveness/document verification
evidence, recovery threat model, privacy notice and positive proofing-to-source-
to-wallet-key transaction-binding fixtures.

---

<a id="q-07"></a>

## Q-07 — WUA профил: WIA и KA по ARF 2.9/TS3

- **Приоритет:** P0
- **Blocker:** wallet attestation, verifier interoperability
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-007`](decisions/DEC-007.md)
- **Срок / следващ преглед:** При TS3/OID4VCI update, algorithm change или production root

### Обхват на приетото решение

- точната TS3 версия и съвместимият OID4VCI профил;
- WIA формат/claims за Wallet Instance и KA формат/claims за WSCA/WSCD/keystore keys;
- issuer/trust chain;
- key binding и device attestation;
- status/revocation;
- WIA/KA privacy options, техническа validity и status-maintenance periods;
- всяко бъдещо правно/TS изменение като change-watch item.

### Приет implementation profile

Пиннат е TS3 1.5.2. WUA е umbrella за отделни ES256 JWT WIA и KA, не трети
artefact. WIA и KA са еднократни с 15-minute TTL, fresh per-object status index
и status-reference expiry точно в подписания край на synthetic run плюс 24 часа,
ограничен от `notAfter` на status root (следователно максимум 31 дни от
`run_start`). Издаването допуска WIA/KA само ако този хоризонт е строго след
максималния `validUntil` на всички обвързани PID или Proof-of-Age credentials.
Те се използват само при issuance; stale/revoked/reused/wrong-bound artefact
отказва.

### Необходими доказателства

Final EU text, ARF/profile mapping, RI interoperability results, certification impact note.

---

<a id="q-08"></a>

## Q-08 — Identity-wide transparency без linkability

- **Приоритет:** P0
- **Blocker:** active profile product claim и negative executable gate
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-008`](decisions/DEC-008.md)
- **Срок / следващ преглед:** Само при proposal за identity-adjacent transparency enablement

### Обхват на приетото решение

Дали системата изобщо трябва да открива всяко PID/QES certificate issuance за една и съща правна самоличност, включително издаване към друг wallet/device, и ако да — по какъв privacy-preserving механизъм.

### Прието решение

Active V1 не имплементира и не заявява identity-wide detection. Не се
публикува identity hash и disabled `CAP-050` не прави call, wait, queue, retry
или precomputation. Binary release transparency по `CAP-052` остава отделна.

### Възможни направления за оценка

- OPRF/private set membership;
- user-controlled notification registry;
- issuer-to-user out-of-band notification;
- blind index с formally analyzed threat model;
- auditor-only confidential registry;
- отказ от identity-wide public log и reliance on institutional controls.

### Критерии

Механизмът трябва да устоява на dictionary attacks, issuer correlation, witness correlation, scraping, lost-secret recovery и multi-wallet use, без да блокира legitimate reissuance.

### Необходими доказателства

Cryptographic/privacy design review, DPIA, abuse tests, data-controller decision.

---

<a id="q-09"></a>

## Q-09 — TEE/attestation инфраструктура и hosting profile

- **Приоритет:** P0
- **Blocker:** backend portability и разграничаване на optional TEE от trust semantics
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-009`](decisions/DEC-009.md)
- **Срок / следващ преглед:** При selected hosting/HSM profile или scheme requirement

### Обхват на приетото решение

- налични TDX/SEV-SNP/други confidential-computing capabilities;
- sovereign/public cloud restrictions;
- attestation verifier и endorsement access;
- firmware/TCB update process;
- HSM integration;
- disaster recovery и migration между hardware generations.

### Прието решение

TEE е optional defence in depth, не correctness, authorization или trust
dependency. Key-bearing operations използват provider-neutral KMS/HSM boundary,
workload identity, provenance и four-eyes. Ако selected deployment изисква TEE,
invalid/missing attestation отказва admission без downgrade.

### Решение, което не е допустимо

„TEE compatible“ маркетингово твърдение без достъп до verifiable quote, TCB status, key binding и operational lifecycle.

### Необходими доказателства

Hosting inventory, sample attestations, threat model, failover/migration test, procurement/sovereignty approval.

---

<a id="q-10"></a>

## Q-10 — RP Registry, access/registration certificates и policy approval

- **Приоритет:** P0
- **Blocker:** presentation и anti-overasking
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-010`](decisions/DEC-010.md)
- **Срок / следващ преглед:** При real RP/registrar/CA admission или profile change

### Обхват на приетото решение

- кой приема/отказва registration;
- кой валидира legal basis/purpose;
- кой издава RP access certificates;
- дали и кой издава optional RP registration certificates;
- как access certificate-ът за authentication остава отделен от registration certificate-а за intended use/attributes;
- кой suspend/revoke-ва;
- как се пазят registration, certificate-issuance и change records 10 години;
- срокове, renewals, appeals;
- machine-readable schema с отделен intended use, purpose description,
  `identity_required`, credential/attribute/predicate allowlist и human-readable
  labels за всеки use case;
- кой извършва и evidence-ва necessity/proportionality, lawful-basis и Article
  9 review, без wallet presentation approval да се представя като GDPR basis;
- как wallet/verifier получават freshness/status и fail-closed при
  unregistered RP, revoked certificate или attribute/purpose mismatch;
- как pseudonymous/derived-attribute path и non-wallet alternative се
  публикуват, когато identification не е законово необходима;
- как retention, recipients/transfers, privacy notice, `supportURI`, DPA
  contact и sub-processors/endpoints се version-ват отделно;
- как intermediary се регистрира като отделен actor и се доказва, че не пази
  transaction content;
- как 2025/848 application date и `CW-002` amendment watch се проверяват преди
  profile freeze и release.

### Приет implementation profile

Отделна SVC-RPREG услуга и отделни provider policies за access и optional registration certificates; four-eyes approval за activation и attribute-set changes; access-certificate audience/endpoint binding; всяка промяна на intended use/attributes създава нов policy version и registration certificate, когато такъв се издава. Registrar-ът пази записите 10 години в приложимия temporal scope на 2025/848.

Това е приета project architecture за synthetic implementation, не решение по
necessity, lawful basis или national registrar ownership. Active profile
използва separate synthetic access CA и signed registration-policy projection;
optional registration certificate остава disabled. Outside-registration,
stale, revoked, audience или attribute mismatch се блокира fail closed.

### Необходими доказателства

Registration procedure, CP/CPS, role separation, sample certificates,
machine/human-readable use-case manifests, Legal-reviewed and DPO-advised
necessity/lawful-basis/retention/recipient record, pseudonym/alternative-path
evidence, over-request/certificate/status/intermediary-storage negative tests,
appeal/incident workflow and a dated `CW-002` currentness record. Q-10 остава
dependent on Q-01 actor allocation, Q-14 data/privacy approval and Q-25
hosting/subprocessor/transfer boundary; тези dependencies не са решения.

---

<a id="q-11"></a>

## Q-11 — QTSP участие, free-QES модел и технически профил

- **Приоритет:** P2
- **Blocker:** реален rQES
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди proposal за `V1-B EXTERNAL_QES`

### Одобрена текуща продуктова политика

Active V1 е `V1-A SYNTHETIC_SIGNING_ONLY`. External-QES provider discovery, enrollment,
credentials, signing routes, user entry points и claims са disabled или
отсъстват. Ограниченият external qualified-certificate issuer/status profile
за AdES/QC не е remote-QES route: issuer-ът не държи qualified signing key и не
получава signature-creation роля.

Бъдещо активиране на `V1-B EXTERNAL_QES` изисква отделна контролирана
release-profile промяна и поне два външни доставчика, всеки с независимо
проверен приложим qualified status. Всички кандидати минават по еднакви,
публикувани и проверими admission criteria; wallet-ът представя неутрален избор
и user-ът изрично избира provider. Няма privileged, sponsored или preselected
provider, автоматично превключване между providers или downgrade на неуспешна
или започната QES операция към УЕП.

Собственият QTSP остава бъдещ `V2 OWN_QTSP_CANDIDATE`/`V3
OWN_QTSP_PRODUCTION` path. Тази политика не избира конкретни providers, не
приема contracts, legal/funding модел, production readiness, certification или
qualified-service status; затова `Q-11` остава `OPEN` и няма `DEC-011`.

### Решение, което е нужно

- кои поне два external QTSP кандидата покриват еднаквите admission criteria и
  могат да участват в бъдещ `V1-B`;
- кои provider-neutral discovery/choice, enrollment и contract доказателства
  разрешават отделна промяна от active `V1-A` към `V1-B`;
- кои legal, product, data-controller, operational, CA/RA, TSA, status,
  SAM/rQSCD/HSM и incident responsibilities остават при външен QTSP във V1-B
  и кои биха били project-owned едва във V2/V3;
- кой финансира задължителната free-QES production възможност за физически лица;
- дали държавата членка формално въвежда пропорционална граница до непрофесионални цели и как се прилага;
- единно или provider-specific enrollment;
- CSC API/SCAL2 и exact evaluated SAD/SAM authorization support; disposition
  на legacy/project AER като migration/evidence input, но не мълчалив
  production-enforcement заместител;
- certificate lifecycle при multiple wallets;
- дали optional second-channel QES notification по WAL-015 се enable-ва и с
  какви consent, privacy, post-validation и delivery-evidence правила;
- SLA, rate limits, evidence export, timestamps;
- switching/failover.

### Предложена стойност по подразбиране

До затваряне на конкретните provider/legal/funding/contract въпроси active
profile остава `V1-A SYNTHETIC_SIGNING_ONLY` с доказано изключен QES path. `V1-B` може да
бъде предложен само с поне два independently qualified external providers,
еднакви admission criteria и неутрален explicit user choice; нито един provider
не е privileged или preselected. Enrollment е on-demand и provider-specific;
няма automatic provider switching или QES-to-UEP downgrade. V1 не зависи от
собствен QTSP. `V2` е бъдещ certification candidate, а `V3` изисква отделни
CAB, certification/notification, КРС, Trusted List и operational gates.
Bearer-token-only или legacy-AER-only signature activation не се приема.
Free-QES entitlement се управлява извън wallet-unit броя. Optional
second-channel QES notification остава disabled. Pilot, sandbox и
pre-production integration не се представят като production free-QES,
qualified-service или own-QTSP readiness.

### Необходими доказателства

Provider/owner RACI; published equal admission criteria; evidence за поне два
independently qualified providers и neutral non-preselected user choice;
capability responses, sandbox access, provider-specific contract drafts,
CP/CPS, exact qualified/Trusted List status, evaluated SAD/SAM negative and
end-to-end tests, no-switch/no-downgrade tests, funding decision и за V2/V3 —
CAB/КРС, TOE, certification/notification и operational-readiness evidence.

---

<a id="q-12"></a>

## Q-12 — Национална certification scheme и CAB evidence

- **Приоритет:** P1
- **Blocker:** „готов за сертификационен процес“
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди CAB/certification handoff или official trust-mark claim

### Решение, което е нужно

- има ли приета national scheme;
- кой е scheme owner и CAB;
- target of evaluation за цялата приложима Wallet Solution — software, hardware, services, settings, configurations и operational processes;
- required assurance levels и platforms;
- acceptance на reuse evidence от EUDI RI/SDK/OS;
- penetration, source review и operational evidence;
- treatment на TEE, cloud, QTSP adapters и updates.

### Предложена стойност по подразбиране

Generic evidence pack по 2024/2981 + ранна informal gap assessment с prospective CAB. Малкото security-critical ядро е engineering цел, но не определя само target of evaluation. Не се твърди scheme compliance преди официалното mapping.

### Необходими доказателства

Official scheme/version, CAB checklist, evaluation plan, evidence reuse policy, update-certification policy.

---

<a id="q-13"></a>

## Q-13 — Multiple wallet units и free-QES entitlement

- **Приоритет:** P1
- **Blocker:** WAL-010, ACC-008 final multi-unit pass, lifecycle, cost и abuse controls
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-013`](decisions/DEC-013.md)
- **Срок / следващ преглед:** Преди enablement на `CAP-005` или multiple simultaneous units

### Решение, което е нужно

- колко активни wallet units може да има лице;
- как се виждат и revoke-ват;
- има ли primary unit;
- QES certificate per person, per provider или per device;
- free entitlement renewal и anti-abuse;
- поведение при lost/replaced device.

### Parent / promotion default

До `DEC-013` multiple-simultaneous-unit capability остава disabled; само WP-00
може да подготвя documentation/schema и isolated synthetic fixtures.
Предложената стойност за решение допуска multiple wallet units, всеки с отделни
keys и attestation. QES enrollment/entitlement е person/provider-level, не се
издава автоматично нов certificate за всеки unit. Activation device се
регистрира отделно в QTSP authorization policy. Entitlement/anti-abuse решението
не може да превърне задължителната production free-QES възможност в платена по
подразбиране.

### Необходими доказателства

Legal/funding policy, QTSP lifecycle support, UI prototype, abuse/recovery threat model.


### Приет FULL synthetic scope

[`DEC-013`](decisions/DEC-013.md) решава `J-09 / CAP-005 само в SYNTHETIC_FULL_V1`.
Решението наслагва горния disabled default само за exact FULL branch;
`SYNTHETIC_E2E_V1` и real actor/QTSP/CAB/hosting/data promotion gates
не се променят. `Allow two independently managed synthetic Wallet Units per opaque account`.
Няма qualification, legal-effect или production claim.

---

<a id="q-14"></a>

## Q-14 — Privacy governance, DPIA, lawful bases, retention и transfers

- **Приоритет:** P0
- **Blocker:** synthetic data boundary за implementation; нов full privacy package преди G4/G5
- **Статус:** DECIDED
- **Отговорник:** Project owner; Data Governance and Privacy Owner води всеки promotion review
- **Decision record:** [`DEC-014`](decisions/DEC-014.md)
- **Срок / следващ преглед:** Незабавно при non-synthetic input и задължително преди G4/G5

### Обхват на приетото решение

За всяка processing activity и data/metadata class, включително identifiers,
network metadata, local history, support artefacts, telemetry/statistics,
backups и public commitments:

- controller, joint controller, processor, purpose owner и Article 26/28
  instrument;
- purpose, necessity/proportionality, Article 6 lawful basis и отделно Article
  9 condition, когато е приложимо;
- mandatory/optional collection, exact fields, source, consumers и prohibited
  combinations/correlation;
- Articles 12–14 notice и ясно разграничение между wallet approval,
  eIDAS-specific authorisation и GDPR consent/lawful basis;
- retention source, duration, access, deletion, backup/archive propagation,
  legal hold и disposal evidence; 2025/848 ten-year registrar records не
  дават срок на wallet history, telemetry или validation reports;
- recipients, sub-processors, remote support access, data location, egress и
  Chapter V transfer mechanism/assessment, когато е приложим;
- data-subject rights, identity verification, request/receipt/action states и
  exceptions/appeal route;
- отделни GDPR Articles 33–34 и Regulation 2025/847 incident decisions,
  recipients, clocks and evidence;
- дали pseudonymous, opaque, aggregated или public material остава personal or
  linkable data, включително small-cell, repeated-query и singling-out risk;
- DPIA scope, risk owners, mitigations, residual risk, review triggers и
  Article 36 consultation disposition;
- exact written authority, environment и expiry за преминаване от synthetic
  към production-like/real data.

За active isolated profile `DEC-014` отговаря `NO` за real и production-like
personal data. Поради липса на real data subject actor/basis/notices/Article
26/28/Chapter V/rights/Article 36 полетата са `NOT_APPLICABLE` само в този
scope. Q-01, Q-16 и Q-25 остават задължителни dependencies за всяко G4/G5
promotion; несъответствие или non-synthetic input връща Q-14 за review.

### Приет implementation profile

Допустими са само deterministic generated `SYN-*` data и allowlisted synthetic
endpoints. Transient raw state е до 15 минути без backup, operational logs са
30 дни, security audit е 180 дни, validation reports не се пазят, а public
release manifests нямат identity-derived material. Това са test-enforcement
periods, не legal retention decision. External telemetry, production-derived
fixtures и central wallet history/usage graph са забранени.
При teardown subject/index mappings се изтриват до 24 часа, но anonymous status
bits, signer custody и publication outbox се запазват само колкото да се
публикува и byte-replay-ва exact final all-invalid tombstone set до original
planned teardown+31d. Това е non-identity fail-closed technical retention, не
основание да се пазят person mappings; early shutdown не съкращава подписания
public-status horizon.

### Необходими доказателства

Минималният evidence package съдържа:

- versioned per-processing data-flow/inventory и RoPA;
- controller/joint-controller/processor matrix, purpose/basis/Article 9 matrix,
  notices and Article 26/28 instruments;
- signed DPIA, DPO opinion, residual-risk register и Article 36 disposition;
- dataset-level retention/deletion/backup/legal-hold schedule с configuration,
  deletion/restore evidence и ясно отделен registrar-record scope;
- recipient/subprocessor/location/remote-support/egress inventory, contracts,
  transfer mechanism/assessment и tested exit, когато са приложими;
- privacy-statistics specification с purpose, field allowlist, aggregation,
  small-cell/repeated-query/singling-out controls, access and retention;
- synthetic-to-real authorization с environment, data classes, owner, expiry,
  rollback/kill switch и immutable approval URI;
- negative evidence за over-request, cross-RP/session linkability,
  issuer/provider observability, status lookup leakage, local-history/provider
  access, SDK/telemetry/egress, intermediary storage и deletion propagation;
- dated source-currentness record и separate Legal, DPO, Security and technical
  reviews. AI-generated mapping или green functional test не е approval.

### Минимален изход

`DEC-014` посочва explicit `NO` за real data и
`NOT_APPLICABLE_SYNTHETIC` с причина само за generated application-domain
records. Това не освобождава реалните workforce/access/audit identifiers
от applicable controls. Преди G4/G5 е нужен нов complete
actor/basis/retention/transfer/DPIA package; synthetic acceptance не го замества.

---

<a id="q-15"></a>

## Q-15 — Offline freshness и risk policy

- **Приоритет:** P0
- **Blocker:** offline acceptance
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-015`](decisions/DEC-015.md)
- **Срок / следващ преглед:** При status/trust profile change, нов risk class или incident

### Обхват на приетото решение

- risk classes/use cases;
- max age на trust/status/issuer material;
- behavior при stale/unknown status;
- verifier responsibility и user-visible result;
- emergency block distribution;
- clock skew и offline time source.

### Приет implementation profile

`LOW` допуска signed material до 24 часа, `ELEVATED` — до 1 час, а `HIGH`
забранява offline acceptance. Допустимият clock skew е ±5 минути. Stale,
unknown, revoked или uncertain-time input е hard failure; presentation path
прави нула network calls.

### Необходими доказателства

Use-case risk assessment, revocation propagation tests, verifier UX, incident simulation.

---

<a id="q-16"></a>

## Q-16 — Production operator, SLO, budget и incident authority

- **Приоритет:** P1
- **Blocker:** handoff и production
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди G5/G6 или production handoff

### Решение, което е нужно

- operator и service desk;
- 24/7 или business-hours on-call;
- SLO/SLA и penalties;
- capacity forecast;
- maintenance windows;
- SOC/SIEM и incident commander;
- operating budget и vendor contracts;
- ownership на runbooks и patches.

### Предложена стойност по подразбиране

Pilot targets са в [Operations](../delivery/operations.md#slo-latency-и-recovery); production
стойностите са unset. Handoff не се приема без named service owner, on-call
rota, incident authority и funded maintenance horizon.

За `SYNTHETIC_E2E_V1` local/CI operator roles са synthetic и няма SLA, 24/7,
penalty или production-readiness claim. Health, metrics, runbooks,
backup/restore и incident exercises се имплементират по production-shaped
contracts; това не определя бъдещия operator или budget.

### Необходими доказателства

Operating model, budget, RACI, SLO document, support process, DR exercise.

---

<a id="q-17"></a>

## Q-17 — Witnesses и measurement governance

- **Приоритет:** P0
- **Blocker:** transparency/release trust
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-017`](decisions/DEC-017.md)
- **Срок / следващ преглед:** При quorum/topology change, witness incident или production admission

### Обхват на приетото решение

- кои организации са witnesses;
- N-of-M quorum;
- independence/conflict rules;
- checkpoint cadence;
- outage и key-rotation procedure;
- release measurement approvers;
- emergency security release path.

### Приет implementation profile

Contract-ът е configurable M-of-N; active synthetic policy е 2-of-3 различни
key/tenant/process domains. Всеки release и emergency release изисква две
cosignatures; outage/split view блокира. Exact bundle-ът разделя project JWS
keys от external C2SP note/cosignature keys, bind-ва parsed origin/tree/root и
exact external bytes, и допуска само signed-time order
`issued≤integrated≤witnessed≤expires` вътре в key intervals/run horizon.
Immutable 2-of-3 bundle трябва да е durable до `issued+15m` и преди head CAS;
rollback ползва earliest artifact-tuple origin и original bundle, а complete
digest closure се пази до по-късния teardown+31d/reference-expiry bound. Всеки
sequence bind-ва и immutable content-addressed historical trust capsule с exact
bootstrap, достатъчния projection chain и деветте release/log/witness key IDs;
manifest и bundle носят един и същ capsule digest. Capsule-ът се пази D0
безсрочно, но не е self-authenticating: caller-ът подава expected bootstrap SPKI
pin от independent durable release record, а expired material никога не
разрешава current install/update/policy/runtime решение. Няма
emergency bypass. Реалните independent organisations, MoU и production keys са
promotion evidence, не оставащ code choice.

### Необходими доказателства

MoU/operating agreement, public keys, witness software reproducibility, equivocation drill, emergency procedure.

---

<a id="q-18"></a>

## Q-18 — Договорен пакет към QTSP за signature, seal и preservation

- **Приоритет:** P1
- **Blocker:** assurance и auditability на rQES, qualified seal и preservation
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди proposal за `V1-B`, qseal или preservation enablement

### Задължителни теми за решение

- приложимият release overlay и дали boundary-то е external-QTSP contract
  (`V1-B`) или бъдещ project-operated QTSP control set (`V2`/`V3`);
- exact evaluated SAD/SAM authorization, binding, verification и rejection
  semantics; legacy/project AER migration disposition и доказателство, че не
  създава bypass или false enforcement claim;
- type-separated natural-person signature и legal-entity seal credentials,
  keys, mandate/capacity binding, certificates and legal effects;
- transaction receipt/evidence export;
- qualified-preservation service scope, accepted package, proof/status,
  validation renewal, retention, complete export and termination;
- event commitment/notification;
- audit access и log retention;
- incident reporting timelines;
- unauthorized-signature dispute process;
- rate limits, SLA, maintenance;
- certificate issuance transparency;
- subcontractors/data locations;
- termination, portability и user revocation;
- no unilateral weakening of activation profile.

### Предложена стойност по подразбиране

Без contractually testable evaluated SAD/SAM verification, typed
signature/seal role enforcement и evidence export external provider не влиза
в `V1-B`. Legacy/project AER може да остане detached migration/evidence
artefact, но не разрешава HSM operation и не доказва SAM enforcement.
Preservation не влиза без отделен qualified-service/trust, lawful-retention,
renewal/validation и verifiable-export profile. За future own-QTSP
`V2`/`V3` същите obligations се разпределят към вътрешни accountable owners,
certified/notified product contracts и independently reviewed operational
controls; собствеността не ги отменя. Production contract/control set изисква
event commitments,
unauthorized-signature incident access и audit evidence; само pilot може да
phase-не event integration и тогава не твърди production, qualified или
own-QTSP fulfillment.

### Необходими доказателства

Signed technical annex или approved internal control allocation според
overlay-а, conformance environment, evaluated SAD/SAM negative tests, typed
signature/seal and preservation samples/receipts/proofs, audit and incident
clauses, CP/CPS, exact product/configuration evidence и qualified-service/
Trusted List mapping.

---

<a id="q-19"></a>

## Q-19 — NFC подписване с българската лична карта

- **Приоритет:** P2
- **Blocker:** само optional local-QES path
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди enablement на optional NFC signing path

### Факти, които трябва да се потвърдят

- чипът/аплетът сертифициран ли е като QSCD за signature creation;
- има ли достъпен signature applet през mobile NFC;
- поддържат ли iOS/Android необходимия secure channel/APDU flow;
- кой QTSP записва/управлява qualified certificate;
- PIN/PUK/revocation lifecycle;
- достатъчна ли е наситеността на картите.

### Предложена стойност по подразбиране

Feature-ът е представен като conditional target capability, но е disabled и извън първия pilot release profile. Не се използва биометричният/ICAO чип факт като доказателство за QSCD signing capability.

### Необходими доказателства

Certification report, card technical profile, QTSP statement, real-card mobile proof of concept, legal lifecycle.

---

<a id="q-20"></a>

## Q-20 — Стандартизиран signature/seal authorization и evidence profile

- **Приоритет:** P1
- **Blocker:** public-verifiable signature authorization claim
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди `V1-B`, qseal или public authorization-evidence claim

### Решение, което е нужно

- кой exact evaluated SAD/SAM или еквивалентен standard/provider profile
  управлява signature activation без credential-role substitution;
- как legacy/project signature/seal AER се мигрира, архивира или премахва и
  дали остава само detached evidence, без да се представя като SAM
  enforcement;
- коя страна го подписва и валидира;
- дали влиза в CAdES/XAdES/PAdES signed attributes;
- OID/schema/version;
- detached package format;
- privacy и retention;
- как SVC-VAL и външни валидатори го интерпретират;
- legal evidentiary wording.

### Предложена стойност по подразбиране

Преди `DEC-020` само WP-00 може да подготвя документация, contract/schema
описания и isolated synthetic fixtures за detached legacy AER/evidence
package; feature implementation и QES enablement по default-а са забранени.
Production authorization използва само exact evaluated и testable SAD/SAM
path, одобрен за избрания provider/configuration и разпределен по Q-18.
Detached AER не разрешава signing и сам не доказва sole control или SAM
enforcement. Signature съдържа hash/reference само при договорен и
interop-tested standard profile; нестандартен attribute не се представя като
универсално съвместим.

### Необходими доказателства

ETSI/QTSP/CAB review, evaluated SAD/SAM configuration and negative tests,
legacy-AER migration decision, sample signatures, multi-validator tests и
evidence-dispute walkthrough.

---

<a id="q-21"></a>

## Q-21 — SVC-VAL validation service и ЦАИС ЕОП

- **Приоритет:** P0
- **Blocker:** active validation contract; real ЦАИС ЕОП е отделен promotion gate
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-021`](decisions/DEC-021.md)
- **Срок / следващ преглед:** При нов artefact type, qualified claim или real ЦАИС ЕОП integration

### Обхват на приетото решение

- какви артефакти валидира SVC-VAL: QES, seals, timestamps, external
  preservation proofs/status, PID/EAA, WIA/KA от WUA профила;
- policy sets и report schema;
- sync/async API;
- document upload vs hash/URL;
- retention и evidence value;
- exact ЦАИС ЕОП sandbox flow.

### Приет implementation profile

Един provider-neutral API връща `VALID`, `INVALID`, `INDETERMINATE` или
`UNSUPPORTED` с exact policy/profile и typed findings. Поддържа PID mdoc/SD-JWT
VC, WIA/KA, trust/status, release evidence и active synthetic device signing;
QES/qseal/preservation
са `UNSUPPORTED`. Няма caller-controlled URL fetch или stored report по
подразбиране. ЦАИС ЕОП е само synthetic adapter.

### Необходими доказателства

Consumer requirements, sample artefacts, legal policy mapping, performance/security tests, data-processing decision.

---

<a id="q-22"></a>

## Q-22 — QEAA pilot domain

- **Приоритет:** P2
- **Blocker:** optional level C only
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-022`](decisions/DEC-022.md)
- **Срок / следващ преглед:** Преди enablement на първи non-PID attestation domain

### Решение, което е нужно

Избор на един домейн с:

- authoritative source;
- issuer/legal owner;
- ясна schema;
- две RPs;
- privacy-minimising derived claims;
- revocation/status lifecycle;
- cross-border value.

### Възможни кандидати

Образование, професионална правоспособност, здравноосигурителен статус без медицински данни, представителна власт или социално право. Изборът трябва да се основава на data-owner readiness, не на демонстрационна привлекателност.

### Parent / promotion default

В target architecture има generic QEAA boundary, но първият pilot release
profile не активира QEAA domain. Решението за първия enabled domain се взема
след стабилен PID/RP/QES vertical slice.


### Приет FULL synthetic scope

[`DEC-022`](decisions/DEC-022.md) решава `J-14 / CAP-010–015, CAP-025 и CAP-040 само в SYNTHETIC_FULL_V1`.
Решението наслагва горния disabled default само за exact FULL branch;
`SYNTHETIC_E2E_V1` и real actor/QTSP/CAB/hosting/data promotion gates
не се променят. `Select a non-qualified synthetic demo membership domain and shared local catalogue`.
Няма qualification, legal-effect или production claim.

---

<a id="q-23"></a>

## Q-23 — iOS assurance и компенсаторни мерки

- **Приоритет:** P0
- **Blocker:** mobile evidence/certification
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-023`](decisions/DEC-023.md)
- **Срок / следващ преглед:** При toolchain/platform change или production/certification admission

### Обхват на приетото решение

- какво ниво на reproducibility се изисква;
- как се доказва source-to-binary provenance;
- App Store signing/review evidence;
- dependency pinning;
- Secure Enclave/device attestation evidence;
- jailbreak policy;
- independent build/review cadence.

### Приет implementation profile

iOS 17+ използва Secure Enclave P-256 и отделни App Attest/DeviceCheck risk
signals. Deterministic source build, exact package/toolchain locks, CI
provenance, entitlement/signing manifest, release hash transparency и
independent review са задължителни. Няма byte-for-byte App Store или certified
WSCD claim; simulator/test roots са само за exact synthetic manifest.

### Необходими доказателства

Documented build chain, sample provenance, dependency resolution, mobile assessment and certification-scheme acceptance.

---

<a id="q-24"></a>

## Q-24 — Смърт, настойничество, корекция на идентичност и недееспособност

- **Приоритет:** P1
- **Blocker:** legal lifecycle и revocation
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди real legal-lifecycle event или representation enablement

### Решение, което е нужно

- кой authoritative event задейства suspension/revocation;
- има ли appeal/grace period;
- как се обработва name/identifier correction;
- представител може ли да управлява wallet на друго лице;
- юридически лица/representative capacity;
- как QES/seal/preservation/PID/wallet lifecycles се координират.

### Предложена стойност по подразбиране

Няма автоматичен irreversible action без пинован authoritative source и правно правило. Пилотът използва manual institutional workflow и synthetic events. Представителството се моделира чрез отделна attestation, не чрез споделяне на wallet/private keys.

### Необходими доказателства

Legal process map, data-owner events, appeal/remediation procedure, QTSP/issuer coordination.

---

<a id="q-25"></a>

## Q-25 — Production hosting, sovereignty и disaster recovery

- **Приоритет:** P1
- **Blocker:** operations, TEE/HSM, data locations
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** Преди shared pre-production, real data или G6

### Решение, което е нужно

- държавен cloud, sovereign cloud или възложен EU cloud;
- data residency по data/metadata class, controller establishment и remote
  support/administrative access location;
- processors/sub-processors, prior-change/objection procedure, onward transfer
  и exact Chapter V mechanism/transfer assessment, когато е приложим;
- regions/AZs;
- HSM/TEE offerings;
- backup/DR site, replica location, retention, deletion propagation и legal
  hold;
- supply-chain/operator restrictions;
- network links и controlled egress към registries/QTSP/Commission, telemetry,
  crash/support и vendor control planes;
- key custody, encryption boundaries и кой може да decrypt-ва application,
  backup, support и observability data;
- separation на wallet-service data от other-service/customer data и
  забрана за central presentation/consent/usage graph;
- exit/portability strategy с tested complete export, deletion certificate,
  key rotation/revocation and restore at the successor.

### Предложена стойност по подразбиране

Provider-neutral OCI deployment, EU data location, external managed
dependencies behind standard adapters, reviewed configuration-as-code и tested
export/restore. Конкретната engineering препоръка е Podman/Quadlet/systemd с
Ansible върху approved Linux host fleet; provider, sites/zones и SLO/RTO/RPO
остават предмет на това решение и не се пинват в application contracts.

`EU data location` е candidate deployment constraint, не доказателство за
lawful processing, absence of Chapter V transfer, sovereignty, processor
compliance или approved remote support. До Q-01/Q-14 review неизвестен support
access, subprocessor, telemetry endpoint или backup location е fail-closed
production blocker.

За `SYNTHETIC_E2E_V1` се използва manager-owned embedded Docker Engine 29.6.2
DinD с repository-owned component Docker Compose profiles, deny-by-default
egress, test-only OpenBao auto-unseal/wrapping control и `OPS-KEYS` като
единствен general direct-PKCS#11 caller до domain-isolated SoftHSM2. Exact
active exceptions са manager initializer/OpenBao plugin само за
`openbao-seal` и pinned Nginx/OpenSSL3 read/sign само с isolated single-key
`transport-tls-edge-signer` за TLS 1.3 `CertificateVerify`; active SPIRE
използва broker-а и direct SPIRE CA PKCS#11 е production-only. Workload
container не получава Docker socket. Application/key backup и restore са забранени: active
recovery oracle-ът е clean rebuild/reseed/regeneration от подписани non-secret
manifests и fixtures с purge/no-resurrection проверка. Rocky Linux
10/Podman 5.8/Quadlet/Ansible, sovereignty, HA/DR, RTO/RPO, real HSM/TEE и
production-site evidence остават единствено Q-25/promotion scope.

### Необходими доказателства

Hosting decision, security accreditation, per-class data-location and egress
inventory, Article 28/subprocessor contracts, Chapter V mechanism/transfer
assessment where applicable, support-access/PAM evidence, HSM/TEE and key-
custody capabilities, telemetry/crash endpoint inventory, backup-retention and
deletion-propagation test, DR/exit/import/deletion-certificate exercise and cost
model. Legal+DPO review under Q-14 and institutional/actor approval under Q-01
are dependencies; Q-25 не ги затваря самостоятелно.

---

<a id="q-26"></a>

## Q-26 — Wallet-to-wallet verifier authentication profile

- **Приоритет:** P2
- **Blocker:** WAL-018, ACC-017, wallet-to-wallet release
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-026`](decisions/DEC-026.md)
- **Срок / следващ преглед:** Преди enablement на `CAP-029`

### Решение, което е нужно

- exact TS9 version и compatibility set;
- mechanism, с който Holder Wallet Unit автентикира genuine, non-revoked
  Verifier Wallet Unit на recognised Wallet Provider;
- trust anchors, status/freshness, privacy и downgrade behavior;
- explicit accept/replace decision за observed candidate constraints:
  proximity-only mdoc, QR engagement, BLE device retrieval и sliding Verifier
  limits 5/hour, 20/day, 50/week;
- rate-limit storage/reset и anti-abuse controls за Verifier mode;
- exact TS10 transaction-log mapping и negative fixtures;
- migration rule, когато observed TS9 placeholder бъде заменен.

TS3 WIA/KA не се използват за тази цел: observed TS3 ги ограничава до issuance
на PID/attestations, а observed TS9 STS9_30 все още не определя authentication
mechanism.

### Parent / promotion default

В SYNTHETIC_E2E_V1 wallet-to-wallet capability е `disabled`; FULL DEC-026 below is the accepted synthetic exception. Само WP-00 може да подготвя
документация, contract/schema описания и isolated synthetic fixtures по
observed candidate constraints; feature implementation и enablement са
забранени. Не може да се избере proprietary mechanism, SD-JWT/remote W2W,
различни limits или да се показва WIA/KA на друг wallet/RP. Enable става с
`DEC-026`, approved immutable TS9 pin и пълни conformance/negative tests.

### Необходими доказателства

Pinned local TS9 artefact, пълна STS9 conformance mapping, trust/status design,
privacy review, threat model, cross-wallet QR/BLE mdoc interop results,
sliding-rate-limit tests и transaction-log schema.


### Приет FULL synthetic scope

[`DEC-026`](decisions/DEC-026.md) решава `J-11 / CAP-029 само в SYNTHETIC_FULL_V1`.
Решението наслагва горния disabled default само за exact FULL branch;
`SYNTHETIC_E2E_V1` и real actor/QTSP/CAB/hosting/data promotion gates
не се променят. `Adopt pinned TS9 1.1 constraints with an explicit synthetic peer-authentication limitation`.
Няма qualification, legal-effect или production claim.

---

<a id="q-27"></a>

## Q-27 — TS10 Migration Object representability

- **Приоритет:** P2

- **Blocker:** WAL-023, ACC-022 и всяко бъдещо enablement на migration capability
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-027`](decisions/DEC-027.md)
- **Срок / следващ преглед:** Преди enablement на `CAP-030`

### Решение, което е нужно

- exact immutable TS10 и ARF pins;
- как ARF Mig_03/Mig_03a metadata-only reissuance path за всяка
  non-device-bound attestation се представя в exact TS10 schema;
- дали се приема нова upstream TS10 версия, стандартизирано extension поле или
  друг одобрен interop profile;
- как user choice между metadata fallback и full transferable credential се
  кодира без silent attribute disclosure;
- import/reissuance behavior, downgrade rejection и cross-wallet fixtures.

Observed local TS10 `MigrationData` има `listOfCredentials` за device-bound
credential metadata и `nonDeviceBoundCredentials`, чийто element съдържа full
credential. В observed schema няма очевиден field за ARF Mig_03a metadata-only
fallback при non-device-bound attestation. Това е profile conflict за решение,
не разрешение агент да добави proprietary field.

### Parent / promotion default

В SYNTHETIC_E2E_V1 migration capability е `disabled`; FULL DEC-027 below is the accepted synthetic exception. Само WP-00 може да подготвя документация,
contract/schema описания и isolated synthetic schema/negative fixtures;
feature implementation и enablement са забранени. Не се export-ва object,
който пропуска ARF fallback, не се добавя непиновано extension поле и не се
съхранява full credential без изричния user choice. Enable става само с
`DEC-027`, approved immutable pins и cross-wallet tests за двата ARF пътя.

### Необходими доказателства

Pinned ARF и TS10 artefacts, clause/schema diff, approved decision, privacy
review, JSON/JWE fixtures за metadata/full-credential choices, negative
downgrade/tamper tests и interop result с поне една независима wallet
implementation.


### Приет FULL synthetic scope

[`DEC-027`](decisions/DEC-027.md) решава `J-12 / CAP-030 само в SYNTHETIC_FULL_V1`.
Решението наслагва горния disabled default само за exact FULL branch;
`SYNTHETIC_E2E_V1` и real actor/QTSP/CAB/hosting/data promotion gates
не се променят. `Adopt an explicit synthetic TS10 interoperability profile reusing CredentialInfo for metadata-only reissuance`.
Няма qualification, legal-effect или production claim.

---

<a id="q-28"></a>

## Q-28 — V1 technology product-family baseline

- **Приоритет:** P0
- **Blocker:** изборът на implementation paved road за всички component и integration dossiers
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-028`](decisions/DEC-028.md)
- **Срок / следващ преглед:** При trigger от `DEC-028`

### Решение

Приет е един product-family baseline за V1 чрез
[`DEC-028`](decisions/DEC-028.md) и зависимия
[`ADR-001`](../architecture/adr/ADR-001.md). Активната версия е само
`V1-A SYNTHETIC_SIGNING_ONLY`. Точните source commits, patch versions, digests, native locks,
licence/SBOM и compatibility evidence не са част от това решение и остават
fail-closed по Q-02.

### Обхват

- application languages, frameworks, state, runtime, IAM/secrets,
  observability, evidence, quality/supply-chain и CI product families;
- intended EU `fork`/`dependency`/`reference` reuse classes;
- забрана за паралелен replacement stack без ново ADR;
- future external-QES activation само с поне два независимо допуснати
  доставчика и изричен неутрален избор от потребителя;
- own-QTSP technology allocation извън текущия V1 scope.

### Доказателства

Canonical technology stack, machine-readable `technology_selection` в
`baseline/versions.lock`, `ADR-001`, component/integration alignment и
repository documentation checks.

---

<a id="q-29"></a>

## Q-29 — Holder account authentication, recovery bootstrap и PID/account binding

- **Приоритет:** P0
- **Blocker:** Wallet Unit activation, independent self-care/recovery и всяко account-bound PID activation решение
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-029`](decisions/DEC-029.md)
- **Срок / следващ преглед:** При production authenticator, multi-unit или high-risk recovery change

### Обхват на приетото решение

- как се създава pseudonymous Wallet Provider account и как duplicate,
  replayed, cancelled и abandoned bootstrap опити се reconcile-ват;
- кои holder authentication/recovery methods са допустими и как се доказва,
  че поне един е enrolled преди Wallet Unit да стане `OPERATIONAL` и остава
  независим от конкретния unit и изгубения user device;
- какви са phishing resistance, step-up, rate-limit, anti-enumeration,
  notification и accessibility правилата за enrollment, replacement, loss,
  revocation и high-risk reset;
- как self-care автентикира holder-а без достъп до изгубения Wallet Unit и без
  да използва `OPS-IAM` workforce identity като holder identity;
- дали PID activation изобщо изисква account-bound confirmation към
  `SVC-WP`; ако изисква, кой го издава/консумира, как се пинова в Q-06 contract
  allocation-а и как се избягва central reusable person graph;
- как account closure, terminal unit revocation, replacement/reissuance и
  mandatory security/audit retention остават различими.

### Приет implementation profile

Account ID е random opaque 128-bit value. Преди `OPERATIONAL` се enroll-ва поне
един phishing-resistant WebAuthn credential, независим от Wallet Unit keys и
достъпен извън изгубената unit; два са operational recommendation. SMS/e-mail
или recovery code самостоятелно не завършват high-risk reset. Active profile
има една operational unit; loss води до terminal revocation, нови keys/WIA/KA
и issuer reissuance, никога key restore. Няма PID/account graph или confirmation
към `SVC-WP`. G1/G2 използват virtual authenticator, който production admission
отхвърля.

### Необходими доказателства

Holder-account/recovery threat model, approved authentication-method and
assurance matrix, account/unit data model, controller/retention map,
enrollment/replacement/loss/high-risk-reset ceremonies, anti-enumeration and
phishing tests, independent-channel notification evidence, duplicate/abandoned
onboarding fixtures, accessibility review and Q-06 account/PID binding decision.

### Минимален изход

Accepted `DEC-029`, reviewed `CTR-001`/`CTR-024` recovery semantics, Q-06
activation-allocation alignment, provider-neutral holder-account/recovery
profile and positive/negative synthetic fixtures for `ACC-001` and `ACC-055`.

---

<a id="q-30"></a>

## Q-30 — SYNTHETIC_FULL_V1 superset engineering overlay

- **Приоритет:** P0
- **Blocker:** Run 2 scope, UI acceptance, emulator qualification и final engineering review
- **Статус:** DECIDED
- **Отговорник:** Project owner
- **Decision record:** [`DEC-030`](decisions/DEC-030.md)
- **Срок / следващ преглед:** Преди G4, нов profile/platform или non-synthetic input

### Прието решение

Вторият engineering execution overlay е функционален superset на
`SYNTHETIC_E2E_V1` под `V1-A SYNTHETIC_SIGNING_ONLY`. Parent DEC/YAML не се
редактират. FULL избира human demo плюс automated smoke за всяка задача,
hermetic build, unit/integration и web axe; UI задачите не изискват DSSE
chains, qualification locks, MobSF или evidence index. KVM SDK 37 x86_64
emulator е валиден synthetic qualification/run-context input; финалният
review е internal fresh native review, `synthetic engineering only`.
iOS остава web rendering върху core без platform claim. J-25/J-26 са
отложени; Q-18/Q-24 и всички реални actors/CAB/QTSP/hosting/data gates остават.

### Доказателства и граници

Owner charter от 04.09/08.09.2026 г., current controlled dossiers и
[delta machine profile](../../baseline/test-profiles/synthetic-full-v1.yaml).
Решението разрешава canonical adoption/replanning; implementation започва
само след отделно owner указание. Няма промяна на Run 1 evidence status,
production/legal/certification claim или runtime fallback.

---

## FULL admission supplement

Q-30 приема втория overlay; Q-13, Q-22, Q-26 и Q-27 са DECIDED само за
неговите synthetic branches. Q-18/Q-24 остават OPEN: J-25/J-26 са deferred,
representation е disabled. `DEC-031` не е приет запис. Q-01/Q-12/Q-16/Q-25
и real-domain остатъкът на scoped decisions остават promotion gates.

## Следващо действие

Техническата implementation campaign започва с WP-00 semantic foundation и
WP-10 build foundation върху `SYNTHETIC_E2E_V1`. G1 трябва да materialise и
review-не invoked contracts/schemas/digests; G2 — deterministic simulators и
portable negative suite. Едва тогава G3 feature work минава normal DOR. Q-01
се подготвя паралелно като promotion decision и не се попълва с измислени
институции. Минималният му бъдещ отговор остава:

```text
DEC-001 / Q-01

Wallet Provider:
PID Provider:
RP Registrar:
RP access-certificate CA:
Trust-list operator:
Production operator:
Supervisory body:
Certification scheme owner:
Certification applicant:
Controller(s):
Processor(s):
Legal instrument/evidence:
Effective date:
Open sub-issues:
```
