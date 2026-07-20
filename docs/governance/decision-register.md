# Решения и отворени въпроси

[← Изпълнение](../delivery/README.md) · [Governance index](README.md) · [Wiki начало](../README.md) · [Compliance](../compliance/README.md) · [Upstreams →](../upstream/README.md)

> [!IMPORTANT]
> Описаните временни defaults разрешават само `WP-00` documentation,
> schema, contract и isolated synthetic-fixture work. Те не разрешават feature
> implementation, integration с real identities или release claim. Четиринадесет
> P0 въпроса все още блокират legal authority,
> production profile или core integration. Default не е институционално решение.
>
> **Каноничен регистър:** тази страница е единственият live регистър за
> Q-01…Q-29, техните временни defaults и връзките към приетите или бъдещите
> `DEC-###` записи.
>
> **Свързани каталози:** [Controlled requirements](../requirements/README.md) и
> [acceptance criteria](../requirements/acceptance-criteria.md)
>
> **Последен преглед:** 20.07.2026 г.

Всеки brief носи lifecycle metadata само при собственото си `Q-##`:

- `Статус`: `OPEN`, `READY`, `DECIDED` или `SUPERSEDED`;
- `Отговорник`: accountable човек или институционална роля;
- `Decision record`: link към приетия `DEC-###`, когато съществува;
- `Срок / следващ преглед`: ISO date или milestone.

`UNASSIGNED` и `UNSCHEDULED` са видими governance gaps, не подразбиращо се
разрешение за implementation agent. P0/P1/P2 означават съответно blocker преди
core implementation, необходимо преди handoff и optional след първия core
pilot release profile. P2 не премахва capability от target architecture.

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

Milestone constraints: Q-14 е P0 и се решава преди data-bearing core
implementation; до `DEC-014` са допустими само WP-00 contracts/schemas и
isolated synthetic fixtures, без production-like/real data. Q-08/Q-09/Q-20 се решават преди M3 само ако
съответните conditional capabilities са избрани; Q-13–Q-18, Q-21 и Q-23–Q-25
без Q-14 се затварят преди M4 в приложимия им selected scope. Q-19, Q-22, Q-26 и Q-27
не блокират M5, докато съответните capabilities са `DISABLED` и имат зелен
disabled/gate test; всяко бъдещо enablement остава блокирано от решението и
пълния acceptance profile. Q-28 вече е `DECIDED` за product-family слоя чрез
`DEC-028`; то не затваря exact pin/evidence blocker-а по Q-02.
Q-04–Q-07 и Q-29 остават отделни P0 gates за executable onboarding: synthetic
WP-00 artefacts не разрешават mobile/backend feature slice, докато приложимите
решения, owners и contracts не са приети.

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
6. Докато няма `DECIDED` въпрос с приет `DEC-###`, **предложената стойност по подразбиране** може да се използва само от `WP-00` за documentation, schema/contract design и isolated synthetic fixtures. Тя не отключва feature work package и не се представя като окончателна институционална позиция.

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

- **Приоритет:** P0
- **Blocker:** legal authority, production ownership, key ownership, certification
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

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
- **Blocker:** всички компоненти и conformance tests
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

[`DEC-028`](decisions/DEC-028.md) вече фиксира product-family baseline-а,
активния `V1-A UEP_ONLY` профил и допустимите reuse classes. Q-02 остава
отворен за immutable release baseline-а и доказателствата, без които избраните
семейства не могат да станат implementation или production dependencies.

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

### Предложена стойност по подразбиране

ARF `v2.9.0` и Android/iOS `2026.06.38-Demo` са само recorded candidates.
Техните commit objects не са налични в текущите shallow local clones; observed
gitlinks се разглеждат отделно. M0 изисква controlled fetch/update, local
tag/object verification, source/dependency diff, exact locks и одобрен `DEC`.
Draft amendments са watch items; protocol freeze е след M3.
[Upstream reuse assessment-ът](../upstream/README.md#candidate-component-adoption-map)
и canonical technology stack-ът ограничават допустимите candidates чрез
`DEC-028`, но не затварят Q-02 и не разрешават implementation/production
употреба или license/compliance claim без бъдещ `DEC-002` за exact baseline-а.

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
- **Blocker:** DPIA, test data, capacity, acceptance
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- кои потребители участват и колко са;
- реални или synthetic identities;
- кои две RP use cases са задължителни;
- дали пилотът обработва real QES и real PID;
- environment boundaries и support model.

### Предложена стойност по подразбиране

Затворен cohort до 10 000 wallet units; първи use case — e-government login/presentation; втори — административна транзакция с QES или ЦАИС ЕОП sandbox; synthetic data до изрично разрешение за real identities.

### Ключов избор

Пилот с реални лични данни изисква controller notices, DPIA, incident process, access control и production-grade support още преди functional testing.

### Минимален изход

One-page Pilot Charter: cohort, use cases, data class, environments, support, entry/exit criteria.

---

<a id="q-04"></a>

## Q-04 — Поддържани устройства, WSCD и attestation policy

- **Приоритет:** P0
- **Blocker:** mobile scope, key assurance, certification evidence
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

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

### Предложена стойност по подразбиране

Capability tiers:

- Tier A — hardware-backed key + accepted attestation; full pilot functionality;
- Tier B — secure hardware без пълна remote attestation; limited/demo profile;
- Tier C — software key/rooted/debug; no PID/QES, developer mode only.

Android използва hardware-backed Keystore/StrongBox, когато е наличен; iOS използва Secure Enclave. Device integrity verdict е risk signal, а key attestation е отделно доказателство.

Hardware-backed, StrongBox или Secure Enclave не са сами по себе си доказателство за certified WSCA/WSCD или за приемливост по националната certification scheme. Tier A е pilot capability label до изрично CAB/scheme mapping.

### Необходими доказателства

Device matrix, WSCA/WSCD certification mapping, per-keystore security-level and
KA fixtures, independent-recovery negative tests, key-attestation samples, OS
support lifetime and independent mobile assurance review.

---

<a id="q-05"></a>

## Q-05 — Автентични източници и canonical PID mapping

- **Приоритет:** P0
- **Blocker:** real PID issuance, cross-format consistency
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- кой е authoritative source за всеки PID attribute;
- RegiX/direct API/друг достъп;
- matching key и ambiguity handling;
- transliteration и historical-name policy;
- update/reissuance triggers;
- canonical schema и mapping към ISO/IEC 18013-5 mdoc и пинования SD-JWT VC профил;
- clause-level обосновка как SD-JWT VC профилът изпълнява правната референция към W3C VCDM 1.1, без да се приема съответствие преди pin/review.

### Предложена стойност по подразбиране

Един canonical PID record, изграден от authoritative adapters; ISO/IEC 18013-5
mdoc и SD-JWT VC по отделно пинованите ARF и PID Rulebook sources се генерират
от същата versioned snapshot. SD-JWT-to-VCDM legal mapping остава недоказан до
пинован профил и independent review. Ambiguous/partial match блокира issuance.
Няма free-text manual override от оператор.

### Необходими доказателства

Data-owner approval, attribute provenance table, example records, error/remediation flows, 2025/846 matching tests.

### Минимален изход

`canonical-pid-schema.json`, mapping table, source RACI и test fixtures.

---

<a id="q-06"></a>

## Q-06 — LoA High PID identification, delivery/activation и роля на еАвтентикация

- **Приоритет:** P0
- **Blocker:** PID issuance/activation
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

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

### Предложена стойност по подразбиране

Ако средството е LoA High, се използва отделният High-eID onboarding route. 2026/798 се прилага само когато базовото eID средство е LoA Substantial и допълнителните дистанционни процедури заедно постигат LoA High. еАвтентикация може да участва само след такава класификация и end-to-end evidence.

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
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- точната TS3 версия и съвместимият OID4VCI профил;
- WIA формат/claims за Wallet Instance и KA формат/claims за WSCA/WSCD/keystore keys;
- issuer/trust chain;
- key binding и device attestation;
- status/revocation;
- WIA/KA privacy options, техническа validity и status-maintenance periods;
- всяко бъдещо правно/TS изменение като change-watch item.

### Предложена стойност по подразбиране

WUA е umbrella понятието за WIA+KA, не трети артефакт. Пилотът пинова точния ARF 2.9/TS3 профил и издава/validate-ва WIA и KA според ролята им. Няма „WIA feature flag“ или migration от WUA-only; бъдещи правни/TS промени се оценяват от change control.

### Необходими доказателства

Final EU text, ARF/profile mapping, RI interoperability results, certification impact note.

---

<a id="q-08"></a>

## Q-08 — Identity-wide transparency без linkability

- **Приоритет:** P0
- **Blocker:** твърдението „потребителят открива паралелно издаване“, DPIA
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

Дали системата изобщо трябва да открива всяко PID/QES certificate issuance за една и съща правна самоличност, включително издаване към друг wallet/device, и ако да — по какъв privacy-preserving механизъм.

### Предложена стойност по подразбиране

Първият pilot release profile поддържа само request-correlated commitments и user notifications. Не се публикува identity hash. Identity-wide detection не се заявява като гаранция.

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
- **Blocker:** high-assurance backend claims
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- налични TDX/SEV-SNP/други confidential-computing capabilities;
- sovereign/public cloud restrictions;
- attestation verifier и endorsement access;
- firmware/TCB update process;
- HSM integration;
- disaster recovery и migration между hardware generations.

### Предложена стойност по подразбиране

TEE се използва само за key-bearing/gate components, когато може реално да се валидира. Иначе HSM/KMS + hardened workload + measured provenance + four-eyes се записват като fallback/deviation.

### Решение, което не е допустимо

„TEE compatible“ маркетингово твърдение без достъп до verifiable quote, TCB status, key binding и operational lifecycle.

### Необходими доказателства

Hosting inventory, sample attestations, threat model, failover/migration test, procurement/sovereignty approval.

---

<a id="q-10"></a>

## Q-10 — RP Registry, access/registration certificates и policy approval

- **Приоритет:** P0
- **Blocker:** presentation и anti-overasking
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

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

### Предложена стойност по подразбиране

Отделна SVC-RPREG услуга и отделни provider policies за access и optional registration certificates; four-eyes approval за activation и attribute-set changes; access-certificate audience/endpoint binding; всяка промяна на intended use/attributes създава нов policy version и registration certificate, когато такъв се издава. Registrar-ът пази записите 10 години в приложимия temporal scope на 2025/848.

Това е candidate project architecture, не прието решение по necessity,
lawful basis или national registrar ownership. По-строгият default да се
блокира outside-registration request се записва отделно като `PROJECT_POLICY`;
той не се приписва на guidance и не може да замести exact binding-clause
review.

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

- **Приоритет:** P0
- **Blocker:** реален rQES
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Одобрена текуща продуктова политика

Active V1 е `V1-A UEP_ONLY`. External-QES provider discovery, enrollment,
credentials, signing routes, user entry points и claims са disabled или
отсъстват. Ограниченият external qualified-certificate issuer/status profile
за AdES/QC не е remote-QES route: issuer-ът не държи qualified signing key и не
получава signature-creation роля.

Бъдещо активиране на `V1-B UEP_EXTERNAL_QTSP` изисква отделна контролирана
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
profile остава `V1-A UEP_ONLY` с доказано изключен QES path. `V1-B` може да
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

- **Приоритет:** P0
- **Blocker:** „готов за сертификационен процес“
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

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
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- колко активни wallet units може да има лице;
- как се виждат и revoke-ват;
- има ли primary unit;
- QES certificate per person, per provider или per device;
- free entitlement renewal и anti-abuse;
- поведение при lost/replaced device.

### Предложена стойност по подразбиране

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

---

<a id="q-14"></a>

## Q-14 — Privacy governance, DPIA, lawful bases, retention и transfers

- **Приоритет:** P0
- **Blocker:** data-bearing core implementation, real-data pilot, RP
  onboarding, logs/metrics, notifications, support, hosting/transfers,
  transparency and release/privacy claims
- **Статус:** OPEN
- **Отговорник:** Data Governance and Privacy Owner (accountable); DPO дава
  независимо мнение и monitoring, но не е controller decision owner; Legal
  lead, Security architect и Operations lead са задължителни co-review roles
- **Decision record:** —
- **Срок / следващ преглед:** 2026-07-24, след това weekly до `DEC-014` и
  допълнително преди profile freeze, първа production-like/real-data употреба,
  всеки release candidate и CAB/certification handoff

### Решение, което е нужно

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

Q-14 зависи от Q-01 per-processing actor allocation, Q-03 approved cohort/use
cases, Q-10 RP purpose/attribute governance, Q-16 operating/incident model и
Q-25 hosting/subprocessor/transfer boundary. Нито една зависимост не се счита
за решена само защото е описана тук; несъответствие връща Q-14 за review.

### Предложена стойност по подразбиране

Operational logs 30 дни и security audit 180 дни са само capacity-modelling
candidates за isolated synthetic fixtures, не legal retention decision или
runtime default. No stored validation reports by default; no identity-derived
public entries; no central wallet history/usage graph; real-data или
production-like pilot не започва без approved DPIA, complete role/basis/
retention/transfer package, written authority и green negative privacy tests.
Privacy statistics остават synthetic/non-user aggregate, докато purpose,
fields, aggregation/small-cell/query controls, retention и reviewer не бъдат
одобрени.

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

`DEC-014` трябва да посочи approved scope и explicit `NO/YES` за real data,
без да оставя placeholder в actor, basis, retention, transfer или residual-risk
поле. Ако доказателството липсва, правилният резултат остава `OPEN`/blocked;
owner/cadence metadata не означава, че substantive decision е взето.

---

<a id="q-15"></a>

## Q-15 — Offline freshness и risk policy

- **Приоритет:** P1
- **Blocker:** offline acceptance
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- risk classes/use cases;
- max age на trust/status/issuer material;
- behavior при stale/unknown status;
- verifier responsibility и user-visible result;
- emergency block distribution;
- clock skew и offline time source.

### Предложена стойност по подразбиране

24 часа за low-risk pilot verification; 4 часа за high-risk administrative use; stale data не се представя като online-validated. High-risk use fail-closed след threshold.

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
- **Срок / следващ преглед:** UNSCHEDULED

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

### Необходими доказателства

Operating model, budget, RACI, SLO document, support process, DR exercise.

---

<a id="q-17"></a>

## Q-17 — Witnesses и measurement governance

- **Приоритет:** P1
- **Blocker:** transparency/release trust
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- кои организации са witnesses;
- N-of-M quorum;
- independence/conflict rules;
- checkpoint cadence;
- outage и key-rotation procedure;
- release measurement approvers;
- emergency security release path.

### Предложена стойност по подразбиране

Pilot `2-of-3`: operator, независим публичен/академичен участник и външен security/audit участник. Release measurement approval също изисква поне две различни organizational domains.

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
- **Срок / следващ преглед:** UNSCHEDULED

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
- **Срок / следващ преглед:** UNSCHEDULED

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
- **Срок / следващ преглед:** UNSCHEDULED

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

- **Приоритет:** P1
- **Blocker:** втори pilot use case, administrative adoption
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- какви артефакти валидира SVC-VAL: QES, seals, timestamps, external
  preservation proofs/status, PID/EAA, WIA/KA от WUA профила;
- policy sets и report schema;
- sync/async API;
- document upload vs hash/URL;
- retention и evidence value;
- exact ЦАИС ЕОП sandbox flow.

### Предложена стойност по подразбиране

Stateless synchronous API за малки payloads и asynchronous job за големи; machine-readable detailed report; no retention by default; един sandbox adapter за ЦАИС ЕОП или друга избрана администрация.

### Необходими доказателства

Consumer requirements, sample artefacts, legal policy mapping, performance/security tests, data-processing decision.

---

<a id="q-22"></a>

## Q-22 — QEAA pilot domain

- **Приоритет:** P2
- **Blocker:** optional level C only
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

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

### Предложена стойност по подразбиране

В target architecture има generic QEAA boundary, но първият pilot release
profile не активира QEAA domain. Решението за първия enabled domain се взема
след стабилен PID/RP/QES vertical slice.

---

<a id="q-23"></a>

## Q-23 — iOS assurance и компенсаторни мерки

- **Приоритет:** P1
- **Blocker:** mobile evidence/certification
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

- какво ниво на reproducibility се изисква;
- как се доказва source-to-binary provenance;
- App Store signing/review evidence;
- dependency pinning;
- Secure Enclave/device attestation evidence;
- jailbreak policy;
- independent build/review cadence.

### Предложена стойност по подразбиране

Не се обещава byte-for-byte App Store reproducibility. Изискват се deterministic source build where possible, locked dependencies, CI provenance, release hash transparency, code-signing/provisioning evidence, App Store submission/review/delivery receipts и independent source/build review; `notarytool` не е iOS distribution gate.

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
- **Срок / следващ преглед:** UNSCHEDULED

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
- **Срок / следващ преглед:** UNSCHEDULED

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
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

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

### Предложена стойност по подразбиране

Wallet-to-wallet capability е `disabled`. Само WP-00 може да подготвя
документация, contract/schema описания и isolated synthetic fixtures по
observed candidate constraints; feature implementation и enablement са
забранени. Не може да се избере proprietary mechanism, SD-JWT/remote W2W,
различни limits или да се показва WIA/KA на друг wallet/RP. Enable става с
`DEC-026`, approved immutable TS9 pin и пълни conformance/negative tests.

### Необходими доказателства

Pinned local TS9 artefact, пълна STS9 conformance mapping, trust/status design,
privacy review, threat model, cross-wallet QR/BLE mdoc interop results,
sliding-rate-limit tests и transaction-log schema.

---

<a id="q-27"></a>

## Q-27 — TS10 Migration Object representability

- **Приоритет:** P2

- **Blocker:** WAL-023, ACC-022 и всяко бъдещо enablement на migration capability
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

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

### Предложена стойност по подразбиране

Migration capability е `disabled`. Само WP-00 може да подготвя документация,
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
`V1-A UEP_ONLY`. Точните source commits, patch versions, digests, native locks,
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
- **Статус:** OPEN
- **Отговорник:** UNASSIGNED
- **Decision record:** —
- **Срок / следващ преглед:** UNSCHEDULED

### Решение, което е нужно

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

### Предложена стойност по подразбиране

Wallet Provider account остава pseudonymous. WP-00 synthetic profile моделира
поне един visibly synthetic, phishing-resistant independent factor и доказва
enrollment преди `OPERATIONAL`; factor, наличен само в същия Wallet Unit/device,
както и SMS/e-mail knowledge самостоятелно, не се приемат като достатъчна
independent recovery гаранция. Exact production method не се избира с този
default. PID proofing/result остава в issuer domain; към `SVC-WP` не се копират
PID attributes или authentic-source identifier. Ако Q-06 изисква activation
confirmation, candidate contract-ът използва еднократен opaque,
purpose-/audience-/transaction-bound handle с кратък срок и explicit replay/
idempotency semantics.

Default-ът разрешава само WP-00 documentation, contract/schema design и
isolated synthetic fixtures. Той не разрешава production account enrollment,
real holder data, recovery feature implementation или activation endpoint.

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

## Следващо действие

Започнете с Q-01, Q-02 и Q-03. За всеки от тях създайте отделен
`docs/governance/decisions/DEC-###.md` с owner, evidence и expiry; след одобрение
актуализирайте baseline, requirements, засегнатите diagrams и traceability.
След институционалното allocation незабавно назначете owners и review dates за
Q-04–Q-07 и Q-29; те са общият semantic freeze gate за onboarding. Работният
Q-01 отговор е:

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
