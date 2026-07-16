# Регистър на отворените решения — Българска отворена eID екосистема

> **Каноничен регистър:** визуалният индекс и зависимостите са в
> [Решения и отворени въпроси](../decisions.md).
>
> **Версия:** 0.2  
> **Дата:** 16.07.2026 г.  
> **Свързана спецификация:** [Спецификация v0.2](specification-v0.2.md)
> **Цел:** въпросите да се решават атомарно, в реда на зависимостите, без повторно отваряне на вече фиксирани имплементационни детайли

---

## 1. Процес за решение

За всеки въпрос се създава `DEC-###` запис със:

```text
Decision ID:
Question ID:
Date:
Decision owner:
Consulted parties:
Decision:
Scope:
Effective milestone:
Evidence:
Rejected alternatives:
Consequences:
Required specification changes:
Expiry/review date:
```

Правила:

1. Един decision record отговаря на един въпрос.
2. Решение без named owner и evidence е временно допускане.
3. Всяко временно допускане има expiry date.
4. Ако решението променя правен/криптографски/trust profile, се актуализират baseline, threat model и traceability.
5. „Ще се уточни при имплементация“ не е допустим отговор за P0 въпрос.
6. Докато няма решение, агентите използват **предложената стойност по подразбиране**, но не я представят като окончателна институционална позиция.

## 2. Препоръчан ред

1. **Първо:** Q-01, Q-02, Q-03 — кой носи отговорност, по коя база и какво точно е пилотът.
2. **След това:** Q-04–Q-07 — activation/PID/wallet attestation профилът.
3. **Паралелно:** Q-10–Q-12 — RP, QTSP и certification evidence.
4. **Преди M3:** Q-08, Q-09, Q-20 — transparency, TEE и QES authorization evidence.
5. **Преди M4:** Q-13–Q-18, Q-21, Q-23–Q-25 — lifecycle, privacy, operations и договори.
6. **След core MVP:** Q-19 и Q-22 — NFC и QEAA пилоти.

---

## Q-01 — Национален институционален модел

**Приоритет:** P0  
**Blocker:** legal authority, production ownership, key ownership, certification

### Решение, което е нужно

Коя институция/организация изпълнява всяка от следните роли:

- Wallet Provider;
- PID Provider;
- RP Registrar и RP access-certificate authority;
- national trust-list/notification operator;
- operational hosting/SOC/on-call;
- supervisory body;
- owner на national certification scheme;
- data controllers/processors за всяка услуга.

### Предложена стойност по подразбиране

МЕУ е sponsor и candidate Wallet Provider. Ролите остават логически и криптографски разделени, дори ако МЕУ или подчинена структура изпълнява няколко от тях. Supervisory/CAB roles не се сливат с product release authority.

### Защо не може да остане неясно

Решението определя правното основание за достъп до регистри, ownership на signing keys, controller notices, incident authority, procurement и certification applicant.

### Необходими доказателства

- приет закон/подзаконов акт или писмено институционално решение;
- RACI;
- data-controller mapping;
- key-ownership и operational mandate.

### Минимален изход

```text
Wallet Provider = …
PID Provider = …
RP Registrar/CA = …
Trust operator = …
Production operator = …
Supervisory body = …
Certification scheme owner = …
```

---

## Q-02 — Пинован baseline и change control

**Приоритет:** P0  
**Blocker:** всички компоненти и conformance tests

### Решение, което е нужно

Да се потвърдят:

- ARF версия;
- EUDI Android/iOS tags и exact commit SHA;
- server/library versions;
- OpenID/HAIP/ISO/ETSI profiles;
- активни feature flags, включително WIA;
- cut-off дата за protocol changes.

### Предложена стойност по подразбиране

ARF 2.9.0; Android/iOS `2026.06.38-Demo`; exact SHA и lockfiles до M0; draft amendments са watch items; protocol freeze след M3.

### Алтернативи

- по-нова версия преди M0, ако има доказана взаимна съвместимост;
- по-стар стабилен tag, ако latest demo release има blocking regression.

### Необходими доказателства

- compatibility matrix;
- release notes/security deltas;
- clean build results;
- legal-source review.

### Минимален изход

Пълен `baseline/versions.lock` и подписан `DEC` с feature matrix.

---

## Q-03 — Официален pilot cohort и use cases

**Приоритет:** P0  
**Blocker:** DPIA, test data, capacity, acceptance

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

## Q-04 — Поддържани устройства, WSCD и attestation policy

**Приоритет:** P0  
**Blocker:** mobile scope, key assurance, certification evidence

### Решение, което е нужно

- minimum Android/iOS versions;
- задължителен ли е StrongBox/Secure Enclave;
- кои device/key attestation roots и verdicts се приемат;
- policy за rooted/jailbroken/debug devices;
- fallback за устройства без необходимия hardware profile;
- supported device list или capability tiers.

### Предложена стойност по подразбиране

Capability tiers:

- Tier A — hardware-backed key + accepted attestation; full pilot functionality;
- Tier B — secure hardware без пълна remote attestation; limited/demo profile;
- Tier C — software key/rooted/debug; no PID/QES, developer mode only.

Android използва hardware-backed Keystore/StrongBox, когато е наличен; iOS използва Secure Enclave. Device integrity verdict е risk signal, а key attestation е отделно доказателство.

### Необходими доказателства

Device matrix, key-attestation samples, OS support lifetime, independent mobile assurance review.

---

## Q-05 — Автентични източници и canonical PID mapping

**Приоритет:** P0  
**Blocker:** real PID issuance, cross-format consistency

### Решение, което е нужно

- кой е authoritative source за всеки PID attribute;
- RegiX/direct API/друг достъп;
- matching key и ambiguity handling;
- transliteration и historical-name policy;
- update/reissuance triggers;
- canonical schema и mapping към mdoc/SD-JWT VC.

### Предложена стойност по подразбиране

Един canonical PID record, изграден от authoritative adapters; mdoc и SD-JWT VC се генерират от същата versioned snapshot. Ambiguous/partial match блокира issuance. Няма free-text manual override от оператор.

### Необходими доказателства

Data-owner approval, attribute provenance table, example records, error/remediation flows, 2025/846 matching tests.

### Минимален изход

`canonical-pid-schema.json`, mapping table, source RACI и test fixtures.

---

## Q-06 — LoA High onboarding и роля на еАвтентикация

**Приоритет:** P0  
**Blocker:** activation

### Решение, което е нужно

Кои onboarding methods са валидни за:

- първа активация;
- replacement device;
- high-risk recovery;
- foreign/cross-border user;
- assisted/on-site fallback.

Трябва да се реши дали еАвтентикация е identity proofing bridge, authentication channel, fallback или извън пилота.

### Предложена стойност по подразбиране

Remote onboarding profile по 2026/798 с assisted fallback. еАвтентикация може да bootstrap-не/подкрепи flow само ако пълният end-to-end процес достига LoA High и е документиран; сама по себе си не се приема автоматично като достатъчно доказателство.

### Необходими доказателства

LoA mapping, fraud controls, liveness/document verification evidence, recovery threat model, privacy notice.

---

## Q-07 — WUA/WIA production baseline

**Приоритет:** P0  
**Blocker:** wallet attestation, verifier interoperability

### Решение, което е нужно

- кое е задължително по приетите актове към release date;
- формати и claims;
- issuer/trust chain;
- key binding и device attestation;
- status/revocation;
- migration от WUA-only към WUA+WIA.

### Предложена стойност по подразбиране

WUA е production baseline; WIA се имплементира и тества зад feature flag, но не се изисква от external production verifier, докато изменението не е прието и пиновано.

### Необходими доказателства

Final EU text, ARF/profile mapping, RI interoperability results, certification impact note.

---

## Q-08 — Identity-wide transparency без linkability

**Приоритет:** P0  
**Blocker:** твърдението „потребителят открива паралелно издаване“, DPIA

### Решение, което е нужно

Дали системата изобщо трябва да открива всяко PID/QES certificate issuance за една и съща правна самоличност, включително издаване към друг wallet/device, и ако да — по какъв privacy-preserving механизъм.

### Предложена стойност по подразбиране

MVP поддържа само request-correlated commitments и user notifications. Не се публикува identity hash. Identity-wide detection не се заявява като гаранция.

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

## Q-09 — TEE/attestation инфраструктура и hosting profile

**Приоритет:** P0  
**Blocker:** high-assurance backend claims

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

## Q-10 — RP Registry, access-certificate CA и policy approval

**Приоритет:** P0  
**Blocker:** presentation и anti-overasking

### Решение, което е нужно

- кой приема/отказва registration;
- кой валидира legal basis/purpose;
- кой издава RP access certificates;
- кой suspend/revoke-ва;
- срокове, renewals, appeals;
- machine-readable schema;
- дали sub-processors/endpoints се регистрират отделно.

### Предложена стойност по подразбиране

Отделна B3 услуга и отделна CA policy; four-eyes approval за activation и attribute-set changes; certificate audience/endpoint binding; всяка промяна на purpose/attributes създава нов policy version.

### Необходими доказателства

Registration procedure, CP/CPS, role separation, sample certificates, appeal/incident workflow.

---

## Q-11 — QTSP участие, free-QES модел и технически профил

**Приоритет:** P0  
**Blocker:** реален rQES

### Решение, което е нужно

- кои QTSP могат да участват;
- кой плаща и как се доказва „непрофесионална цел“;
- единно или provider-specific enrollment;
- CSC API/SCAL2/AER support;
- certificate lifecycle при multiple wallets;
- SLA, rate limits, evidence export, timestamps;
- switching/failover.

### Предложена стойност по подразбиране

Един QTSP за пилота, избран чрез capability/contract fit; архитектурата остава multi-provider. Enrollment е on-demand. Bearer-token-only signature activation не се приема. Free-QES entitlement се управлява извън wallet-unit броя.

### Необходими доказателства

Provider capability responses, sandbox access, contract draft, CP/CPS, qualification status, end-to-end AER tests, funding decision.

---

## Q-12 — Национална certification scheme и CAB evidence

**Приоритет:** P0  
**Blocker:** „готов за сертификационен процес“

### Решение, което е нужно

- има ли приета national scheme;
- кой е scheme owner и CAB;
- target of evaluation;
- required assurance levels и platforms;
- acceptance на reuse evidence от EUDI RI/SDK/OS;
- penetration, source review и operational evidence;
- treatment на TEE, cloud, QTSP adapters и updates.

### Предложена стойност по подразбиране

Generic evidence pack по 2024/2981 + ранна informal gap assessment с prospective CAB. Не се твърди scheme compliance преди официалното mapping.

### Необходими доказателства

Official scheme/version, CAB checklist, evaluation plan, evidence reuse policy, update-certification policy.

---

## Q-13 — Multiple wallet units и free-QES entitlement

**Приоритет:** P1  
**Blocker:** lifecycle, cost, abuse controls

### Решение, което е нужно

- колко активни wallet units може да има лице;
- как се виждат и revoke-ват;
- има ли primary unit;
- QES certificate per person, per provider или per device;
- free entitlement renewal и anti-abuse;
- поведение при lost/replaced device.

### Предложена стойност по подразбиране

Разрешени са multiple wallet units; всеки има отделни keys и attestation. QES enrollment/entitlement е person/provider-level, не се издава автоматично нов certificate за всеки unit. Activation device се регистрира отделно в QTSP authorization policy.

### Необходими доказателства

Legal/funding policy, QTSP lifecycle support, UI prototype, abuse/recovery threat model.

---

## Q-14 — DPIA, lawful bases и retention

**Приоритет:** P1  
**Blocker:** real-data pilot, logs, notifications, transparency

### Решение, което е нужно

За всяка data class:

- controller/processor;
- purpose и lawful basis;
- mandatory/optional collection;
- retention и deletion;
- recipients/transfers;
- data-subject rights;
- incident notification;
- whether public commitments remain personal data.

### Предложена стойност по подразбиране

Operational logs 30 дни; security audit 180 дни; no stored validation reports by default; no identity-derived public entries; real-data pilot не започва без approved DPIA.

### Необходими доказателства

Data-flow diagrams, records of processing, DPO opinion, retention schedule, privacy tests, processor contracts.

---

## Q-15 — Offline freshness и risk policy

**Приоритет:** P1  
**Blocker:** offline acceptance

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

## Q-16 — Production operator, SLO, budget и incident authority

**Приоритет:** P1  
**Blocker:** handoff и production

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

Pilot targets от §12; production unset. Handoff не се приема без named service owner, on-call rota, incident authority и funded maintenance horizon.

### Необходими доказателства

Operating model, budget, RACI, SLO document, support process, DR exercise.

---

## Q-17 — Witnesses и measurement governance

**Приоритет:** P1  
**Blocker:** transparency/release trust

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

## Q-18 — Договорен пакет към QTSP

**Приоритет:** P1  
**Blocker:** assurance и auditability на rQES

### Задължителни теми за решение

- AER/SAD/SAM verification и rejection semantics;
- transaction receipt/evidence export;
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

Без contractually testable AER verification и evidence export provider не влиза в production profile. Event commitments могат да са phased, но unauthorized-signature incident access не е опционален.

### Необходими доказателства

Signed technical annex, conformance environment, sample receipts, audit and incident clauses, CP/CPS mapping.

---

## Q-19 — NFC подписване с българската лична карта

**Приоритет:** P2  
**Blocker:** само optional local-QES path

### Факти, които трябва да се потвърдят

- чипът/аплетът сертифициран ли е като QSCD за signature creation;
- има ли достъпен signature applet през mobile NFC;
- поддържат ли iOS/Android необходимия secure channel/APDU flow;
- кой QTSP записва/управлява qualified certificate;
- PIN/PUK/revocation lifecycle;
- достатъчна ли е наситеността на картите.

### Предложена стойност по подразбиране

Feature disabled и извън MVP. Не се използва биометричният/ICAO чип факт като доказателство за QSCD signing capability.

### Необходими доказателства

Certification report, card technical profile, QTSP statement, real-card mobile proof of concept, legal lifecycle.

---

## Q-20 — Стандартизиран AER/SAD evidence profile

**Приоритет:** P1  
**Blocker:** public-verifiable signature authorization claim

### Решение, което е нужно

- как AER се мапва към ETSI SCAL2/SAD;
- коя страна го подписва и валидира;
- дали влиза в CAdES/XAdES/PAdES signed attributes;
- OID/schema/version;
- detached package format;
- privacy и retention;
- как B6 и външни валидатори го интерпретират;
- legal evidentiary wording.

### Предложена стойност по подразбиране

Detached, signed evidence package е задължително. Signature съдържа hash/reference само при договорен и interop-tested profile. Не се твърди, че нестандартен attribute е универсално съвместим.

### Необходими доказателства

ETSI/QTSP/CAB review, sample signatures, multi-validator tests, evidence-dispute walkthrough.

---

## Q-21 — B6 validation service и ЦАИС ЕОП

**Приоритет:** P1  
**Blocker:** втори pilot use case, administrative adoption

### Решение, което е нужно

- какви артефакти валидира B6: QES, seals, timestamps, PID/EAA, WUA/WIA;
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

## Q-22 — QEAA pilot domain

**Приоритет:** P2  
**Blocker:** optional level C only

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

Няма QEAA в MVP. Решението се взема след стабилен PID/RP/QES vertical slice.

---

## Q-23 — iOS assurance и компенсаторни мерки

**Приоритет:** P1  
**Blocker:** mobile evidence/certification

### Решение, което е нужно

- какво ниво на reproducibility се изисква;
- как се доказва source-to-binary provenance;
- App Store signing/review evidence;
- dependency pinning;
- Secure Enclave/device attestation evidence;
- jailbreak policy;
- independent build/review cadence.

### Предложена стойност по подразбиране

Не се обещава byte-for-byte App Store reproducibility. Изискват се deterministic source build where possible, locked dependencies, CI provenance, release hash transparency, signing/notarization records и independent source/build review.

### Необходими доказателства

Documented build chain, sample provenance, dependency resolution, mobile assessment and certification-scheme acceptance.

---

## Q-24 — Смърт, настойничество, корекция на идентичност и недееспособност

**Приоритет:** P1  
**Blocker:** legal lifecycle и revocation

### Решение, което е нужно

- кой authoritative event задейства suspension/revocation;
- има ли appeal/grace period;
- как се обработва name/identifier correction;
- представител може ли да управлява wallet на друго лице;
- юридически лица/representative capacity;
- как QES/PID/wallet lifecycles се координират.

### Предложена стойност по подразбиране

Няма автоматичен irreversible action без пинован authoritative source и правно правило. Пилотът използва manual institutional workflow и synthetic events. Представителството се моделира чрез отделна attestation, не чрез споделяне на wallet/private keys.

### Необходими доказателства

Legal process map, data-owner events, appeal/remediation procedure, QTSP/issuer coordination.

---

## Q-25 — Production hosting, sovereignty и disaster recovery

**Приоритет:** P1  
**Blocker:** operations, TEE/HSM, data locations

### Решение, което е нужно

- държавен cloud, sovereign cloud или възложен EU cloud;
- data residency и support access;
- regions/AZs;
- HSM/TEE offerings;
- backup site;
- supply-chain/operator restrictions;
- network links към registries/QTSP/Commission;
- exit/portability strategy.

### Предложена стойност по подразбиране

Cloud-portable Kubernetes-compatible deployment, EU data location, external managed dependencies behind adapters, infrastructure-as-code и tested export/restore. Реалният provider не се пинова в application architecture.

### Необходими доказателства

Hosting decision, security accreditation, data-location contract, HSM/TEE capabilities, DR/exit test and cost model.

---

## 3. Първият въпрос за разглеждане

Препоръката е да започнем с **Q-01 — Национален институционален модел**, защото от него зависят key ownership, registry access, controller notices, certification applicant и operating model.

Работен отговор за редактиране:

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
