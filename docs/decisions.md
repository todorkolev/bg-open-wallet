# Решения и отворени въпроси

[← Изпълнение](delivery-and-assurance.md) · [Wiki начало](README.md) · [Compliance](compliance/README.md) · [Upstreams →](upstream-repositories.md)

> [!IMPORTANT]
> Спецификацията е изпълнима само под описаните временни defaults. Тринадесет
> P0 въпроса все още блокират legal authority, production profile или core
> integration. Default не е институционално решение.

## Ред на решенията

```mermaid
flowchart LR
    A[Q-01..03<br/>owner, baseline, pilot] --> B[Q-04..07, Q-26<br/>device, PID, WUA, W2W profiles]
    A --> C[Q-10..12<br/>RP, QTSP, certification]
    B --> D[Q-08, Q-09, Q-20<br/>transparency, TEE, AER]
    C --> D
    D --> E[Q-13..18, Q-21, Q-23..25, Q-27<br/>lifecycle, privacy, operations, migration]
    E --> F[Q-19, Q-22<br/>NFC и QEAA след MVP]
```

## Decision process

За всеки въпрос се създава отделен `DEC-###` запис:

```text
Decision ID:
Question ID:
Date:
Decision owner:
Consulted parties:
Source classes (EU/BG/ARF/EUDI-TS/STANDARD/PROJECT/CONTRACT/OPEN):
Normative references and clauses:
Decision:
Scope:
Effective milestone:
Evidence:
Rejected alternatives:
Consequences:
Required specification changes:
Expiry/review date:
```

Решение без named owner и evidence е временно. Временно решение има expiry
date. Legal, cryptographic или trust-profile промяна актуализира baseline,
threat model и traceability.

### DEC срещу ADR

| Запис | Управлява | Не може да прави | Целеви път |
|---|---|---|---|
| `DEC-###` | Отговор на `Q-##`: legal/institutional ownership, trust или cryptographic profile, scope и policy | да бъде заместен от implementation избор на агент | `docs/decisions/DEC-###.md` |
| `ADR-###` | Техническа реализация вътре в вече одобрен baseline, contracts и trust boundaries | да затвори `Q-##`, да тълкува закон или да override-не `DEC` | `docs/adr/ADR-###.md` |

`DEC` е governing record; зависимите ADR-и го цитират. Ако ADR открие нужда от
промяна на trust boundary, legal interpretation, public cryptographic profile
или certification assumption, той остава proposed и отваря/връща `DEC` за
решение. `docs/decisions/` и `docs/adr/` са целеви record директории и се
създават при първия одобрен запис; тази страница остава индексът.

## P0 блокери

| ID | Решение | Временен default | Блокира |
|---|---|---|---|
| [Q-01](reference/open-questions-v0.2.md#q-01--национален-институционален-модел) | национални роли и data controllers | МЕУ sponsor/candidate; ролите логически разделени | legal authority, production |
| [Q-02](reference/open-questions-v0.2.md#q-02--пинован-baseline-и-change-control) | ARF, RI commits и protocol profiles | candidates recorded but unapproved/unavailable in shallow clones; observed local gitlinks stay separate; local verification + locks in M0 | всички компоненти |
| [Q-03](reference/open-questions-v0.2.md#q-03--официален-pilot-cohort-и-use-cases) | cohort и две RP use cases | затворен cohort; synthetic identities до approved DPIA/real-data authorization; e-government login + administrative transaction | acceptance, privacy |
| [Q-04](reference/open-questions-v0.2.md#q-04--поддържани-устройства-wscd-и-attestation-policy) | OS/device/WSCD matrix | hardware-backed Android и Secure Enclave iOS с tiers | mobile assurance |
| [Q-05](reference/open-questions-v0.2.md#q-05--автентични-източници-и-canonical-pid-mapping) | authentic sources и canonical PID | adapter + synthetic source до официален достъп | real PID |
| [Q-06](reference/open-questions-v0.2.md#q-06--loa-high-onboarding-и-роля-на-еавтентикация) | LoA High PID identification, delivery и activation | High-eID route or 2026/798 Substantial-plus route after approval; separate from Wallet Unit activation | PID issuance/activation |
| [Q-07](reference/open-questions-v0.2.md#q-07--wuawia-production-baseline) | exact TS3 WUA/WIA/KA profile | пиновани WIA/KA formats, claims, status и privacy options в M0; не е feature flag | attestations |
| [Q-08](reference/open-questions-v0.2.md#q-08--identity-wide-transparency-без-linkability) | identity-wide detection без linkability | не се твърди решена; request correlation only | transparency, DPIA |
| [Q-09](reference/open-questions-v0.2.md#q-09--teeattestation-инфраструктура-и-hosting-profile) | sovereign TEE/attestation | HSM/hardened fallback + deviation | high-assurance backend |
| [Q-10](reference/open-questions-v0.2.md#q-10--rp-registry-access-certificate-ca-и-policy-approval) | RP Registry, access/optional registration certificate providers и policy authority | role-separated services/permissions + four-eyes; certificate видовете не се сливат | RP onboarding |
| [Q-11](reference/open-questions-v0.2.md#q-11--qtsp-участие-free-qes-модел-и-технически-профил) | QTSP, funding и CSC/SCAL profile | един integration; без automatic enrollment | real QES |
| [Q-12](reference/open-questions-v0.2.md#q-12--национална-certification-scheme-и-cab-evidence) | national scheme, assessment scope и CAB evidence | certification-relevant 2024/2981 pack + early gap assessment; не се нарича certified | certification readiness |
| [Q-26](reference/open-questions-v0.2.md#q-26--wallet-to-wallet-verifier-authentication-profile) | TS9 verifier-wallet authentication, trust/status и logging profile | W2W disabled; WIA/KA не се използват; няма proprietary agent default | wallet-to-wallet |

## P1 решения преди handoff

| ID | Решение | Временен default |
|---|---|---|
| [Q-13](reference/open-questions-v0.2.md#q-13--multiple-wallet-units-и-free-qes-entitlement) | брой wallet units и QES entitlement | multiple units; independent QES account policy |
| [Q-14](reference/open-questions-v0.2.md#q-14--dpia-lawful-bases-и-retention) | controllers, lawful bases, classification и retention | pilot defaults only; no raw identity attributes; commitments/IDs potentially personal до approved DPIA |
| [Q-15](reference/open-questions-v0.2.md#q-15--offline-freshness-и-risk-policy) | offline freshness by risk | 24h low-risk / 4h high-risk pilot |
| [Q-16](reference/open-questions-v0.2.md#q-16--production-operator-slo-budget-и-incident-authority) | operator, SLO, budget, incident authority | pilot SLO; production unset |
| [Q-17](reference/open-questions-v0.2.md#q-17--witnesses-и-measurement-governance) | witnesses и quorum | 2-of-3 across operator domains |
| [Q-18](reference/open-questions-v0.2.md#q-18--договорен-пакет-към-qtsp) | mandatory QTSP contract clauses | contractually testable AER-to-SAM/SAD verification, audit, incident, evidence export; detached pilot AER alone is insufficient |
| [Q-20](reference/open-questions-v0.2.md#q-20--стандартизиран-aersad-evidence-profile) | interoperable mapping на project AER към SAD/SCAL | AER не е SAD; detached project evidence mandatory, embedding off |
| [Q-21](reference/open-questions-v0.2.md#q-21--b6-validation-service-и-цаис-еоп) | SVC-VAL scope и ЦАИС ЕОП | generic API + one sandbox adapter |
| [Q-23](reference/open-questions-v0.2.md#q-23--ios-assurance-и-компенсаторни-мерки) | iOS compensating controls | source/dependency/provenance + binary transparency |
| [Q-24](reference/open-questions-v0.2.md#q-24--смърт-настойничество-корекция-на-идентичност-и-недееспособност) | exceptional legal lifecycle | manual institutional workflow |
| [Q-25](reference/open-questions-v0.2.md#q-25--production-hosting-sovereignty-и-disaster-recovery) | hosting, sovereignty и DR | portable Kubernetes-compatible design; deployment unset |
| [Q-27](reference/open-questions-v0.2.md#q-27--ts10-migration-representability) | ARF Mig_03a metadata fallback in exact TS10 schema | migration disabled; no proprietary field before approved profile |

## P2 след core MVP

| ID | Решение | Временен default |
|---|---|---|
| [Q-19](reference/open-questions-v0.2.md#q-19--nfc-подписване-с-българската-лична-карта) | usable card/QSCD/QTSP profile | NFC signing disabled |
| [Q-22](reference/open-questions-v0.2.md#q-22--qeaa-pilot-domain) | sector QEAA pilot | няма QEAA в MVP |

## Следващо действие

Започнете с Q-01, Q-02 и Q-03. За всяко решение създайте отделен
`docs/decisions/DEC-###.md`, посочете owner, evidence и expiry, след което
актуализирайте [baseline регистрите](../baseline/README.md), спецификацията и
зависимите diagrams/[traceability](compliance/README.md).

Пълните briefs и evidence requirements са в
[каноничния decision register](reference/open-questions-v0.2.md).
