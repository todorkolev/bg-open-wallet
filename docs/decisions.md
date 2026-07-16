# Решения и отворени въпроси

[← Изпълнение](delivery-and-assurance.md) · [Wiki начало](README.md) · [Upstreams →](upstream-repositories.md)

> [!IMPORTANT]
> Спецификацията е изпълнима само под описаните временни defaults. Дванадесет
> P0 въпроса все още блокират legal authority, production profile или core
> integration. Default не е институционално решение.

## Ред на решенията

```mermaid
flowchart LR
    A[Q-01..03<br/>owner, baseline, pilot] --> B[Q-04..07<br/>device, PID, onboarding, WIA]
    A --> C[Q-10..12<br/>RP, QTSP, certification]
    B --> D[Q-08, Q-09, Q-20<br/>transparency, TEE, AER]
    C --> D
    D --> E[Q-13..18, Q-21, Q-23..25<br/>lifecycle, privacy, operations]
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

## P0 блокери

| ID | Решение | Временен default | Блокира |
|---|---|---|---|
| [Q-01](reference/open-questions-v0.2.md#q-01--национален-институционален-модел) | национални роли и data controllers | МЕУ sponsor/candidate; ролите логически разделени | legal authority, production |
| [Q-02](reference/open-questions-v0.2.md#q-02--пинован-baseline-и-change-control) | ARF, RI commits и protocol profiles | ARF 2.9.0 + RI `2026.06.38-Demo`; exact pins в M0 | всички компоненти |
| [Q-03](reference/open-questions-v0.2.md#q-03--официален-pilot-cohort-и-use-cases) | cohort и две RP use cases | затворен cohort; e-government login + administrative transaction | acceptance, privacy |
| [Q-04](reference/open-questions-v0.2.md#q-04--поддържани-устройства-wscd-и-attestation-policy) | OS/device/WSCD matrix | hardware-backed Android и Secure Enclave iOS с tiers | mobile assurance |
| [Q-05](reference/open-questions-v0.2.md#q-05--автентични-източници-и-canonical-pid-mapping) | authentic sources и canonical PID | adapter + synthetic source до официален достъп | real PID |
| [Q-06](reference/open-questions-v0.2.md#q-06--loa-high-onboarding-и-роля-на-еавтентикация) | LoA High onboarding | remote onboarding + assisted fallback | activation |
| [Q-07](reference/open-questions-v0.2.md#q-07--wuawia-production-baseline) | WIA applicability | feature flag до приет и пинован profile | attestations |
| [Q-08](reference/open-questions-v0.2.md#q-08--identity-wide-transparency-без-linkability) | identity-wide detection без linkability | не се твърди решена; request correlation only | transparency, DPIA |
| [Q-09](reference/open-questions-v0.2.md#q-09--teeattestation-инфраструктура-и-hosting-profile) | sovereign TEE/attestation | HSM/hardened fallback + deviation | high-assurance backend |
| [Q-10](reference/open-questions-v0.2.md#q-10--rp-registry-access-certificate-ca-и-policy-approval) | RP Registry operator/CA/policy | role-separated service + four-eyes | RP onboarding |
| [Q-11](reference/open-questions-v0.2.md#q-11--qtsp-участие-free-qes-модел-и-технически-профил) | QTSP, funding и CSC/SCAL profile | един integration; без automatic enrollment | real QES |
| [Q-12](reference/open-questions-v0.2.md#q-12--национална-certification-scheme-и-cab-evidence) | national scheme и CAB evidence | generic 2024/2981 pack + early gap assessment | certification readiness |

## P1 решения преди handoff

| ID | Решение | Временен default |
|---|---|---|
| [Q-13](reference/open-questions-v0.2.md#q-13--multiple-wallet-units-и-free-qes-entitlement) | брой wallet units и QES entitlement | multiple units; independent QES account policy |
| [Q-14](reference/open-questions-v0.2.md#q-14--dpia-lawful-bases-и-retention) | lawful bases и retention | pilot defaults; no identity log |
| [Q-15](reference/open-questions-v0.2.md#q-15--offline-freshness-и-risk-policy) | offline freshness by risk | 24h low-risk / 4h high-risk pilot |
| [Q-16](reference/open-questions-v0.2.md#q-16--production-operator-slo-budget-и-incident-authority) | operator, SLO, budget, incident authority | pilot SLO; production unset |
| [Q-17](reference/open-questions-v0.2.md#q-17--witnesses-и-measurement-governance) | witnesses и quorum | 2-of-3 across operator domains |
| [Q-18](reference/open-questions-v0.2.md#q-18--договорен-пакет-към-qtsp) | mandatory QTSP contract clauses | AER/SAM, audit, incident, evidence export |
| [Q-20](reference/open-questions-v0.2.md#q-20--стандартизиран-aersad-evidence-profile) | interoperable AER embedding | detached evidence mandatory; embedding off |
| [Q-21](reference/open-questions-v0.2.md#q-21--b6-validation-service-и-цаис-еоп) | B6 scope и ЦАИС ЕОП | generic API + one sandbox adapter |
| [Q-23](reference/open-questions-v0.2.md#q-23--ios-assurance-и-компенсаторни-мерки) | iOS compensating controls | source/dependency/provenance + binary transparency |
| [Q-24](reference/open-questions-v0.2.md#q-24--смърт-настойничество-корекция-на-идентичност-и-недееспособност) | exceptional legal lifecycle | manual institutional workflow |
| [Q-25](reference/open-questions-v0.2.md#q-25--production-hosting-sovereignty-и-disaster-recovery) | hosting, sovereignty и DR | portable Kubernetes-compatible design; deployment unset |

## P2 след core MVP

| ID | Решение | Временен default |
|---|---|---|
| [Q-19](reference/open-questions-v0.2.md#q-19--nfc-подписване-с-българската-лична-карта) | usable card/QSCD/QTSP profile | NFC signing disabled |
| [Q-22](reference/open-questions-v0.2.md#q-22--qeaa-pilot-domain) | sector QEAA pilot | няма QEAA в MVP |

## Следващо действие

Започнете с Q-01, Q-02 и Q-03. За всяко решение създайте отделен
`docs/decisions/DEC-###.md`, посочете owner, evidence и expiry, след което
актуализирайте спецификацията и зависимите diagrams/traceability.

Пълните briefs и evidence requirements са в
[каноничния decision register](reference/open-questions-v0.2.md).
