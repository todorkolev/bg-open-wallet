---
schema: bg-open-wallet.baseline.change-watch/v1
checked_at: 2026-07-20
next_scheduled_check: 2026-07-24
approval_status: PENDING
assessment_status: NOT_ASSESSED
owner: PENDING
---

# Change watch

[← Conformance profile](conformance-profile.md) · [Baseline index](README.md) · [Exceptions →](exceptions.md)

Този register следи промени, които могат да обезсилят правна, техническа или
evidence baseline. Наличието на watch item не го прави production requirement.
Draft или moving branch се прилага само след официално приемане/pin и impact
analysis.

## Change classes

| Class | Trigger | Required response |
|---|---|---|
| `C1` | Ново/изменено задължение, applicability, national role или certification requirement | Незабавен legal/architecture impact analysis; засегнат milestone/release може да бъде блокиран |
| `C2` | ARF, rulebook, protocol, test suite или RI interoperability промяна | Pin candidate, diff requirements, regression и cross-version tests |
| `C3` | Dependency/security/maintenance промяна без protocol impact | Нормален security and release review |

## Active watch items

| ID | Class | Източник/сигнал | Какво се следи | Trigger за промяна | Owner | Last checked | Status |
|---|---|---|---|---|---|---|---|
| `CW-001` | `C1/C2` | [Commission EUDI implementing-acts page](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/915931811/The%2BEuropean%2BDigital%2BIdentity%2BRegulation) — `PLAN/2025/2856`; local PID Rulebook 1.6 candidate; `CHG-2026-001` records a separate 2024/1183 corrigendum | Изменения на 2024/2977, /2979, /2980 и /2982, включително WUA/WIA and interface changes. Rulebook 1.6 твърди alignment с updated 2024/2977 и задава portrait gate 24 месеца след entry into force, но final act number, ELI/OJ и дата не са налични локално. Corrigendum-ът от 09.04.2025 коригира Article 5a(16)(b) unlinkability wording и чака impact review | Adopted act published in OJ or official final text with immutable identifier, amended clauses and temporal provisions is available; any corrigendum is registered and assessed before release reliance | Legal + Architecture + Privacy `PENDING` | 2026-07-20 | `PENDING` |
| `CW-002` | `C1/C2` | Same Commission page — `PLAN/2025/2854` | Update of RP registration Regulation 2025/848 and evolving registration-certificate profile | Adopted act published in OJ | Legal + RP Registry `PENDING` | 2026-07-17 | `PENDING` |
| `CW-003` | `C1/C2` | Same Commission page — `PLAN/2025/2863` | Update of Regulation 2025/1569 for QEAA/public-source EAA | Adopted act published in OJ or QEAA enters project scope | Legal + Credential `PENDING` | 2026-07-17 | `PENDING` |
| `CW-004` | `C2` | [ARF releases](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/releases) | Release after candidate `v2.9.0`, corrections and normative/high-level requirement changes | New release/tag or security correction | Architecture `PENDING` | 2026-07-17 | `PENDING` |
| `CW-005` | `C2` | [EUDI standards and technical specifications](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) | OpenID, ISO, W2W, RP registration, ZKP and signature technical specifications | Accepted/final specification or pinned RI compatibility change | Interoperability `PENDING` | 2026-07-17 | `PENDING` |
| `CW-006` | `C1` | [Bulgarian consultation 12172-K](https://www.strategy.bg/bg/public-consultations/12172) | Adoption, promulgation and final actor/controller/supervisor allocation | Official State Gazette publication | Bulgarian legal owner `PENDING` | 2026-07-17 | `PENDING` |
| `CW-007` | `C1` | Regulation 2024/2981 and future Bulgarian scheme material | National wallet certification scheme, designated/accredited CABs and target of evaluation | Scheme/CAB material officially published | Certification lead `PENDING` | 2026-07-17 | `PENDING` |
| `CW-008` | `C1` | Regulation 2024/2981 Article 21 | First European cybersecurity certification scheme for wallet solutions and resulting review/transition | Scheme adopted or Commission review initiated | Security + Certification `PENDING` | 2026-07-17 | `PENDING` |
| `CW-009` | `C1` | Regulation 2025/1569 | Articles 6–9 apply from 19.08.2026 | Pre-application review by 2026-08-05 or scope activation | Credential + Legal `PENDING` | 2026-07-17 | `PENDING` |
| `CW-010` | `C1` | Regulation 2025/1567 and 2025/1566 | Remote-QSCD management and qualified identity-verification standards apply from 19.08.2027 | QTSP contract/profile selection or pre-application review | QES + Legal `PENDING` | 2026-07-17 | `PENDING` |
| `CW-011` | `C1/C2` | `LAW-EU-031`–`LAW-EU-037` in [`legal-sources.md`](legal-sources.md) | Actor/scope mapping for QES certificates, validation, timestamps, preservation, QTSP and CAB duties | QTSP/validator architecture or contract decision | QES + Legal `PENDING` | 2026-07-17 | `PENDING` |
| `CW-012` | `C2/C3` | Android/iOS/server RI release pages and dependency advisories | Compatible release set, security fixes and demo-to-production deltas | Dependency selection, upstream release or critical advisory | Platform owners `PENDING` | 2026-07-17 | `PENDING` |
| `CW-013` | `C2` | [`GUIDE-EU-004`](legal-sources.md) — EUDI Attestation Rulebooks Catalog | PID Rulebook release/tag after observed 1.6, attribute/encoding/trust/revocation changes and compatibility with the selected ARF/standards profile | New Rulebook release/tag, changed PID clauses or approved profile selection | Credential + Interoperability `PENDING` | 2026-07-17 | `PENDING` |
| `CW-014` | `C1/C2` | `LAW-EU-023`/`LAW-EU-024` and local TS12 pin | PSD2/RTS consolidated applicability, Bulgarian transposition, payment actor/exemptions and TS12/schema changes | Payment use case/provider selection, legal change, Bulgarian source verification or TS12 pin update | Payment + Legal + Security `PENDING` | 2026-07-18 | `PENDING` |
| `CW-015` | `C1` | `LAW-EU-025`, `LAW-BG-001`–`LAW-BG-003`; official EUR-Lex, КЗЛД, MTC and State Gazette publications | ePrivacy/national terminal-equipment, communications-metadata, notification, security and general data-protection amendments; exact actor/material scope and current consolidated Bulgarian text | Any amendment/corrigendum, changed official consolidation, or first web/mobile SDK, telemetry, notification or communications-provider profile assessment | Bulgarian Legal + Privacy `PENDING` | 2026-07-20 | `PENDING` |
| `CW-016` | `C1/C2` | `LAW-EU-041` — Regulation 2026/248 | Reconciliation of the 2027 public-sector XAdES/CAdES/PAdES/JAdES/ASiC recognition profile and the 2028 Annex II legacy-artefact creation cutoff with `LAW-EU-004`, wallet output, QTSP and validator profiles | Before selecting a signature/seal output or validation profile; project-imposed pre-application review buffer by 23.01.2027 | QES + Validator + Legal `PENDING` | 2026-07-20 | `PENDING` |
| `CW-017` | `C1` | `LAW-EU-039` — Regulation 2025/1572 | Qualified-service initiation procedure applies from 19.08.2026; Bulgarian supervisor and selected service/provider roles are unallocated | QTSP/service selection or project-imposed pre-application review buffer by 05.08.2026 | QES + Legal + Procurement `PENDING` | 2026-07-20 | `PENDING` |
| `CW-018` | `C1` | `LAW-EU-016`–`LAW-EU-019`, `LAW-EU-026`, `LAW-EU-028` | Peer review/reporting, SDG/OOTS, WAD and Interoperable Europe actor/journey applicability discovered by the audit but not clause-mapped | Q-01 role decision, selected public-service/OOTS journey or accessibility profile freeze | Legal + Public Service + Accessibility `PENDING` | 2026-07-20 | `PENDING` |
| `CW-019` | `C1/C2` | `GUIDE-EU-005` — Recommendation 2026/1035 and Commission age-verification blueprint | The non-binding 30.06.2026 recommended national-plan date has passed; track the Bulgarian response, 31.12.2026 recommended solution-availability date, blueprint revision/pin and relationship to `CAP-031`: disabled in `SYNTHETIC_E2E_V1`; the bounded `SYNTHETIC_FULL_V1` `AgeAtLeast18V1` branch is admitted under `DEC-030`; production adoption remains separately gated | Immediate national-response disposition; any age-verification use case, blueprint release/change or Member-State adoption decision | Product + Privacy + Interoperability `PENDING` | 2026-07-20 | `PENDING` |
| `CW-020` | `C1` | `LAW-EU-027`, `LAW-EU-029`, `LAW-EU-042` | CRA Chapter IV applies from 11.06.2026, Article 14 reporting from 11.09.2026, and actor-specific NIS2/non-qualified-trust-service risk duties | Product/trust-service actor classification or project-imposed pre-reporting review buffer by 28.08.2026 | Security + Legal + Operations `PENDING` | 2026-07-20 | `PENDING` |

## Review procedure

1. Record the official URL, publication/tag date, immutable identifier and
   detected date.
2. Classify C1/C2/C3; do not use a draft as a binding requirement.
3. Diff affected clauses, ARF requirement IDs, interfaces and test vectors.
4. Identify impacted local requirements, components, evidence and milestones.
5. Decide `ACCEPT`, `DEFER`, `REJECT` or `NOT_APPLICABLE` with named reviewers.
6. Update `legal-sources.md`, `versions.lock`, `conformance-profile.md` and tests
   atomically when the decision is accepted.
7. Record any temporary approved deviation in `exceptions.md`.

## Recorded change events

Registration records discovery and scope; it does not constitute legal approval
or acceptance into a production profile.

| Event | Watch | Detected | Official source / immutable reference | Publication / application | Scope and affected controls | Review / disposition |
|---|---|---|---|---|---|---|
| `CHG-2026-001` | `CW-001` (`C1`) | 2026-07-20 | [Corrigendum to Regulation (EU) 2024/1183](https://eur-lex.europa.eu/eli/reg/2024/1183/corrigendum/2025-04-09/oj/eng); immutable ELI `reg/2024/1183/corrigendum/2025-04-09/oj/eng` | Published 09.04.2025; no separate application date from the underlying act | Corrects the Article 5a(16)(b) unlinkability wording; candidate impact on `DAT-002`, `ACC-063` and [`conformance-profile.md`](conformance-profile.md) | Legal + Privacy `PENDING`; `REGISTERED / NOT_ASSESSED` |
| `CHG-2026-002` | `CW-016`–`CW-020` (`C1/C2`) | 2026-07-20 | Immutable EUR-Lex/OJ references registered as `LAW-EU-016`–`LAW-EU-019`, `LAW-EU-026`–`LAW-EU-029`, `LAW-EU-038`–`LAW-EU-042`, plus official `GUIDE-EU-005` links in [`legal-sources.md`](legal-sources.md) | Official publication/application metadata recorded; nearest upcoming binding dates are 19.08.2026 (`LAW-EU-039`) and 11.09.2026 (`LAW-EU-027` Article 14) | Adds peer-review/reporting, SDG/OOTS, accessibility, interoperability, cyber/trust-service and updated signature-format boundaries; corrects stale temporal metadata for `LAW-EU-038`–`LAW-EU-040` | Registration only; actor, applicability, national-law and clause/control mapping remain Legal/Security/Accessibility `PENDING` and `NOT_ASSESSED` |

## Change event template

```yaml
id: CHG-YYYY-NNN
watch_id: CW-NNN
detected_at: YYYY-MM-DD
source_url: PENDING
immutable_ref: PENDING
class: C1|C2|C3
summary: PENDING
affected_requirement_ids: []
affected_components: []
decision: PENDING
decision_owner: PENDING
legal_reviewer: PENDING
security_reviewer: PENDING
required_by: PENDING
evidence: []
status: PENDING
```
