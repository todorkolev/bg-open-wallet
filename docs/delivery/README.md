# Изпълнение, тестове и assurance

[← Security](../architecture/security-and-privacy.md) · [Wiki начало](../README.md) · [Решения →](../governance/decision-register.md)

## Build dependency order

```mermaid
flowchart LR
    Base[Baseline + contracts] --> Shells[Mobile shells + PID/verifier adapters]
    Base --> Lifecycle[Wallet Unit lifecycle + WIA/KA]
    Shells --> Slice[Integrated PID + presentation slice]
    Lifecycle --> Slice
    Slice --> Trust[RP + trust/status + recovery]
    Trust --> Validation[Typed validation + device-held signing + evidence]
    Validation --> Hardening[Security, privacy, resilience hardening]
    Hardening --> RC[Synthetic engineering candidate]

    Decisions[Accepted implementation decisions] -. unblock .-> Base
    Upstreams[Pinned upstream commits] --> Base
    Compliance[Clause matrix + approved profiles] --> Base
    Tests[Conformance + negative tests] --> Shells
    Tests --> Lifecycle
    Tests --> Trust
    Tests --> Validation
    Evidence[Traceability + SBOM + provenance] --> RC
    Compliance --> Evidence
```

## Milestones

```mermaid
gantt
    title Engineering roadmap до synthetic handoff
    dateFormat  YYYY-MM-DD
    axisFormat  %d.%m
    section Baseline
    M0 Baseline freeze           :milestone, m0, 2026-07-31, 0d
    section Vertical slice
    M1 Wallet PID presentation   :milestone, m1, 2026-08-31, 0d
    section Trust lifecycle
    M2 RP status offline         :milestone, m2, 2026-09-30, 0d
    section Validation / QES evidence
    M3 Validation profile freeze :milestone, m3, 2026-10-31, 0d
    section Hardening
    M4 Security operations       :milestone, m4, 2026-11-30, 0d
    section Handoff
    M5 Synthetic candidate       :milestone, m5, 2026-12-18, 0d
    Institutional deadline       :milestone, ext, 2026-12-24, 0d
```

Датите са engineering targets. Сертификацията, нотификацията и official
provision са извън инженерния контрол. Component scaffolding може да е
паралелно, но integrated PID issuance не минава acceptance преди валидния
Wallet Unit lifecycle/WIA/KA gate. TEE adapter се имплементира само когато
deployment profile има `tee_required=true`; core domain correctness и
authorization не зависят от TEE по `DEC-009`.

| Milestone | Краен срок | Резултат |
|---|---:|---|
| M0 — Synthetic implementation baseline | 31.07.2026 | accepted `SYNTHETIC_E2E_V1` decisions; immutable source snapshot; per-slice lock process; reviewed G1 contracts; repo manifests; deterministic synthetic data |
| M1 — Contract/simulator slice | 31.08.2026 | Android+iOS build; synthetic onboarding; PID/verifier adapters against reviewed production-shaped contracts; CI; WIA/KA semantics without LoA High, WSCD-certification or conformance claim |
| M2 — Trust and lifecycle | 30.09.2026 | `SVC-WP`, WIA+KA по TS3 WUA профила, RP registry/certificates, status/revocation, lost-device flow, offline presentation |
| M3 — Validation and conditional evidence profiles | 31.10.2026 | `SVC-VAL` reports and protocol freeze; core release-manifest transparency/inclusion/checkpoint/witness slice; evaluated QTSP authorization, optional legacy-AER evidence and identity-transaction transparency only when their conditional capabilities are selected, otherwise reviewed simulators plus disabled/gate evidence |
| M4 — Hardening | 30.11.2026 | mobile/backend hardening, TEE/HSM profile where available, negative interop, resilience, DPIA inputs, runbooks |
| M5 — Synthetic engineering candidate | 18.12.2026 | all `SYNTHETIC_E2E_V1`-applicable `ACC-001`–`ACC-070`; excluded conditional/future capabilities have green disabled/gate tests, including Q-13/Q-26/Q-27, conditional seal/preservation and identity-adjacent transparency; independent privacy/security/technical review, evidence pack, clean isolated deployment and handoff; no pilot/production claim |
| Institutional deadline | 24.12.2026 | извън инженерния контрол: certification/notification/official provision |

Ако applicable decision, version или contract gate-ът за конкретната
task/stage не е затворен, само този slice остава блокиран. Приетите
`DEC-002`–`DEC-010`, `DEC-014`, `DEC-015`, `DEC-017`, `DEC-021`, `DEC-023`,
`DEC-028` и `DEC-029` отключват техническата последователност G1→G2→G3. Календарната
дата сама по себе си никога не заобикаля съответния DoR.

За onboarding M1 има два строго разделени резултата. G1 материализира
reviewed contracts/profile/reference traces, а G2 добавя portable executable
oracle и simulator-ите в `PKG-TESTKIT` след WP-10 build foundation.
Android/iOS, SVC-WP и SVC-PID vertical slice започва в G3 след normal
task-local DoR gates. Резултатът остава `SYNTHETIC_ONLY`, без LoA High,
certified WSCD или WIA/KA-conformance claim. Exact sequence е в
[onboarding implementation plan](onboarding-implementation-plan.md).

## Component delivery contract

`COMPONENT.yaml`, задължителните component files и exact verification targets
се поддържат еднократно в
[Implementation work packages](work-packages.md#component-repository-contract),
а Definition of Ready и Definition of Done — в
[quality-gates.md](quality-gates.md). Component ownership и dependency graph-ът
също са в implementation work packages.
Тази страница определя общите verification нива, roadmap и release evidence.

## Agent delivery workflow

Тази директория запазва product work-package graph-а, семантичния task
contract, Definition of Ready/Done, verification нивата и human gates.
Оперативният manager/worker/reviewer workflow се поддържа еднократно в
[`automation/`](../../automation/README.md), чете текущите документи директно и
използва Backlog.md задачите в [`backlog/`](../../backlog/README.md) като
единствен task ledger; няма втори tracker или run database.

## Нива на проверка

| Ниво | Обхват |
|---|---|
| V1 Static | formatting, lint, type checks, forbidden APIs/secrets, license policy |
| V2 Unit/property | parsers, policy evaluation, state machines, crypto-library integration |
| V3 Contract | OpenAPI/AsyncAPI/schema compatibility, consumer-driven contracts |
| V4 Component integration | DB, HSM/KMS simulator, status/trust, adapters |
| V5 Protocol conformance | OpenID4VCI/VP, mdoc, SD-JWT VC and, when selected, CSC/signature or TS12 payment profiles |
| V6 End-to-end | Android/iOS × issuer × RP core flows plus selected conditional QTSP/payment/attestation profiles |
| V7 Security/privacy | abuse cases, penetration, mobile hardening, fuzzing, traffic/log inspection |
| V8 Resilience | outage, replay, clock skew, partial commit, restore, key rotation |
| V9 Independent assessment | external review/CAB-preparation evidence |

## Mandatory acceptance coverage path

```mermaid
flowchart LR
    A["ACC-001–007<br/>activation, PID, disclosure, RP, offline"]
    B["ACC-008–015<br/>recovery, QES, transparency, supply chain, restore"]
    C["ACC-016–020<br/>PID activation, wallet-to-wallet, history, incident, RP lifecycle"]
    D["ACC-021–026<br/>Trust Mark, E2E migration gate / FULL DEC-027 export,<br/>support, policies, alternative, certification boundary"]
    E["ACC-027–031<br/>pseudonyms, local privacy, accessibility, freshness UX, second channel"]
    F["ACC-032–035<br/>trust/status/validation, API/admin controls, QES entitlement, security exit"]
    G["ACC-036–039<br/>protocol split, WYSIWYS, key boundaries,<br/>TS3 privacy/horizon/polling + PID revocation"]
    H["ACC-040–045<br/>role separation, manifests, real-data gate,<br/>resilience, unit notice, RP erasure"]
    I["ACC-046–052<br/>attestations, verifier, browser/combined,<br/>ZKP, payments, representation, TS2"]
    J["ACC-053–058<br/>catalogues, matching, self-care, WUS,<br/>incidents and production control plane"]
    K["ACC-059–061<br/>LoA High negative/remediation,<br/>qualified seal and preservation"]
    L["ACC-062–070<br/>processing manifests, unlinkability, metadata,<br/>mobile boundary, rights and transparency privacy"]

    A --> B --> C --> D --> E --> F --> G --> H --> I --> J --> K --> L
```

Това е coverage order, не разрешение за паралелно пропускане на dependency или
human gate. Пълните очаквания за всеки ID са в единствения каноничен
[acceptance catalog](../requirements/acceptance-criteria.md), а изпълнимите tasks и dependency
graph са в [implementation work packages](work-packages.md).

## Interoperability matrix

Преди M5 се изпълняват минимум:

- Android wallet ↔ наш PID issuer ↔ наш verifier;
- iOS wallet ↔ наш PID issuer ↔ наш verifier;
- в G3 наш wallet ↔ portable local simulator по същия contract; независим/
  official EUDI test issuer или verifier влиза само след accepted G4
  sandbox/privacy/provider package;
- mdoc и SD-JWT VC за един и същ canonical PID;
- online и proximity presentation;
- issuer-valid/expired/revoked и unknown-status cases, плюс отделни Wallet Solution suspension, Wallet Unit revocation и project-hold cases;
- registered, suspended, cancelled и overasking RP;
- active `synthetic-device-signing-v1`: generated PDF, fresh authorization,
  PAdES result, typed final validation, invalid/altered/export/fallback cases;
- ако бъдещият `V1-B` QES branch е избран: CSC/QES happy path, user cancel,
  replay, expired/wrong-bound evaluated authorization, wrong DTBS/R, optional
  legacy-evidence failure и provider outage; иначе — отрицателен
  disabled/gate test без QTSP enrollment, signing или qualified claim;
- old/new compatible client-server version pair;
- Bulgarian/English rendering и accessibility path.

## Evidence pack

```mermaid
flowchart TB
    Req[Legal / ARF / project requirement] --> Control[Component control]
    Control --> Implementation[Versioned implementation_uri]
    Implementation --> Test[Automated or manual test]
    Test --> Result[Immutable result URI]
    Result --> Review[Independent review]
    Review --> Pack[Evidence pack]

    Source[Source + exact versions] --> Pack
    SBOM[SBOM + provenance] --> Pack
    Threat[Threat models + DPIA status / inputs] --> Pack
    Ops[Runbooks + resilience results] --> Pack
    Deviations[Open deviations + institutional dependencies] --> Pack
```

Няма canonical ред `IMPLEMENTED`, `VERIFIED` или `COMPLIANT` без проверим
`implementation_uri`; `COMPLIANT` изисква и test/evidence URI, reviewer и
одобрени baseline gates. Implementation campaign не мутира тези statuses:
versioned G1 control plan, derived canonical unsigned result index, външната
му DSSE signature върху exact index bytes и отделният release-binding DSSE
пазят техническия join между requirement/control, exact source-row digest,
component, test, result и immutable evidence. Final review проверява този
join заедно с canonical traceability, без да влиза като
self-referential result row и без да представя technical `PASS` като
compliance verdict.

Evidence pack-ът е **certification-relevant**, но не е сертификат и не определя
сам certification scope. `DEC-014` разрешава само generated synthetic
application-domain fixtures; успешният тест не отваря real-data gate.

Пакетът включва:

- system architecture и trust-boundary diagrams;
- asset/data inventory и DPIA inputs;
- normative baseline и change log;
- requirement traceability;
- source, build, SBOM и provenance records;
- key-management design и ceremony/runbooks;
- threat models и security test results;
- protocol conformance reports;
- mobile platform assurance evidence;
- operational/resilience test results;
- incident, vulnerability disclosure и patch processes;
- list of deviations/open institutional dependencies;
- independent review reports;
- reproducible deployment instructions за clean staging environment.

## Synthetic implementation guardrails до M5

Извън **implementation scope** до M5 остават sector-specific QEAA domain,
blockchain anchoring, custom credential formats, threshold/SIM signing, broad
production migration, нова analytics platform и всяка feature без requirement
ID и acceptance test. Това не ги изтрива от full target architecture:
applicable capability/component records остават `CONDITIONAL`/`FUTURE` и
disabled, докато decision, requirement, contract и test gates не са готови.
Q-22 започва едва след стабилен PID/RP vertical slice и, само ако QES е избран,
след стабилен conditional QES slice или неговия одобрен disabled/gate result.

## Release profile checklist

- [ ] няма demo endpoints, anchors, credentials или secrets;
- [ ] exact source/dependencies са пиновани;
- [ ] supported protocol/profile matrix е публикувана;
- [ ] trust/status/RP certificate negative tests са зелени;
- [ ] PII/log inspection е зелен;
- [ ] mobile hardening и jailbreak/root policy са документирани;
- [ ] SBOM, provenance, vulnerability triage и license report са приложени;
- [ ] key rotation/revocation/restore tests са приложени;
- [ ] accessibility/localization regression е зелен;
- [ ] open deviations имат owner, expiry и compensating control;
- [ ] independent reviewer е подписал release evidence;
- [ ] deployment е възпроизведен от чиста среда.

## Свързани страници

- [Implementation work packages](work-packages.md)
- [Onboarding implementation plan](onboarding-implementation-plan.md)
- [Поетапен план за имплементация на собствен QTSP](qtsp-implementation-plan.md)
- [Definition of Ready и Definition of Done](quality-gates.md)
- [Agent delivery automation](../../automation/README.md)
- [Agent implementation backlog](../../backlog/README.md)
- [Acceptance criteria](../requirements/acceptance-criteria.md)
- [Operations и resilience](operations.md)
- [Security exit gate](../architecture/security-and-privacy.md#security-exit-gate)
- [Compliance и traceability workspace](../compliance/README.md)
- [Evidence workspace](../evidence/README.md)
- [Risk register](../governance/risks.md)
