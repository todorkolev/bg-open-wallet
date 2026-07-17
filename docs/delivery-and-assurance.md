# Изпълнение, тестове и assurance

[← Security](security-and-privacy.md) · [Wiki начало](README.md) · [Решения →](decisions.md)

## Build dependency order

```mermaid
flowchart LR
    Base[Baseline + contracts] --> Slice[Wallet + PID + verifier vertical slice]
    Slice --> Trust[Wallet lifecycle + RP + trust/status]
    Trust --> QES[QES + validation + evidence]
    QES --> Hardening[Security, privacy, resilience hardening]
    Hardening --> RC[Pilot release candidate]

    Decisions[P0 decisions] -. unblock .-> Base
    Upstreams[Pinned upstream commits] --> Base
    Compliance[Clause matrix + approved profiles] --> Base
    Tests[Conformance + negative tests] --> Slice
    Tests --> Trust
    Tests --> QES
    Evidence[Traceability + SBOM + provenance] --> RC
    Compliance --> Evidence
```

## Milestones

```mermaid
gantt
    title Engineering roadmap до pilot handoff
    dateFormat  YYYY-MM-DD
    axisFormat  %d.%m
    section Baseline
    M0 Baseline freeze           :milestone, m0, 2026-07-31, 0d
    section Vertical slice
    M1 Wallet PID presentation   :milestone, m1, 2026-08-31, 0d
    section Trust lifecycle
    M2 RP status offline         :milestone, m2, 2026-09-30, 0d
    section QES evidence
    M3 QES validation freeze     :milestone, m3, 2026-10-31, 0d
    section Hardening
    M4 Security operations       :milestone, m4, 2026-11-30, 0d
    section Handoff
    M5 Pilot release candidate   :milestone, m5, 2026-12-18, 0d
    Institutional deadline       :milestone, ext, 2026-12-24, 0d
```

Датите са engineering targets. Сертификацията, нотификацията и official
provision са извън инженерния контрол.

## Единен verification interface

Всеки компонент трябва да предостави еквивалентни, автоматизируеми команди за:

```text
bootstrap → lint → unit → contract → integration → security → sbom → evidence
```

Component manifest описва owner, upstream/license, toolchain, interfaces, data,
keys, trust assumptions, verification commands, threat model и deployment
profile. Exact command names могат да следват stack-а, но CI semantics са общи.

## Definition of Done

- source и dependencies са exact-pinned;
- unit, contract, negative, integration и security tests са зелени;
- SBOM, provenance и license report са генерирани;
- threat model и data inventory са review-нати;
- personal-data classification и DPIA gate са записани; real-data tests не се
  изпълняват без изрично одобрение;
- logs/traces са проверени за PII и secrets;
- restore, rotation, revocation и rollback са упражнени, когато са приложими;
- requirement-to-test traceability има evidence URI и reviewer;
- няма unresolved Critical/High finding;
- clean staging deployment е възпроизводим.

## P0 acceptance path

```mermaid
flowchart LR
    A["ACC-001–007<br/>activation, PID, disclosure, RP, offline"]
    B["ACC-008–015<br/>recovery, QES, transparency, supply chain, restore"]
    C["ACC-016–020<br/>PID activation, wallet-to-wallet, history, incident, RP lifecycle"]
    D["ACC-021–026<br/>Trust Mark, Q-27-gated migration/export,<br/>support, policies, alternative, certification boundary"]
    E["ACC-027–031<br/>pseudonyms, local privacy, accessibility, freshness UX, second channel"]
    F["ACC-032–035<br/>trust/status/validation, API/admin controls, QES entitlement, security exit"]
    G["ACC-036–039<br/>protocol split, WYSIWYS, key boundaries,<br/>TS3 privacy/horizon/polling + PID revocation"]
    H["ACC-040–044<br/>role separation, manifests, real-data gate, resilience, unit notice"]

    A --> B --> C --> D --> E --> F --> G --> H
```

Това е coverage order, не разрешение за паралелно пропускане на dependency или
human gate. Пълните очаквания за всеки ID са в
[§14.3](reference/specification-v0.2.md#143-p0-acceptance-сценарии), а изпълнимите
tasks и dependency graph са в
[implementation work packages](implementation-work-packages.md).

## Interoperability matrix

Минимално се покриват Android и iOS срещу нашия issuer/verifier, поне един
независим EUDI issuer или verifier, ISO/IEC 18013-5 mdoc и пинования SD-JWT VC
profile за един canonical PID с отделен VCDM 1.1 traceability mapping,
online/proximity modes, status variants, RP lifecycle/overasking, QES error
paths, old/new compatible versions и Bulgarian/English accessibility paths.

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

Няма ред `IMPLEMENTED`, `VERIFIED` или `COMPLIANT` без проверим
`implementation_uri`; `COMPLIANT` изисква и test/evidence URI, reviewer и
одобрени baseline gates. Traceability се пази в машинно четим формат с
requirement, source clause, component, control, implementation, test, result,
owner, reviewer, status и deviation.

Evidence pack-ът е **certification-relevant**, но не е сертификат и не определя
сам certification scope. До одобрена DPIA и изрично institutional permission
всички identity-bearing fixtures, onboarding и authentic-source responses са
synthetic; успешният тест не отваря real-data gate.

## Scope guardrails до M5

Извън scope до M5 остават QEAA domain, blockchain anchoring, custom credential
formats, threshold/SIM signing, broad production migration и всяка feature без
requirement ID и acceptance test. Q-22 започва едва след стабилен PID/RP/QES
vertical slice.

## Подробности

- [Agent/engineering workflow](reference/specification-v0.2.md#13-модел-за-изпълнение-от-автономни-агенти)
- [Implementation work packages](implementation-work-packages.md)
- [Compliance и traceability workspace](compliance/README.md)
- [Evidence workspace](evidence/README.md)
- [Verification и evidence pack](reference/specification-v0.2.md#14-проверка-интероперабилност-и-evidence-pack)
- [Roadmap](reference/specification-v0.2.md#15-пътна-карта-до-технически-pilot-handoff)
- [Рискове](reference/specification-v0.2.md#16-рискове-и-съзнателни-компромиси)
