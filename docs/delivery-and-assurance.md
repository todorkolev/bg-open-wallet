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
    Tests[Conformance + negative tests] --> Slice
    Tests --> Trust
    Tests --> QES
    Evidence[Traceability + SBOM + provenance] --> RC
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
- logs/traces са проверени за PII и secrets;
- restore, rotation, revocation и rollback са упражнени, когато са приложими;
- requirement-to-test traceability има evidence URI и reviewer;
- няма unresolved Critical/High finding;
- clean staging deployment е възпроизводим.

## P0 acceptance path

```mermaid
flowchart TD
    A1[ACC-001 Activation] --> A2[ACC-002 PID in mdoc + SD-JWT]
    A2 --> A3[ACC-003 Minimal disclosure]
    A3 --> A4[ACC-004/005 Overasking + revoked RP blocked]
    A4 --> A5[ACC-006/007 Offline freshness]
    A5 --> A6[ACC-008 Lost device]
    A6 --> A7[ACC-009/010 QES evidence + replay rejection]
    A7 --> A8[ACC-011/012 Log consistency]
    A8 --> A9[ACC-013 No PII in logs]
    A9 --> A10[ACC-014 Supply-chain evidence]
    A10 --> A11[ACC-015 Restore exercise]
```

## Interoperability matrix

Минимално се покриват Android и iOS срещу нашия issuer/verifier, поне един
независим EUDI issuer или verifier, mdoc и SD-JWT за един canonical PID,
online/proximity modes, status variants, RP lifecycle/overasking, QES error
paths, old/new compatible versions и Bulgarian/English accessibility paths.

## Evidence pack

```mermaid
flowchart TB
    Req[Legal / ARF / project requirement] --> Control[Component control]
    Control --> Test[Automated or manual test]
    Test --> Result[Immutable result URI]
    Result --> Review[Independent review]
    Review --> Pack[Evidence pack]

    Source[Source + exact versions] --> Pack
    SBOM[SBOM + provenance] --> Pack
    Threat[Threat models + DPIA inputs] --> Pack
    Ops[Runbooks + resilience results] --> Pack
    Deviations[Open deviations + institutional dependencies] --> Pack
```

Няма ред `COMPLIANT` без test/evidence URI и reviewer. Traceability се пази в
машинно четим формат с requirement, source clause, component, control, test,
result, owner, status и deviation.

## Scope guardrails до M5

Не се добавят втори QEAA domain, blockchain anchoring, custom credential
formats, threshold/SIM signing, broad production migration или feature без
requirement ID и acceptance test.

## Подробности

- [Agent/engineering workflow](reference/specification-v0.2.md#13-модел-за-изпълнение-от-автономни-агенти)
- [Verification и evidence pack](reference/specification-v0.2.md#14-проверка-интероперабилност-и-evidence-pack)
- [Roadmap](reference/specification-v0.2.md#15-пътна-карта-до-технически-pilot-handoff)
- [Рискове](reference/specification-v0.2.md#16-рискове-и-съзнателни-компромиси)
