# SVC-INCIDENT — Incident Orchestration Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Incident requirements](../requirements/incidents.md)

| Field | Value |
|---|---|
| Kind / ownership | regulated workflow/orchestration service / project-owned candidate |
| Target path / work package | `services/incident-orchestration/` / `WP-80` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-14`, `Q-16`, `Q-25` |
| Primary contract | planned `CTR-034`; dispatch boundary `CTR-022` |

## Purpose and boundary

`SVC-INCIDENT` is the candidate workflow service for evidence-preserving
assessment, deadline calculation, authorized solution measures, recipient
packages, suspension/re-establishment/withdrawal orchestration and exercises.

- **Owns:** case workflow, clocks, required-field completeness, approved action
  orchestration, dispatch reconciliation and evidence references.
- **Does not own:** competent-authority decisions, breach truth, CIRAS/provider
  transport, wallet/PID lifecycle semantics or notification recipient authority.
- **Invariant:** automated workflow never decides suspension, re-establishment,
  withdrawal or associated-unit revocation; it executes a named authorized decision.

```mermaid
flowchart LR
    Detect[Security/operations signal] --> INC[SVC-INCIDENT]
    Authority[Named competent decision owner] --> INC
    INC -->|CTR-034| WP[SVC-WP]
    INC -->|CTR-022| REGNOTIF[ADP-INCIDENT-NOTIF]
    INC -->|CTR-038| EVID[OPS-EVIDENCE]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-INCIDENT-001` | possible breach/compromise or escalated vulnerability/security report | structured triage and Annex-I assessment record with affected reliability scope and named reviewer | `INC-001`, `SRV-028`, `WAL-024` | `ACC-019`, `ACC-023`, `ACC-040`, `ACC-057` |
| `CAP-SVC-INCIDENT-002` | authorized suspension/re-establishment decision | solution controls and separate associated-unit decision tasks are orchestrated without conflation | `INC-002`, `INC-004`, `SRV-028` | `ACC-019`, `ACC-057` |
| `CAP-SVC-INCIDENT-003` | suspension/withdrawal/re-establishment event | complete recipient-specific packages and 24h/72h/three-month clocks | `INC-003`–`INC-006`, `SRV-028` | `ACC-019`, `ACC-057` |
| `CAP-SVC-INCIDENT-004` | Commission/SPOC package | CIRAS/equivalent dispatch request and immutable per-recipient evidence | `INC-003`, `INC-006`, `INC-007`, `SRV-028` | `ACC-019`, `ACC-057` |
| `CAP-SVC-INCIDENT-005` | unresolved incident approaching deadline | escalation, overdue state and withdrawal/revocation decision tasks; no automated authority outcome | `INC-005`, `SRV-028` | `ACC-019`, `ACC-043`, `ACC-057` |
| `CAP-SVC-INCIDENT-006` | exercise/audit request | time-compressed deterministic drill report covering controls, recipients and portability | `INC-001`–`INC-007`, `SRV-028`, `OPS-001` | `ACC-019`, `ACC-043`, `ACC-057`, `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-INCIDENT-001` | Case/assessment API | case intake, classification, evidence refs and reviewer workflow | protected case service |
| `ELM-SVC-INCIDENT-002` | Decision gate | named authority, four-eyes and immutable decision record | isolated privileged workflow |
| `ELM-SVC-INCIDENT-003` | Deadline engine | jurisdiction/profile-aware clocks, escalation and overdue states | durable scheduler/state |
| `ELM-SVC-INCIDENT-004` | Action orchestrator | idempotent calls to provider/unit/portability controls | durable command journal |
| `ELM-SVC-INCIDENT-005` | Recipient/package builder | minimum fields, recipient resolution and minimised public/user variants | protected templates/case data |
| `ELM-SVC-INCIDENT-006` | Dispatch reconciler | per-recipient attempt/delivery/failure evidence | dispatch reference store |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-034` | bidirectional | `SVC-WP` and operational/security control plane | `001`, `002`, `005`, `006` | unauthorized command rejected; partial action remains pending/escalated |
| `CTR-022` | bidirectional | `ADP-INCIDENT-NOTIF` | `003`, `004`, `006` | recipient-specific failure/retry visible; deadline not reset |
| `CTR-035` | bidirectional | `OPS-IAM` | `001`, `002` | missing named authority/four-eyes denies decision/action |
| `CTR-037`, `CTR-038` | outbound | `OPS-OBS`, `OPS-EVIDENCE` | all | protected references; no incident payload in general telemetry |

## State, data and trust

```mermaid
stateDiagram-v2
    [*] --> ASSESSING
    ASSESSING --> MONITORING: no authorized measure; review continues
    ASSESSING --> DECISION_PENDING: threshold/authority review required
    DECISION_PENDING --> SUSPENDED: authorized suspension applied
    SUSPENDED --> REESTABLISHED: authorized remedy/re-establishment
    SUSPENDED --> WITHDRAWAL_PENDING: unresolved deadline reached
    WITHDRAWAL_PENDING --> WITHDRAWN: authorized withdrawal/revocation actions
```

These are project workflow states, not a replacement for legal or Wallet Unit
lifecycle terminology.

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| case/assessment/decision | D2–D3 protected | incident case store | regulated/audit retention `OPEN` | named roles via `OPS-IAM` |
| recipient package/dispatch refs | D2–D3 | protected case/evidence stores | incident notification policy | encryption plus recipient channel |
| public/user notice variant | D1–D3 minimised | dispatch boundary | notice policy | approved template/signing role |
| evidence artefacts | D2–D3 protected | `OPS-EVIDENCE` | assurance policy | immutable evidence identity |

## Security, privacy and failure handling

- Separate detection, assessment, authority decision, execution and dispatch roles.
- Prevent deadline tampering, case deletion, unauthorized measure, recipient
  leakage, template field omission and replayed/duplicate commands.
- CIRAS delivery and authority/user/RP notification states remain recipient-specific.
- `SRV-028` controls the orchestration boundary and preserves the separation
  between finding, competent decision, action and delivery. National RACI and
  profile-specific child controls remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| protected case API, decision gate, deadline/action workers and reconciler | restricted security/authority boundary | multi-zone; durable scheduler; serialized case commands | deadline/dispatch/escalation targets derived from profile | encrypted PITR, immutable audit and time-source/recovery drills |

## Verification and traceability

Controlled coverage includes `SRV-028`, `CTR-034`, `INC-001`–`INC-007`,
`GOV-002`, `DAT-001`, `SEC-001`, `OPS-001` and `ACC-019`, `ACC-033`,
`ACC-035`, `ACC-040`, `ACC-041`–`ACC-043`, `ACC-057`, `ACC-058`.
End-to-end orchestration is `J-20`; privileged decision execution is `J-22`.

## Decisions, risks and deviations

- `OPEN`: competent actor/authority, national/CIRAS routes, exact clocks/time
  source, recipient resolution, retention, public notice policy and operator.
- Service automation cannot close a legal decision or claim delivery from hand-off alone.
