# SVC-PREG — Provider Registry

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | future ecosystem provider registry / project-owned candidate; executable-disabled in active profile |
| Target path / work package | `services/provider-registry/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-09`, `Q-11`, `Q-12`, `Q-22` |
| Candidate contracts | `CTR-010` provider status, `CTR-030` notification, `CTR-031` catalogue input, `CTR-040` registry/admin/discovery |

## Purpose and boundary

`SVC-PREG` is the future candidate administrative registry for approved
ecosystem providers and their service endpoints/roles. In active
`SYNTHETIC_E2E_V1` it is executable-disabled: only contract schema/models and
a negative no-route fixture exist. There is no `SVC-PREG` process, image,
endpoint, credential, egress, registry/discovery state, queue or projection.
Every capability and element below describes a target after separate promotion.

- **Future ownership:** project/national provider onboarding record and lifecycle only after
  the competent actor and scope are approved, including the authoritative
  provider-lifecycle input to its dedicated `CTR-010` namespace.
- **Does not own:** RP registration, Commission trust publication, qualified
  status, certificates, catalogue schemas or supervisory decisions.
- **Invariant:** active invocation rejects before call/state; after promotion a local provider record is never presented as an EU trust-list,
  qualification or certification verdict.
- **TS2 projection invariant:** only the approved WRP-registrar, Wallet
  Provider/solution, PID Provider, RP Access-CA and gated PubEAA categories can
  enter `CTR-030`; QTSP, QEAA and non-qualified-EAA records, even if present in
  a broader national registry, use separate trust/supervision routes.

```mermaid
flowchart LR
    Gate[Active negative no-route fixture] -. rejects .-> PREG[SVC-PREG future only]
    Admin[Authorized registrar] -. future CTR-040 .-> PREG
    TS11[SVC-CATALOG exact snapshot] -. future CTR-031 .-> PREG
    PREG -. future CTR-040 discovery projection .-> CAT[SVC-CATALOG]
    PREG -. future CTR-010 provider status .-> STATUS[SVC-STATUS]
    PREG -. future CTR-030 .-> PNOTIF[ADP-PROVIDER-NOTIF]
    Providers[Approved provider clients] -. future CTR-040 .-> PREG
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-PREG-001` | future approved provider application | after promotion, versioned provider, role, endpoint and authority record; active invocation is no-route rejection | `SRV-024` | `ACC-033`, `ACC-040`, `ACC-041`, `ACC-052` |
| `CAP-SVC-PREG-002` | future authorised role/status change | after promotion, auditable lifecycle and typed provider-status update without qualification claim; no active status namespace | `SRV-010`, `SRV-024` | `ACC-032`, `ACC-033`, `ACC-052` |
| `CAP-SVC-PREG-003` | future approved record/version | after promotion, constrained discovery/catalogue projection; no active projection/cache | `SRV-015`, `SRV-024`, `SRV-025` | `ACC-032`, `ACC-042`, `ACC-052`, `ACC-053` |
| `CAP-SVC-PREG-004` | future authority-approved provider package | after promotion, versioned notification request and receipt reference; no active queue/state | `SRV-024` | `ACC-052` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-PREG-001` | Future registrar workflow | application, evidence review and four-eyes lifecycle actions | absent in active; future protected admin plane |
| `ELM-SVC-PREG-002` | Future provider registry store | versioned role/endpoint/authority metadata | absent in active; future relational store |
| `ELM-SVC-PREG-003` | Future discovery projection | least-data machine-readable provider view | absent in active; future signed/read-optimized projection |
| `ELM-SVC-PREG-004` | Future notification coordinator | creates recipient/version-specific provider events | absent in active; future dispatch references only |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-010` | future/disabled | `SVC-STATUS` | `002` | active invocation rejects before call/state; future owner/profile mismatch cannot mutate lifecycle state |
| `CTR-030` | future/disabled | `ADP-PROVIDER-NOTIF` | `004` | active invocation rejects before queue/state; future delivery failure stays distinct from lifecycle state |
| `CTR-031` | future/disabled | `SVC-CATALOG` | `001`, `003` | active invocation rejects before resolver/cache/state; future stale/conflicting snapshot blocks activation |
| `CTR-040` | future/disabled | authorised providers/admins/consumers | `001`–`003` | active invocation rejects before endpoint/state; future unauthorised/conflicting/stale/withdrawn record fails closed |
| `CTR-035` | future/disabled | `OPS-IAM` | `001`, `002` | no active registrar identity/session; future unauthorized action is denied |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| future provider registration/evidence refs | D2–D3 | absent in active; future registry DB/evidence links | `OPEN — PROMOTION ONLY` | future registrar identity |
| future provider discovery view | D1–D2 | absent in active; future projection | provider lifecycle | future publication key |
| future provider-status update/version | D2 | absent in active; future outbox/audit boundary | provider lifecycle | future `SVC-PREG` semantic owner |
| future dispatch reference | D2 | absent in active; future audit/evidence boundary | `OPEN — PROMOTION ONLY` | future workload identity |

## Security, privacy and failure handling

- Prevent role/authority conflation, endpoint takeover, stale discovery and
  forged provider status.
- Active negative tests prove absence of route, process/image, endpoint,
  credential, egress, queue and durable state; a schema fixture is never a
  provider record or successful lifecycle result.
- Evidence references do not expose restricted assessment material publicly.
- `SRV-024` controls provider registration and notification separation. The
  competent registrar, actor-specific profiles and retention remain
  `OPEN — PROMOTION ONLY`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| all `SVC-PREG` runtime units | executable-absent in active profile: no process/image/endpoint/credential/egress/queue/state | no active replica | negative no-route gate only | no active store or backup; future topology `OPEN — PROMOTION ONLY` |

## Verification and traceability

Active verification is limited to schema/model validation and deterministic
no-route/absence tests. Future controlled coverage includes `SRV-010`, `SRV-024`, `CTR-010`, `CTR-030`,
`CTR-031`, `CTR-040`, cross-cutting
`GOV-002`, `GOV-003`, `DAT-001`, `SEC-001`, `SRV-013`, `SRV-015` and
`ACC-032`, `ACC-033`, `ACC-035`, `ACC-040`–`ACC-043`, `ACC-052`, `ACC-053`.
The end-to-end provider/catalogue flow is `J-18`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: competent registrar, exact provider-type allowlist, lifecycle,
  discovery exposure, retention, provider-status namespace/profile and accepted
  `CTR-031`/`CTR-040` artifacts.
- No record may imply qualified/certified/trusted status beyond its evidence.
