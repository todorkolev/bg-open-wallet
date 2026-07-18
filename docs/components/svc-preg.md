# SVC-PREG — Provider Registry

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | ecosystem provider registry / project-owned candidate |
| Target path / work package | `services/provider-registry/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-09`, `Q-11`, `Q-12`, `Q-22` |
| Candidate contracts | `CTR-030` notification, `CTR-040` registry/admin/discovery |

## Purpose and boundary

`SVC-PREG` is the candidate administrative registry for approved ecosystem
providers and their service endpoints/roles: Wallet Providers, PID/attestation
issuers, QTSP integrations and other nationally governed participants.

- **Owns:** project/national provider onboarding record and lifecycle only after
  the competent actor and scope are approved.
- **Does not own:** RP registration, Commission trust publication, qualified
  status, certificates, catalogue schemas or supervisory decisions.
- **Invariant:** a local provider record is never presented as an EU trust-list,
  qualification or certification verdict.
- **TS2 projection invariant:** only the approved WRP-registrar, Wallet
  Provider/solution, PID Provider, RP Access-CA and gated PubEAA categories can
  enter `CTR-030`; QTSP, QEAA and non-qualified-EAA records, even if present in
  a broader national registry, use separate trust/supervision routes.

```mermaid
flowchart LR
    Admin[Authorized registrar] --> PREG[SVC-PREG]
    PREG -->|CTR-040 discovery projection| CAT[SVC-CATALOG]
    PREG -->|CTR-030| PNOTIF[ADP-PROVIDER-NOTIF]
    PREG --> TRUST[SVC-TRUST]
    Providers[WP / issuer / QTSP integrations] --> PREG
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-PREG-001` | approved provider application | versioned provider, role, endpoint and authority record | `SRV-024` | `ACC-033`, `ACC-040`, `ACC-041`, `ACC-052` |
| `CAP-SVC-PREG-002` | role/status change | auditable renewal/suspension/withdrawal record without qualification claim | `SRV-024` | `ACC-019`, `ACC-033`, `ACC-052` |
| `CAP-SVC-PREG-003` | approved record/version | constrained discovery/catalogue projection for authorized consumers | `SRV-015`, `SRV-024`, `SRV-025` | `ACC-032`, `ACC-042`, `ACC-052`, `ACC-053` |
| `CAP-SVC-PREG-004` | authority-approved provider package | versioned notification request and immutable receipt reference without adapter authority | `SRV-024` | `ACC-019`, `ACC-052` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-PREG-001` | Registrar workflow | application, evidence review and four-eyes lifecycle actions | protected admin plane |
| `ELM-SVC-PREG-002` | Provider registry store | versioned role/endpoint/authority metadata | relational store |
| `ELM-SVC-PREG-003` | Discovery projection | least-data machine-readable provider view | signed/read-optimized projection |
| `ELM-SVC-PREG-004` | Notification coordinator | creates recipient/version-specific provider events | dispatch references only |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-030` | outbound | `ADP-PROVIDER-NOTIF` | `004` | delivery failure remains distinct from provider lifecycle state |
| `CTR-040` | inbound/read | authorised providers, admins and consumers | `001`–`003` | unauthorised, conflicting, stale or withdrawn record fails closed |
| `CTR-035` | bidirectional | `OPS-IAM` | `001`, `002` | unauthorized registrar action denied |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| provider registration/evidence refs | D2–D3 | registry DB/evidence links | authority policy `OPEN` | registrar identity; evidence stored separately |
| provider discovery view | D1–D2 | signed projection | provider lifecycle | publication key via `OPS-KEYS` |
| dispatch reference | D2 | audit/evidence boundary | notification policy `OPEN` | workload identity |

## Security, privacy and failure handling

- Prevent role/authority conflation, endpoint takeover, stale discovery and
  forged provider status.
- Evidence references do not expose restricted assessment material publicly.
- `SRV-024` controls provider registration and notification separation. The
  competent registrar, actor-specific profiles and retention remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| admin workflow plus discovery API | protected admin/public or restricted read `OPEN` | multi-zone target `OPEN` | propagation target `OPEN` | registry/audit restore profile `OPEN` |

## Verification and traceability

Controlled coverage includes `SRV-024`, `CTR-030`, `CTR-040`, cross-cutting
`GOV-002`, `GOV-003`, `DAT-001`, `SEC-001`, `SRV-013`, `SRV-015` and
`ACC-033`, `ACC-035`, `ACC-040`–`ACC-043`, `ACC-052`, `ACC-053`.
The end-to-end provider/catalogue flow is `J-18`.

## Decisions, risks and deviations

- `OPEN`: competent registrar, exact provider-type allowlist, lifecycle,
  discovery exposure, retention and accepted `CTR-040` artifact/profile.
- No record may imply qualified/certified/trusted status beyond its evidence.
