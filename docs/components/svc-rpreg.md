# SVC-RPREG — Relying Party Registry

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | registry service / authorized registrar operator |
| Target path / work package | `services/rp-registry/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-10`, `Q-14`, `Q-16`, `Q-25` |
| Primary contracts | `CTR-005`–`CTR-007`, `CTR-017`, `CTR-023` |

## Purpose and boundary

`SVC-RPREG` registers relying-party legal identity, intended uses, allowed
attributes, contacts/endpoints, the approved non-discriminatory alternative-access
route and certificate references, and publishes versioned human/machine-readable
registry views.

- **Owns:** RP registration workflow/record, external lifecycle, registered
  alternative-access route and approved project policy extensions.
- **Does not own:** RP certificate-provider signing keys, certificate validity
  truth, RP business data, credential presentations or DPA decisions.
- **Invariant:** access-certificate authentication and registration/policy data
  remain separate; registry status cannot replace certificate validation.

```mermaid
flowchart LR
    RP[Relying Party] -->|CTR-005| RPREG[SVC-RPREG]
    RPREG -->|CTR-006| ACA[ADP-RP-ACCESS-CA]
    RPREG -->|CTR-007| RCA[ADP-RP-REGCERT-CA]
    Wallet[Wallet apps] -->|CTR-017/023| RPREG
    Verifier[SVC-VERIFIER] -->|CTR-005| RPREG
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-RPREG-001` | registrar-approved RP application | versioned legal identity, intended-use, attribute, contact, endpoint and non-discriminatory alternative-access route record | `WAL-026`, `SRV-007` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-025`, `ACC-040` |
| `CAP-SVC-RPREG-002` | certificate issuance/change | separate access and optional registration-certificate references/lifecycle evidence | `SRV-007`, `SRV-008` | `ACC-005`, `ACC-020` |
| `CAP-SVC-RPREG-003` | lifecycle command | `REGISTERED`, `SUSPENDED` or `CANCELLED` public state with durable change record | `SRV-008` | `ACC-005`, `ACC-020`, `ACC-033` |
| `CAP-SVC-RPREG-004` | wallet/verifier lookup | signed/versioned least-data human/machine view bound to an exact catalogue/policy snapshot | `SRV-008`, `SRV-022`, `SRV-025`, `DAT-001` | `ACC-003`–`ACC-005`, `ACC-032`, `ACC-042`, `ACC-047`, `ACC-048`, `ACC-053` |
| `CAP-SVC-RPREG-005` | user-consented TS7/TS8 lookup | pinned support/contact channel or explicit no-result without false delivery claim | `WAL-020`, `WAL-028` | `ACC-023`, `ACC-045` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-RPREG-001` | Registrar API/workflow | application, review, four-eyes and lifecycle commands | protected admin API and workflow state |
| `ELM-SVC-RPREG-002` | Registration store | versioned legal/policy/contact/certificate references | relational store; ten-year controlled records |
| `ELM-SVC-RPREG-003` | Public query API | signed/versioned RP views and constrained lookups | read-optimized projection |
| `ELM-SVC-RPREG-004` | Certificate coordinator | adapter requests and reference reconciliation | no certificate-provider private keys |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-005` | bidirectional/publish-read | RP/registrar clients, wallet and verifier consumers | `001`, `003`, `004` | invalid/unauthorized change is rejected; unavailable/unknown/stale registry view blocks or risk-gates per exact policy without per-use lookup |
| `CTR-006`, `CTR-007` | bidirectional | RP CA adapters | `002` | unknown/revoked/mismatched certificate remains explicit |
| `CTR-017`, `CTR-023` | read with user consent | wallet apps | `005` | denied/stale/no contact returns no false action state |
| `CTR-031` | read | `SVC-CATALOG` | `001`, `004` | stale/conflicting/unknown catalogue snapshot blocks affected policy publication |

## State, data and trust

```mermaid
stateDiagram-v2
    [*] --> REGISTERED: approved registration
    REGISTERED --> SUSPENDED: authorized suspension
    SUSPENDED --> REGISTERED: authorized re-establishment
    REGISTERED --> CANCELLED: authorized cancellation
    SUSPENDED --> CANCELLED: authorized cancellation
```

Internal `DRAFT`/`REVIEW` are workflow states, not public lifecycle states.

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| registration/change record | D2–D3 | registry DB | 10 years for applicable records | registrar/workload identity |
| public RP view | D1–D2 | read projection/cache | lifecycle/history policy | signed publication key |
| support/contact endpoints | D2 | registry/public view as approved | registration lifecycle | registrar-approved source |

## Security, privacy and failure handling

- Prevent unauthorized registry change, role conflation, certificate-reference
  substitution, enumeration and stale-cache false acceptance.
- Four-eyes and immutable audit apply to privileged lifecycle/policy actions.
- Registry never stores CA signing keys or presentation payload/history.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| admin API/workflow, public query API and projection worker | protected registrar and public read boundaries | multi-zone; read replicas/cache | lookup/change propagation targets `OPEN` | PITR plus signed-history and audit continuity drill |

## Verification and traceability

Primary coverage: `SRV-007`, `SRV-008`, verifier/catalogue dependencies
`SRV-022`, `SRV-025`, `WAL-020`, `WAL-026`, `WAL-028`, and
`ACC-003`–`ACC-005`, `ACC-015`, `ACC-020`, `ACC-023`, `ACC-025`, `ACC-032`,
`ACC-033`, `ACC-040`–`ACC-043`, `ACC-045`, `ACC-047`, `ACC-048`,
`ACC-053`. Relevant end-to-end views are `J-15`, `J-16` and `J-18`.

## Decisions, risks and deviations

- `OPEN`: national registrar authority, certificate providers, signed-view
  format, lookup authorization, contact publication and retention exceptions.
- Project legal-basis/controller/retention fields must not be labelled Annex I minimum.
