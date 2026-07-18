# SVC-WP — Wallet Provider Control Plane

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | domain service / Wallet Provider operator |
| Target path / work package | `services/wallet-provider/` / `WP-30` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-04`, `Q-07`, `Q-13`, `Q-14`, `Q-16`, `Q-25` |
| Primary contracts | `CTR-001`, `CTR-013`, `CTR-015`, `CTR-022`; planned `CTR-024`, `CTR-025` |

## Purpose and boundary

`SVC-WP` is the Wallet Provider policy/control plane. It owns Wallet Solution
configuration and the authoritative project view of Wallet Unit lifecycle,
account association, WIA/KA issuance policy, hold/revocation coordination and
provider-level incident measures.

- **Owns:** provider policy, unit/account registry, lifecycle decisions within
  provider authority, WUA/WIA/KA policy and public validation artefacts.
- **Does not own:** device private keys, PID attributes, per-issuer attestation
  truth, Member-State/supervisory decisions or notification transport.
- **Invariant:** `PROJECT_LOCAL_HOLD` is not an ARF unit state; `REVOKED` is
  terminal, and solution suspension does not silently imply unit revocation.

```mermaid
flowchart LR
    Apps[Wallet / Self-care] -->|CTR-001/024| WP[SVC-WP]
    WP -->|CTR-025| WUS[SVC-WUS]
    WP -->|CTR-010| STATUS[SVC-STATUS]
    WP -. CTR-013 only for enabled CAP-050 WUA type .-> TLOG[SVC-TLOG]
    WP -->|CTR-015| NOTIF[ADP-NOTIF]
    WP -->|CTR-034| INC[SVC-INCIDENT]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-WP-001` | solution/unit registration or activation | policy-approved unit/account record and WIA/KA authorization; no server-generated unit key | `SRV-004`, `SRV-020`, `WAL-001` | `ACC-001`, `ACC-038`, `ACC-039` |
| `CAP-SVC-WP-002` | lost-device, self-care, hold, revocation, replacement or unit-scoped QES-entitlement request | authenticated, auditable lifecycle/entitlement decision with terminal revocation and no key-transfer semantics | `SRV-005`, `SRV-029`, `WAL-010`, `WAL-021` | `ACC-008`, `ACC-033`, `ACC-034`, `ACC-040`, `ACC-055` |
| `CAP-SVC-WP-003` | unit status change | privacy-preserving status projection and independent-channel user notice | `SRV-017`, `SRV-020` | `ACC-039`, `ACC-044` |
| `CAP-SVC-WP-004` | validation artefact request | public, free artefact/endpoint without user tracking | `SRV-006` | `ACC-013`, `ACC-032` |
| `CAP-SVC-WP-005` | regulated solution incident decision | provision/activation controls and recipient workflow are applied exactly as authorized | `INC-001`–`INC-007`, `SRV-028` | `ACC-019`, `ACC-057` |
| `CAP-SVC-WP-006` | separately enabled non-delegated WUA transparency commitment | as the default producer, returns the exact WUA artefact only after `CAP-050` finalization; when the exact transaction is delegated to `SVC-WUS`, WP remains semantic owner but makes no duplicate log call | `SRV-018` | `ACC-011` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-WP-001` | Provider policy API | solution/profile/configuration and administrative commands | stateless API; policy store |
| `ELM-SVC-WP-002` | Unit/account registry | authoritative association, lifecycle and opaque replacement relation | relational store; no credential payload |
| `ELM-SVC-WP-003` | WUA/WIA/KA policy coordinator | prerequisites, issuance authorization and status horizons | transaction state; key material remains external/device-bound |
| `ELM-SVC-WP-004` | Lifecycle command processor | hold/revoke/replacement and idempotent audit | durable command/audit state |
| `ELM-SVC-WP-005` | Public validation publisher | non-tracking validation artefacts | signed public artefacts/cache |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-001` | bidirectional | `APP-AND`, `APP-IOS` | `001`, `002` | invalid prerequisite leaves unit unactivated; idempotent retry |
| `CTR-025` | bidirectional | `SVC-WUS` | `001`–`003` | ambiguous delegation cannot advance authoritative state |
| `CTR-010` | publish | `SVC-STATUS` | `003` | status publication failure blocks claims requiring fresh status |
| `CTR-013` | conditional outbound | `SVC-TLOG` | `006` | WP is the default WUA producer; an explicit exact-transaction `CTR-025` delegation makes `SVC-WUS` the sole producer and WP does not prepare/finalize again. When the type is disabled no WUA log call is made; the core release producer is `OPS-PLATFORM` |
| `CTR-015` | outbound | `ADP-NOTIF` | `003` | delivery status is separate from revocation result |
| `CTR-022`, `CTR-034` | bidirectional | `SVC-INCIDENT`, `ADP-INCIDENT-NOTIF` | `005` | deadlines remain visible; adapter/service never invents authority decision |
| `CTR-024` | inbound | `APP-SELFCARE` | `002`, `003` | unauthenticated or replayed command rejected |

## State, data and trust

```mermaid
stateDiagram-v2
    [*] --> INSTALLED
    INSTALLED --> OPERATIONAL: activation prerequisites succeed
    OPERATIONAL --> VALID: applicable provider lifecycle transition
    INSTALLED --> REVOKED: authorized terminal revocation
    OPERATIONAL --> REVOKED: authorized terminal revocation
    VALID --> REVOKED: authorized terminal revocation
```

`PROJECT_LOCAL_HOLD` is an orthogonal project control and is not added to this
ARF state machine.

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| account/unit/lifecycle records | D3 | provider database | approved lifecycle/audit policy `OPEN` | workload identity; encrypted at rest |
| WIA/KA status metadata | D2–D3 | provider/status stores | TS3 horizon plus approved policy | provider signing keys via `OPS-KEYS` |
| security audit | D2–D3 | append-only audit/evidence boundary | incident/audit policy `OPEN` | separate audit role |

## Security, privacy and failure handling

- Account and unit identifiers are opaque; no central credential or usage graph.
- Privileged lifecycle commands require named authority, four-eyes and immutable
  audit; idempotency prevents duplicate issuance/revocation side effects.
- Key custody claims require the approved HSM/KMS/TEE profile; wallet-side WSCD
  evidence is not backend custody evidence.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| policy/lifecycle API plus command worker | wallet/self-care/internal APIs | multi-zone, horizontally scaled API; serialized unit transitions | activation/revocation SLO `OPEN` | encrypted DB backup, point-in-time restore and key-aware drill |

## Verification and traceability

Primary coverage: `SRV-004`–`SRV-006`, `SRV-017`, `SRV-020`, `SRV-028`,
`SRV-029`, applicable
`INC-001`–`INC-007`, and `ACC-001`, `ACC-008`, `ACC-011`, `ACC-019`,
`ACC-032`, `ACC-033`, `ACC-038`–`ACC-040`, `ACC-043`, `ACC-044`.
`ACC-055`, `ACC-057` and `ACC-058` cover the new self-care, incident and
production-control boundaries; end-to-end views are `J-20`–`J-22`.

## Decisions, risks and deviations

- `SRV-023` defines the optional `SVC-WUS` execution boundary. `OPEN` remains
  the exact transaction/database delegation; authoritative lifecycle state and
  semantic ownership remain with `SVC-WP`.
- Q-13 gates multiple simultaneous valid units and entitlement effects.
- National suspension/revocation authority and production operator remain Q-01/Q-16 gates.
