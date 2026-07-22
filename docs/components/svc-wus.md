# SVC-WUS — Wallet Unit Services

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | future delegated Wallet Provider service; executable-disabled in active profile |
| Target path / work package | `services/wallet-unit-services/` / `WP-30` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-04`, `Q-07`, `Q-13`, `Q-14` |
| Primary contract | planned `CTR-025`; optional producer under `CTR-013` |

## Purpose and boundary

`SVC-WUS` is the future candidate runtime boundary for delegated per-Wallet-Unit
work. Active `SYNTHETIC_E2E_V1` retains only contract schema/models and a
negative `CTR-025` no-route fixture. There is no module/process profile, image,
endpoint, database/role, credential, queue/journal or state; active activation,
recovery and replacement execute directly through `SVC-WP`.

- **Owns:** idempotent delegated transaction journal and technical WUA/WIA/KA
  processing only after delegation is accepted; it does not own authoritative
  Wallet Unit lifecycle state.
- **Does not own:** provider policy, user civil identity, private wallet keys,
  Member-State decisions or final notification transport.
- **Invariant:** no new state or assurance claim is introduced by extracting
  this service from `SVC-WP`.

```mermaid
flowchart LR
    Wallet[APP-AND / APP-IOS] -. future CTR-025 .-> WUS[SVC-WUS]
    WUS -. future CTR-025 result .-> WP[SVC-WP]
    WP -->|CTR-010| STATUS[SVC-STATUS]
    WUS -. CTR-013 only for enabled CAP-050 WUA type .-> TLOG[SVC-TLOG]
    WUS -. future CTR-035/036 .-> Platform[OPS-IAM / OPS-KEYS]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-WUS-001` | approved activation command and device proof | mutually authenticated idempotent activation transaction | `SRV-004`, `SRV-023`, `WAL-001` | `ACC-001`, `ACC-033`, `ACC-038`, `ACC-056` |
| `CAP-SVC-WUS-002` | exact WUA/WIA/KA transaction delegated by `SVC-WP` | bounded attestation artefact and status metadata under exact profile; if `CAP-050` is enabled, WUS is the sole prepare/finalize producer for that delegated transaction | `SRV-004`, `SRV-018`, `SRV-020`, `SRV-023` | `ACC-001`, `ACC-011`, `ACC-039`, `ACC-056` |
| `CAP-SVC-WUS-003` | hold/revoke/status command from `SVC-WP` | technical work is executed once and a versioned result is returned without advancing authoritative state | `SRV-005`, `SRV-017`, `SRV-023` | `ACC-008`, `ACC-044`, `ACC-056` |
| `CAP-SVC-WUS-004` | retry, migration hand-off, outage or recovery after partial failure | exact prior transaction or approved migration hand-off resumes, or the local degraded profile applies, without duplicate artefact | `SRV-013`, `SRV-018`, `SRV-023`, `WAL-023` | `ACC-011`, `ACC-022`, `ACC-033`, `ACC-056` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-WUS-001` | Future activation endpoint | after promotion, challenge/session and prerequisite verification | absent in active; future API/store |
| `ELM-SVC-WUS-002` | Future attestation worker | after promotion, WUA/WIA/KA issuance orchestration | absent in active; future worker/journal |
| `ELM-SVC-WUS-003` | Future unit transaction executor | after promotion, delegated compare-and-set work under WP command | absent in active; future serialized projection |
| `ELM-SVC-WUS-004` | Future recovery reconciler | after promotion, idempotent result reconciliation with `SVC-WP` | absent in active; future journal |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-025` | future/disabled | wallet apps and `SVC-WP` | all | active invocation rejects before process/call/queue/state; after promotion missing/ambiguous WP authority or delegation prevents work |
| `CTR-013` | conditional outbound | `SVC-TLOG` | `002`, `004` | WUS calls the log only for an exact `CTR-025` transaction delegated to it as sole producer and only when `CAP-050` WUA is enabled; WP must not duplicate the call, and disabled/non-delegated transactions cause no WUS log call/wait |
| `CTR-035`, `CTR-036` | future/disabled | `OPS-IAM`, `OPS-KEYS` | all | no active identity/key call or credential; future failure denies operation |

## State, data and trust

`SVC-WUS` must implement, not redefine, the lifecycle canonical in
[SVC-WP](svc-wp.md#state-data-and-trust).

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| activation/issuance journal | D2–D3 | transaction store | `OPEN — PROMOTION ONLY`; no journal exists in the active profile | workload identity |
| future unit technical transaction projection | D2–D3 | absent in active; future unit store/cache | promotion policy | `SVC-WP` remains semantic and write authority |
| future service signing operation references | D3 | absent in active; future transaction store | promotion policy | future keys remain in `OPS-KEYS` boundary |

## Security, privacy and failure handling

- Reject replay, cross-unit binding, profile downgrade and inconsistent WP command.
- Never accept a client-supplied authoritative unit/account state.
- Partial transparency/status failures remain recoverable and never produce false success.
- `SRV-023` defines `SVC-WUS` as optional and disabled until its deployment,
  certification, privacy and degraded-mode gates are approved.
- Active absence tests prove no module/process/image/endpoint/database/role,
  credential, queue/journal or state and immediate `CTR-025` no-route rejection.
- `CAP-SVC-WUS-004` is a migration/retry/reconciliation capability only. It is
  not a wallet-to-wallet implementation, and no W2W contract or runtime role is
  allocated to `SVC-WUS` before Q-26 is decided.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| activation API, attestation worker, reconciler | executable-disabled in active profile; future wallet/internal boundary | future horizontal scale with per-unit serialization | transaction/finalization lag targets `OPEN — PROMOTION ONLY` | journal restore and exact replay drill are promotion-only |

## Verification and traceability

Active coverage is schema/model and exact no-route/absence verification.
Future controlled coverage includes `SRV-023`, `CTR-025`, `ACC-001`, `ACC-008`,
`ACC-011`, `ACC-033`, `ACC-035`, `ACC-038`, `ACC-039`, `ACC-041`,
`ACC-043`, `ACC-044` and `ACC-056`. The degraded-mode projection and child
controls remain `OPEN — PROMOTION ONLY` until the profile is reviewed.

## Decisions, risks and deviations

- `SELECTED`: when separately deployed, the component follows the canonical
  Kotlin/PostgreSQL durable-job baseline and does not introduce a broker,
  Redis or separate workflow runtime.
- `OPEN — PROMOTION ONLY`: exact PostgreSQL database/schema recovery boundary, sync/async
  contract semantics and whether this remains an internal `ELM-SVC-WP-*`
  instead of a standalone component. State authority is not open: it remains
  with `SVC-WP`.
- Q-13 continues to block final multiple-unit behavior.
- Q-26 cannot be satisfied by reusing `CTR-025`, WIA/KA or the recovery
  reconciler; a future W2W allocation requires its own approved profile and contract.
