# SVC-TLOG — Transparency Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Transparency](../architecture/transparency.md)

| Field | Value |
|---|---|
| Kind / ownership | append-only public commitment service / independent assurance boundary |
| Target path / work package | `services/transparency-service/` / `WP-90` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-17`, `Q-25`; `Q-08`/`Q-14` additionally for identity-adjacent event types |
| Primary contract | `CTR-013`; witness boundary `CTR-014` |

## Purpose and boundary

`SVC-TLOG` accepts allowlisted, privacy-reviewed commitments and publishes
signed append-only checkpoints plus inclusion/consistency material. The
`release` type is the enabled `CAP-052` supply-chain slice; wallet-attestation,
PID and QES types are separate disabled-by-default `CAP-050` branches.

- **Owns:** commitment idempotency, append-only ordering, exact-artifact
  finalization state and signed public checkpoints.
- **Does not own:** raw artefacts, legal validity, identity-wide completeness,
  issuer/QTSP success, witness independence or certification decisions.
- **Invariant:** for each enabled event type, accepted commitment is necessary
  but insufficient for producer success; only `LOG_FINALIZED` bound to the
  exact artefact hash permits success. A configured schema does not enable an
  identity-adjacent event type.

```mermaid
flowchart LR
    Producers["Core release controller / conditional identity producers"] -->|CTR-013| TLOG[SVC-TLOG]
    TLOG -->|CTR-014| WIT[SVC-WIT]
    TLOG -->|CTR-014 read| Public[Auditors and public verifiers]
    TLOG --> EVID[OPS-EVIDENCE]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-TLOG-001` | privacy-reviewed identity request or core release-manifest request | release request is handled independently; every identity-adjacent request is rejected while its linkability/DPIA gate is disabled | `SRV-018`, `SUP-001`, `DAT-001` | `ACC-011`, `ACC-013`, `ACC-014`, `ACC-033`, `ACC-042`, `ACC-070` |
| `CAP-SVC-TLOG-002` | exact artefact hash after acceptance | `LOG_FINALIZED`, `ABORTED_AFTER_COMMIT`, `FINALIZATION_PENDING` or `SECURITY_INCIDENT` without false success | `SRV-018`, `SUP-001` | `ACC-011`, `ACC-014` |
| `CAP-SVC-TLOG-003` | append/checkpoint interval | signed tree checkpoint, inclusion and consistency material | `SRV-018` | `ACC-011`, `ACC-012`, `ACC-014` |
| `CAP-SVC-TLOG-004` | exact retry/recovery | same request/hash resumes without duplicate artefact/event; mismatch is terminal | `SRV-018`, `SRV-013` | `ACC-011`, `ACC-033`, `ACC-043` |
| `CAP-SVC-TLOG-005` | release candidate | release manifest/provenance commitment has verified inclusion/checkpoint path | `SUP-001` | `ACC-014` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-TLOG-001` | Commitment API | allowlist/schema/privacy/idempotency gate | public or protected write API |
| `ELM-SVC-TLOG-002` | Append engine | immutable ordered leaves and Merkle state | append-only durable store |
| `ELM-SVC-TLOG-003` | Finalization reconciler | request-to-exact-artefact state and crash recovery | durable transaction journal |
| `ELM-SVC-TLOG-004` | Checkpoint/proof API | signed checkpoints, inclusion and consistency proofs | public read boundary |
| `ELM-SVC-TLOG-005` | Security conflict handler | mismatch/split/finalization findings and evidence references | protected audit/evidence path |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-013` | inbound/outbound | approved producers | `001`, `002`, `004`, `005` | invalid type/schema/privacy field rejected; hash conflict terminal |
| `CTR-014` | outbound/read | `SVC-WIT`, peer witnesses, auditors and public verifiers | `003` | inconsistent/unavailable proof or witness outage is visible and cannot create false independent assurance |
| `CTR-036` | bidirectional | `OPS-KEYS` | `003` | checkpoint signing failure prevents publication |
| `CTR-037`, `CTR-038` | outbound | `OPS-OBS`, `OPS-EVIDENCE` | `004`, `005` | telemetry/evidence references contain no raw identity/artefact payload |

## State, data and trust

```mermaid
stateDiagram-v2
    [*] --> PREPARED
    PREPARED --> ABORTED: failure before acceptance
    PREPARED --> LOG_COMMITMENT_ACCEPTED: accepted commitment
    LOG_COMMITMENT_ACCEPTED --> ABORTED_AFTER_COMMIT: downstream artifact failure
    LOG_COMMITMENT_ACCEPTED --> FINALIZATION_PENDING: artifact exists; finalization unavailable
    LOG_COMMITMENT_ACCEPTED --> LOG_FINALIZED: exact artifact hash finalized
    FINALIZATION_PENDING --> LOG_FINALIZED: exact-hash retry
    FINALIZATION_PENDING --> SECURITY_INCIDENT: conflict/hash mismatch
```

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| commitment leaf/request handle | D1–D3 minimised | append-only log | transparency policy `OPEN` | producer proof plus log integrity |
| Merkle/checkpoint state | D1 | append-only store/public cache | permanent candidate `OPEN` | checkpoint key via `OPS-KEYS` |
| finalization/conflict journal | D2–D3 | protected transaction/audit store | incident/audit policy | service/workload identity |

## Security, privacy and failure handling

- Reject raw PID/credential/document data, identity-derived or low-entropy
  handles, non-allowlisted event types and cross-event correlation fields.
- Identity-adjacent types remain executable-disabled without the approved
  `ACC-070` colluding-observer matrix; schema presence, precomputation, queueing
  or a reusable artefact hash cannot bypass that gate.
- Prevent equivocation, rollback, duplicate leaf ambiguity, log-key compromise,
  split view and producer retry races.
- Public transparency proves committed event data only; it does not prove
  lawfulness, identity-wide completeness or underlying business correctness.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| commitment API, append engine, reconciler and proof API | producer write/public proof read | append serialization with multi-zone durable replicas | append/finalization/checkpoint targets `OPEN` | append-only restore, signed checkpoints and key-rotation ceremony |

## Verification and traceability

Primary coverage: `SRV-018`, `SUP-001`, `DAT-001`, and `ACC-011`–`ACC-014`,
`ACC-033`, `ACC-035`, `ACC-038`, `ACC-040`, `ACC-041`, `ACC-043`,
`ACC-070`.
`SRV-030`, `CTR-035`–`CTR-038` and `ACC-058` govern the production
identity/key/audit/evidence controls around the service; privileged operations
follow `J-22` without changing transparency semantics.

## Decisions, risks and deviations

- `OPEN`: linkability/DPIA classification, engine/profile, checkpoint cadence,
  retention, witness quorum and production hosting.
- The allowlisted event set cannot grow without privacy, contract and threat review.
- `release` readiness remains gated by `SUP-001`/`ACC-014` and Q-17 evidence;
  its enabled scope does not close those readiness gates or activate
  `CAP-050`.
