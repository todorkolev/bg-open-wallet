# SVC-VERIFIER — Verifier Backend

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | target verifier orchestration service / project-owned candidate |
| Target path / work package | `services/verifier/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-03`, `Q-10`, `Q-15`, `Q-21`, `Q-26` |
| Primary contracts | planned `CTR-027`, `CTR-028`; consumes `CTR-005`–`CTR-011` |

## Purpose and boundary

`SVC-VERIFIER` orchestrates RP presentation sessions and combines request
policy, RP registration/certificate checks, trust, status and cryptographic
validation into a machine-readable verifier decision.

It is the target reference backend, not merely a disposable pilot fixture.
Production deployment remains conditional on a reviewed controller/processor,
retention, RP policy, availability and validation-decision profile.

- **Owns:** short-lived presentation session, correlation, orchestration and
  explicit policy/result model.
- **Does not own:** RP registration, trust/status truth, generic validation
  algorithms, wallet consent or the RP's downstream business decision.
- **Invariant:** each underlying result remains distinguishable; `unknown`,
  `stale`, `warning` or dependency failure is never collapsed into `valid`.

```mermaid
flowchart LR
    APP[APP-VERIFIER / RP SDK] -->|CTR-027| VER[SVC-VERIFIER]
    VER -->|CTR-008| Wallet[Wallet apps]
    VER -->|CTR-005/006/007| RPREG[SVC-RPREG]
    VER -->|CTR-028| Assurance[SVC-TRUST / SVC-STATUS / SVC-VAL]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-VERIFIER-001` | registered native/browser/combined/intermediary or payment-SCA use case | policy-constrained signed presentation/SCA request and short-lived session | `SRV-007`, `SRV-022`, `SRV-031`, `WAL-005`–`WAL-008`, `WAL-029`, `WAL-030`, `WAL-032` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-027`, `ACC-047`, `ACC-048`, `ACC-050` |
| `CAP-SVC-VERIFIER-002` | wallet response | holder/protocol/credential and request/response bindings are validated in the initiating session | `SRV-022`, `WAL-004` | `ACC-005`, `ACC-036`, `ACC-047` |
| `CAP-SVC-VERIFIER-003` | trust/status/validation/catalogue reports | typed aggregate decision preserves source policy/version/freshness | `SRV-009`–`SRV-011`, `SRV-022`, `SRV-025` | `ACC-006`, `ACC-007`, `ACC-030`, `ACC-032`, `ACC-047`, `ACC-053` |
| `CAP-SVC-VERIFIER-004` | W2W verifier-wallet path | capability remains disabled until genuine verifier-unit profile is approved | `WAL-018` | `ACC-017` |
| `CAP-SVC-VERIFIER-005` | conformance request | synthetic positive/negative report with no production personal fixture | `SEC-001`, `DAT-001` | `ACC-035`, `ACC-042` |
| `CAP-SVC-VERIFIER-006` | ZKP or representation response | proof/mandate issuer, scope, request binding and represented context are validated separately | `SRV-022`, `WAL-031`, `WAL-033` | `ACC-049`, `ACC-051` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-VERIFIER-001` | Session API | request creation, nonce/state and callback binding | short-lived session store |
| `ELM-SVC-VERIFIER-002` | Policy evaluator | RP registration/intended-use/attribute policy | signed/versioned policy cache |
| `ELM-SVC-VERIFIER-003` | Assurance orchestrator | parallel trust/status/validation dependencies | transient reports; no silent fallback |
| `ELM-SVC-VERIFIER-004` | Decision/report builder | typed result, findings and policy versions | minimised result store per RP policy |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-027` | bidirectional | `APP-VERIFIER`, `PKG-RP-SDK` | all | invalid client/policy/schema fails closed |
| `CTR-008` | bidirectional | wallet apps | `001`, `002` | replay, downgrade or binding mismatch rejected |
| `CTR-005`–`CTR-007` | read | `SVC-RPREG` and CA adapters | `001`, `003` | unregistered/suspended/cancelled/invalid certificate blocks |
| `CTR-028` | bidirectional | `SVC-TRUST`, `SVC-STATUS`, `SVC-VAL` | `003` | timeout/unknown/stale remains explicit non-success |
| `CTR-031` | read | `SVC-CATALOG` | `001`, `003`, `006` | missing/stale/conflicting schema or rulebook blocks the policy decision |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| session nonce/correlation | D2–D3 | short-lived session store | protocol TTL | opaque random value |
| request policy snapshot | D2 | session/evidence reference | RP registration version policy | signed/versioned source |
| validation decision/report | D2–D3 | RP-controlled boundary | declared RP retention `OPEN` | RP/workload identity |

## Security, privacy and failure handling

- Prevent request/response substitution, replay, downgrade, confused deputy,
  over-requesting, status-oracle abuse and payload-rich telemetry.
- No shared cross-RP subject identifier or central presentation graph.
- `SRV-022` controls the verifier-system boundary. Exact browser, ZKP,
  representation, offline and retention profiles remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| session API and assurance orchestrator | RP-facing protected API/callback | stateless scale plus short-lived session store | latency/dependency budget `OPEN` | no credential archive by default |

## Verification and traceability

Controlled coverage includes `SRV-022`, `CTR-027`, `CTR-028`, `CTR-031`,
`ACC-003`–`ACC-007`, `ACC-017`, `ACC-020`, `ACC-027`,
`ACC-030`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-036`, `ACC-041`,
`ACC-042`, `ACC-047`–`ACC-049`, `ACC-051`, `ACC-053`. End-to-end views
are `J-15`, `J-16`, `J-23` and `J-24`; profile child controls remain `OPEN`.

## Decisions, risks and deviations

- `OPEN`: reference versus production scope, controller/processor role,
  retention, offline architecture and validation-decision policy.
- Q-26 blocks W2W enablement and final acceptance.
