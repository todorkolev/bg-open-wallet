# SVC-VERIFIER — Verifier Backend

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | target verifier orchestration service / project-owned candidate |
| Target path / work package | `services/verifier/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-03`, `Q-10`, `Q-14`, `Q-15`, `Q-21`, `Q-26` |
| Primary contracts | planned `CTR-027`, `CTR-028`, `CTR-042`; consumes `CTR-005`–`CTR-011` |

## Purpose and boundary

`SVC-VERIFIER` orchestrates RP presentation sessions and combines request
policy, RP registration/certificate checks, trust, status and cryptographic
validation into a machine-readable verifier decision.

It is the target reference backend, not merely a disposable pilot fixture.
Production deployment remains conditional on a reviewed controller/processor,
retention, RP policy, availability and validation-decision profile.

- **Owns:** RP/tenant-scoped short-lived presentation session, one-time response
  processing, orchestration and explicit policy/result model.
- **Does not own:** RP registration, trust/status truth, generic validation
  algorithms, wallet disclosure authorization or the RP's downstream business decision.
- **Invariant:** each underlying result remains distinguishable; `unknown`,
  `stale`, `warning` or dependency failure is never collapsed into `valid`.
  Session/holder/device/correlation metadata is not stable across RP/tenant or
  transactions, and an intermediary retains nothing after forward/failure.

```mermaid
flowchart LR
    APP[APP-VERIFIER / approved RP] --> SDK[Embedded PKG-RP-SDK]
    SDK -->|CTR-027| VER[SVC-VERIFIER]
    VER -->|CTR-008| Wallet[Wallet apps]
    VER -->|CTR-005/006/007| RPREG[SVC-RPREG]
    VER -->|CTR-028| Assurance[SVC-TRUST / SVC-STATUS / SVC-VAL]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-VERIFIER-001` | registered native/browser/combined/intermediary or payment-SCA use case | policy-constrained signed request and RP/tenant-scoped short-lived session with fresh nonce/correlation and no cross-session stable verifier metadata; intermediary branch stays disabled without zero-persistence profile | `SRV-007`, `SRV-022`, `SRV-031`, `WAL-005`–`WAL-008`, `WAL-029`, `WAL-030`, `WAL-032`, `DAT-001`, `DAT-002` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-027`, `ACC-042`, `ACC-047`, `ACC-048`, `ACC-050`, `ACC-063`, `ACC-064`, `ACC-067` |
| `CAP-SVC-VERIFIER-002` | wallet response | encrypted raw response is consumed once inside its tenant/session and erased; holder/protocol/credential/request bindings validate and only an allowlisted minimised result survives | `SRV-022`, `SRV-031`, `WAL-004`, `WAL-032`, `DAT-001`, `DAT-002` | `ACC-005`, `ACC-013`, `ACC-036`, `ACC-042`, `ACC-047`, `ACC-050`, `ACC-063`, `ACC-064` |
| `CAP-SVC-VERIFIER-003` | trust/status/validation/catalogue reports | typed aggregate decision preserves source policy/version/freshness and is built only from use-independent signed projections | `SRV-009`–`SRV-011`, `SRV-022`, `SRV-025`, `DAT-002` | `ACC-006`, `ACC-007`, `ACC-030`, `ACC-032`, `ACC-047`, `ACC-053`, `ACC-064` |
| `CAP-SVC-VERIFIER-004` | approved future W2W verifier-wallet profile | gated placeholder remains disabled and exposes no runtime behavior until genuine verifier-unit authentication and a dedicated contract are approved | `WAL-018` | `ACC-017` |
| `CAP-SVC-VERIFIER-005` | conformance request | synthetic positive/negative report with no production personal fixture | `SEC-001`, `DAT-001` | `ACC-035`, `ACC-042` |
| `CAP-SVC-VERIFIER-006` | ZKP or representation response | proof/mandate issuer, scope, request binding and represented context are validated separately | `SRV-022`, `WAL-031`, `WAL-033` | `ACC-049`, `ACC-051` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-VERIFIER-001` | Session API | request creation, fresh nonce/state and callback binding | RP/tenant-scoped short-lived store; no cross-session identifier |
| `ELM-SVC-VERIFIER-002` | Policy evaluator | RP registration/intended-use/attribute policy | signed/versioned policy cache |
| `ELM-SVC-VERIFIER-003` | Assurance orchestrator | trust/status/validation over signed local projections only | transient reports; no credential-URI egress, per-use status fetch or silent fallback |
| `ELM-SVC-VERIFIER-004` | One-time response and decision worker | envelope-decrypts/consumes raw response, builds typed allowlisted result and erases payload/key | isolated encrypted disposable no-backup store plus minimised result store per RP policy |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-027` | bidirectional | `PKG-RP-SDK` embedded in `APP-VERIFIER` or an approved RP | all | direct app bypass is unsupported; invalid client/session/policy/schema/replay/linkability or persistence canary fails closed; raw response is one-time/short-TTL/no-backup |
| `CTR-008` | bidirectional | wallet apps | `001`, `002` | replay, downgrade or binding mismatch rejected |
| `CTR-005`–`CTR-007` | read | `SVC-RPREG` and CA adapters | `001`, `003` | unregistered/suspended/cancelled/invalid certificate blocks |
| `CTR-028` | local-projection read/orchestration | `SVC-TRUST`, `SVC-STATUS`, `SVC-VAL` | `003` | timeout/unknown/stale remains explicit non-success; credential-provided URI and presentation-triggered dependency fetch are prohibited |
| `CTR-031` | read | `SVC-CATALOG` | `001`, `003`, `006` | missing/stale/conflicting schema or rulebook blocks the policy decision |
| `CTR-033` | bidirectional | `ADP-SCA`, `PKG-RP-SDK`, wallet apps and authorised payment RP | `001`, `002`, `003` | invalid TS12 actor/rulebook/category/schema/request/response binding is a typed non-success; provider acknowledgement remains separate |
| `CTR-042` | controller-scoped lifecycle | authorised RP/controller requester and verifier stores/processors | `001`–`003` | session/result access, expiry or deletion is scoped to the exact RP controller; processor/backups/retained state is explicit and cannot create cross-RP subject lookup |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| session nonce/correlation | D2–D3 | short-lived session store | protocol TTL | opaque random value |
| request policy snapshot | D2 | session/evidence reference | RP registration version policy | signed/versioned source |
| validation decision/report | D2–D3 | RP-controlled boundary | declared RP retention `OPEN` | RP/workload identity |
| encrypted raw wallet response and decryption key reference | D3/D4 boundary | isolated tenant-scoped disposable store / `OPS-KEYS` | one consume or short protocol TTL; no backup/archive/snapshot | envelope key destroyed after committed result; no payload in main DB/event/evidence |

## Security, privacy and failure handling

- Prevent request/response substitution, replay, downgrade, confused deputy,
  over-requesting, status-oracle abuse and payload-rich telemetry.
- No shared cross-RP subject identifier or central presentation graph.
- Request IDs are server-generated hop-local diagnostics and never become
  session/business IDs or propagate to RP/edge/status/evidence. Edge IP/UA/TLS,
  path/query, exact time and size are not joined to result/session records.
- Combined/intermediary stays disabled until encrypted end-to-end routing and
  zero-persistence are proved for success, partial, retry, crash, queue,
  dead-letter and terminal-failure paths. No raw response, disclosed value,
  derived result, disclosure-authorization content or reusable handle remains at the intermediary.
- Privacy acceptance compares transcripts/results from the same synthetic
  wallet across colluding RP/tenants and verifies no stable protocol metadata
  after excluding explicitly disclosed values/RP pseudonym.
- Expiry or controller-authorized deletion covers main/disposable stores,
  indexes, queues/dead letters and processor copies. Backup reconciliation and
  key destruction precede restored traffic; a retained result returns the exact
  approved reason/scope/expiry rather than a false completed disposition.
- `SRV-022` controls the verifier-system boundary. Exact browser, ZKP,
  representation, offline and retention profiles remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| session API, one-time response worker and assurance orchestrator | RP-facing protected API/callback | stateless scale plus tenant-scoped short-lived/disposable stores | latency/dependency budget `OPEN` | raw response store has no backup/archive/snapshot; no credential archive |

## Verification and traceability

Controlled coverage includes `SRV-022`, `CTR-027`, `CTR-028`, `CTR-031`,
`ACC-003`–`ACC-007`, `ACC-017`, `ACC-020`, `ACC-027`,
`ACC-030`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-036`, `ACC-041`,
`ACC-042`, `ACC-047`–`ACC-049`, `ACC-051`, `ACC-053`. End-to-end views
are `J-03`, `J-15`, `J-16`, `J-23` and `J-24`; profile child controls remain
`OPEN`. `J-27`/`CTR-042` govern controller-scoped result lifecycle. Evidence
includes cross-tenant access, raw-payload/key destruction,
cluster-loss, crash/retry/dead-letter persistence canaries, colluding-RP
transcript comparison and proof of no credential-URI/status egress.

## Decisions, risks and deviations

- `OPEN`: reference versus production scope, controller/processor role,
  retention, offline architecture and validation-decision policy.
- Q-26 blocks W2W enablement and final acceptance.
- No current `CTR-*` is allocated to `CAP-SVC-VERIFIER-004`; generic
  presentation or conformance paths cannot be reported as W2W support.
