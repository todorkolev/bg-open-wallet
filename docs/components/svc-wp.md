# SVC-WP — Wallet Provider Control Plane

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | domain service / Wallet Provider operator |
| Target path / work package | `services/wallet-provider/` / `WP-30` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-04`, `Q-07`, `Q-13`, `Q-14`, `Q-16`, `Q-25`, `Q-29` |
| Primary contracts | `CTR-001`, disabled identity branch of `CTR-013`, `CTR-015`, `CTR-022`; planned `CTR-024`, `CTR-042`; future/disabled `CTR-025` |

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
    Apps[Wallet / Self-care] -->|CTR-001/024/042| WP[SVC-WP]
    WP -. future/disabled CTR-025; no active route .-> WUS[SVC-WUS]
    WP -->|CTR-010| STATUS[SVC-STATUS]
    WP -. CTR-013 WUA route executable-disabled by release profile .-> TLOG[SVC-TLOG]
    WP -->|active CTR-015| NOTIF[PKG-TESTKIT synthetic .test mailbox]
    WP -. future CTR-015 external leg .-> FNOTIF[ADP-NOTIF]
    WP -->|CTR-034| INC[SVC-INCIDENT]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-WP-001` | solution/unit registration, recovery bootstrap, activation, or a concrete PID/PoA issuance request after target-issuer `c_nonce` | activation atomically creates the policy-approved pseudonymous account/unit record, confirms independent recovery and authorises future attestation capability, but emits no credential-flow WIA/KA. For ordinary PID, the first format exchange issues one 15-minute one-process WIA plus a fresh single-key KA bound to its issuer nonce; the second format receives a fresh single-key KA under that same valid WIA and its own nonce. For PoA the exchange issues a fresh WIA plus 30-key KA bound to the fresh SVC-ATTEST nonce. WIA has no nonce claim and every KA has `nonce=<exact target-issuer c_nonce>`; no server-generated unit key or civil-identity inference | `SRV-004`, `SRV-020`, `SRV-029`, `WAL-001` | `ACC-001`, `ACC-003`, `ACC-038`, `ACC-039`, `ACC-055` |
| `CAP-SVC-WP-002` | lost-device, self-care, hold, revocation, replacement, controller-scoped account right or unit-scoped QES-entitlement request | authenticated, auditable lifecycle/entitlement or account-data disposition; unit revocation atomically commits terminal state and `INVALID` outbox for every unexpired WIA/per-KA index, then completion and successor admission wait for `SVC-STATUS` to durably cascade invalidity to every unexpired associated PoA index, with no key transfer and explicit pending/partial/retained/deletion state. FULL DEC-013: up to two independent simultaneous units and complete opaque self-care inventory; each revokes independently. DEC-027 destination activation is fresh; SVC-WUS remains no-route. | `SRV-005`, `SRV-020`, `SRV-029`, `SRV-033`, `WAL-010`, `WAL-021`, `DAT-001` | `ACC-008`, `ACC-033`, `ACC-034`, `ACC-039`, `ACC-040`, `ACC-042`, `ACC-055`, `ACC-062`, `ACC-068`, `ACC-069` |
| `CAP-SVC-WP-003` | unit status change | privacy-preserving status projection and independent-channel user notice | `SRV-017`, `SRV-020` | `ACC-039`, `ACC-044` |
| `CAP-SVC-WP-004` | validation artefact request | public, free artefact/endpoint without user tracking | `SRV-006` | `ACC-013`, `ACC-032` |
| `CAP-SVC-WP-005` | regulated solution incident decision | provision/activation controls and recipient workflow are applied exactly as authorized | `INC-001`–`INC-007`, `SRV-028` | `ACC-019`, `ACC-057` |
| `CAP-SVC-WP-006` | future separately enabled non-delegated WUA transparency commitment | release profile rejects the route before prepare/call/queue; only a future Q-08/Q-14 approved profile may select exactly one producer and require finalization without duplicate log call | `SRV-018`, `DAT-001` | `ACC-011`, `ACC-012`, `ACC-042` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-WP-001` | Provider policy API | solution/profile/configuration and administrative commands | stateless API; policy store |
| `ELM-SVC-WP-002` | Separated account and unit registries | authoritative account/recovery and unit/lifecycle aggregates joined only by purpose-bound internal relation | separate schemas/keys/roles; no credential, RP or presentation payload and no reusable cross-service person key |
| `ELM-SVC-WP-003` | WUA/WIA/KA policy coordinator | activation capability authorization is separate and creates no reusable artefact. Actual issuance enforces one one-process WIA and per-format single-key KA for ordinary PID, or one fresh WIA and ordered 30-key KA for PoA; every KA is issued only after and bound to the exact target-issuer `c_nonce`, while WIA has no nonce claim. Status-reference expiry is environment teardown +31 d capped by status-root `notAfter`, at least 31 days after each issuance/use and always strictly after maximum bound PID/PoA `validUntil` | transaction state; key material remains external/device-bound |
| `ELM-SVC-WP-004` | Lifecycle command processor | hold/revoke/replacement and idempotent audit | durable command/audit state |
| `ELM-SVC-WP-005` | Public validation publisher | non-tracking validation artefacts | signed public artefacts/cache |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-001` | bidirectional | `APP-AND`, `APP-IOS` | `001`, `002` | invalid device/key/account/recovery challenge leaves unit unactivated and issues no WIA/KA. Any issuance before target-issuer nonce, nonce in WIA, wrong/missing/stale KA nonce, target-key mismatch/reuse, ordinary-PID cross-format WIA/KA misuse, wrong PoA ordered-30-key binding or conflicting replay rejects; duplicate/replayed/cancelled/abandoned bootstrap is reconciled idempotently |
| `CTR-025` | future/disabled | `SVC-WUS` | `001`–`003` negative gate only | active invocation rejects before call, queue or durable state; `CTR-001` is the direct active path. A future ambiguous delegation cannot advance authoritative state |
| `CTR-010` | publish | `SVC-STATUS` | `002`, `003` | terminal unit transition atomically commits an idempotent outbox for every unexpired WIA client-status and associated per-KA key-storage-status index. `SVC-STATUS` must then atomically invalidate every unexpired PoA index associated with either source in its durable status outbox; any omitted source/index or failed cascade remains visible pending/retryable, blocks terminal-completion reporting and admits no successor. External cache propagation is not in the transaction and signed publication remains ≤15m |
| `CTR-013` | conditional outbound | `SVC-TLOG` | `006` | WP is the default WUA producer; an explicit exact-transaction `CTR-025` delegation makes `SVC-WUS` the sole producer and WP does not prepare/finalize again. When the type is disabled no WUA log call is made; the core release producer is `OPS-PLATFORM` |
| `CTR-015` | active outbound to synthetic sink; future adapter leg | active `PKG-TESTKIT synthetic-notification-sink-v1`; future `ADP-NOTIF` | `003` | active queue/state belongs only to the bounded `.test` mailbox; no adapter process/provider route exists, and delivery status is separate from revocation result |
| `CTR-044` | outbound synthetic-only | `PKG-TESTKIT synthetic-signing-ca-v1` | `002`, `003` | after terminal unit revocation the opaque certificate handle is revoked idempotently; timeout stays pending/retryable and never reverses the unit state or exposes identity/key material |
| `CTR-022`, `CTR-034` | bidirectional | `SVC-INCIDENT`, `ADP-INCIDENT-NOTIF` | `005` | deadlines remain visible; adapter/service never invents authority decision |
| `CTR-024` | inbound | `APP-SELFCARE` | `001`–`003` | unauthenticated, replayed, wrong-account, factor-unavailable or rate-limited enrollment/recovery/lifecycle command is rejected; terminal revocation is never reversed |
| `CTR-042` | bidirectional | wallet/self-care/alternative requester and this controller's stores/processors | `002` | intake is available without an account; disclosure/mutation is scoped behind risk-proportionate controller verification, while active-store, processor, backup-erasure and retained-with-basis states stay explicit; no credential/presentation aggregation |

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
| account/unit/lifecycle records | D3 | provider database | `DEC-014` synthetic schedule; real-data lifecycle/audit policy pending G5 | workload identity; encrypted at rest |
| WIA/KA status metadata | D2–D3 | provider/status stores | each association through exact reference expiry/idempotency horizon: environment teardown +31 d capped by status-root `notAfter`, at least 31 days after every issuance/use; person/account mappings still delete within 24 h of teardown | provider signing keys via `OPS-KEYS` |
| security audit | D2–D3 | append-only audit/evidence boundary | 180 days in `SYNTHETIC_E2E_V1`; real-data policy pending G5 | separate audit role |
| account-right request and deletion marker | D2–D3 | account registry plus bounded audit/backup reconciliation state | synthetic deletion oracle under `DEC-014`; controller/retention policy pending for real data | controller-scoped one-time handle; not a cross-service person/activity index |

## Security, privacy and failure handling

- Account and unit identifiers are opaque; no central credential or usage graph.
- Account/recovery identity, unit lifecycle, WIA/KA association, entitlement,
  notification destination and security audit use separate schemas, keys, roles
  and identifier namespaces. Internal joins require a named purpose and expire;
  no identifier is exposed to status, verifier, support or observability as a
  stable user key.
- Deletion/rights disposition never removes mandatory revocation/security truth
  silently: eligible data is deleted, retained fields return controlled
  reason/scope/expiry, processors receive scoped deletion, and restore applies
  deletion markers/key-destruction state before the account becomes readable.
- `CAP-050` WUA producer code, queue and retry path are absent/disabled in the
  release profile; a normal activation/lifecycle response never waits for
  transparency and no precomputed identity commitment is retained.
- Privileged lifecycle commands require named authority, four-eyes and immutable
  audit; idempotency prevents duplicate issuance/revocation side effects.
- Key custody claims require the approved HSM/KMS/TEE profile; wallet-side WSCD
  evidence is not backend custody evidence.
- Activation only verifies the dedicated keystore/user-control challenge and
  authorises later issuance. It never pre-issues reusable OpenID4VCI WIA/KA.
  Each concrete issuance begins with the target Credential Issuer nonce: WIA is
  one-process and has no nonce claim; every one-use KA carries the exact nonce.
  Ordinary PID reuses its still-valid WIA across the two ordered formats but
  never reuses either format's KA; PoA uses its separate WIA and ordered 30-key
  KA.
- Issuance and presentation fail closed unless both WIA and KA status-reference
  expiries equal teardown+31 d, are at least 31 days after issuance/use and are
  strictly after the maximum bound PID/PoA `validUntil`; equality, a later
  credential end or a horizon past status-root `notAfter` is invalid. The PoA
  WIA/KA exchange consumes the prior SVC-ATTEST nonce as a request binding: WIA
  has no nonce claim, KA has the exact nonce, and missing/mismatch/reuse fails
  before issuance.
- Terminal unit revocation is not complete merely when its WIA/KA command is
  durable. Completion and one-for-one successor admission require the
  idempotent `SVC-STATUS` outbox commit that cascades either associated WIA/KA
  invalidity to every still-unexpired PoA index. A partial, missing or
  unverifiable association remains pending and fail-closed; cache propagation is
  not part of this durability gate.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| policy/lifecycle API plus command worker | wallet/self-care/internal APIs | multi-zone, horizontally scaled API; serialized unit transitions | active synthetic engineering targets са в `docs/delivery/operations.md`; production activation/revocation SLO `OPEN — PROMOTION ONLY` | synthetic state няма application backup и се rebuild/reseed-ва; encrypted PITR/production restore `OPEN — PROMOTION ONLY` |

## Verification and traceability

Primary coverage: `SRV-004`–`SRV-006`, `SRV-017`, `SRV-020`, `SRV-028`,
`SRV-029`, `SRV-033`, applicable
`INC-001`–`INC-007`, and `ACC-001`, `ACC-008`, `ACC-011`, `ACC-019`,
`ACC-032`, `ACC-033`, `ACC-038`–`ACC-040`, `ACC-043`, `ACC-044`,
`ACC-062`, `ACC-068`, `ACC-069`.
`ACC-055`, `ACC-057` and `ACC-058` cover the self-care, incident and
production-control boundaries; end-to-end views are `J-20`–`J-22` and `J-27`,
with controller rights/deletion semantics in `CTR-042`. Restore tests include
an old-backup fixture and prove that deletion markers/crypto-erasure prevent
account or unit-data resurrection before service traffic.

## Decisions, risks and deviations

- `SRV-023` defines the optional `SVC-WUS` execution boundary. Този branch е
  executable-disabled в active profile; `OPEN — PROMOTION ONLY` остава exact
  transaction/database delegation. Authoritative lifecycle state and semantic
  ownership remain with `SVC-WP`.
- Q-13 gates multiple simultaneous valid units and entitlement effects.
- Q-29 gates the production account/recovery method, bootstrap/change/loss
  ceremony and any account-bound PID activation confirmation; the account
  remains pseudonymous by default.
- National suspension/revocation authority and production operator remain Q-01/Q-16 gates.

## SYNTHETIC_FULL_V1 scope

`DEC-013`/`DEC-022`/`DEC-027`/`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md)
добавят само горните synthetic branches. Parent no-route restrictions остават
E2E-only за тези additions; real authority и всички останали inactive routes
не се активират. Use-independent refresh, semantic-owner status updates,
unit/key isolation, no subject graph и no issuer phone-home се запазват.
