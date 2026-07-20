# SVC-PID — PID Provider

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | candidate credential issuer service / PID Provider role pending Q-01/Q-05/Q-06 approval |
| Target path / work package | `services/pid-provider/` / `WP-40` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-05`, `Q-06`, `Q-07`, `Q-14`, `Q-24`, `Q-29` |
| Primary contracts | `CTR-002`–`CTR-004`, `CTR-010`, `CTR-013`; planned `CTR-032` |

## Purpose and boundary

`SVC-PID` is the authoritative PID issuance service for the approved national
profile. It coordinates LoA High proofing, canonical source lookup/matching,
wallet evidence validation, two-format initial issuance and ordinary
reissuance, activation and revocation.

- **Owns:** PID canonical mapping, initial/ordinary reissuance transaction,
  issuer lifecycle/trigger policy and PID status/revocation decisions within the
  approved issuer authority.
- **Does not own:** authentic-source data, wallet unit lifecycle, device keys,
  generic EAA issuance or national identity-proofing system behavior.
- **Invariant:** both formats represent the same reviewed source record and no
  credential is issued from ambiguous/partial matching or invalid WIA/KA.

```mermaid
flowchart LR
    Wallet[APP-AND / APP-IOS] -->|CTR-002| PID[SVC-PID]
    PID -->|CTR-004| IDP[ADP-IDPROOF]
    PID -->|CTR-003| REG[ADP-REG]
    PID -->|CTR-032| MATCH[ADP-MATCH]
    PID -->|CTR-010| STATUS[SVC-STATUS]
    PID -. CTR-013 only for enabled CAP-050 PID type .-> TLOG[SVC-TLOG]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-PID-001` | issuance request and wallet proof | LoA route, canonical-source result, WIA/KA, target wallet key, exact issuance transaction and the fresh normalized proofing result when required by the selected initial/reissuance profile validate as one purpose-bound operation | `SRV-001`, `SRV-020`, `SRV-026`, `WAL-017` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-039`, `ACC-059` |
| `CAP-SVC-PID-002` | approved authoritative lookup/matching | provenance-bound canonical PID record or hard failure on ambiguity | `SRV-001`, `SRV-026`, `SRV-027` | `ACC-002`, `ACC-042`, `ACC-054`, `ACC-059` |
| `CAP-SVC-PID-003` | canonical record, catalogue snapshot, approved ordinary trigger or migration metadata, and new/replacement wallet key | idempotent mdoc and SD-JWT VC initial issuance, ordinary reissuance or migration-driven reissuance with format-equivalent current canonical subject data and explicit predecessor/provenance linkage | `SRV-002`, `SRV-003`, `SRV-025`, `WAL-003`, `WAL-023` | `ACC-002`, `ACC-011`, `ACC-022`, `ACC-033`, `ACC-053` |
| `CAP-SVC-PID-004` | issuance/activation completion | issuer/unit states remain orthogonal; if Q-06 assigns activation here, a request-/credential-/wallet-key-bound idempotent result supports the local gate without creating an account identity graph | `WAL-017` | `ACC-016` |
| `CAP-SVC-PID-005` | issuer/user/underlying-status event | terminal PID revocation and privacy-preserving public status | `SRV-016`, `SRV-020` | `ACC-030`, `ACC-032`, `ACC-039` |
| `CAP-SVC-PID-006` | prepared credential artefact while the PID `CAP-050` event type is enabled | final result only after exact-hash transparency finalization; no log call when the type is disabled | `SRV-018` | `ACC-011`, `ACC-012` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-PID-001` | Issuance API | offer/request/proof and idempotency boundary | stateless API plus transaction store |
| `ELM-SVC-PID-002` | Proofing/source coordinator | identity proof, lookup and matching orchestration | transient D3; minimal provenance retained |
| `ELM-SVC-PID-003` | Canonical mapper | versioned national-source-to-PID schema mapping | reviewed mapping artefact |
| `ELM-SVC-PID-004` | Credential builder | mdoc and SD-JWT VC serialization/signing | signing operation through `OPS-KEYS` |
| `ELM-SVC-PID-005` | Lifecycle/status worker | activation/revocation/status maintenance | issuer lifecycle store |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-002` | bidirectional | wallet apps | `001`, `003`, `004` | invalid proof/key/profile, wrong activation binding/replay, timeout/pending, unapproved ordinary trigger or predecessor/idempotency conflict rejects success or leaves activation pending as applicable |
| `CTR-004` | bidirectional | `ADP-IDPROOF` | `001` | cancelled/failed/ambiguous/expired/wrong-audience-state-nonce-transaction proof produces no PID |
| `CTR-003`, `CTR-032` | bidirectional | `ADP-REG`, `ADP-MATCH` | `001`, `002` | partial/ambiguous/stale or issuance-transaction/key-mismatched result fails closed |
| `CTR-031` | read | `SVC-CATALOG` | `003` | missing/stale/conflicting catalogue snapshot blocks issuance |
| `CTR-010` | publish/read | `SVC-STATUS` | `001`, `005` | unknown underlying status blocks/revokes per profile |
| `CTR-013` | outbound | `SVC-TLOG` | `003`, `006` | when PID transparency is enabled, no successful issue result precedes finalization; when disabled, the issuer neither calls nor waits for the log |
| `CTR-036` | bidirectional | `OPS-KEYS` | `003` | key/algorithm/policy failure prevents signing |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| issuance/reissuance transaction and predecessor/provenance linkage | D3 | issuer transaction store | approved issuance policy `OPEN` | workload identity; field encryption |
| canonical mapping version | D1–D2 | signed configuration | baseline/change control | release signer |
| PID lifecycle/status | D2–D3 | issuer/status stores | issuer policy | issuer authority |
| PID signing key | D4 | HSM/KMS boundary | key policy | `OPS-KEYS`; no plaintext export |

## Security, privacy and failure handling

- No best-effort identity match, natural-key URL, cross-wallet tracking or
  retention of full source responses without an approved basis.
- Proofing subject, source result and wallet-key correlation uses opaque,
  transaction-scoped references; no reusable source/person identifier or PID
  attribute is copied into a Wallet Provider account.
- Replays return the same transaction result or a safe conflict, never a second PID.
- Issuer signing and backend custody require separate approved evidence from
  wallet WSCD assurance.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| issuance API, lifecycle worker and mapper | wallet-facing plus protected adapters | multi-zone API/workers; serialized transaction | issuance/status targets `OPEN` | encrypted state/provenance restore; key-aware rotation |

## Verification and traceability

Primary coverage: `SRV-001`–`SRV-003`, `SRV-016`, `SRV-020`, `SRV-025`,
`SRV-026`, `SRV-027`, `WAL-003`,
`WAL-017`, and `ACC-002`, `ACC-011`, `ACC-016`, `ACC-030`, `ACC-032`,
`ACC-033`, `ACC-038`, `ACC-039`, `ACC-041`–`ACC-043`, `ACC-053`,
`ACC-054`, `ACC-059`. Cross-border matching is covered end to end by `J-19`.

## Decisions, risks and deviations

- `OPEN`: exact national proofing/activation mechanism and endpoint allocation,
  Q-29-compatible account confirmation when selected, authoritative sources,
  canonical mapping, ordinary-reissuance trigger policy, retention and
  identity-matching profile.
- PID format/profile claims remain gated by the pinned PID Rulebook review.
