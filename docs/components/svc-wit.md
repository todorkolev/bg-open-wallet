# SVC-WIT — Witness and Gossip Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Transparency](../architecture/transparency.md)

| Field | Value |
|---|---|
| Kind / ownership | candidate transparency witness / independent organizational operator and hosting boundary pending Q-17/Q-25 |
| Target path / work package | `services/witness-service/` / `WP-90` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-17`, `Q-25`; `Q-08`/`Q-14` additionally for identity-adjacent event types |
| Primary contract | `CTR-014` |

## Purpose and boundary

`SVC-WIT` independently verifies transparency checkpoints and consistency,
archives/co-signs accepted checkpoints and exchanges gossip to expose split view.

- **Owns:** independent checkpoint observation, consistency verification,
  witness archive/signature and verifiable finding creation.
- **Does not own:** log operation, producer artefacts, event correctness,
  identity completeness or supervisory decisions.
- **Invariant:** independence is organizational/key/deployment evidence, not a
  label; a witness controlled by the log operator cannot claim independent assurance.

```mermaid
flowchart LR
    TLOG[SVC-TLOG] -->|CTR-014| WIT[SVC-WIT]
    WIT <-->|CTR-014 gossip| Peer[Independent witness/gossip peers]
    WIT -->|CTR-014 proofs/findings| Auditor[Auditors and public verifiers]
    WIT -->|CTR-014 split-view finding| INC[SVC-INCIDENT]
    WIT --> EVID[OPS-EVIDENCE]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-WIT-001` | new signed checkpoint | signature/tree parameters and consistency from last accepted checkpoint validate | `SRV-019` | `ACC-012`, `ACC-014` |
| `CAP-SVC-WIT-002` | consistent checkpoint | independent archive and optional co-signature with witness identity/version | `SRV-019` | `ACC-012`, `ACC-014` |
| `CAP-SVC-WIT-003` | peer checkpoint/gossip | compatible views reconcile without user identifiers | `SRV-019` | `ACC-012`, `ACC-013` |
| `CAP-SVC-WIT-004` | incompatible/invalid view | verifiable split-view/failure finding and release/assurance signal | `SRV-019`, `SEC-001` | `ACC-012`, `ACC-014`, `ACC-035` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-WIT-001` | Checkpoint poller | fetches pinned log checkpoints/proofs | outbound-restricted worker |
| `ELM-SVC-WIT-002` | Consistency verifier | independent proof/tree validation | isolated deterministic engine |
| `ELM-SVC-WIT-003` | Witness archive/signer | immutable accepted checkpoints and co-signatures | append-only store plus separate key |
| `ELM-SVC-WIT-004` | Gossip/finding endpoint | peer exchange and verifiable conflict evidence | public/peer API with rate limits |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-014` | read checkpoints/proofs; bidirectional peer gossip; outbound verification/finding material | `SVC-TLOG`, peer witnesses, auditors, public verifiers and `SVC-INCIDENT` | all | invalid/inconsistent/unavailable or untrusted witness remains explicit; a verifiable split-view finding is delivered to incident orchestration without user/event identity enrichment; no co-signature or false independent-assurance claim |
| `CTR-036` | bidirectional | independently governed `OPS-KEYS` boundary | `002`, `004` | key failure prevents co-signing, not consistency detection |
| `CTR-037`, `CTR-038` | outbound | `OPS-OBS`, `OPS-EVIDENCE` | `004` | finding preserved without user/event identity enrichment |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| checkpoints/proofs | D1 | immutable witness archive | long-term/permanent candidate `OPEN` | source log signature and archive integrity |
| witness signature/key | D1/D4 | public signature / independent HSM key | witness key policy | witness operator, separate from log |
| split-view finding | D1–D2 | evidence/public finding store | assurance/incident policy | witness signer |

## Security, privacy and failure handling

- Prevent log-controlled keys/deployment, checkpoint suppression, rollback,
  gossip poisoning, resource exhaustion and unsigned finding substitution.
- No user identifiers, raw commitment payloads or identity correlation data.
- Witness unavailability reduces assurance and is surfaced; it never rewrites log state.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| poller/verifier, archive/signer and gossip endpoint | independent network/account/keys | at least organizationally separate failure domain; quorum `OPEN` | observation lag/quorum targets `OPEN` | immutable archive restore and independent key rotation |

## Verification and traceability

Primary coverage: `SRV-019`, `ACC-012`, `ACC-013`, `ACC-014`,
`ACC-035`, `ACC-038`, `ACC-040`, `ACC-041`, `ACC-043`.
`SRV-030`, `CTR-035`–`CTR-038` and `ACC-058` cover production isolation,
independent keys, audit and evidence; privileged operations follow `J-22`.

## Decisions, risks and deviations

- `OPEN`: witness operators/quorum, co-signature profile, gossip peers,
  retention, public finding format and independence evidence under Q-17.
- A single project-controlled witness is pilot telemetry, not proven independence.
