# SVC-WIT — Witness and Gossip Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Transparency](../architecture/transparency.md)

| Field | Value |
|---|---|
| Kind / ownership | project-owned synthetic witness roles; real independent operators/hosting pending production admission |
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

Each of the `release-operator`, `independent-review` and `audit` domains has
exactly two distinct logical keys/private objects under one exact domain
workload policy: an ES256 project-JWS key and an external Ed25519/`CKM_EDDSA`
C2SP tlog-cosignature v1.0.1 timestamped type-`0x04` key. Workload identity,
access policy, control/admin domain, broker token and PIN are distinct across
the three domains; neither key is shared with the log or another domain.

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
| `ELM-SVC-WIT-003` | Witness archive/signer | immutable checkpoint archive, project binding JWS and exact full UTF-8 external C2SP signature line | append-only store plus paired distinct project/external keys per domain |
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
| non-identity release checkpoints/proofs/co-signatures | D1 | immutable witness archive/public proof store | безсрочно по `DEC-014`; identity-adjacent records are disabled | source log signature and archive integrity |
| project witness JWS and external timestamped C2SP signature line/keys | D0–D4 | public signatures / isolated domain token | indefinite public release history; one current version through teardown | paired distinct ES256 and Ed25519 keys, separate from log and every other domain |
| verified manifest/bundle/capsule-digest binding | D0 non-identity | immutable witness archive | byte-identical indefinitely with the release record | exact manifest digest and the same capsule digest in manifest and transparency bundle |
| polling/gossip operational journal | D1–D2 minimised | protected witness journal | 30 дни | witness workload identity |
| split-view/security finding | D1–D2 minimised | evidence/security finding store | 180 дни | witness signer |

## Security, privacy and failure handling

- Prevent log-controlled keys/deployment, checkpoint suppression, rollback,
  gossip poisoning, resource exhaustion and unsigned finding substitution.
- Verify the exact full UTF-8 external line: U+2014 em dash, space, exact domain
  key name, space, standard padded base64 of 4-byte key ID + 8-byte big-endian
  timestamp + 64-byte Ed25519 signature, then one LF and no CR/extra line. The
  parsed timestamp and C2SP v1 signed note body equal the paired project JWS
  `witnessed_at` and checkpoint-note digest.
- Resolve the exact current external key version/name/C2SP ID at `witnessed_at`,
  keep it distinct from the project key, require
  `integrated_at≤witnessed_at≤manifest.expires_at` inside key/run intervals, and
  count only two distinct valid domains before the ≤15-minute durable-bundle
  deadline.
- Before a vote counts, verify the transparency bundle's
  `release_verification_trust_capsule_digest` equals the field in the exact
  recovered manifest and the SHA-256 of the immutable capsule bytes. Missing or
  mismatched capsule/manifest/bundle binding blocks the vote and current-head
  CAS; a witness signature cannot repair or replace that binding.
- No user identifiers, raw commitment payloads or identity correlation data.
- Witness unavailability reduces assurance and is surfaced; it never rewrites log state.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| poller/verifier, archive/signer and gossip endpoint | three separate domains, each with exact paired project/external keys and no cross-domain identity/policy/token/PIN/admin reuse | active 2-of-3 quorum; real organizational separation pending G6 | durable bundle with exact manifest/capsule binding ready≤15 minutes after manifest issuance/before expiry; missing/wrong key/time/line/quorum/capsule digest or split view blocks current-head publication with no bypass | immutable D0 release archive, including bound capsule history, is indefinite; expired 30-day operational and 180-day security journals are excluded from restore |

## Verification and traceability

Primary coverage: `SRV-019`, `ACC-012`, `ACC-013`, `ACC-014`,
`ACC-035`, `ACC-038`, `ACC-040`, `ACC-041`, `ACC-043`.
`SRV-030`, `CTR-035`–`CTR-038` and `ACC-058` cover production isolation,
independent keys, audit and evidence; privileged operations follow `J-22`.

## Decisions, risks and deviations

- `DEC-017` fixes configurable M-of-N with active synthetic 2-of-3, distinct
  key/tenant/process domains, 15-minute checkpoints and no emergency bypass.
- `DEC-014` fixes indefinite retention only for the public non-identity release
  record, 30 days for the operational journal and 180 days for security findings.
- Real witness organisations, MoU, production keys/retention and demonstrable
  independence remain G6 evidence; synthetic separation is not that claim.
