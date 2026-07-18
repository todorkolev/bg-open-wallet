# SVC-ATTEST — Generic Attestation Provider

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | credential issuer framework / project-owned candidate |
| Target path / work package | `services/attestation-provider/` / `WP-40` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-14`, `Q-22` |
| Primary contract | planned `CTR-026`; catalogue/status dependencies are `OPEN` |

## Purpose and boundary

`SVC-ATTEST` is the candidate framework for issuing non-PID attestations under
an explicitly approved QEAA, PuB-EAA or EAA issuer/domain profile.

- **Owns:** generic issuance transaction framework, schema/profile binding and
  issuer-specific disclosure-policy packaging after the issuer role is approved.
- **Does not own:** PID issuance, authentic-source truth, wallet keys, RP policy,
  qualification status or an unspecified national issuer mandate.
- **Invariant:** no generic framework label implies a qualified/public-body
  status; each attestation type and issuer authority is independently pinned.

```mermaid
flowchart LR
    Wallet[APP-AND / APP-IOS] -->|CTR-026| ATT[SVC-ATTEST]
    ATT --> CAT[SVC-CATALOG]
    ATT --> STATUS[SVC-STATUS]
    ATT --> KEYS[OPS-KEYS]
    Source[Approved domain source] --> ATT
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-ATTEST-001` | approved attestation profile/catalogue snapshot | versioned schema, issuer metadata and lifecycle policy are loaded | `SRV-021`, `SRV-025`, `WAL-025`, `WAL-034` | `ACC-024`, `ACC-032`, `ACC-046`, `ACC-053` |
| `CAP-SVC-ATTEST-002` | issuance request, wallet proof and domain evidence | idempotent immediate/deferred/batch/reissuance transaction under approved proofing/matching profiles | `SRV-021`, `SRV-026`, `SRV-027`, `WAL-034` | `ACC-033`, `ACC-038`, `ACC-046`, `ACC-054`, `ACC-059` |
| `CAP-SVC-ATTEST-003` | disclosure-policy-bearing credential | approved embedded policy remains bound to its non-PID attestation profile | `SRV-021`, `WAL-025`, `WAL-034` | `ACC-024`, `ACC-046` |
| `CAP-SVC-ATTEST-004` | issuer/status event | privacy-preserving lifecycle/status artefact is published under type-specific policy | `SRV-021`, `WAL-034` | `ACC-030`, `ACC-032`, `ACC-046` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-ATTEST-001` | Profile registry client | resolves approved schema/issuer/policy versions | signed catalogue cache |
| `ELM-SVC-ATTEST-002` | Issuance API | request/proof/idempotency transaction | API plus transaction store |
| `ELM-SVC-ATTEST-003` | Credential builder | format serialization and policy embedding | key operation via `OPS-KEYS` |
| `ELM-SVC-ATTEST-004` | Lifecycle publisher | type-specific expiry/revocation/status | issuer lifecycle store |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-026` | bidirectional | wallet apps | `002`, `003` | unknown/unapproved type or invalid proof rejects issuance |
| `CTR-031` | read | `SVC-CATALOG` | `001` | absent/stale/untrusted profile blocks issuance |
| `CTR-003`, `CTR-004`, `CTR-032` | bidirectional | `ADP-REG`, `ADP-IDPROOF`, `ADP-MATCH` | `002` | unauthorised/stale source, downgraded/replayed proofing, partial or ambiguous identity result blocks issuance |
| `CTR-010` | publish/read | `SVC-STATUS` | `004` | exact attestation-type profile is required; no generic status semantics may be assumed |
| `CTR-036` | bidirectional | `OPS-KEYS` | `002` | key/profile failure prevents signing |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| attestation profile/schema | D1–D2 | signed catalogue/cache | baseline/profile lifecycle | approved issuer/catalogue signer |
| issuance transaction/domain evidence | D2–D3 | issuer store | per-domain lawful basis `OPEN` | issuer role and workload identity |
| issuer signing key | D4 | approved HSM/KMS | type-specific key policy | `OPS-KEYS` |

## Security, privacy and failure handling

- Prevent cross-profile issuance, schema substitution, issuer-role confusion,
  key reuse contrary to profile and disclosure-policy stripping.
- No real domain data before lawful basis, controller/processor map, inventory,
  DPIA and explicit authority are approved.
- `SRV-021` controls the generic issuer boundary. The Q-22 pilot domain,
  issuer authorization, qualification and source profiles remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| generic issuer API plus type plug-ins | wallet-facing and protected domain adapters | profile-isolated workers; HA target `OPEN` | per-type issuance/status targets `OPEN` | domain-specific backup and key rotation |

## Verification and traceability

Controlled coverage includes `SRV-021`, `SRV-025`–`SRV-027`, `CTR-004`,
`CTR-026`, `CTR-031`, `CTR-032`, `ACC-024`, `ACC-030`, `ACC-032`,
`ACC-033`, `ACC-035`, `ACC-038`, `ACC-041`, `ACC-042`, `ACC-046`,
`ACC-053`, `ACC-054`, `ACC-059`. End-to-end views are `J-14`, `J-18` and `J-19`;
domain-specific profile/source mappings remain `OPEN`.

## Decisions, risks and deviations

- `OPEN`: Q-22 domain/issuer authority, supported formats, source adapters,
  qualification/public-body status, lifecycle, retention and contracts.
- This dossier must not be cited as evidence that any issuer is qualified.
