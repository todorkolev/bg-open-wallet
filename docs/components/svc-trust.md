# SVC-TRUST — Trust Publication

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | candidate trust artefact validation/publication service / national role and consumer-versus-publisher boundary pending Q-01/Q-12 |
| Target path / work package | `services/trust-publication/` / `WP-60` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-12`, `Q-14`, `Q-17` |
| Primary contract | `CTR-009`; provider/catalogue inputs `CTR-040`/`CTR-031`; consumer aggregation through `CTR-028` |

## Purpose and boundary

`SVC-TRUST` validates signed/versioned Commission and national trust artefacts
and publishes only the national/project mirror or notification data permitted by
the approved actor scope. External retrieval is owned by a separately deployed,
restricted-egress source-ingestion worker inside this component; the archive,
validator and read API have no direct external egress.

- **Owns:** ingestion validation, version/history archive and actor-scoped read view.
- **Does not own:** Commission publication duties, certification/qualification
  decisions, credential status or generic signature validation.
- **Invariant:** project mirror data is never labelled as Commission-owned publication.

```mermaid
flowchart LR
    EU[Commission/national trust sources] -->|CTR-009| FETCH[Restricted source-ingestion worker]
    FETCH --> TRUST[SVC-TRUST validator/archive]
    PREG[SVC-PREG] -->|CTR-040 provider projection| TRUST
    CAT[SVC-CATALOG] -->|CTR-031 rulebook/schema snapshot| TRUST
    TRUST --> Wallet[Wallet apps]
    TRUST --> VER[SVC-VERIFIER]
    TRUST --> VAL[SVC-VAL]
    TRUST --> EVID[OPS-EVIDENCE]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-TRUST-001` | source artefact/history update | signature, version, actor and freshness are validated before acceptance | `SRV-009` | `ACC-030`, `ACC-032` |
| `CAP-SVC-TRUST-002` | accepted national/project artefact | immutable archived version and actor-scoped publication view | `SRV-009` | `ACC-032` |
| `CAP-SVC-TRUST-003` | wallet/attestation/verifier consumer query | signed/current-or-explicitly-stale trust result without user tracking | `SRV-009`, `SRV-021`, `SRV-022`, `DAT-001` | `ACC-013`, `ACC-030`, `ACC-032`, `ACC-046`, `ACC-047` |
| `CAP-SVC-TRUST-004` | invalid/conflicting source | quarantine, alert and evidence reference; previous valid view is not silently replaced | `SEC-001`, `OPS-001` | `ACC-035`, `ACC-043` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-TRUST-001` | Source fetcher | pinned-source retrieval and freshness schedule | outbound-restricted worker |
| `ELM-SVC-TRUST-002` | Artefact validator | signature/chain/version/actor checks | isolated validation process |
| `ELM-SVC-TRUST-003` | Version archive | immutable accepted/quarantined history and provenance | append/version-only store |
| `ELM-SVC-TRUST-004` | Read publication API | signed actor-scoped trust view | read-optimized API/cache |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-009` | ingest/read | EU/national sources through `ELM-SVC-TRUST-001`; approved consumers through `ELM-SVC-TRUST-004` | all | invalid source quarantined; stale/unknown explicit; read/API workloads never fall back to direct source egress |
| `CTR-031` | inbound/read | `SVC-CATALOG` | `001`, `003`, `004` | unknown, stale or conflicting rulebook/schema snapshot cannot become trusted input |
| `CTR-040` | inbound/read | `SVC-PREG` | `001`–`004` | withdrawn, role-conflicting or stale provider projection is explicit and never becomes a qualification inference |
| `CTR-028` | outbound/read | `SVC-VERIFIER`; `APP-VERIFIER` only for approved exact-version signed cache/local-projection reads | `003` | unavailable, stale or cache-policy-invalid trust is not valid trust and cannot be labelled online-fresh |
| `CTR-036` | bidirectional | `OPS-KEYS` | `002`, `003` | signing failure prevents new publication |
| `CTR-038` | outbound | `OPS-EVIDENCE` | `002`, `004` | evidence outage does not rewrite trust history |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| source artefact/history | D1–D2 | immutable archive | source/history policy | source signature plus archive integrity |
| publication view/cache | D1–D2 | read store/CDN | freshness/profile | service publication key |
| quarantine/finding | D2 | security/evidence store | incident policy `OPEN` | security role |

## Security, privacy and failure handling

- Prevent source spoofing, rollback, stale-cache acceptance, namespace/actor
  confusion and unreviewed trust-anchor injection.
- No user-specific query tracking or response variation that creates a usage graph.
- Source outage follows explicit stale/unknown policy; it never fabricates freshness.
- Only `ELM-SVC-TRUST-001` receives an external-egress identity and source
  allowlist. Validator, archive and read workloads cannot inherit its credentials.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| source-ingestion worker (`ELM-SVC-TRUST-001`) | no public ingress; allowlisted external egress | isolated scheduler/worker identity | source age/retrieval target `OPEN` | exact-pinned source configuration and credential rotation |
| validator, archive and read API (`ELM-SVC-TRUST-002`–`004`) | private core plus public/ecosystem read; no direct external egress | multi-zone read API; isolated validators | validation/propagation targets `OPEN` | immutable archive restore and publication-key rotation |

## Verification and traceability

Primary coverage: `SRV-009`, consumer paths in `SRV-021`/`SRV-022`,
cross-cutting controls and `ACC-013`, `ACC-030`, `ACC-032`,
`ACC-035`, `ACC-038`, `ACC-041`, `ACC-043`, `ACC-046`, `ACC-047`.
Relevant end-to-end views are `J-14` and `J-16`.

## Decisions, risks and deviations

- `OPEN`: national actor scope, exact artefact pins, publication URI/signing,
  freshness/stale policy and source outage behavior.
- No dossier content claims Commission duties or certification authority.
