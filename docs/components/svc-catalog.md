# SVC-CATALOG — Scheme and Metadata Catalogue

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | signed metadata service / project-owned candidate |
| Target path / work package | `services/catalogue/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-05`, `Q-10`, `Q-15`, `Q-22` |
| Primary contracts | planned `CTR-031`; provider projection dependency `CTR-040` |

## Purpose and boundary

`SVC-CATALOG` ingests, validates and serves signed/versioned local snapshots of
externally governed TS11/authoritative catalogues, plus clearly namespaced
project overlays that never impersonate authoritative entries. External source
retrieval runs under a separately deployed restricted-egress worker identity;
the catalogue store, admin workflow and read API have no direct external egress.

- **Owns:** local snapshot/cache lifecycle, provenance, freshness and immutable
  mirror publication; only explicitly namespaced project overlays have a local
  authoring lifecycle.
- **Does not own:** legal applicability, issuer/provider registration, trust
  anchors, credential/status data or runtime policy decisions.
- **Invariant:** the project cannot create, amend or withdraw an authoritative
  TS11 entry. A local mirror/overlay cannot turn an unapproved issuer, schema
  or standard pin into trusted input.

```mermaid
flowchart LR
    TS11[EXT-TS11 / authoritative publisher] -->|CTR-031| INGEST[Restricted source-ingestion worker]
    INGEST --> CAT[SVC-CATALOG store/publication]
    Admin[Authorised local overlay owner] --> OVERLAY[Protected overlay/change workflow]
    OVERLAY --> CAT
    PREG[SVC-PREG provider projection] -->|CTR-040| CAT
    CAT --> PID[SVC-PID]
    CAT --> ATT[SVC-ATTEST]
    CAT --> VER[SVC-VERIFIER]
    CAT --> Apps[Wallet / Verifier apps]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-CATALOG-001` | verified authoritative snapshot or reviewed namespaced overlay | immutable local version linked to external publisher/source, effective interval, baseline and decision | `SRV-002`, `SRV-015`, `SRV-025` | `ACC-024`, `ACC-032`, `ACC-033`, `ACC-053` |
| `CAP-SVC-CATALOG-002` | catalogue or provider-bound read/pin | signed entry/history and exact reproducible catalogue plus referenced provider-projection version with provenance and no qualification inference | `SRV-024`, `SRV-025` | `ACC-030`, `ACC-032`, `ACC-052`, `ACC-053` |
| `CAP-SVC-CATALOG-003` | profile withdrawal/supersession/conflict | old versions remain identifiable and rollback/conflict/staleness are explicit | `SRV-025` | `ACC-033`, `ACC-043`, `ACC-053` |
| `CAP-SVC-CATALOG-004` | release/catalogue/provider-projection change review | schema/rulebook/provider-binding compatibility and consumer-impact report without copying provider authority | `SRV-015`, `SRV-024`, `SRV-025`, `SUP-001` | `ACC-014`, `ACC-033`, `ACC-052`, `ACC-053` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-CATALOG-001` | Source-ingestion worker | retrieves/verifies authoritative snapshots under isolated source credentials and emits immutable candidate snapshots | separately deployed restricted-egress worker |
| `ELM-SVC-CATALOG-002` | Immutable catalogue store | entries, versions, hashes and lifecycle | append/version-only metadata store |
| `ELM-SVC-CATALOG-003` | Signed publication API | current and historical machine-readable views | public/read-optimized projection |
| `ELM-SVC-CATALOG-004` | Compatibility checker | producer/consumer schema compatibility | synthetic fixtures only |
| `ELM-SVC-CATALOG-005` | Overlay/change workflow | four-eyes review for namespaced local overlays and acceptance/rejection of worker-produced candidates; no source credentials | protected admin plane without external egress |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-031` | ingest/read | external authoritative publishers through `ELM-SVC-CATALOG-001`; `APP-AND`, `APP-IOS`, `SVC-PID`, `SVC-ATTEST`, `SVC-VERIFIER`, `SVC-RPREG`, `SVC-PREG`, `SVC-TRUST` and `SVC-VAL` as readers | all | invalid signature, unknown version, source rollback or stale entry blocks/risk-gates use; readers never fall back to direct source egress |
| `CTR-040` | inbound/read | `SVC-PREG` | `002`, `004` | stale, withdrawn or role-conflicting provider projection prevents provider-bound catalogue exposure/activation and never becomes a qualification inference |
| `CTR-018` | consume/publish | `PKG-CONTRACTS` | `001`, `004` | breaking schema requires a new major/versioned migration |
| `CTR-019` | consume | `PKG-POLICY` | `001` | unknown policy version prevents activation |
| `CTR-036` | bidirectional | `OPS-KEYS` | `002` | publication signing failure prevents new version publication |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| catalogue entry/version | D1–D2 | immutable metadata store | permanent version history candidate | profile owner/publication signer |
| provider discovery projection/version | D1–D2 | bounded compatibility cache | provider lifecycle/freshness profile `OPEN` | `SVC-PREG` remains semantic owner |
| compatibility result | D1–D2 | CI/evidence reference | release policy | test/evidence signer |
| local mirror/overlay publication key | D4 | `OPS-KEYS` | key policy | separate local publication role; not an external authority key |

## Security, privacy and failure handling

- Catalogue must not contain credential values, subject identifiers, production
  personal fixtures or unreviewed executable content.
- Prevent schema substitution, rollback, namespace collision and compromised
  publication key from silently rewriting history.
- Only `ELM-SVC-CATALOG-001` receives the authoritative-source egress identity;
  admin, store, compatibility and read workloads cannot inherit source credentials.
- `SRV-025` controls catalogue validation, versioning, provenance and
  fail-closed consumer semantics. Publisher/trust roots and exact TS11 pin remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| authoritative-source ingestion worker (`ELM-SVC-CATALOG-001`) | no public ingress; allowlisted external egress | isolated scheduled worker identity | source freshness/retrieval target `OPEN` | exact-pinned source configuration and credential rotation |
| admin workflow, immutable store, compatibility and signed read API | protected write/public or ecosystem read; no direct external egress | CDN/read scale; serialized publication | validation/propagation target `OPEN` | immutable version backup and signing-key rotation |

## Verification and traceability

Controlled coverage includes `SRV-024`, `SRV-025`, `CTR-031`, `CTR-040`,
`ACC-014`, `ACC-024`,
`ACC-030`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-038`, `ACC-040`,
`ACC-041`, `ACC-043`, `ACC-046`, `ACC-052`, `ACC-053`. End-to-end catalogue use is
covered by `J-14` and `J-18`; publisher/profile-specific child tests remain `OPEN`.

## Decisions, risks and deviations

- `OPEN`: authoritative publisher pins, exact entry model, local-overlay scope,
  provider-binding semantics, retention and compatibility rules. External
  catalogue authority is not a project decision.
- Catalogue version never overrides baseline source applicability or decisions.
