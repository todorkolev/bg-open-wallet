# SVC-CATALOG — Scheme and Metadata Catalogue

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | future signed metadata service / project-owned candidate; no active runtime |
| Target path / work package | `services/catalogue/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-05`, `Q-10`, `Q-15`, `Q-22` |
| Primary contracts | active unsigned build-time local manifest through `CTR-018`; future runtime `CTR-031`, `CTR-036` and provider projection dependency `CTR-040` |

## Purpose and boundary

In active `SYNTHETIC_E2E_V1` no `SVC-CATALOG` runtime is deployed. G1 produces
only the exact unsigned RFC 8785 JCS local PID/RP manifest as an immutable
embedded build input; its SHA-256 digest is bound by the signed release
manifest. It is not a compact JWS and has no catalogue signer or `CTR-036`
operation. Consumers load its exact embedded data and have no
`CTR-031` resolver, external fetch, cache or catalogue state. This artefact is
not a TS11 or authoritative catalogue claim.

After a separate promotion, `SVC-CATALOG` may ingest, validate and serve
signed/versioned local snapshots of externally governed TS11/authoritative
catalogues, plus clearly namespaced project overlays that never impersonate
authoritative entries. External source retrieval then runs under a separately
deployed restricted-egress worker identity; the catalogue store, admin workflow
and read API have no direct external egress.

- **Owns:** active G1 unsigned local-manifest schema/build compatibility boundary
  with digest binding only and no signer/signing operation; after promotion,
  local snapshot/cache lifecycle, provenance, freshness and immutable mirror
  publication. Only explicitly namespaced project overlays have a local
  authoring lifecycle.
- **Does not own:** legal applicability, issuer/provider registration, trust
  anchors, credential/status data or runtime policy decisions.
- **Invariant:** the project cannot create, amend or withdraw an authoritative
  TS11 entry. A local mirror/overlay cannot turn an unapproved issuer, schema
  or standard pin into trusted input.

```mermaid
flowchart LR
    G1[G1 local PID/RP manifest build] -->|CTR-018 / unsigned bytes + release-bound digest| Release[Release-bound consumers]
    TS11[EXT-TS11 / authoritative publisher] -. future CTR-031 .-> INGEST[Restricted source-ingestion worker]
    INGEST -. future .-> CAT[SVC-CATALOG store/publication]
    Admin[Authorised local overlay owner] -. future .-> OVERLAY[Protected overlay/change workflow]
    OVERLAY -. future .-> CAT
    PREG[SVC-PREG provider projection] -. future CTR-040 .-> CAT
    CAT -. future .-> PID[SVC-PID]
    CAT -. future .-> ATT[SVC-ATTEST]
    CAT -. future .-> VER[SVC-VERIFIER]
    CAT -. future .-> Apps[Wallet / Verifier apps]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-CATALOG-001` | active: exact machine-profile PID/RP input; future: verified authoritative snapshot or reviewed namespaced overlay | active G1 emits only one unsigned RFC 8785 JCS local manifest whose digest is release-manifest-bound, with no runtime service/signing key; future branch emits an immutable local version linked to external publisher/source, effective interval, baseline and decision | `SRV-002`, `SRV-015`, `SRV-025` | `ACC-024`, `ACC-032`, `ACC-033`, `ACC-053` |
| `CAP-SVC-CATALOG-002` | future catalogue or provider-bound read/pin | after promotion, signed entry/history and exact reproducible catalogue plus referenced provider-projection version with provenance and no qualification inference | `SRV-024`, `SRV-025` | `ACC-030`, `ACC-032`, `ACC-052`, `ACC-053` |
| `CAP-SVC-CATALOG-003` | future profile withdrawal/supersession/conflict | after promotion, old versions remain identifiable and rollback/conflict/staleness are explicit | `SRV-025` | `ACC-033`, `ACC-043`, `ACC-053` |
| `CAP-SVC-CATALOG-004` | active local-manifest compatibility or future catalogue/provider-projection change review | active G1 checks exact embedded manifest/profile compatibility; future branch adds rulebook/provider-binding impact without copying provider authority | `SRV-015`, `SRV-024`, `SRV-025`, `SUP-001` | `ACC-014`, `ACC-033`, `ACC-052`, `ACC-053` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-CATALOG-001` | Future source-ingestion worker | after promotion retrieves/verifies authoritative snapshots under isolated source credentials and emits immutable candidate snapshots | absent in active; future separately deployed restricted-egress worker |
| `ELM-SVC-CATALOG-002` | Future immutable catalogue store | after promotion holds entries, versions, hashes and lifecycle | absent in active; future append/version-only metadata store |
| `ELM-SVC-CATALOG-003` | Future signed publication API | after promotion serves current/historical machine-readable views | absent in active; future public/read-optimized projection |
| `ELM-SVC-CATALOG-004` | Local-manifest builder and compatibility checker | active G1 emits exact unsigned RFC 8785 JCS PID/RP bytes and digest for signed-release-manifest binding; future checks producer/consumer schema compatibility | `WP-00` build-time only in active; no `SVC-CATALOG` process/image/endpoint/key/cache/state |
| `ELM-SVC-CATALOG-005` | Future overlay/change workflow | after promotion applies four-eyes review for namespaced overlays and worker candidates; no source credentials | absent in active; future protected admin plane without external egress |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-031` | future/disabled | future authoritative publishers and separately approved consumers | all | active invocation rejects before call/state; future invalid signature, unknown version, source rollback or stale entry blocks/risk-gates use and readers never fall back to direct source egress |
| `CTR-040` | future/disabled | `SVC-PREG` | `002`, `004` | active invocation rejects before call/state; future stale, withdrawn or role-conflicting provider projection prevents exposure/activation and never becomes a qualification inference |
| `CTR-018` | consume/publish | `PKG-CONTRACTS` | `001`, `004` | breaking schema requires a new major/versioned migration |
| `CTR-019` | build-time consume | `PKG-POLICY` | `001`, `004` | unknown local profile/policy version prevents active manifest build; no runtime resolver exists |
| `CTR-036` | future/disabled | `OPS-KEYS` | `002` | no active catalogue key or signing call; invocation rejects before call/state; future signing failure prevents publication |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| active local PID/RP manifest | D1 | exact unsigned RFC 8785 JCS embedded build artefact; no catalogue store/cache | exact release/profile lifecycle | SHA-256 digest bound by signed release manifest; no catalogue key |
| future catalogue entry/version | D1–D2 | immutable metadata store | permanent version history candidate | profile owner/publication signer |
| provider discovery projection/version | D1–D2 | bounded compatibility cache | `OPEN — PROMOTION ONLY`; route/state are absent from active synthetic profile | `SVC-PREG` remains semantic owner |
| compatibility result | D1–D2 | CI/evidence reference | release policy | test/evidence signer |
| future local mirror/overlay publication key | D4 | absent in active; future `OPS-KEYS` role | promotion key policy | no active catalogue key; future role is not an external authority key |

## Security, privacy and failure handling

Active local-profile manifest-ът е exact unsigned RFC 8785 JCS UTF-8/no-BOM
build input. Неговият SHA-256 digest се включва в signed release manifest;
consumer-ът проверява release signature и exact embedded-byte digest преди да
parse-не manifest-а. Няма `catalog-projection-signer`, `PROJECTION_CATALOG`,
catalogue `typ`, compact JWS chain или active `CTR-036`. Non-canonical bytes,
release/digest mismatch или опит за runtime catalogue resolution fail-ват
closed. Бъдещ signed catalogue protocol изисква отделна promotion и не може да
се извежда от active local manifest.

- Catalogue must not contain credential values, subject identifiers, production
  personal fixtures or unreviewed executable content.
- Prevent schema substitution, rollback, namespace collision and compromised
  publication key from silently rewriting history.
- Only `ELM-SVC-CATALOG-001` receives the authoritative-source egress identity;
  admin, store, compatibility and read workloads cannot inherit source credentials.
- `SRV-025` controls catalogue validation, versioning, provenance and
  fail-closed consumer semantics. Publisher/trust roots and exact TS11 pin remain
  `OPEN — PROMOTION ONLY`; no TS11 runtime route exists in the active profile.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| authoritative-source ingestion worker (`ELM-SVC-CATALOG-001`) | executable-absent in active synthetic; future no-public-ingress/allowlisted-egress boundary | not deployed in active synthetic; future isolated scheduled identity | `OPEN — PROMOTION ONLY` source freshness/retrieval target | `OPEN — PROMOTION ONLY` exact source credentials/configuration |
| admin workflow, immutable store, compatibility and signed read API | executable-absent in active synthetic; future protected write/public or ecosystem read | not deployed in active synthetic; future CDN/read scale | `OPEN — PROMOTION ONLY` validation/propagation target | `OPEN — PROMOTION ONLY` immutable backup and signing-key rotation |

Active build tooling is a `WP-00` build step, not a deployment unit. It creates
no service image, endpoint, credential, egress, cache, queue or catalogue state.

## Verification and traceability

Controlled coverage includes `SRV-024`, `SRV-025`, `CTR-031`, `CTR-040`,
`ACC-014`, `ACC-024`,
`ACC-030`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-038`, `ACC-040`,
`ACC-041`, `ACC-043`, `ACC-046`, `ACC-052`, `ACC-053`. End-to-end catalogue use is
covered by `J-14` and `J-18`; external publisher/profile-specific child tests
remain `OPEN — PROMOTION ONLY`. `ACC-053` owns the active negative tests.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: authoritative publisher pins, external entry model,
  local-overlay scope, provider-binding semantics, retention and compatibility
  rules. External catalogue authority is not a project decision. Active
  synthetic consumers accept only release-bound local PID/RP manifests and
  reject every TS11 invocation before fetch or catalogue state.
- Catalogue version never overrides baseline source applicability or decisions.
