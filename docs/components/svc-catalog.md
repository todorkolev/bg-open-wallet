# SVC-CATALOG — Scheme and Metadata Catalogue

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | FULL synthetic metadata / future authoritative mirror service / project-owned candidate; no E2E runtime |
| Target path / work package | `services/catalogue/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-05`, `Q-10`, `Q-15`, `Q-22`, `DEC-030`, `DEC-022` |
| Primary contracts | E2E unsigned build-time local manifest through `CTR-018`; FULL runtime `CTR-031` and provider projection `CTR-040`; `CTR-036` catalogue signer remains absent |

## Purpose and boundary

`DEC-030` enables the FULL synthetic branch described below; E2E remains
unchanged. Every future real-provider branch still requires promotion.

In E2E `SYNTHETIC_E2E_V1` no `SVC-CATALOG` runtime is deployed. G1 produces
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

- **Owns:** E2E G1 unsigned local-manifest schema/build compatibility boundary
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
| `CAP-SVC-CATALOG-001` | E2E: exact machine-profile PID/RP input; future: verified authoritative snapshot or reviewed namespaced overlay | E2E G1 emits only one unsigned RFC 8785 JCS local manifest whose digest is release-manifest-bound, with no runtime service/signing key; future branch emits an immutable local version linked to external publisher/source, effective interval, baseline and decision; FULL: load immutable namespaced synthetic generic/age schema and policy snapshots from pinned .test fixture source; never author authoritative TS11 entries FULL: also load immutable ProfileDefinition, ProfileState and ProfileDeploymentPolicy for AgeAtLeast18V1, plus synthetic SCA rulebook/schema. | `SRV-002`, `SRV-015`, `SRV-025` | `ACC-024`, `ACC-032`, `ACC-033`, `ACC-053` |
| `CAP-SVC-CATALOG-002` | future catalogue or provider-bound read/pin | after promotion, signed entry/history and exact reproducible catalogue plus referenced provider-projection version with provenance and no qualification inference; FULL: runtime read of exact catalogue version/digest plus current authenticated SVC-PREG projection; no inferred qualification | `SRV-024`, `SRV-025` | `ACC-030`, `ACC-032`, `ACC-052`, `ACC-053` |
| `CAP-SVC-CATALOG-003` | future profile withdrawal/supersession/conflict | after promotion, old versions remain identifiable and rollback/conflict/staleness are explicit; FULL: explicit supersession/withdrawal/rollback/conflict/staleness checks before consumer use | `SRV-025` | `ACC-033`, `ACC-043`, `ACC-053` |
| `CAP-SVC-CATALOG-004` | E2E local-manifest compatibility or future catalogue/provider-projection change review | E2E G1 checks exact embedded manifest/profile compatibility; future branch adds rulebook/provider-binding impact without copying provider authority; FULL: producer/consumer compatibility and provider-binding review for the common J-14/J-18 catalogue | `SRV-015`, `SRV-024`, `SRV-025`, `SUP-001` | `ACC-014`, `ACC-033`, `ACC-052`, `ACC-053` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-CATALOG-001` | Future source-ingestion worker | after promotion retrieves/verifies authoritative snapshots under isolated source credentials and emits immutable candidate snapshots | absent in E2E; future separately deployed restricted-egress worker; FULL: isolated .test fixture-ingestion worker, exact source/digest allowlist |
| `ELM-SVC-CATALOG-002` | Future immutable catalogue store | after promotion holds entries, versions, hashes and lifecycle | absent in E2E; future append/version-only metadata store; FULL: immutable synthetic metadata store, no credential values |
| `ELM-SVC-CATALOG-003` | Future signed publication API | after promotion serves current/historical machine-readable views | absent in E2E; future public/read-optimized projection; FULL: read API serves exact release-bound catalogue bytes/digest; no authoritative signature claim |
| `ELM-SVC-CATALOG-004` | Local-manifest builder and compatibility checker | E2E G1 emits exact unsigned RFC 8785 JCS PID/RP bytes and digest for signed-release-manifest binding; future checks producer/consumer schema compatibility FULL: validate exact proof-definition/state/deployment digests and reject unknown/blocked/version-mismatched profiles; no new catalogue key. | `WP-00` build-time only in E2E; no `SVC-CATALOG` process/image/endpoint/key/cache/state; FULL: local-manifest compatibility plus namespaced generic/age profile validation |
| `ELM-SVC-CATALOG-005` | Future overlay/change workflow | after promotion applies four-eyes review for namespaced overlays and worker candidates; no source credentials | absent in E2E; future protected admin plane without external egress; FULL: four-eyes local-overlay workflow without external-source credentials |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-031` | FULL active-synthetic / E2E disabled | FULL pinned .test fixture source and approved consumers; future authoritative publishers | all | E2E invocation rejects before call/state; future invalid signature, unknown version, source rollback or stale entry blocks/risk-gates use and readers never fall back to direct source egress |
| `CTR-040` | FULL active-synthetic / E2E disabled | `SVC-PREG` | `002`, `004` | E2E invocation rejects before call/state; future stale, withdrawn or role-conflicting provider projection prevents exposure/activation and never becomes a qualification inference |
| `CTR-018` | consume/publish | `PKG-CONTRACTS` | `001`, `004` | breaking schema requires a new major/versioned migration |
| `CTR-019` | build-time consume | `PKG-POLICY` | `001`, `004` | unknown local profile/policy version prevents E2E manifest build; no runtime resolver exists |
| `CTR-036` | future/disabled | `OPS-KEYS` | `002` | no E2E catalogue key or signing call; invocation rejects before call/state; future signing failure prevents publication |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| E2E local PID/RP manifest | D1 | exact unsigned RFC 8785 JCS embedded build artefact; no catalogue store/cache | exact release/profile lifecycle | SHA-256 digest bound by signed release manifest; no catalogue key |
| future catalogue entry/version | D1–D2 | immutable metadata store | permanent version history candidate | profile owner/publication signer |
| provider discovery projection/version | D1–D2 | bounded compatibility cache | `OPEN — PROMOTION ONLY`; route/state are absent from E2E synthetic profile | `SVC-PREG` remains semantic owner |
| compatibility result | D1–D2 | CI/evidence reference | release policy | test/evidence signer |
| future local mirror/overlay publication key | D4 | absent in E2E; future `OPS-KEYS` role | promotion key policy | no E2E catalogue key; future role is not an external authority key |

## Security, privacy and failure handling

E2E local-profile manifest-ът е exact unsigned RFC 8785 JCS UTF-8/no-BOM
build input. Неговият SHA-256 digest се включва в signed release manifest;
consumer-ът проверява release signature и exact embedded-byte digest преди да
parse-не manifest-а. Няма `catalog-projection-signer`, `PROJECTION_CATALOG`,
catalogue `typ`, compact JWS chain или E2E `CTR-036`. Non-canonical bytes,
release/digest mismatch или опит за runtime catalogue resolution fail-ват
closed. Бъдещ signed catalogue protocol изисква отделна promotion и не може да
се извежда от E2E local manifest.

- Catalogue must not contain credential values, subject identifiers, production
  personal fixtures or unreviewed executable content.
- Prevent schema substitution, rollback, namespace collision and compromised
  publication key from silently rewriting history.
- Only `ELM-SVC-CATALOG-001` receives the authoritative-source egress identity;
  admin, store, compatibility and read workloads cannot inherit source credentials.
- `SRV-025` controls catalogue validation, versioning, provenance and
  fail-closed consumer semantics. Publisher/trust roots and exact TS11 pin remain
  `OPEN — PROMOTION ONLY`; no TS11 runtime route exists in the E2E profile.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| authoritative-source ingestion worker (`ELM-SVC-CATALOG-001`) | executable-absent in E2E synthetic; future no-public-ingress/allowlisted-egress boundary | not deployed in E2E synthetic; future isolated scheduled identity | `OPEN — PROMOTION ONLY` source freshness/retrieval target | `OPEN — PROMOTION ONLY` exact source credentials/configuration |
| admin workflow, immutable store, compatibility and signed read API | executable-absent in E2E synthetic; future protected write/public or ecosystem read | not deployed in E2E synthetic; future CDN/read scale | `OPEN — PROMOTION ONLY` validation/propagation target | `OPEN — PROMOTION ONLY` immutable backup and signing-key rotation |

E2E build tooling is a `WP-00` build step, not a deployment unit. It creates
no service image, endpoint, credential, egress, cache, queue or catalogue state.

## Verification and traceability

Controlled coverage includes `SRV-024`, `SRV-025`, `CTR-031`, `CTR-040`,
`ACC-014`, `ACC-024`,
`ACC-030`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-038`, `ACC-040`,
`ACC-041`, `ACC-043`, `ACC-046`, `ACC-052`, `ACC-053`. End-to-end catalogue use is
covered by `J-14` and `J-18`; external publisher/profile-specific child tests
remain `OPEN — PROMOTION ONLY`. `ACC-053` owns the E2E negative tests.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: authoritative publisher pins, external entry model,
  local-overlay scope, provider-binding semantics, retention and compatibility
  rules. External catalogue authority is not a project decision. E2E
  synthetic consumers accept only release-bound local PID/RP manifests and
  reject every TS11 invocation before fetch or catalogue state.
- Catalogue version never overrides baseline source applicability or decisions.

## SYNTHETIC_FULL_V1 common runtime catalogue

`DEC-030`/`DEC-022` enable a common catalogue for J-14 and J-18. It owns
only namespaced synthetic schema/policy snapshots and their immutable
version/digest lifecycle. A separate restricted-ingestion identity reads
only pinned `.test` fixture bytes. FULL retains the unsigned embedded local
PID/RP manifest for inherited E2E lanes, while its runtime read API exposes
additional synthetic snapshots whose exact JCS bytes/digests are pinned in
the FULL release configuration. There is no newly implied catalogue signer,
OPS-KEYS role, authoritative TS11 signature or production source route.

`CTR-031` carries exact snapshot references and versioned synthetic reads;
`CTR-040` consumes SVC-PREG's independently authenticated current provider
projection. A catalogue entry cannot restore a withdrawn provider, confer
qualification or override trust/status. Unknown digest/schema, provider-role
conflict, stale snapshot, namespace collision or rollback fails closed.
Wallet/verifier consumers refresh independently of presentations and never
fetch a source at disclosure time. Signed external TS11 mirrors and their
separate source credentials remain a future promotion branch.

FULL deploys ingestion, immutable metadata store, protected overlay workflow
and read API with separate identities. No credential values, subject IDs,
shared operator data or external egress enter admin/read stores. Version
history is non-identity D1; run metadata/cache expires at teardown within
30 days, purge within 24 hours, with no application-domain backup. Tests cover
exact-byte/digest binding, withdrawal/rollback/stale/provider conflict and
J-14 issuer picker/J-18 discovery human demo plus smoke. This runtime is
active-synthetic; it is not an authoritative TS11 catalogue.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
