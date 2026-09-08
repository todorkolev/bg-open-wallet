# SVC-TRUST — Trust Publication

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | selected synthetic trust/time publisher; real national role and consumer-versus-publisher boundary promotion-pending Q-01/Q-12 |
| Target path / work package | `services/trust-publication/` / `WP-60` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-12`, `Q-14`, `Q-17`; selected offline/time profile `DEC-015` |
| Primary contract | active `CTR-009` and consumer aggregation through `CTR-028`; `SYNTHETIC_FULL_V1` synthetic `CTR-040`/`CTR-031` provider/catalogue inputs, disabled in `SYNTHETIC_E2E_V1`; real-authority ingestion remains promotion-gated |

## Purpose and boundary

`SVC-TRUST` actively validates generated signed/versioned synthetic trust
artefacts and publishes the profile-selected project view. `SYNTHETIC_E2E_V1` selects generated roots and
also assigns this component the `synthetic-trusted-time-v1` producer: a scheduled
worker accepts only the controlled G2 clock input and emits signed ES256 time
bundles through `CTR-028`. Real Commission/national ingestion and publication
roles are promotion-only. External retrieval, when promoted, is owned by a
separately deployed restricted-egress worker; the archive, validator, time
publisher and read API have no direct external egress.

Initial trust is not downloaded. Before client build, `OPS-PLATFORM` generates
only the initial `CURRENT` run keys/certificates with zero `NEXT` and signs exactly one
set of immutable sequence-zero RP-registry, PID-status-snapshot and trusted-time
anchor bytes. Those three have effective `issued_at=run_start`, are digest-bound
by the bootstrap, and are neither public nor acceptable to a consumer before
run start. `OPS-PLATFORM` then signs exactly one
`TRUST_SYNTHETIC_RUN_BOOTSTRAP` with its isolated one-use
`synthetic-run-bootstrap-signer` at exact signed `generated_at`, which is
strictly before the separately signed `run_start`. Immediately before signing, its history row
and every other covered logical key have exactly one `CURRENT` and zero `NEXT`.
After the bootstrap JWS is durably stored, the bootstrap private key is destroyed
and that row atomically becomes `RETIRED_VALIDATION_ONLY` with zero `CURRENT`/
`NEXT`; no further private operation or replacement is permitted in the run.
The bootstrap contains the nine ordered active roots and exact public key
history, including exactly one `CURRENT` `trust-projection-signer` version.
Only after the durable bootstrap-signer destruction/terminal transition does
`OPS-PLATFORM` generate the trust successor and stage it as the sole `NEXT`;
both transitions must commit strictly before `run_start`.
`SVC-TRUST` then signs sequence 0 of `PROJECTION_TRUST` at exact `run_start`;
its payload binds the bootstrap JWS digest and carries both the terminal
bootstrap row and exact `CURRENT+NEXT` trust rows. That `NEXT` remains in every
accepted pre-cutover projection and becomes `CURRENT` only at exact
`run_start+24h`, with zero predecessor overlap and a non-zero successor interval
before teardown.
Missing either pre-run deadline or the exact run-start signature rejects the run
without backdating and requires a new `run_id` and timestamp triple.
Clients embed the exact bootstrap JWS, bootstrap-signer SPKI digest and
initial-projection JWS digest; the release manifest independently binds the
bootstrap and initial-projection digests. За historical release verification
всеки manifest bind-ва и отделна immutable content-addressed trust capsule
≤1MiB само с exact bootstrap bytes/SPKI digest, initial projection,
required-head sequence/digest/compact JWS, `created_at` и точно деветте
machine-profile release/log/witness project+external key IDs. Всеки
intervening projection е отделен immutable content-addressed compact-JWS
object≤262 144 bytes, fetched назад по `previous_digest` и verified напред
от sequence zero; целият chain не се embed-ва в capsule-а. Caller-ът трябва
да подаде independently durable expected bootstrap-signer SPKI digest; capsule
content не е self-authenticating, а expired material може да проверява само
historical signed-time key state, никога current policy/install/runtime trust.
No network input is trusted before all of those checks pass.

Trust domain `TOKEN_STATUS_LISTS`, trust projection и trusted-time са explicit
terminal exception: status root/четирите leaves и trust/time public key history
са exact-valid `run_start..planned teardown+31d`, maximum61d. В exact
teardown SVC-STATUS/SVC-TRUST freeze-ват allocation/issuance/reactivation;
подготвят и expose-ват всички all-invalid lists с unchanged decoys, one
PID snapshot и one trusted-time anchor; после един successor trust
projection bind-ва всеки digest с exact teardown `issued_at` и +31d
`expires_at`. Само след като всички objects са durable/fetchable един
CAS from exact predecessor atomically публикува complete set. След commit
няма successor/status mutation/signing; private custody е policy-sealed без
operation до destruction at expiry, а verification/publication ползва stored
bytes. Identity mappings все така се изтриват до 24h.

- **Owns:** synthetic trust/time publication, ingestion validation,
  version/history archive and actor-scoped read view.
- **Does not own:** Commission publication duties, certification/qualification
  decisions, credential status, generic signature validation or the consumer's
  OS monotonic state.
- **Invariant:** project mirror/time data is never labelled as Commission-owned,
  national-authority or online-current material merely because it is signed.

```mermaid
flowchart LR
    EU[Commission/national trust sources] -. future CTR-009 .-> FETCH[Promotion-only source-ingestion worker]
    FETCH -. future .-> TRUST[SVC-TRUST validator/archive]
    PLATFORM[OPS-PLATFORM one-use run bootstrap] -->|embedded verified bootstrap| TRUST
    CLOCK[Controlled G2 clock] --> TIME[Trusted-time bundle publisher]
    PREG[SVC-PREG] -->|FULL CTR-040 synthetic provider projection; E2E disabled| TRUST
    CAT[SVC-CATALOG] -->|FULL CTR-031 synthetic snapshot; E2E disabled| TRUST
    TIME -->|CTR-028| VER
    TRUST --> Wallet[Wallet apps]
    TRUST --> VER[SVC-VERIFIER]
    TRUST --> VAL[SVC-VAL]
    TRUST --> EVID[OPS-EVIDENCE]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-TRUST-001` | generated synthetic artefact plus FULL authenticated provider/release-bound catalogue input; real external source/history update only after promotion | signature, version, actor and freshness are validated before acceptance; external fetch remains absent until promotion | `SRV-009` | `ACC-030`, `ACC-032` |
| `CAP-SVC-TRUST-002` | verified embedded run bootstrap, paged successor-chain recovery or scheduled controlled-clock tick | initial/higher ES256 trust projection or `synthetic-trusted-time-v1` anchor with exact profile/run/sequence/time/payload/key-history/digest-chain binding; pages never partially advance a head | `SRV-009`, `SRV-022`, `WAL-016` | `ACC-006`, `ACC-007`, `ACC-032` |
| `CAP-SVC-TRUST-003` | use-independent scheduled refresh or explicit first-launch/reboot recovery outside presentation execution | signed current-or-explicitly-stale trust/time result without user tracking; a fresh challenge-bound live proof authenticates the captured anchor head before signed UTC is atomically bound to the OS monotonic reading | `SRV-009`, `SRV-021`, `SRV-022`, `WAL-016`, `DAT-001` | `ACC-006`, `ACC-007`, `ACC-013`, `ACC-030`, `ACC-032`, `ACC-046`, `ACC-047` |
| `CAP-SVC-TRUST-004` | invalid/conflicting source | quarantine, alert and evidence reference; previous valid view is not silently replaced | `SEC-001`, `OPS-001` | `ACC-035`, `ACC-043` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-TRUST-001` | Future external source fetcher | after promotion, pinned-source retrieval and freshness schedule | absent in active; future separately deployed outbound-restricted worker |
| `ELM-SVC-TRUST-002` | Artefact validator | signature/chain/version/actor checks | isolated validation process |
| `ELM-SVC-TRUST-003` | Version archive | immutable accepted/quarantined history and provenance | append/version-only store |
| `ELM-SVC-TRUST-004` | Read publication and chain-recovery API | signed actor-scoped current head, bounded contiguous pages and challenge-bound live-time refresh; no per-user/presentation input | read-optimized API/cache with no cookies/business identifier |
| `ELM-SVC-TRUST-005` | Trusted-time bundle publisher | every 15 minutes signs the controlled UTC anchor and previous-digest chain; consumers, not the publisher, store the OS monotonic reading | isolated no-egress scheduler with key handle in `OPS-KEYS` |
| `ELM-SVC-TRUST-006` | Bootstrap verifier and trust-projection publisher | verifies the embedded one-use bootstrap/SPKI/run/expiry/root/key-history contract and signs the initial plus immediate-content-change/≤15m heartbeat monotonic successor trust projections | active isolated no-external-egress single-writer scheduler; `trust-projection-signer` only |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-009` | active generated-input publish/read/paged chain recovery; future external ingest | active generated roots into core and approved consumers through `ELM-SVC-TRUST-004`; only after promotion EU/national sources through `ELM-SVC-TRUST-001` | all | no active external-source call/credential/state. Trust changes publish immediately and unchanged decision content still gets a chained successor no later than 15m. A missed heartbeat alerts, never extends/reuses old bytes; consumers fail closed at signed expiry and publisher recovers with one normal successor linked to the exact expired head. Consumer captures one current head and atomically advances only after every bounded page forms one contiguous signed profile/run chain from embedded/cached head; gap/fork/reset/wrong target/namespace/key transition/oversize/partial/stale head rejects without advancing. Future invalid source quarantines and read workloads never fall back to direct source egress |
| `CTR-031` | FULL synthetic consumer; SYNTHETIC_E2E_V1 disabled | `SVC-CATALOG` | `001`, `003`, `004` | E2E invocation rejects before call/state. FULL DEC-022/DEC-030 verifies exact namespaced schema/rulebook/profile snapshot JCS/digest binding to the existing signed release manifest; unknown, stale, conflicting or rollback input blocks use. No new catalogue signer, authoritative TS11 claim or presentation-time fetch; real-authority ingestion remains promotion-gated |
| `CTR-040` | FULL synthetic consumer; SYNTHETIC_E2E_V1 disabled | `SVC-PREG` | `001`–`004` | E2E invocation rejects before call/state. FULL DEC-030 consumes the authenticated, versioned least-data synthetic provider projection with exact owner/role/freshness binding; withdrawn, conflicting, unknown or stale input fails closed. Provider lifecycle is type-separated from credential status and TS2 receipt and never implies qualification; real-authority ingestion remains promotion-gated |
| `CTR-028` | outbound/read/recovery refresh | `SVC-VERIFIER`; `APP-VERIFIER` only for approved exact-version signed cache/local-projection reads | `002`, `003` | anchor is ES256 and profile/run monotonic-sequence chained. Recovery POST binds a fresh 32-octet challenge and exact captured anchor sequence/digest with current signer, ≤30 s monotonic round trip and 60 s proof expiry; replay/wrong challenge/head/signer, unavailable/invalid/expired/rollback/chain-break, ±5-minute skew or cache-policy failure discards tentative time/head without state advance. Presentation execution never calls it |
| `CTR-036` | bidirectional | `OPS-KEYS` | `002`, `003` | trust/time signing resolves the logical `trust-projection-signer`/`trusted-time-signer` to the exact current immutable key-version ID; unknown/non-current version or signing failure prevents publication. The one-use bootstrap signer is authorized only to `OPS-PLATFORM`, never this service. |
| `CTR-038` | outbound | `OPS-EVIDENCE` | `002`, `004` | evidence outage does not rewrite trust history |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| active generated synthetic artefact/history; future external source material | D1–D2 | active synthetic immutable archive; no external-source state | synthetic environment lifecycle; future source/history policy after promotion | generated/source signature plus archive integrity |
| publication view/cache and captured chain head/pages | D1–D2 | read store/CDN and consumer atomic cache | freshness/profile; partial page is never current state | service publication key plus consumer exact prior-head digest |
| exact run bootstrap and initial trust projection | D1 | embedded client/release input and server pin; no mutable bootstrap endpoint | bootstrap/run/release validity; public material through maximum referenced expiry | one-use `OPS-PLATFORM` bootstrap key plus current `SVC-TRUST` projection key; private bootstrap key destroyed after signing |
| trusted-time sequence and bundle | D1 | append/version-only publication state and consumer cache | refresh every 15 minutes; LOW may use an anchor for ≤24 hours, ELEVATED for ≤1 hour; HIGH is prohibited offline | ES256 `trusted-time-signer` in `OPS-KEYS`; consumer binds signed UTC to OS monotonic reading |
| quarantine/finding | D2 | security/evidence store | selected synthetic security/evidence retention ≤180 days; production incident retention `OPEN — PROMOTION ONLY` | selected auditor/security role |

## Security, privacy and failure handling

Project trust projection, one-use bootstrap, trusted-time anchor и live-refresh
proof са отделни exact `bgow-project-wire-v1` compact JWS artefacts.
`PROJECTION_TRUST` използва current immutable `key_version_id` за logical
`trust-projection-signer` и exact payload fields `profile_id`, `run_id`,
`sequence`, `issued_at`, `expires_at`, `previous_digest`, `payload_digest`,
`payload`; embedded `payload` има exact `schema_version`, `profile_id`,
`run_id`, `bootstrap_digest`, `trust_domains`, `key_history`.
`TRUSTED_TIME_SIGNED_ANCHOR` използва `trusted-time-signer` и exact fields
`profile_id`, `run_id`, `sequence`, `issued_at`, `expires_at`,
`previous_digest`. Chain namespace е artifact/profile/run; sequence 0 iff
previous digest са 64 ASCII нули, а successor е exact prior+1 и bind-ва
lowercase SHA-256 върху ASCII exact prior compact JWS. Пиннатите trust/status
standard artefacts не се преопаковат.

Bootstrap payload-ът има точно `schema_version`, `profile_id`,
`execution_overlay`, `run_id`, `generated_at`, `run_start`, `expires_at`,
`bootstrap_signer_spki_sha256`,
`initial_trust_projection_signer_key_version_id`, `trust_roots` и
`key_history`, плюс exact `initial_monotonic_chain_genesis_digests` за RP
registry, PID status snapshot и trusted-time sequence-zero JWS objects. Осемте
root rows и техните purposes са UTF-8 lexical ordered и
са exact generated root values, които се използват и в initial projection.
Verified payload-ът е единственият run-horizon authority:
bootstrap instant е exact `generated_at`, start е отделното exact `run_start`,
а `planned_environment_teardown_at` е exact `expires_at`; всички са RFC 3339
UTC seconds `Z` и `generated_at < run_start < expires_at`. Run duration-ът е
строго повече от 24 часа и най-много 30 дни след `run_start`, а preparation
gap-ът `run_start-generated_at` е най-много 15 минути. Manager-ът избира
immutable triple-а преди keys, certificates и sequence-zero objects; няма
component traffic, credential issuance или current-head publication преди
`run_start`, bootstrap signature/horizon verification и initial projection
signature. Всички `RUN_START`,
`ENVIRONMENT_TEARDOWN` и `ENVIRONMENT_TEARDOWN_PLUS_31_DAYS` в profile-а
се resolve-ват само от тези bytes, никога от local config или
service clock. In-run extension/override е забранен; по-късен horizon
изисква нов `run_id`, bootstrap, keys и artefacts. Early shutdown
изтрива identity/application state и спира issuance веднага, но запазва само
anonymous status/trust publication plane до original planned tombstone horizon,
без да пренаписва signed validity/status/retention times или да разрешава
reissuance; след
planned teardown ново issuance е забранено.
Всяка P-256 public JWK history row има само `kty=EC`, `crv=P-256`, `x`, `y`
с 32-byte base64url/no-padding coordinates. External C2SP witness Ed25519 row
има само `kty=OKP`, `crv=Ed25519` и 32-byte base64url/no-padding `x`; `y` липсва.
И за двата key class-а `alg`, `use`, `key_ops`, `kid` и extra members се
reject-ват. В payload-а, подписан в bootstrap instant-а, има точно
един `CURRENT` и нула `NEXT` за всеки covered logical key. След durable JWS write
bootstrap signer-ът унищожава private key, записва `signing_not_after` като exact
destruction time строго след authenticated `generated_at` и строго преди
`run_start`, и става
`RETIRED_VALIDATION_ONLY` с zero `CURRENT`/`NEXT`. Initial trust projection
съдържа точно тази terminal row; public material се пази до bootstrap expiry и
run/release-history validation horizon, без replacement/further operation.
Само `trust-projection-signer` изпълнява точно един scheduled rotation drill по
authenticated run timeline. Sequence-zero initial trust projection е издадена точно в `run_start` и
prepublish-ва единствения system-wide `NEXT`: successor version-а на
`trust-projection-signer`. Същата валидна `NEXT` row остава във всяка приета
projection до последния pre-cutover head. Atomic cutover е точно в
`run_start+24h`; predecessor `signing_not_after` и successor
`signing_not_before` са exact cutover instant, няма old-key signing/private
operation overlap, а successor interval-ът е строго положителен и завършва не
по-късно от planned teardown. Първата post-cutover projection може да бъде
проверена чрез prepublished `NEXT` само по изричното chain-preserving exception
правило. Injected test clock може да ускори изпълнението, но не компресира и не
пренаписва authenticated timestamps; shutdown преди cutover оставя failed
rotation evidence и никога не синтезира cutover. Всеки друг online signer има
една `CURRENT` version до teardown, без in-run replacement или backdated retired
signing. Compromise/unplanned expiry mark-ва key-а `REVOKED`, fail-ва closed,
invalidates run-а и reseed-ва целия synthetic domain в нов run. Retired public
material остава до максималния referenced expiry или безсрочно за release
history.

- Общият monotonic-chain availability contract публикува successor веднага при
  authorized decision-content change и heartbeat при unchanged content: RP
  registry, trust projection, PID snapshot и trusted-time anchor ≤15 min,
  release manifest ≤720 min. Unchanged successor има нови sequence/issued/
  expiry/previous-digest/signature с byte-identical decision content. Missed due
  time alerts and persists; старите bytes никога не се extend-ват/reuse-ват,
  consumer fail-ва closed при expiry, а recovery е един normal CAS successor,
  linked към exact expired head без reset/gap. Restart пази durable next-due и
  single-writer state; content-change/heartbeat race създава точно един successor.

- Prevent source spoofing, rollback, stale-cache acceptance, namespace/actor
  confusion and unreviewed trust-anchor injection.
- No user-specific query tracking or response variation that creates a usage graph.
- Source outage follows explicit stale/unknown policy; it never fabricates freshness.
- Trust chain recovery starts from verified embedded sequence 0 or the exact
  locally accepted head and first captures one immutable
  `(target_head_sequence,target_head_digest)`. It fetches contiguous ascending
  pages of at most 120 compact JWS objects, each ≤262,144 bytes and each page
  ≤32 MiB, with the same target pair and exact next-first sequence. The expected
  last sequence is `min(first_sequence+119,target_head_sequence)`, cut earlier
  only when adding the next complete object would exceed the byte cap; a required
  page always contains at least one object. Signature, artifact/profile/run
  namespace, sequence, prior digest and key-history transition validate over the
  complete path. Expired historical links are permitted only to authenticate
  that chain and never become current decision data; freshness is required for
  the captured current head and its decision payload. Only the final page has
  `has_more=false`, and its final object equals the captured head. Missing/
  oversize/gap/fork/reset/wrong target, partial page or stale head rejects without
  local-head advance; the prior complete accepted head remains until its own
  expiry. Expired embedded
  sequence 0 is authenticated historical genesis only, never current decision
  data; first launch waits for complete online recovery before other traffic.
- `synthetic-trusted-time-v1` refreshes every 15 minutes. Every bundle contains
  exactly `profile_id`, `run_id`, `sequence`, `issued_at`, `expires_at` and
  `previous_digest`; consumers
  compute trusted-now from signed UTC plus monotonic delta and allow at most ±5
  minutes skew. LOW is bounded to 24 hours, ELEVATED to 1 hour and HIGH never
  succeeds offline.
- Live recovery POST uses exact JCS fields `profile_id`, `run_id`,
  `client_challenge`; the challenge is base64url/no-padding of exactly 32 fresh
  OS-CSPRNG octets per attempt. Exact refresh-proof JWS fields are `profile_id`,
  `run_id`, `client_challenge`, `anchor_sequence`, `anchor_digest`, `server_time`,
  `expires_at`; the current `trusted-time-signer` binds the captured current
  anchor and expires the proof exactly 60 seconds after `server_time`. The
  client verifies chain pages with time predicates deferred, verifies the exact
  challenge/profile/run/current signer/head and ≤30-second monotonic round trip,
  tentatively seeds signed UTC plus current OS monotonic time, validates every
  deferred time/signing-interval predicate, and atomically accepts both time and
  head. Any failure/replay discards both. The endpoint is TLS 1.3 and `no-store`,
  with no auth, cookie, query/fragment, redirect or business identifier.
- Expiry, missed refresh, signing outage, invalid signature, sequence rollback,
  chain break, reboot or lost consumer monotonic state hard-fails until the
  explicit use-independent recovery above. Presentation-time code never starts
  or waits for chain/live-time refresh and never calls this service, another
  time source, status, trust or telemetry as fallback.
- No external-egress identity, source credential or fetch-worker image exists
  in the active profile. After promotion only `ELM-SVC-TRUST-001` receives that
  identity/allowlist; validator, archive and read workloads cannot inherit it.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| source-ingestion worker (`ELM-SVC-TRUST-001`) | absent/disabled in the selected synthetic profile; after promotion, no public ingress and allowlisted external egress | no active process/image/replica; future isolated scheduler identity | real-source age/retrieval target `OPEN — PROMOTION ONLY` | no active source credential/state; future exact-pinned configuration and rotation |
| active validator, synthetic archive and read API (`ELM-SVC-TRUST-002`–`004`, `006`) | private core plus profile-bounded read; no direct external egress | active synthetic service; production multi-zone topology promotion-only | selected synthetic trust projection refreshes every 15 minutes | synthetic no-backup/teardown policy; production restore and rotation promotion-only |
| trusted-time publisher (`ELM-SVC-TRUST-005`) | no public ingress or external egress; `CTR-028` signed publication only | singleton monotonic sequence writer with standby/reconciliation | 15-minute refresh; missed refresh/chain error alerts and fails closed | append-only chain reconciliation and `OPS-KEYS` rotation drill |

## Verification and traceability

Primary coverage: `SRV-009`, `WAL-016`, consumer paths in `SRV-021`/`SRV-022`,
cross-cutting controls and `ACC-006`, `ACC-007`, `ACC-013`, `ACC-030`, `ACC-032`,
`ACC-035`, `ACC-038`, `ACC-041`, `ACC-043`, `ACC-046`, `ACC-047`.
Relevant end-to-end views are `J-14` and `J-16`.

The selected-profile suite covers exact profile/run/bundle fields/signature,
  15-minute trust/time heartbeats, bounded paged recovery, captured-head/partial/fork negatives,
fresh challenge/current-signer/head binding, ≤30-second RTT, 60-second proof,
atomic time+head acceptance, LOW/ELEVATED/HIGH boundaries, ±5-minute skew,
expiry, signing outage, rollback, chain break, reboot/lost monotonic state and
proof of zero presentation-time network or telemetry calls. G1/G3 additionally prove
  the one-use bootstrap generation order, nine exact roots/purposes, strict JWK
  schema, bootstrap signer durable-write→destroy→retired terminal transition,
  zero post-transition current/next and initial-projection terminal row, initial
  signer-version lookup, embedded
SPKI/bootstrap/projection digests, release-manifest bindings, monotonic key
cutover and rejection of substitution, stale/unknown/duplicate rows or any
pre-trust network traffic.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: generated trust projection and
  `synthetic-trusted-time-v1` are published by `SVC-TRUST`; ES256 signing is via
  the `OPS-KEYS` `trusted-time-signer`, with the exact chain, refresh,
  offline-risk and failure rules above.
- `OPEN — PROMOTION ONLY`: national actor scope, real artefact pins,
  publication URI/signing authority, production freshness/stale policy and real
  source outage behavior.
- No dossier content claims Commission duties or certification authority.
