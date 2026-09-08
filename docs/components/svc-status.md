# SVC-STATUS — Status Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | status publication/read service / project-owned multi-issuer boundary |
| Target path / work package | `services/status-service/` / `WP-60` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-07`, `Q-14`, `Q-15`, `Q-22` |
| Primary contract | `CTR-010`; authority-profile input `CTR-009`; verifier dependency `CTR-028` |

## Purpose and boundary

`SVC-STATUS` publishes signed, cacheable/bulk privacy-preserving validity,
revocation or lifecycle artefacts for approved Wallet Unit, WIA/KA, PID,
attestation and provider profiles without a stable subject/credential lookup API
or presentation-triggered client event.

- **Owns:** status projection/read mechanics and profile-specific privacy controls.
- **Does not own:** semantic revocation decisions, issuer/unit lifecycle,
  certificate status or trust/validation decisions.
- **Invariant:** each status namespace has an explicit semantic owner/profile,
  anonymity-set/encoding and refresh contract; a
  generic response cannot conflate Wallet Unit, PID, attestation and provider
  status. `SVC-WUS` may return delegated work to `SVC-WP`, but never publishes
  authoritative Wallet Unit status directly.

```mermaid
flowchart LR
    WP[SVC-WP] -->|CTR-010| STATUS[SVC-STATUS]
    PID[SVC-PID] -->|CTR-010| STATUS
    ATT[SVC-ATTEST] -->|CTR-010| STATUS
    PREG[SVC-PREG] -->|FULL CTR-010 synthetic provider status; E2E disabled| STATUS
    TRUST[SVC-TRUST] -->|CTR-009 authority profile| STATUS
    STATUS -->|CTR-010 read| Wallet[Wallet apps]
    VER[SVC-VERIFIER] -->|CTR-028 read| STATUS
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-STATUS-001` | active authorized unit/PID/narrow-PoA owner update; PoA retirement additionally carries the exact status-signed retirement authorization receipt plus bound-family DPoP proof; FULL generic/PSP/provider branches; real provider/other-attestation namespace only after promotion | idempotent profile/namespace-specific status version is published; every PID transition publishes both format-list objects then atomically advances one signed shared-epoch snapshot; PoA generation retirement atomically accepts exactly 30 ordered prior indices at fixed cutover+120s without count oracle and never accepts the PoA access token in place of its receipt; namespaces disabled in the selected profile have no route/state; SYNTHETIC_E2E_V1 has no generic/PSP/provider namespace. FULL DEC-022/DEC-030 adds separately owned generic synthetic status and contract-scoped original signed PSP status inputs; parent PID/PoA namespaces and atomicity remain unchanged, and no new producer authority is inferred. FULL also accepts SVC-PREG-owned synthetic lifecycle in its distinct provider-status namespace/key; provider withdrawal is not qualification or TS2 delivery. | `SRV-010`, `SRV-016`, `SRV-017`, `SRV-020`, `SRV-021`, `SRV-024` | `ACC-005`, `ACC-032`, `ACC-033`, `ACC-039`, `ACC-044`, `ACC-046`, `ACC-052` |
| `CAP-SVC-STATUS-002` | use-independent signed artefact/cache refresh or constrained verifier read | valid/revoked/suspended/withdrawn/unknown/stale result from the exact namespace without stable subject/credential identifier, enumeration or activity oracle; a consumer commits only a complete atomically verified PID snapshot/list/trust cache epoch | `SRV-010`, `SRV-016`, `SRV-022`, `SRV-024`, `DAT-001`, `DAT-002` | `ACC-013`, `ACC-030`, `ACC-032`, `ACC-039`, `ACC-042`, `ACC-046`, `ACC-047`, `ACC-052`, `ACC-064` |
| `CAP-SVC-STATUS-003` | WIA/KA horizon, PoA lifecycle association or terminal-unit update | every fresh-per-WIA and per-KA association remains available through exact environment-teardown+31d expiry capped by status-root `notAfter`, at least 31 days after its WIA/KA issuance/presentation and strictly after maximum bound PID/PoA `validUntil`; before releasing a PoA batch, its exact WIA/KA status pair is durably associated with all 30 ordered PoA status references; confirmed invalidity or an unverifiable ≤24h upstream check atomically invalidates every unexpired associated PoA index in the same durable status outbox, and terminal-unit completion/successor admission waits for that commit | `SRV-005`, `SRV-020` | `ACC-008`, `ACC-039` |
| `CAP-SVC-STATUS-004` | owner/profile conflict or stale source | explicit failure/freshness state and security audit; no guessed status | `SRV-010`, `SEC-001` | `ACC-030`, `ACC-035` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-STATUS-001` | Owner publish API | authenticated, idempotent status updates | protected write API |
| `ELM-SVC-STATUS-002` | Namespace/profile engine | unit/PID/attestation/provider separation and privacy encoding | exact unsigned policy/profile bytes embedded in the verified release artefact and digest-bound by the signed release manifest |
| `ELM-SVC-STATUS-003` | Compact/bulk status, privacy-safe PoA association and PID-pair snapshot store | read-optimized versions/history and anonymity-set artefacts; stores each PID list JWS by exact digest, then compare-and-swap publishes one signed snapshot head over both format arrays; immediate change or ≤15m unchanged heartbeat republishes both full list sets before one CAS head | PoA association has only exact status references and lifecycle timestamps, never person/PID/credential/derivation identifiers; no subject/credential lookup or per-client activity record; one durable single-writer monotonic head/next-due per profile/run |
| `ELM-SVC-STATUS-004` | Public distribution/read API | signed cacheable list/snapshot artefacts plus uniform bounded freshness/error semantics; consumers stage complete candidates and atomically swap | CDN/cache compatible; no cookie, client ID or per-request unique payload marker |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-010` | publish/distribute/read | SVC-WP/PID/PoA owners in both profiles; FULL adds DEC-022 SVC-ATTEST generic and DEC-030 SVC-PREG provider namespaces plus original signed internal PSP inputs; FULL DEC-026 verifier-unit genuineness/status checks are wallet-side reads of the existing SVC-WP unit-status namespace; real namespaces require promotion | all | Namespaces disabled in the selected profile reject before call/state; SYNTHETIC_E2E_V1 generic/PSP/provider branches remain disabled. FULL type/owner/key separation is mandatory; PSP input is consumed as original signed status, never re-signed as project issuer authority. The following exact association/batch/retirement clauses apply only to the inherited PoA branch. Owner/profile mismatch rejects. Before any batch credential is returned, `SVC-ATTEST` durably registers one independent 16-octet OS-CSPRNG `association_id`, the exact WIA/KA status URI/index/expiry pair from the credentials bound by the consumed grant, and exactly 30 PoA rows ordered by ordinal 0…29; partial/duplicate or conflicting retry rejects, exact retry returns the committed result. Exactly at PoA cutover+120s, independently of use/lease count, fixed retirement accepts all 30 prior indices in credential-ordinal order with target `INVALID` only under the exact status-signed retirement authorization receipt and fresh bound-family DPoP proof with `ath` over that receipt; the access token is not an SVC-STATUS credential. Exact 32,768-byte padded request/response and 30 fixed ordered result rows expose no count, while already-invalid/consumed is idempotent. SVC-WP terminal command must contain every unexpired WIA/per-KA index and atomically commit them `INVALID`; completion and successor admission additionally wait until `SVC-STATUS` has atomically invalidated every unexpired associated PoA index in the same durable outbox. Omission/conflict is pending, exact binding is idempotent and publish≤15m. PID publisher first exposes all content-address-verified new mdoc/SD list JWS objects, then CAS-advances one signed snapshot head whose sequence equals both formats' `pid_status_epoch`; mixed/missing/partial/membership/digest/rollback failure never commits. Consumers retain prior complete unexpired cache or reject. Delegated `SVC-WUS` cannot publish or advance status |
| `CTR-009` | read | `SVC-TRUST` | `001`, `004` | missing/stale authority or scheme profile blocks the affected status namespace; trust input never changes the semantic owner's lifecycle state |
| `CTR-028` | read | `SVC-VERIFIER`; `APP-VERIFIER` only for approved exact-version signed cache/local-projection reads | `002`, `004` | timeout, stale cache or invalid offline profile cannot become valid/online-fresh; no direct use-triggered callback or fallback fetch |
| `CTR-035`, `CTR-036` | bidirectional | `OPS-IAM`, `OPS-KEYS` | `001`, `002` | unauthorized update/signing failure blocks publication |
| `CTR-037` | outbound | `OPS-OBS` | `004` | only thresholded aggregate/allowlisted publish health; no query key, IP/UA/TLS fingerprint, cache client or subject probe is propagated |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| compact status/version, signed PID-pair snapshot and projection | D2–D3 profile dependent | status store/cache | current mapping until teardown/max30d and purge≤24h; non-identity final tombstone/list/snapshot plus bound trust/time projection remain byte-identically public through teardown+31d; no application-domain backup/archive | semantic owner plus service signer |
| PoA lifecycle association | D2 status-only | internal status store; no external query endpoint | through maximum associated PoA `validUntil`, status publication and idempotency horizon | `SVC-STATUS`; exact WIA/KA URI/index lookup only, no person/PID/credential/derivation reference |
| owner update/security audit | D2 minimised | audit/evidence boundary | 180 дни | workload identity |
| profile/namespace config | D1–D2 | exact unsigned RFC 8785 JCS bytes embedded in the verified release artefact | current environment/profile lifecycle, максимум 30 дни; non-secret source baseline remains in version control | SHA-256 digest bound by signed release manifest; no independent profile/config signer |

## Security, privacy and failure handling

- Prevent subject enumeration, stable cross-credential correlation, differential
  responses/size/timing, unauthorized owner updates, rollback and cache poisoning.
- Logging excludes query identifiers and edge/service metadata that reconstruct
  user/credential usage. Hop-local abuse-control state is short-lived, separated
  from status content and cannot become a durable client reputation/usage key.
- Core wallet/PID release uses prefetched signed cacheable/bulk artefacts.
  Direct wallet-to-external-status fetch, per-credential endpoint and
  presentation-triggered refresh are prohibited in every profile. A future
  namespace/profile may only define a different use-independent scheduled or
  batched prefetch/cache mechanism that passes network-observer/enumeration tests.
- Active namespaces are fixed by the machine profile: signed projections refresh
  every 15 minutes, while status JWT `exp`/hard validity is at most 31 days; rollback, chain
  break, stale or unknown state. WIA, KA and single-use Proof-of-Age use
  one-bit, while the atomic PID pair uses two-bit, type-separated Token Status
  Lists under the pinned draft-14 profile. Всеки 16,384-entry list има точно
  4,096 fixed decoy indices и 12,288 allocatable indices. Decoy indices се
  избират CSPRNG-uniform без replacement преди първата publication: one-bit
  list-ът има точно 4,096 code-1 decoys, а PID list-ът — 2,048 code-1 и 2,048
  code-2 decoys, randomly permuted. Internal states са `RESERVED_DECOY`,
  `UNUSED_ALLOCATABLE`, `ASSIGNED`; decoy никога не се allocatе-ва или сочи от
  credential и е immutable до retirement. Allocation избира random само от
  `UNUSED_ALLOCATABLE` чрез atomic CAS/collision retry; unused value е 0 и index
  reuse преди teardown е забранен. При точно assignment 9,216 (75% от 12,288)
  старият list се seal-ва за allocation и се отваря един successor; останалите
  unassigned slots остават valid zero и никога не стават allocatable отново.
  Multiple lists stay type-separated. JWT protected JOSE header is exact RFC
  8785 JCS with only ordered `alg`, `kid`, `typ`, `x5c`: `alg=ES256`,
  `typ=statuslist+jwt`, `kid` is the exact current immutable key-version ID for
  the status-type logical signer, and `x5c` contains exactly one standard-base64
  DER direct status-signer leaf with the token-status root omitted. Unprotected,
  missing/extra/duplicate member, `b64`, `crit`, `jwk`, `jku`, `x5u`, root in
  `x5c`, wrong type/SPKI/logical signer/status type or network key resolution
  rejects. JWT payload requires `iss`, exact list-URI `sub`, `iat`,
  `exp`, numeric `ttl=900`, `status_list`, profile/run, exact type-specific
  logical signer `kid`, and leaf-to-root `x5c` without root. Producer use is
  allowed only for the `CURRENT` immutable key-history row. A verifier accepts
  `CURRENT`, or `RETIRED_VALIDATION_ONLY` only when JWT `iat` falls within that
  row's signing-not-before/signing-not-after interval and the JWT remains fresh
  and unexpired; `NEXT`, `REVOKED`, wrong type/key-version/SPKI/root reject.
  The signed `ttl=900` claim triggers only use-independent scheduled refresh;
  JWT `exp` and hard age over 31 days are separate fail-closed limits.

  WIA `client_status.exp` and KA `key_storage_status.exp` are not the 15-minute
  token expiry or the 15-minute cache-refresh TTL. Each is exactly environment
  teardown +31 days capped by status-root `notAfter`, is always at least 31 days
  after the corresponding WIA/KA issuance and presentation, and must be strictly after
  maximum bound PID/PoA `validUntil`; equality, a later credential end or loss
  of an unexpired unit→status association rejects the operation.
  Here environment teardown is exactly verified trust-bootstrap `expires_at`;
  `SVC-STATUS` never derives, overrides or extends it from local config/service
  time. Early operational shutdown deletes identity-domain state and disables
  issuance immediately, but retains only the anonymous status/trust publication
  plane to the original planned teardown+31d tombstone horizon and does not
  rewrite signed status/reference/retention times.

  Изричното final-tombstone exception държи `status-root-ca` и точно четирите
  distinct `wia-status-signer`, `ka-status-signer`, `pid-status-signer` и
  `poa-status-signer` certificate/key intervals от exact `run_start` до
  planned teardown+31d, maximum 61 days. При exact teardown RFC 3339 second
  service-ът има authorization за точно един final set и никаква друга private
  operation: една transaction freeze-ва allocation, задава `INVALID` на всеки
  assigned WIA/KA/PID-mdoc/PID-SD-JWT/PoA index, оставя fixed decoys неизменни,
  изгражда всички exact status JWT bytes с `iat=teardown`,
  `exp=teardown+31d`, `ttl=900` и една final same-epoch PID-pair snapshot, после
  commit-ва един publication outbox. Обектите стават current само като
  част от final SVC-TRUST compare-and-swap projection, issued at exact teardown
  и expiring teardown+31d, която digest-bind-ва целия status set, final PID
  snapshot и final trusted-time anchor. Missing/unfetchable/partial preparation не
  advance-ва current head; consumer commit-ва целия candidate atomically или
  пази prior complete unexpired snapshot. След commit private custody е
  policy-sealed без signing operation и се унищожава при tombstone expiry;
  read path-ът връща byte-identical stored final bytes без resigning до expiry.
  Allocation, issuance, reactivation и nonidentical successor/republish след
  teardown reject-ват. Subject/index mapping не е нужен за publication и се
  изтрива до 24h. Early operational shutdown изтрива identity data веднага, но
  пази само anonymous list bits, четирите signers и publication outbox до
  original planned teardown и final +31d horizon. Ако exact teardown signature
  second бъде пропусната, няма backdating: run evidence и final status
  availability fail-ват closed.

  При initial PoA predicate false/unknown `SVC-WP` остава authoritative
  owner на exact `CTR-010` WIA client-status и per-KA key-storage-status
  invalidation outbox-а. SVC-PID подава само една idempotent cleanup
  command и чака committed receipt преди terminal response-а; то не
  става status owner и не пише direct outbox row. Тъй като batch няма,
  PoA association/status indices не са създадени; exact same cleanup binding е
  idempotent, а conflict/partial WIA/KA invalidation не дава receipt.

  Each PoA batch association is durable before any of its 30 credentials can be
  returned. Its exact fields are `profile_id`, `run_id`, independent base64url
  16-octet `association_id`, WIA and KA status URI/index/expiry, ordered
  `proof_of_age_status_references`, `created_at` and `expires_at`; each ordinal
  0…29 row contains only `credential_ordinal`, `list_uri`, `status_index` and
  `credential_valid_until`. Partial/duplicate rows and storage of a person, PID,
  credential or derivation reference reject. `SVC-STATUS` checks the exact
  internal WIA/KA URI+index pair at most every 24 hours, with no external or
  presentation-time fetch. Confirmed invalidity of either source, or a missed or
  unverifiable deadline, atomically marks all unexpired associated PoA indices
  `INVALID` in the same durable status outbox transaction. Retries are
  idempotent; neither batch release nor terminal-revocation completion may
  precede the corresponding durable association/invalidation commit.

  PoA prior-generation retirement е едно fixed `CTR-010` действие точно 120 s
  след cutover, не per-item callback/outbox. Request-ът носи всичките 30 status
  indices ordered by credential ordinal и target `INVALID`; response-ът има
  exactly 30 ordered result rows без summary/count и already-invalid/consumed
  връща idempotent fixed row. И двете тела са exact 32,768-byte `bgow-pad-v1`
  message classes в HTTP/2 cover profile: exact release-bound endpoint
  `status.bg-open-wallet.test/proof-of-age/v1/{22-character-run_id}/prior-generation-retirements`,
  separate exact request/response ordered headers, 16,384-byte DATA frames и
  response at 5,000–5,100 ms inclusive. След fixed 120 s barrier-а exchange-ът
  отваря нова non-coalesced/non-multiplexed TLS connection с exact one
  HTTP/2 stream и я затваря след response-а; request-ът носи
  `Authorization: DPoP <exact status-signed retirement authorization receipt>`
  и fresh RFC 9449 proof от bound family key с `ath` върху exact receipt-а.
  PoA access token не се приема от SVC-STATUS. Това е шестата daily connection
  след nonce, WIA+KA, token, grant и standard Credential Endpoint request, а
  admitted-true initial bootstrap има точно пет и
  няма retirement.
  Application-level oracle не твърди fixed HPACK block или TCP/TLS record shape.
  Преди processing service-ът durably bind-ва точно `profile_id`, `run_id`,
  `generation_id`, ordered 30 status references и target `INVALID`. Един atomic
  commit записва всичките 30 invalid transitions, status-publication outbox и
  exact padded response преди success. Precommit failure оставя exact binding
  pending/retryable без partial success; crash/timeout/lost response след commit
  replay-ва byte-identical response body без нов transition/outbox row, докато
  всяка HTTP retry заявка носи same padded body и fresh DPoP auth/proof headers.
  Same binding
  се пази through confirmation+24h; conflicting binding за generation reject-ва.
  HTTP replay се допуска само преди teardown с exact receipt и matching
  token-family DPoP key;
  at/after teardown access е terminal `GONE`, независимо че binding/response
  bytes се пазят за idempotency/audit horizon-а. New transition/issuance е
  забранено.
  Client recovery е само на първата UTC 5-minute boundary strictly after
  cutover+120s trigger и всяка следваща до confirmation или teardown. Докато
  няма confirmation, всяка PoA presentation fail-ва closed и всеки later daily
  batch cutover/new-generation creation е blocked; journal recovery не допуска
  stacked prior generations.

  `STATUS_PID_PAIR_SNAPSHOT` publishes immediately on authorized status-content
  change and at least every 15 minutes even when unchanged. Heartbeat first
  republishes every current PID mdoc and SD-JWT list with identical status bits,
  strictly higher `iat` and `pid_status_epoch` equal to the new snapshot
  sequence, then CAS-publishes the snapshot; mixed or partially published list
  set never becomes current. Missed heartbeat alerts and never extends old bytes;
  consumers reject at signed expiry and recovery links one normal successor to
  the exact expired head without reset or gap.

  PID lists additionally carry private `pid_status_epoch`. Exact signed
  `STATUS_PID_PAIR_SNAPSHOT` uses
  `typ=application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws`, logical
  `pid-status-signer`, and exact payload fields `profile_id`, `run_id`,
  monotonic `sequence`, `issued_at`, `expires_at`, `previous_digest`,
  `pid_mdoc_lists`, `pid_sd_jwt_vc_lists`. Each array is URI-ordered and every
  row has only `uri` plus lowercase SHA-256 of the exact ASCII compact list JWS;
  `sequence` is the shared epoch and must equal every referenced list claim.
  Empty array is forbidden while an unexpired credential of that format exists.
  Publisher makes all referenced list objects available and content-address
  verified before atomically CAS-publishing the head. A consumer stages the
  snapshot, every bound PID list and all required trust/CRLs, validates the
  complete candidate, then atomically swaps. Partial/mixed epoch, CDN race or
  crash never commits; prior complete unexpired snapshot remains usable, and no
  complete unexpired snapshot means reject.
  Synthetic RP-access and mdoc document-signer CRLs publish ≤15 minutes with
  `nextUpdate` ≤24 hours; the separate device-signing certificate CRL publishes
  ≤15 minutes with `nextUpdate` ≤60 minutes. In SYNTHETIC_E2E_V1, additional attestation/provider namespaces remain disabled;
  FULL DEC-022/DEC-030 adds two-bit generic-membership lifecycle, original signed internal PSP status and SVC-PREG-owned provider status, each separately typed/keyed.
  Unknown/stale/rollback/wrong-owner/type rejects; no PID/unit policy reuse, qualification inference or TS2-receipt substitution. Real namespaces remain promotion-gated.
- Active `SVC-STATUS` has no external fetch/mirroring worker, image, source
  credential or external egress. The core owner-publish, validator/store and
  signed read API remain active. Any external namespace worker is a separately
  reviewed promotion-only deployment and cannot be inferred from `CTR-009`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| publish API, status store and public read API | protected write/public read | synthetic single-site Compose; production HA remains promotion-only; cache/CDN compatible per privacy profile | projection/TSL refresh hint ≤15 минути, status JWT exp/hard validity ≤31 days; RP/mdoc CRL publish ≤15 минути/`nextUpdate` ≤24 часа, device-signing CRL ≤60 минути; stale/unknown rejects | no application-domain backup; exact-teardown atomic all-invalid set, final PID snapshot and final trust/time head remain byte-replayable to +31d while subject/index maps delete ≤24h; public root/leaves remain validation-valid at most 61 days, keys are policy-sealed after commit and destroyed at expiry; only non-identity static publication material survives to the signed horizon |
| external status fetch/mirroring worker | executable-absent in active; future allowlisted egress only after namespace/authority promotion | no active process/image/replica | future source freshness target `OPEN — PROMOTION ONLY` | no active credential, source cache/state or backup |

## Verification and traceability

Primary coverage: `SRV-010`, `SRV-016`, `SRV-017`, `SRV-020`, `DAT-001`, status
consumer/producer paths in `SRV-021`, `SRV-022`, `SRV-024`, `SRV-028`, and
`ACC-005`, `ACC-013`, `ACC-015`, `ACC-030`, `ACC-032`, `ACC-033`,
`ACC-035`, `ACC-039`, `ACC-041`, `ACC-043`, `ACC-044`, `ACC-046`,
`ACC-047`, `ACC-052`, `ACC-057`. Relevant views are `J-14`, `J-16`, `J-18`
and `J-20`. Additional gates use synthetic status populations to test
enumeration, response-size/timing differential, cache rollback and packet
captures proving that presentation never triggers a status request.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: exact active Token Status List, X.509 CRL,
  signed-projection freshness/failure and environment-bounded retention are
  pinned by the machine profile and `DEC-014`/`DEC-015`.
- `OPEN` only for promotion or disabled families: production issuer/provider
  namespaces, empirical anonymity-set/privacy admission, external cache/CDN
  topology and real-data history/retention.
- Status service is not the semantic lifecycle owner.

## SYNTHETIC_FULL_V1 scope

`DEC-013`/`DEC-022`/`DEC-027`/`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md)
добавят само горните synthetic branches. Parent no-route restrictions остават
E2E-only за тези additions; real authority и всички останали inactive routes
не се активират. Use-independent refresh, semantic-owner status updates,
unit/key isolation, no subject graph и no issuer phone-home се запазват.
