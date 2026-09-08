# SVC-ATTEST — Generic Attestation Provider

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | credential issuer framework / project-owned candidate |
| Target path / work package | `services/attestation-provider/` / `WP-40` |
| Specification status | `DRAFT` |
| Governing decisions | `DEC-003`, `DEC-014`, `Q-01`, `Q-02`, `Q-14`, `Q-22`, `DEC-030`, `DEC-022` |
| Primary contract | planned `CTR-026`; exact active status is `CTR-010`; FULL generic/catalogue through `CTR-026`/`CTR-031` under DEC-022; E2E catalogue disabled |

## Purpose and boundary

`SVC-ATTEST` is the framework for issuing non-PID attestations. Active
`SYNTHETIC_E2E_V1` permits exactly one non-qualified project profile:
`synthetic-proof-of-age-mdoc-v1`. In SYNTHETIC_E2E_V1 every other generic domain is disabled; real EAA, PuB-EAA and QEAA
authority remains executable-disabled in both synthetic profiles until its separate authority,
rulebook and promotion gates are approved.

The dossier remains `DRAFT` because the real generic/production boundary is not
approved; that status does not reopen the exact accepted synthetic subprofile.

- **Owns:** the exact synthetic proof-of-age OpenID4VCI batch transaction,
  schema/profile binding, mdoc construction, single-use lifecycle and status;
  generic issuer-specific packaging only after that domain is approved.
- **Does not own:** PID issuance, authentic-source truth, wallet keys, RP policy,
  qualification status or an unspecified national issuer mandate.
- **Invariant:** no generic framework label implies a qualified/public-body
  status; the synthetic profile is visibly `SYNTHETIC_ONLY` and never creates
  a production, AV-blueprint-conformance or qualified-service claim.

```mermaid
flowchart LR
    Wallet[APP-AND / APP-IOS] -->|CTR-026| ATT[SVC-ATTEST]
    Profile[Release-bound local PoA profile] --> ATT
    ATT -->|FULL CTR-031 synthetic catalogue; E2E disabled| CAT[SVC-CATALOG]
    ATT --> STATUS[SVC-STATUS]
    ATT --> KEYS[OPS-KEYS]
    PID[SVC-PID predicate-grant issuer] -->|one-time ES256 grant via wallet / CTR-026| ATT
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-ATTEST-001` | machine profile plus pinned AV snapshot `3a213e8f…` | exact `eu.europa.ec.av.1`/`age_over_18` synthetic schema and lifecycle are loaded; unlisted attributes/types reject. FULL: separately load DEC-022 generic membership profile from the common catalogue; parent PoA profile unchanged. | `SRV-021`, `SRV-025`, `WAL-025`, `WAL-034` | `ACC-024`, `ACC-032`, `ACC-046`, `ACC-053` |
| `CAP-SVC-ATTEST-002` | standard empty Nonce Endpoint request first, then nonce-bound WIA/KA exchange and PID token/grant legs, followed by one DPoP-authorized standard Credential Endpoint request carrying the grant, WIA and exactly one `proofs.jwt`. WIA has no nonce claim; KA nonce equals the issued nonce and proof-body nonce; protected proof header is exact `alg`/`typ`/`jwk`/`key_attestation` and signer is `attested_keys[0]` | one fresh five-minute nonce with no request binding, then—only for authenticated `age_over_18=true`—one idempotent response with exactly 30 device-bound ≤30-day single-use mdocs. Wrong proof cardinality/member/value/signature or top-level/separate non-standard KA rejects; false/unknown ends without credential request/pool/daily schedule; source/DOB/exact-age/PID/person/account linkage and generic fallback are prohibited. FULL generic branch: separate type/key/status/routes and DEC-022 immediate/deferred/batch/reissue; exact 30-item PoA behavior remains PoA-only. | `SRV-021`, `SRV-026`, `SRV-027`, `WAL-034` | `ACC-003`, `ACC-033`, `ACC-038`, `ACC-046`, `ACC-054`, `ACC-059` |
| `CAP-SVC-ATTEST-003` | disclosure-policy-bearing credential | approved embedded policy remains bound to its non-PID attestation profile | `SRV-021`, `WAL-025`, `WAL-034` | `ACC-024`, `ACC-046` |
| `CAP-SVC-ATTEST-004` | issuance/use/revocation event | fresh unpredictable per-credential status index is published through an independently scheduled signed cache; presentation-time fetch is prohibited. FULL: separate generic status lifecycle; existing age-only pool may be consumed once by AgeAtLeast18V1 without new issuance/phone-home. | `SRV-021`, `WAL-034` | `ACC-030`, `ACC-032`, `ACC-046` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-ATTEST-001` | Exact profile loader | active: validates the release-bound local PoA profile/digest; real promotion: resolves separately approved authoritative schema/issuer/policy versions; FULL: exact shared catalogue/profile resolution for the separate generic domain. | `SYNTHETIC_E2E_V1`: embedded immutable PoA configuration, no catalogue resolver/cache/state. `SYNTHETIC_FULL_V1`: consume the exact release-bound `CTR-031` snapshot for the separate generic domain, with no presentation-time source fetch or independent catalogue signer. FULL has a process-local immutable in-memory snapshot cache loaded at startup or use-independent refresh before issuance; no durable local catalogue cache/database. Missing or stale input blocks use, with no expired-cache fallback. |
| `ELM-SVC-ATTEST-002` | Nonce and issuance API | standard unprotected zero-octet nonce requests; one-time grant/access-token validation at the one standard Credential Endpoint and exact 30-item response (PoA branch only; the FULL generic branch has its own route and cardinality). WIA/KA exchange and KA are bound to the issued nonce; its one `proofs.jwt` has exact protected `alg=ES256`, `typ=openid4vci-proof+jwt`, `jwk=<exact crv/kty/x/y-only public projection of KA attested_keys[0]>`, `key_attestation=<exact KA>`, exact body `aud`/`iat`/`nonce`, `attested_keys[0]` signature and no top-level KA | transient unused nonce/grant≤15m/no-backup plus committed-body replay state only through the first next UTC-minute slot while access token/KA/nonce/proof remain valid; no 24h credential replay |
| `ELM-SVC-ATTEST-003` | Credential builder | `eu.europa.ec.av.1` mdoc with only issuer-signed boolean `age_over_18`, exact tag-24 MSO/DS/IACA issuerAuth, ES256 device binding and coarsened identical batch timestamps. FULL: separate generic SD-JWT builder; unchanged age-only mdoc builder supplies AgeAtLeast18V1, never DOB or remote prover. | key operation via `OPS-KEYS`; OS-CSPRNG item random/status index |
| `ELM-SVC-ATTEST-004` | Lifecycle publisher | type-specific expiry/revocation/status | issuer lifecycle store |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-026` | inbound presentation/consumption | wallet apps presenting the SVC-PID grant obtained only through `CTR-002` (PoA branch); FULL DEC-022 generic membership uses its own separate branch of this contract | `002`, `003` | wrong/replayed/expired/audience-or-binding-mismatched grant, format/type/element, batch cardinality other than 30 on the PoA branch, reused/missing target key or WIA/KA proof, mixed dataset, wrong `bgow-pad-v1` body/header/frame/timing, stale evidence or ambiguous result rejects atomically; SVC-ATTEST never receives a PID credential/source/person identifier |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | `SVC-CATALOG` | `001` | E2E invocation rejects before resolver/cache/call/state; its embedded PID/RP/PoA manifest still validates locally. FULL DEC-022/DEC-030 consumes only exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest and authenticated provider projection where applicable; missing, stale, unknown, conflicting or rollback input blocks use, with no new signer, presentation-time fetch or real-authority route. The FULL consumer keeps only the process-local immutable in-memory snapshot cache from element `001`, populated at startup or use-independent refresh before issuance; it has no durable local catalogue cache/database and never uses stale cached input. |
| `CTR-003`, `CTR-004`, `CTR-032` | real generic-domain promotion only; parent PoA and FULL DEC-022 membership do not use these direct source/proofing/matching routes | `ADP-REG`, `ADP-IDPROOF`, `ADP-MATCH` | none in active PoA profile | executable-disabled for active PoA; any attempted direct source/proofing/matching lookup rejects before call or durable state |
| `CTR-010` | publish/read | `SVC-STATUS` | `004` | exact attestation-type profile is required; no generic status semantics may be assumed |
| `CTR-036` | bidirectional | `OPS-KEYS` | `002` | key/profile failure prevents signing |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| active PoA profile/schema | D1 | exact unsigned local-profile JCS embedded in the verified release artefact; no catalogue cache/state | baseline/profile lifecycle | release artifact and exact release-manifest digest binding; no independent profile/catalogue signer or external-authority claim |
| synthetic proof-of-age issuance/lifecycle | D1 synthetic | issuer store | until teardown, maximum 30 days; subject/index mappings purge≤24h, while only non-identity final status/list/snapshot/trust/time static publication remains through teardown+31d; no application-domain backup | synthetic issuer workload identity |
| consumed predicate grant payload and replay marker | D1 synthetic/transient | process memory plus opaque replay index | payload≤15m/no-backup; replay/idempotency marker≤24h, no PID/source/person/account field | SVC-PID grant signature + workload identity |
| future real domain evidence | D2–D3 | issuer store | lawful basis and per-domain retention `OPEN — PROMOTION ONLY` | approved issuer role and workload identity |
| issuer signing key | D4 | approved HSM/KMS | type-specific key policy | `OPS-KEYS` |

## Security, privacy and failure handling

Приеманият grant е само exact compact JWS/JWT от
`bgow-project-wire-v1`: per-artefact `typ`, `kid=<current immutable key_version_id
за logical pid-poa-grant-signer>`, domain
`BGOW_POA_DERIVATION_GRANT_V1`, exact claims и JCS payload. `wia_sha256` и
`ka_sha256` са върху ASCII compact JWT; target-key-set digest-ът е върху
посочения domain-separated JCS object и е 64 lowercase hex;
`derivation_reference` е base64url/no-padding на exactly 16 OS-CSPRNG octets.
Wallet-generated `issuance_request_id` е отделно fresh 16-octet value per epoch;
request binding-ът съдържа него и WIA/KA/key-set digests, но никога
`derivation_reference`. Reference-ът се генерира от SVC-PID само при първия
durable true-predicate grant commit; same-binding replay връща същите exact grant
bytes и reference без нова evaluation/reference.
Source-snapshot digest/claim или source lookup по reference са забранени. Друг
JSON order/number form, extra/missing claim, wrong key/domain/input или 30-key
ordinal mismatch се отказва преди batch issuance.

- Prevent cross-profile issuance, schema substitution, issuer-role confusion,
  key reuse contrary to profile and disclosure-policy stripping.
- Accept the only allowed `age_over_18=true` result through the exact one-time
  privacy-safe SVC-PID grant. `birth_date`, exact age, PID attribute/credential,
  source/person/account identifier and direct source lookup are prohibited.
- Wallet lifecycle is atomic `AVAILABLE → RESERVED → CONSUMING → CONSUMED`.
  `CONSUMING` commits before the first response byte. Response sent and every
  error/timeout/disconnect after first byte, ambiguous send or crash recovery
  from `CONSUMING` are terminally consumed and never retried; only denial or
  failure before `CONSUMING` returns `AVAILABLE`.
- Initial bootstrap е точно веднъж след active PID-pair activation. Всеки epoch
  генерира 30 fresh target keys и изпълнява без overlap exact saga: standard
  unprotected empty SVC-ATTEST Nonce Endpoint request/fresh five-minute
  `c_nonce` → SVC-WP fresh 15-minute WIA+KA exchange bound към exact nonce-а,
  при който WIA няма nonce claim, а KA bind-ва ordered key set и има
  `nonce=<exact c_nonce>` → SVC-PID atomic rotation на narrow DPoP-bound
  refresh/access token → SVC-PID derivation-grant exchange → един SVC-ATTEST
  standard Credential Endpoint request за 30 credentials. Daily epoch добавя retirement след
  cutover+120s. Initial PID authorization създава отделния non-exportable P-256
  DPoP key и refresh token, inactive до pair activation, scoped само към тази
  fixed PoA saga и expiring exact at planned teardown; general PID/other-
  credential refresh е prohibited. Token rotation atomically consumes prior
  token and stores successor/access-token/exact response; conflicting replay
  revokes family and fails the run. SVC-ATTEST приема new credential request само с current
  15-minute DPoP access token с exact epoch/profile/run scope, `cnf.jkt`, fresh
  RFC 9449 proof и correct `ath`. `cnf.jkt` трябва да е dedicated PoA-family
  key-ът, bootstrapped от initial PAR/Token Request; ordinary PID access token и
  authorization-transaction DPoP key reject-ват. Active credential request-ът
  има exactly one `proofs.jwt` entry, signed by `attested_keys[0]`. JOSE
  protected header-ът има exact `alg=ES256`, `typ=openid4vci-proof+jwt`,
  `jwk=<exact crv/kty/x/y-only public projection of KA attested_keys[0]>`,
  `key_attestation=<exact KA>`;
  body-то има exact `aud`, `iat`, `nonce=<exact c_nonce>`. KA nonce-ът е exact
  същият; top-level/separate non-standard KA field reject-ва. Non-active
  `attestation` lane follows the same nonce-bound KA rule. Only authenticated
  `age_over_18=true` admits batch/daily scheduling; false/unknown ends
  non-enrolled after exactly four normal connections with no pool, cutover,
  retirement, daily schedule or dummy success. Its fixed padded HTTP 200 grant
  result is `PREDICATE_NOT_SATISFIED` plus request ID and no grant/reference;
  SVC-PID revokes the family and waits for the SVC-WP-owned `CTR-010` WIA/KA
  cleanup receipt before returning it. Therefore SVC-ATTEST receives no batch
  or cleanup call for that branch; same-binding grant recovery
  never reevaluates the predicate or invokes this service.
  For an admitted batch, WIA `client_status.exp` and KA
  `key_storage_status.exp` must be exact teardown+31d, capped by status-root
  `notAfter`, at least 31 days after WIA/KA issuance/use and strictly after the
  maximum bound PoA `validUntil`. Final status/trust/time public key material is
  the explicit `run_start..teardown+31d`/maximum-61-day validation exception;
  it permits only stored-byte public verification, never post-teardown issuance
  or identity retention.
- Exact `bgow-pad-v1` request/response sizes в normal order са nonce
  16 384/16 384, WIA/KA 65 536/65 536, token 65 536/32 768, grant
  16 384/16 384, standard Credential Endpoint
  65 536/1 048 576 и retirement 32 768/32 768 bytes. Release-bound policy pins
  exact ATTEST nonce, WP WIA/KA, PID token/grant, ATTEST standard Credential Endpoint and STATUS
  retirement authorities/paths with exact 22-char run segment. Each leg uses a
  new dedicated non-coalesced one-stream TLS1.3 connection then closes: admitted-
  true initial has exactly five normal connections, daily exactly six. Message-class exact
  headers carry fresh wallet-unit proof/client-attestation PoP/DPoP proof as
  required; original padded/form recovery bodies never imply reuse of a request
  proof. The nonce exception has no authorization/idempotency binding and
  ambiguity sends a new empty request/new nonce. HPACK is literal-never-indexed/
  no-Huffman/table-zero, compression is
  prohibited, DATA frames are 16 384 except final remainder and every response
  releases 5000–5100ms after complete body. Only DATA size/count and timing are
  the oracle.
- No later leg starts before the prior response is authenticated and durably
  accepted. Nonce/WIA/token/grant ambiguity uses its exact recovery only at UTC
  minute boundaries; retirement alone uses UTC five-minute boundaries. A
  never-sent offline initial binding arms only the next UTC five-minute boundary
  after verified connectivity and never sends immediately; missed/offline daily
  epoch is terminal with no catch-up. Initial remaining-time gates before
  nonce/WIA/token/grant/credential са 150/120/90/60/30s; daily gates са
  300/270/240/210/180s plus 30s before retirement. Insufficient time terminates without
  the later request. At or after teardown SVC-ATTEST rejects every new nonce/
  batch/cutover commit. Token Endpoint rejects expired WIA/KA and committed-token
  replay ends at earliest first-request+24h, teardown, pre-rotation refresh
  absolute expiry, `WIA.exp` and `KA.exp`. Credential Endpoint rejects expired
  access token/KA/`c_nonce`/proof; identical committed-body replay is limited to
  the first next UTC-minute slot while all remain valid (proof `iat+60s`) and
  nonce state is unused or identical-digest committed. Later/expired/conflicting
  access is fixed terminal, fails the run, deletes raw response and invalidates
  committed-unclaimed credentials; there is no recovery endpoint/24h replay.
  Един authenticated padded OpenID4VCI `400 invalid_nonce` е recoverable най-
  много веднъж per epoch и само ако доказва, че няма credential/status
  association, grant consumption или batch commit. Преди error response
  SVC-ATTEST durably terminalize-ва old uncommitted request-а и command-ва
  SVC-PID old-grant terminalization и SVC-WP old WIA/KA invalidation. Client-ът
  destroy-ва old 30 private keys, WIA/KA, nonce, access token и grant, пази само
  current rotated refresh token и dedicated family DPoP key, и — само при
  recalculated ≥150s initial/≥300s daily full-restart gate — изпълнява fresh
  nonce→nonce-bound WIA/KA→token rotation→grant→Credential Endpoint с 30 new
  keys. Old material не се reuse-ва. Друг protocol error, insufficient gate,
  втори `invalid_nonce` или ambiguous recovery error terminalize-ва и cleanup-ва
  epoch-а без adaptive retry; петте restart connections са recovery, не normal
  count.
  Every epoch is independent of whether 0, 1 or all prior credentials were used.
  New generation stages all 30 bindings, cuts over atomically as sole active
  while prior drains, and old keys delete only after terminal leases and the
  exact all-30 retirement commit. Low watermark, presentation and reconnect do
  not cause network/catch-up; reboot/clock jump/duplicate fire cannot send an
  epoch twice.
- `CTR-026` durably binds profile/run/grant `jti`, ordered-key-set digest and
  exactly 30 canonical public keys. State advances through `PREPARED` exact
  credential/status/padded-response bytes, durable status association, then one
  atomic receipt+30 credentials+exact response+grant-consumed commit. Same
  binding returns the byte-identical 1 048 576-byte response only in the first
  next UTC-minute slot under the still-valid token/KA/nonce/proof and exact
  nonce-digest rule; conflict/later/expiry rejects terminally. Precommit expiry
  destroys staged target keys. An ambiguous client replays the original padded
  body with fresh required DPoP proof only in that slot. Exhaustion fails the run, blocks PoA presentation,
  invalidates committed-unclaimed state, deletes raw response bytes and yields
  terminal-gone. Each slot is one separate dedicated connection and does not
  change admitted-true normal 5/6 counts; immediate,
  adaptive or pool-state-driven retry is prohibited.
- IssuerAuth is `mso_mdoc`, MSO1.0/SHA-256/P-256 with absent
  `keyAuthorizations`/`keyInfo`, 32-byte OS-CSPRNG `IssuerSignedItem.random`,
  deterministic digest IDs and tag-24 MSO in ES256 COSE_Sign1. MSO `signed`
  and `validFrom` equal the authenticated document-signer activation timestamp;
  DS replacement within the run is prohibited. The x5chain is
  exactly one DS leaf directly under the run/profile IACA; stale/unknown DS CRL
  or `nextUpdate` beyond 24 hours rejects.
- Before returning any batch, SVC-ATTEST durably registers through `CTR-010`
  the exact grant-bound WIA+KA status refs and exactly 30 ordinal-ordered PoA
  URI/index/valid-until refs. Independent random association ID/profile/run/
  times are the only other state; person/PID/credential/derivation ref is
  prohibited. Same exact registration is idempotent; partial/duplicate/conflict
  or failed durable write releases no batch. SVC-STATUS invalidates all
  unexpired associated PoA indices on either upstream invalidity or missed/
  unverifiable max-24h check, without presentation-time lookup.
- The pinned AV snapshot supports only the bounded data-model/batch/single-use
  input. Its ZKP, remote presentation and real proofing routes are not active;
  the QR/BLE proximity profile is separately owned by wallet/verifier contracts.
- No real domain data before lawful basis, controller/processor map, inventory,
  DPIA and explicit authority are approved.
- `SRV-021` controls both the exact synthetic exception and generic issuer
  boundary. Q-22 real domain, issuer authorization, qualification and source
  profiles remain `OPEN — PROMOTION ONLY` and do not block the synthetic proof-of-age slice.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| synthetic PoA issuer plus FULL DEC-022 membership branch; SYNTHETIC_E2E_V1 generic plug-in disabled | wallet-facing synthetic endpoint; real domain adapters disabled | isolated worker; deterministic non-security fixtures only, runtime security randomness from OS CSPRNG; production HA `OPEN — PROMOTION ONLY` | PoA branch batch=30, fail-closed cardinality/grant/single-use and scheduled-status gates (the FULL generic branch has its own cardinality/lifecycle); общите active synthetic engineering targets са в `docs/delivery/operations.md` | no application-domain backup; environment-local ES256 keys |

## Verification and traceability

Controlled coverage includes `SRV-021`, `SRV-025`–`SRV-027`, `CTR-004`,
`CTR-026`, `CTR-031`, `CTR-032`, `ACC-003`, `ACC-024`, `ACC-030`, `ACC-032`,
`ACC-033`, `ACC-035`, `ACC-038`, `ACC-041`, `ACC-042`, `ACC-046`,
`ACC-053`, `ACC-054`, `ACC-059`. End-to-end views are `J-14`, `J-18` and `J-19`.
The active synthetic profile is fully defined by the machine profile and pinned
AV snapshot; all real domain-specific profile/source mappings remain
`OPEN — PROMOTION ONLY`.

## Decisions, risks and deviations

- `ACCEPTED_SYNTHETIC_ONLY`: `synthetic-proof-of-age-mdoc-v1`, ISO mdoc
  `eu.europa.ec.av.1`, boolean-only `age_over_18`, batch 30 and single use.
- `OPEN — PROMOTION ONLY`: Q-22 real domain/issuer authority, additional formats, real source
  adapters, qualification/public-body status, legal retention and contracts.
- This dossier must not be cited as evidence that any issuer is qualified.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).

Generic membership има separate standard Credential Endpoint/profile и
issuer key/status namespace по `DEC-022`; не използва PoA grant или PID
source/keys. PoA точните clauses остават само за age-only batch-а; remote
AgeAtLeast18V1 consumer не прави нов issuer/pool-refresh call.
