# APP-IOS — iOS Wallet

[← Components](README.md) · [Architecture](../architecture/README.md) · [Journeys](../architecture/journeys.md)

| Field | Value |
|---|---|
| Kind / ownership | iOS application / project-owned |
| Target path / work package | `apps/ios-wallet/` / `WP-21` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-04`, `Q-06`, `Q-11`, `Q-13`, `Q-14`, `Q-15`, `Q-20`, `Q-23`, `Q-26`, `Q-27`, `Q-29` |
| Upstream candidates | [Upstream adoption map](../upstream/README.md#candidate-component-adoption-map) |

## Purpose and boundary

`APP-IOS` е iOS Wallet Unit client със същите externally observable wallet
capabilities като Android, но със самостоятелна Apple platform assurance,
Secure Enclave/Keychain и lifecycle evidence граница.

- **Owns:** iOS UX, approved secure-key calls, encrypted local stores, protocol
  client state, wallet disclosure authorization/WYSIWYS и user-initiated external hand-offs.
- **Does not own:** issuer/source truth, RP registration, QTSP signing,
  public status, central history или certification decisions.
- **Invariant:** platform convenience APIs не се приемат автоматично като
  certified WSCA/WSCD; всяка assurance claim е profile- и evidence-bound.

```mermaid
flowchart LR
    User[User] --> IOS[APP-IOS]
    IOS -->|CTR-043| Device[iOS / Secure Enclave / approved WSCD]
    IOS -->|CTR-001| WP[SVC-WP]
    IOS -. future/disabled CTR-025; no active route .-> WUS[SVC-WUS]
    IOS -->|CTR-002/026| Issuers[SVC-PID / SVC-ATTEST]
    IOS -->|CTR-008| Verifier[APP/SVC-VERIFIER]
    IOS -. future/disabled CTR-012; no active route .-> QTSP[ADP-QTSP]
    IOS -->|CTR-017/023/042| Rights[Reporting and controller-scoped rights boundaries]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-IOS-001` | install, activation or recovery | unit stays gated until `CTR-001` confirms approved keystore/user-control challenge evidence, future-attestation-capability authorization and successful idempotent enrollment of an independent recovery method; activation accepts no credential-flow WIA/KA. Duplicate, cancelled or abandoned bootstrap remains non-operational; the app never persists/logs/exports factor secrets, and a factor available only in this unit/device cannot count as independent. FULL: DEC-013/DEC-027 core and web state flows, without native/device qualification claim. | `WAL-001`, `WAL-002`, `WAL-010`, `WAL-017`, `WAL-022`, `WAL-023`, `SRV-023` | `ACC-001`, `ACC-008`, `ACC-016`, `ACC-021`, `ACC-022`, `ACC-038`, `ACC-043`, `ACC-055`, `ACC-056` |
| `CAP-APP-IOS-002` | PID/narrow-PoA issuance/local deletion; FULL synthetic membership offer; real generic EAA only after promotion | active validated PID/narrow-PoA credential is stored or removed locally under its exact profile without implying issuer revocation. In SYNTHETIC_E2E_V1, generic EAA/PuB-EAA/QEAA offer/deferred/reissuance/catalogue paths are executable-disabled and reject before source/catalogue/issuer call or state. FULL: DEC-022 generic membership core/web flow; native secure-area execution is separately gated. | `WAL-003`, `WAL-017`, `WAL-025`, `WAL-034`, `SRV-021`, `SRV-026` | `ACC-002`, `ACC-016`, `ACC-024`, `ACC-039`, `ACC-046`, `ACC-053`, `ACC-059` |
| `CAP-APP-IOS-003` | direct native online/proximity request; FULL scoped browser/combined/intermediary/W2W/ZKP; representation remains disabled in both profiles | active trust, minimisation and fresh wallet disclosure authorization precede disclosure with no presentation-triggered control-plane/status/telemetry call. In SYNTHETIC_E2E_V1, every disabled channel has no entry point/bridge/prover/route/state and rejects before request, call or disclosure. FULL: core/web state rendering for admitted flows; unavailable native ZKP/W2W transport is UNSUPPORTED_IN_CURRENT_CONTEXT, never simulated cryptographic PASS. | `WAL-004`–`WAL-008`, `WAL-016`, `WAL-018`, `WAL-025`, `WAL-026`, `WAL-029`–`WAL-031`, `WAL-033`, `DAT-002` | `ACC-003`–`ACC-007`, `ACC-017`, `ACC-025`, `ACC-027`, `ACC-030`, `ACC-036`, `ACC-048`, `ACC-049`, `ACC-051`, `ACC-063`, `ACC-064`, `ACC-067` |
| `CAP-APP-IOS-004` | active synthetic signing or separately enabled future device-AdES/QC, QES or seal request | `synthetic-device-signing-v1` uses generated-PDF PAdES Baseline B-B and signed-manifest exactly one lane: physical Secure Enclave P-256 non-exportable key + fresh OS authorization, or synthetic-adapter opaque non-exportable-through-contract test-key handle + deterministic fresh test authorization/`NONE` assurance/production reject; there is no runtime fallback, success requires typed final validation and disabled future device-AdES/QC/QES/seal branches expose no entry point or claim | `WAL-011`, `WAL-012`, `WAL-015`, `WAL-021`, `WAL-027`, `WAL-035` | `ACC-009`, `ACC-010`, `ACC-031`, `ACC-034`, `ACC-037`, `ACC-038`, `ACC-060` |
| `CAP-APP-IOS-005` | operation, local credential deletion, selected-scope export or controller-scoped rights action | protected local history records truthful state; export requires fresh authorization and authenticated encryption without plaintext temp; rights preserve separate hand-off, partial, retained and completed receipts | `WAL-009`, `WAL-019`, `WAL-020`, `WAL-024`, `WAL-028`, `WAL-034`, `WAL-036`, `DAT-001` | `ACC-018`, `ACC-023`, `ACC-028`, `ACC-042`, `ACC-045`, `ACC-046`, `ACC-066`, `ACC-068` |
| `CAP-APP-IOS-006` | startup/update, scheduled privacy refresh and critical UX | signed use-independent cache refresh, privacy-safe telemetry, explicit backup exclusion, accessible bilingual UX and safe schema migration; active synthetic install/replace verifies exact deterministic simulator `.app.tar` bytes and safely extracts the app root before `simctl`, or verifies exact development/ad-hoc `.ipa` bytes on the qualified physical-device runner, while the `.test` manifest is policy only and never self-installs. FULL DEC-030 delivery ceiling is SwiftUI-screen web rendering over IOSWalletCore, core tests and web axe/smoke; no simulator/archive/install/platform claim from Linux. | `WAL-013`, `WAL-014`, `WAL-016`, `WAL-036`, `SUP-001`, `OPS-001` | `ACC-013`, `ACC-014`, `ACC-029`, `ACC-030`, `ACC-038`, `ACC-042`, `ACC-043`, `ACC-066` |
| `CAP-APP-IOS-007` | FULL synthetic-ts12-sca-v1 request under DEC-030; real ASPSP/PSP only after promotion | target behavior is category/type, policy, signature/encryption, exact-payload and two-factor validation; SYNTHETIC_E2E_V1 exposes no entry point, route, process or state and retains only contract/negative no-route fixtures. FULL: synthetic TS12 core/web state rendering; native factor/device assurance remains unavailable and is not counted as PASS. | `WAL-032`, `SRV-031` | `ACC-050` FULL positive/negative suite; E2E disabled gate |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-IOS-001` | Wallet shell and navigation | lifecycle-safe SwiftUI UX, accessibility and locales | iOS process; payload-free telemetry |
| `ELM-APP-IOS-002` | Secure key facade | Keychain/Secure Enclave/approved WSCD calls | Physical lane: iOS 17+, Secure Enclave P-256 and fresh OS authorization per operation; App Attest is separate. Synthetic lane: opaque handle non-exportable through contract, deterministic fresh test authorization, `assurance_claim: NONE`, production reject. Signed manifest selects exactly one; no fallback. |
| `ELM-APP-IOS-003` | Credential and protocol engine | issuance, presentation, status and policy evaluation, including durable at-most-once PoA refill epochs and crash-safe staged/active/draining pool generations. FULL: IOSWalletCore/web profile choice and typed unsupported native-proof state; no native execution or platform PASS from rendering. | encrypted device-local store plus monotonic scheduler/cutover journal |
| `ELM-APP-IOS-004` | Disclosure-authorization/signature/seal surface | wallet disclosure authorization, typed signer/entity/capacity, WYSIWYS and authorization evidence; GDPR consent appears only for an independently approved RP basis | transient render state |
| `ELM-APP-IOS-005` | Local history and rights module | history, fresh-authorized encrypted export, forensic delete, external hand-offs and `CTR-042` controller receipts | encrypted, integrity-protected local store; no plaintext export temp |
| `ELM-APP-IOS-006` | Update, cache and policy verifier | signed release, blocked version, migration and scheduled/bucketed trust/status/registry refresh gates | signed metadata cache; no use-triggered refresh |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-001` | bidirectional | `SVC-WP` | `001` | missing/ambiguous recovery-enrollment or keystore/user-control/capability confirmation, duplicate/cancel/abandon, activation-time WIA/KA or activation failure leaves the unit non-operational; no factor secret or invented unit state |
| `CTR-025` | future/disabled | `SVC-WUS` | `001` negative gate only | active invocation rejects before any call, queue or state; activation proceeds directly through `CTR-001` and never depends on `SVC-WUS` |
| `CTR-043` | local/platform boundary | `EXT-DEVICE` iOS/Secure Enclave/approved WSCD/keystore | `001`, `004`, `006` | unsupported API/profile, stale/invalid evidence, wrong app/key binding, failed user control or unapproved test/software fallback leaves the sensitive operation unavailable; private key never crosses |
| `CTR-044` | bidirectional synthetic-only | `PKG-TESTKIT synthetic-signing-ca-v1` | `004` | challenge is one-time 256-bit/5-minute and signed by the target key with domain separation over `profile_id+csr_sha256+request_id+run_id+certificate_challenge`; replay state is 24 hours, exact same binding returns the same result and conflicting binding rejects; invalid CSR/PoP/challenge/profile, returned SPKI mismatch, expired/revoked/stale status or test-root escape blocks signing; renewal requires a fresh key/CSR |
| `CTR-002`, `CTR-026` | bidirectional grant request then outbound presentation/consumption | `SVC-PID`, then `SVC-ATTEST` | `002` | `CTR-002` alone requests/receives the one-time grant with exact same-binding idempotency; `CTR-026` alone presents/consumes it for the 30-item batch. Wrong release-bound PID/PoA schema/profile, issuer/status/activation, grant binding or `bgow-pad-v1` body/header/frame/timing blocks use; neither contract substitutes for the other. FULL DEC-022 generic-membership CTR-026 is a separate immediate/deferred/batch-of-two/reissue branch; inherited PID and PoA bindings/cardinality remain unchanged. |
| `CTR-031`, `CTR-039` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | FULL SVC-CATALOG and internal synthetic PSP issuer under CTR-039; real external issuers only after promotion | `002` | SYNTHETIC_E2E_V1 rejects before call/resolver/cache/state. FULL DEC-022/DEC-030 validates release-bound catalogue snapshots and type-separated internal PSP issuance/status under synthetic-ts12-sca-v1; generic membership remains SVC-ATTEST CTR-026. Unknown/stale/rollback/issuer/profile mismatch rejects; no real issuer route or per-use fetch. |
| `CTR-006`, `CTR-008`–`CTR-010` | bidirectional/local-read | RP request plus signed registry, access-CA, trust and status artefacts | `003` | stale/unknown/revoked/embedded-policy mismatch is shown accurately and blocked/risk-gated. PID cache stages one signed pair snapshot, all exact-digest member lists and required trust/CRLs and atomically commits only a complete equal `pid_status_epoch`; mixed/partial/CDN-race state retains the prior complete unexpired cache or rejects. Control artefacts are prefetched independently with no per-use lookup/telemetry |
| `CTR-007` | future/disabled | registration-certificate schema/no-route fixture | `003` negative gate only | invocation rejects before adapter call/state; absence does not block active access-certificate/registry validation |
| `CTR-011` | transient authenticated request/result | `SVC-VAL` | `003`, `004` | typed non-success is never coerced and no signing success exists before exact `VALID`; report is not a signed reusable projection/cache and input/result follow the ≤15-minute no-backup boundary |
| `CTR-012` | bidirectional, future/conditional | qualified signature/seal boundary | `004` | absent/disabled in active V1-A; no false QES/seal success or credential-role substitution when later enabled; mandatory lost-unit notice originates from `SVC-WP`, not the app |
| `CTR-033` | SYNTHETIC_FULL_V1 synthetic TS12; SYNTHETIC_E2E_V1 disabled | `ADP-SCA`, `SVC-VERIFIER` and authorised payment RP boundary | `007` FULL; E2E negative gate | E2E invocation rejects before call/session/state. FULL DEC-030 synthetic-ts12-sca-v1 uses separate internal ASPSP/payment-RP actors, four pinned schemas and original signed type-separated PSP status; invalid category/type/schema/policy/signature/encryption, altered payload, duplicate jti, wrong holder/request/factor binding or stale/unknown status fails closed. SCA authentication is separate from simulated PSP/payment outcome; real authority remains promotion-gated. |
| `CTR-016`, `CTR-017`, `CTR-023`, `CTR-042` | outbound/user hand-off or controller-scoped request | support, DPA, RP and accountable-controller boundaries | `005` | one-time minimum-scope request; initiation/acceptance/partial/retained/processor-pending/completed remain distinct and no central rights payload is created |
| active synthetic distribution boundary | local install/update policy | `EXT-DISTRIBUTION`, qualified macOS/iOS harness | `006` | Before policy/install, every recovered exact-24h manifest sequence verifies its own ≤4MiB digest-addressed bundle: parsed Rekor C2SP origin/tree/root under distinct current P-256 type0x02 key plus ordered 2-of-3 full UTF-8 timestamped witness lines under distinct-domain Ed25519 type0x04 keys, all separate from paired project JWS keys, with exact names/IDs/versions, `issued≤integrated≤witnessed≤expires`, key/run intervals and durable quorum≤15m. Tuple XOR and explicit `KILLED` apply. Rollback resolves earliest genesis/artifact-changing tuple origin and original bundle, never later heartbeat; its full transitive closure must still be byte-identical/retrievable under the teardown+31d/last-reference rule. Simulator then accepts only exact deterministic `.app.tar` after safe extraction and `simctl`; physical accepts exact `.ipa` after Apple chain/profile/bundle/entitlement/nested-code verification. Invalid/stale/bundle/key/time/quorum/profile/digest, early-GC, blocked/below-minimum or unlisted/non-origin rollback rejects without App Store/TestFlight/self-update fallback. |

## State, data and trust

Canonical lifecycle semantics remain in [Journeys](../architecture/journeys.md).

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| wallet private keys | D4 | approved Secure Enclave/WSCD boundary | key lifecycle profile | user-controlled device boundary |
| credentials and policies | D3/D4 | encrypted local store | issuer/user lifecycle | application encryption plus device key |
| local transaction history | D3 | encrypted local store | `DEC-014` synthetic deletion tests; real-data profile pending | user export/delete controls |
| trust/status/policy cache | D1–D2 | local cache | profile freshness | signed artefact verification |
| encrypted export and local deletion receipts | D2–D3 | user-selected destination plus bounded local receipt index | expiry/controller profile | fresh user authorization; no plaintext temp, private key or returned-rights payload in receipt index |

`ELM-APP-IOS-005` реализира `synthetic-history-export-v1` само след fresh
reauthentication: RFC 7516 compact JWE с точно пет base64url/no-padding
segments, `PBES2-HS256+A128KW`, `A128GCM`, `p2c=600000`, `p2s` като
base64url/no-padding encoding на точно 16 OS-CSPRNG octets, 96-bit IV, 128-bit
tag и password с 14–128 Unicode scalar values след NFC, encoded в ≤512 UTF-8
bytes; invalid UTF-8, NUL и C0/C1 control се reject-ват. PBES2 salt input е
exact UTF-8 ASCII `PBES2-HS256+A128KW`, един `00` octet и decoded `p2s` по RFC
7518 §4.8.1.1; PBKDF2-HMAC-SHA256 извежда точно 16-octet key.
RFC 8785 JCS UTF-8/no-BOM protected header има exact fields
`alg,enc,p2s,p2c,typ,crit,profile_id,schema_version,created_at,scope_digest`,
`typ=application/vnd.bg-open-wallet.synthetic-history-export.v1+jwe`,
`crit=[profile_id,schema_version,created_at,scope_digest]` и RFC 3339
UTC-seconds-`Z` time.
`scope_digest` е lowercase-hex SHA-256 върху RFC 8785 JCS UTF-8 object с точно
`domain=BGOW_HISTORY_EXPORT_SCOPE_V1` и 1–10 000 `selected_record_ids`, които са
unique, UTF-8-lexicographically ascending и всеки е ASCII-visible 1–128 octets.
Plaintext е exact RFC 8785 UTF-8/no-BOM
object само със
`schema_version,profile_id,created_at,selected_record_ids`, а metadata
съвпада с header-а. Header/plaintext/compact-file limits са
4 096/1 048 576/2 097 152 bytes. Import първо проверява file size и exact five
segments, после decode-ва/валидира bounded header и exact
alg/enc/p2c/p2s/IV/tag преди password prompt или PBKDF2, и stream-decrypt-ва в
bounded memory без temp file. Unknown/unprotected header,
scope/order/duplicate/metadata mismatch, wrong crypto parameters/password,
tamper, oversize/resource limit или credential/private-key content се reject-ва
възможно най-рано; iOS temp/share/cache/SwiftData residue не остава при никой
outcome. Mandatory KDF fixture pin-ва password/p2s/salt-input/derived-key hex
`636f727265637420686f727365206261747465727920737461706c65`,
`000102030405060708090a0b0c0d0e0f`,
`50424553322d48533235362b413132384b5700000102030405060708090a0b0c0d0e0f`,
`bb450600eef5dab9fd561d6ee79d8dd2`.

## Security, privacy and failure handling

Wallet project proofs използват exact `bgow-project-wire-v1`: PID activation
JCS payload се подписва отделно от двата target keys като compact JWS с RFC
7638 `kid` и bind-ва exact profile, base64url 16-octet `run_id`, request,
challenge, kind/predecessor и ordered pair. Receipt-ът е accepted first only за
exact locally pending profile/run/pair, има `expires_at=activated_at+24h`;
fresh same receipt е idempotent no-op, expired е historical-only/no gate lift.
`CTR-044` challenge proof е от CSR target key с отделен `typ` и
payload, който включва самия 32-byte base64url challenge. Credential/CSR
digests използват посочените exact raw bytes и lowercase hex; library JSON
order, concatenated aggregate и implicit challenge binding са забранени.

- Credential, disclosure-authorization contents and identity-derived analytics are forbidden.
- Wallet databases, credentials, history, protocol state, caches and export
  working material use the strongest approved data protection and explicit
  backup exclusion; no iCloud/default app-group sync or device backup contains
  them. Backup extraction/restore tests prove the exclusion.
- Export is selected-scope, fresh-user-authorized and authenticated-encrypted;
  cancel/share failure/expiry leaves no plaintext file. Deletion covers
  SwiftData store auxiliaries, migration/temp files, caches, thumbnails,
  pasteboard/share-provider remnants and expired encrypted exports.
- Release verification fetches the exact manifest-bound and transparency-
  bundle-bound immutable content-addressed trust capsule≤1MiB. It verifies only
  the bootstrap JWS/SPKI, initial projection, required-head sequence/digest/
  compact JWS, `created_at`, and nine exact release/log/paired-witness key IDs
  embedded there. It retrieves every intervening projection as a separate
  content-addressed object≤262 144 bytes, follows `previous_digest` backward and
  verifies the chain forward from sequence zero. Trust anchors only in an
  independently durable expected bootstrap-SPKI pin; capsule content/discovery
  never self-authenticates. Byte-identical capsule and projection-object D0
  history is indefinite; expired material authenticates historical signatures
  only and cannot authorize current policy/install/update/runtime trust.
- Presentation/history actions neither schedule nor accelerate
  status/trust/registry refresh or health telemetry. Direct issuer/status fetch
  in the presentation path is forbidden in every profile; a future profile may
  only select a different use-independent scheduled/batched signed-cache refresh.
- The synthetic OAuth callback is exact
  `https://wallet.bg-open-wallet.test/oauth2/ios/callback`. The per-run
  development-signed bundle has exact per-run app ID
  `TEAMID.bg.openwallet.synthetic.r<32-lowercase-run-hex>.wallet`, exact
  per-run regenerated/digest-bound AASA and
  entitlement `applinks:wallet.bg-open-wallet.test?mode=developer`. Developer
  Mode is enabled and AASA is fetched directly from origin without Apple CDN.
  Before OAuth the manager provisions the verified synthetic transport root in
  simulator/managed-device system trust, configures run split DNS, and proves a
  successful OS associated-domain fetch and exact link open. App-level
  `SecTrust` custom anchoring cannot satisfy that OS trust gate. Teardown removes
  system CA, split DNS, association state, developer-mode test profile and app,
  or destroys the ephemeral simulator/device.
- For the active remote OpenID4VP 300-second `request_uri`, duplicate
  pre-terminal GET is valid only when it returns the exact byte-identical JAR;
  fetch cannot regenerate key, nonce, state or time. After the first accepted
  response or expiry every GET must be fixed 410/GONE without session or
  presentation information; non-GET or changed pre-terminal bytes reject.
- During initial PID authorization, before PAR, iOS creates one fresh protected
  P-256 PoA-family DPoP key distinct from the ordinary PID transaction key. PAR
  carries exact `proof_of_age_replenishment_dpop_jkt` and fresh compact ES256
  `proof_of_age_replenishment_dpop_proof`; its exact custom `typ`, header and
  payload bind both JKTs, profile/run/client/scope, exact PAR endpoint/method,
  60-second `iat` and fresh 128-bit `jti`. Consent, PAR and authorization code
  bind both JKTs and the accepted PAR-proof digest. Token Request sends the
  ordinary RFC 9449 proof plus a fresh dedicated proof for the exact Token
  Endpoint. PID Credential requests use only the ordinary key; all PoA
  rotation/grant/batch/retirement authorization uses only the dedicated key.
  Wrong endpoint/time/JKT, replay/substitution or one key in both roles rejects;
  denied/abandoned authorization destroys the dedicated key.
- Wallet Unit activation only verifies keystore/user-control and authorizes
  future attestation capability; it never pre-issues credential-flow WIA/KA.
  Ordinary PID uses one still-valid one-process WIA for both ordered formats.
  Each format executes only target PID Nonce Endpoint → fresh nonce-bound
  single-target-key KA for the same unissued key → standard Credential Endpoint
  with one exact JWT proof. Its protected header is exactly
  `alg,typ,jwk,key_attestation`; `jwk=attested_keys[0]` is the same four-member
  `crv,kty,x,y` public object with no `alg,use,key_ops,kid`; body is exactly
  `aud,iat,nonce`, and KA/proof nonce equal the fresh `c_nonce`. One
  `invalid_nonce` may restart only that affected three-leg subflow with new
  nonce/replacement KA/proof, never PAR/token/other format. A second nonce
  error, expired WIA/access token or failure terminates and applies partial
  compensation before any wholly new authorization transaction.
- PoA initial bootstrap occurs once after PID-pair activation. Its exact order is
  a standard unprotected empty SVC-ATTEST Nonce Endpoint request and fresh
  five-minute `c_nonce` → fresh 15-minute WIA plus one KA from SVC-WP binding
  the ordered 30 fresh target keys and carrying a required `nonce` equal to that
  exact `c_nonce` → rotation of the narrow DPoP-bound refresh token and matching
  access token by SVC-PID → one-time PID derivation-grant exchange → one standard
  SVC-ATTEST Credential Endpoint request returning exactly 30 credentials in KA
  order.
  A daily epoch executes the same five legs and, after cutover+120 seconds, the
  fixed SVC-STATUS retirement as leg six. The refresh token is created by the
  initial PID authorization, remains inactive until atomic pair activation, is
  scoped only to this fixed PoA workflow, uses one separate P-256 DPoP key and
  expires exactly at planned teardown. Token rotation atomically consumes the
  predecessor and stores successor/token/exact response; a conflicting replay
  revokes the family and fails the run. Raw tokens never enter logs, backup or
  evidence. The access token is a project-private ES256 compact JWS with exact
  `typ=application/vnd.bg-open-wallet.proof-of-age-replenishment-access-token+jwt`
  and exact `iss,aud,iat,exp,jti,scope,cnf,profile_id,run_id,epoch_id` claims.
  `sub`, `client_id` and all person/account/unit/credential claims are absent;
  no RFC 9068 claim is made. iOS treats it as opaque; only release-bound
  SVC-ATTEST and SVC-PID validate it locally without introspection. SVC-STATUS
  receives only the separate status-signed retirement receipt plus bound DPoP,
  never this access token. The active
  Credential Endpoint request has exactly one `proofs.jwt`, signed by
  `attested_keys[0]`. Its protected JOSE header contains exactly
  `alg,typ,jwk,key_attestation`, with `jwk=attested_keys[0]` as the exact same
  four-member public object containing only `crv,kty,x,y` and no
  `alg,use,key_ops,kid`, and `key_attestation=<exact key-attestation+jwt KA>`;
  its body contains exactly
  `aud,iat,nonce`, and that nonce is the same fresh `c_nonce` as the KA claim.
  A separate/top-level KA, missing/different nonce or extra protected/body member
  rejects. The no-hyphen KA `typ` from the TS3 example erratum rejects. The
  non-active attestation-proof interoperability lane follows the same
  nonce-bound-KA rule. Only authenticated `age_over_18=true` admits credential
  issuance/daily scheduling. False/unknown ends terminal
  non-enrolled after four connections with one fixed padded HTTP 200 typed
  `PREDICATE_NOT_SATISFIED` response containing only `issuance_request_id` and
  no grant/reference. SVC-PID commits result+family revocation atomically,
  commands idempotent cleanup and waits for SVC-WP's durable `CTR-010` WIA/all
  per-KA invalidation receipt before returning stored terminal bytes. Same
  binding replays byte-identically without re-evaluation/cleanup. After
  authentication iOS atomically deletes all 30 target private keys, WIA, KA,
  access/refresh tokens and the dedicated DPoP key, marks non-enrolled and
  disables scheduling. Only a fresh explicit initial authorization/current PID
  decision with fresh family/WIA/KA/DPoP/keys can re-enroll. There is no pool,
  credential issuance, cutover, retirement, daily schedule, dummy credential or fake success.
  Before the first grant attempt iOS generates one fresh 16-octet base64url
  `issuance_request_id`; it never generates/sends `derivation_reference`.
  SVC-PID creates that separate reference only in the first true-predicate grant
  commit, and same-binding replay must return the stored grant/reference.
- Each leg uses its machine-profile `bgow-pad-v1` body pair in exchange order:
  nonce 16 384/16 384, WIA/KA 65 536/65 536, token rotation 65 536/32 768,
  grant 16 384/16 384, credential 65 536/1 048 576 and retirement
  32 768/32 768 bytes.
  Release-bound policy pins all six exact authorities/paths and the 22-character
  run segment. Every leg opens one new dedicated non-coalesced TLS1.3
  connection with exactly one HTTP/2 stream and then closes it: initial has
  exactly five admitted-true normal connections and daily has exactly six. Compression is
  prohibited; HPACK is literal-never-indexed/no-Huffman/table-zero and each
  message class has its exact ordered request/response headers. Protected legs
  carry the required fresh wallet-unit proof, client-attestation PoP or RFC 9449
  DPoP proof/`ath`; recovery keeps the original padded/form body but never reuses
  a request proof. The nonce exception has no auth/idempotency binding and sends
  a new empty request for a new nonce. DATA frames are 16 384 bytes except a nonzero final remainder;
  every response releases 5000–5100ms after the complete request. Only DATA
  size/count and timing are the oracle, not header-block/TLS fragmentation.
- Nonce, WIA/KA, token-rotation and grant ambiguity recover only with their exact
  UTC-minute rule and fresh required request proof where applicable, and no
  later leg starts before the prior response is authenticated and durably
  accepted. Retirement uses its UTC five-minute contract. Token Endpoint never
  accepts expired WIA/KA and committed-token replay ends at earliest first-
  request+24h, teardown, pre-rotation refresh absolute expiry, `WIA.exp` and
  `KA.exp`. A committed credential body has only its first next UTC-minute replay
  slot while access token, KA, `c_nonce` and proof (`iat+60s`) remain valid and
  nonce state is unused or identical-digest committed. An authenticated `invalid_nonce` response permits at most
  one complete five-leg restart and only when it proves no credential/status/
  grant-consumption commit. Before returning it SVC-ATTEST terminalizes the old
  request and obtains durable SVC-PID old-grant terminalization plus SVC-WP old
  WIA/KA invalidation. iOS then destroys the old 30 keys, nonce, WIA, KA, access
  token, grant and proof, retains only the current successor refresh token and
  dedicated family DPoP key, and restarts with entirely fresh material. The five
  restart connections are outside the normal 5/6 count. A second nonce error,
  any other protocol error, old-material reuse, ambiguous recovery error or
  insufficient 150-second initial/300-second daily restart gate terminalizes
  the epoch fail-closed. A never-sent offline initial epoch is armed only for the first UTC
  five-minute boundary after verified connectivity and never sends immediately;
  a missed daily epoch is terminal and has no reconnect catch-up. Remaining-time
  gates before nonce/WIA/token/grant/credential are 150/120/90/60/30 seconds
  for initial and 300/270/240/210/180 seconds for daily; retirement additionally
  requires 30 seconds. Insufficient time terminates without the later request.
  At or after teardown no new nonce/WIA/KA/token/grant/credential/cutover/
  retirement commit is admitted. Credential Endpoint rejects expired access
  token/KA/nonce/proof; after the one slot or expiry/different binding fixed
  terminal fails the run, deletes raw response and invalidates committed-
  unclaimed credentials. There is no recovery endpoint or 24h credential replay,
  and token idempotency never revives expired WIA/KA. Low
  watermark, presentation, reconnect, reboot and wall-clock
  changes neither reveal pool use nor create an extra send.
- Every `CTR-026` attempt durably binds exact profile/run/grant `jti`, ordered
  key-set digest and 30 canonical public keys. Server phases are `PREPARED`
  exact credential/status/padded-response bytes, durable status association,
  then one atomic receipt/30-credential/exact-response/grant-consumed commit.
  Same binding may replay the byte-identical committed padded response at most
  once at the first UTC-minute boundary strictly after the ambiguous attempt,
  only while the access token, KA, `c_nonce` and original credential proof
  (`iat+60s`) all remain valid. The nonce is unused or committed only to the
  identical request digest; a conflicting binding rejects. The iOS retry
  resends only the exact original padded body with a fresh matching DPoP proof
  and creates no new credential/status/grant-consumption commit. Precommit
  grant expiry terminates the staged attempt, destroys its target keys and
  waits for the next fixed epoch. A missed replay slot, expiry, nonce
  divergence or exhausted ambiguity fails the synthetic run, blocks PoA
  presentation and requires server invalidation of every committed-unclaimed
  batch before target-key destruction; raw credential-response bytes are
  deleted and only non-identity receipt digests remain. Immediate, later,
  adaptive and pool-state retries, a separate recovery endpoint and 24-hour
  credential replay are prohibited.
- A received PoA batch is `STAGED` with monotonic run-scoped `uint64`
  `generation_id` starting at 1 and is not selectable until all 30 credentials,
  keys, status bindings and grant receipt verify. One atomic transaction makes
  it the sole `ACTIVE` selectable generation and the prior generation
  `DRAINING`; new reservations use only active. Prior `AVAILABLE` items await
  fixed generation retirement. Existing `RESERVED` leases may finish for at
  most 120 seconds, but denial/pre-consuming failure invalidates rather than
  returning them; `CONSUMING` remains terminal-consume. Exactly at cutover+120
  seconds, `CTR-010` sends one padded ordered all-30-index `INVALID` request and
  receives 30 fixed result rows, regardless of lease/use count. Its durable
  binding is exact profile/run/generation/ordered-30/`INVALID`; SVC-STATUS
  atomically commits every transition, publication outbox and padded response.
  The binding and exact bytes may be retained internally through
  confirmation+24h, but HTTP retry/replay is allowed only before teardown.
  Ambiguous retry starts only at the first UTC five-minute boundary strictly
  after the trigger and repeats until confirmation/teardown; at or after
  teardown it receives the fixed padded terminal-gone response and no status
  commit/replay occurs. Until confirmation every
  PoA presentation and later daily cutover/new generation is blocked. Old keys
  and generation survive until every lease is terminal and status invalidation
  is durably confirmed; deletion before that, partial/duplicate outbox, two
  active or stacked prior generations, double use or retry-created cutover
  rejects. Crash recovery replays durable cutover/lease/retirement journals.
- Before any new 30-credential set is exposed, exact WIA+KA status references and
  ordered PoA ordinals `0..29` URI/index/valid-until references are durably
  registered through `CTR-010`. The association has independent random ID,
  profile/run/times and no person/PID/credential/derivation reference. Invalid
  upstream status or missed/unverifiable max-24h check cascades all unexpired
  PoA indices; incomplete registration/cascade blocks credential release or lost-unit
  completion.
- The final cache is one trust-projection-bound teardown publication set.
  Status root/four WIA/KA/PID/PoA leaves and trust/time public keys are valid
  run-start→teardown+31d/max61d. All-invalid lists keep decoys fixed; one PID
  snapshot and one trusted-time anchor share exact teardown `iat` and +31d
  expiry; one successor trust projection binds their digests with the same
  `issued_at`/`expires_at`. iOS stages projection and every bound object and
  atomically commits all or retains its prior complete unexpired cache. It
  accepts only exact stored replay afterwards, never post-teardown signing,
  mutation or non-identical successor. Identity mappings delete within 24h;
  early shutdown still requires the anonymous publication plane through the
  original signed horizon.
- Jailbreak/device compromise, backup restore, screen capture, extension/share
  boundaries, replay and rollback require iOS-specific negative evidence.
- W2W, migration, browser/combined/ZKP/payment/representation profiles and
  optional second-channel notice remain gated. Legacy/project AER remains
  optional evidence-only and cannot become a signing or validity dependency.
- `DEC-004`/`DEC-023` фиксират iOS 17+ physical-device lane със Secure Enclave
  P-256 и fresh OS authorization; App Attest остава separate evidence.
  Отделният synthetic adapter има само opaque non-exportable-through-contract
  test-key handle, deterministic fresh test authorization,
  `assurance_claim: NONE` и production reject; signed manifest избира точно една lane без runtime
  fallback. Generic Android evidence не се reuse-ва, а production/certification
  proof остава promotion gate.
- Scheduled device-certificate renewal at or below seven remaining days is
  allowed only when the current certificate does not already cover environment
  teardown; otherwise it is suppressed. The single explicit clock-injected
  early-renewal drill stages a fresh handle/CSR/certificate non-selectably,
  caps the replacement at teardown and issuer `notAfter`, and permits no second
  renewal in the run. New operations block while predecessor
  operations reach terminal state for at most 120s; remaining ambiguity aborts,
  destroys staged key and emits an orphan-revoke command. Successful local
  atomic cutover selects exactly one successor, terminalizes predecessor and
  writes its revocation-command outbox; old handle is destroyed before successor
  signing. `PKG-TESTKIT` idempotently revokes predecessor/orphan and publishes a
  fresh CRL≤15m; completion waits for it. Until then only a prior unexpired
  status cache may validate predecessor; after CRL it is `INVALID_REVOKED`, and
  B-B has no trusted timestamp from which to infer pre-revocation time. Crash
  recovery yields predecessor-only before commit or successor-only after, with
  zero selectable-handle/private-operation overlap.

BGOW-001.49 копира byte-identically authoritative `.02` MobSF row с двата G1
request/result schema path/digest чифта. Final-C physical IPA scan-ът създава
exact request, който bind-ва artifact filename/digest, iOS
qualification/toolchains locks и trusted-time proof. Request, proof, normalized
result и redaction evidence са content-addressed replay closure, докато IPA
bytes остават само на protected mTLS path.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| deterministic synthetic iOS simulator `.app.tar` | content-addressed exact uncompressed POSIX ustar bytes; verified app root is passed to manager-triggered qualified-runner `simctl` | bundle `bg.openwallet.synthetic.r<all-32-run-hex>.wallet`; no store/TestFlight | exact digest; UTF-8 name≤100/prefix≤155 unique longest slash split, path≤256/component≤100, normalized header/order/mode, no PAX/GNU, exactly two final 512-byte zero blocks/no trailing bytes; safe tree/bundle/version/build/architecture/entitlement checks | safe extract in a new empty directory with no link following; partial/invalid bytes are deleted. `.test` manifest is policy only, not self-update. |
| exact synthetic physical iOS `.ipa` | exact signed-profile device through qualified macOS runner | Apple development/ad-hoc signed in an ephemeral non-synchronizing Keychain; no App Store/TestFlight | exact stored IPA digest; one safe `Payload/*.app`; immutable BGOW-001.49 pre-sign lock binds context/toolchain, authoritative MobSF inputs, trusted `input_qualified_at`, issued AlgorithmIdentifiers, retrievable reviewed official Apple root-DER bundle, exact single-signer mobileprovision CMS, unique fully verified code/CMS certificate paths covering `[input_qualified_at, context.expires_at]`, a one-to-one run-scoped hash projection of all signed `ProvisionedDevices` with the exercised device as member, and the complete xcarchive→IPA projected code-object/entitlement set. Final-C native evidence binds a separate DSSE result with trusted time, matching qualified-device hash, archive/IPA digests, every CodeDirectory/SuperBlob/leaf/entitlement row, MobSF/install/cleanup PASS | embedded profile прави plaintext IPA protected personal-security artefact: той никога не е на public object/history path, а само per-object encrypted в `OPS-EVIDENCE`, exact runner/reviewer SPIFFE mTLS + run/digest/purpose, `private,no-store`, без cache/temp/backup/export/hold, до по-късния от teardown+31d и last manifest expiry, после delete+crypto-erasure. Public/indefinite остават digest/SBOM/provenance/redacted DSSE evidence. Runner-local roots, output/signing-time/source/result digests, signing identity, profile bytes и raw device IDs never enter the owner lock; all signing/provisioning bytes are cleaned after the bounded runner job and wallet data remains excluded from device/cloud backup |
| future production iOS application | approved production distribution channel | promotion-only | App Store/device matrix and production signing evidence required | no claim from simulator or development/ad-hoc lanes |

## Verification and traceability

All `WAL-001`–`WAL-036` apply unless an accepted profile explicitly narrows a
platform capability. Cross-cutting evidence covers `GOV-003`, `DAT-001`,
`SEC-001`, `SUP-001`, `OPS-001` and `ACC-013`, `ACC-014`, `ACC-026`,
`ACC-029`, `ACC-035`, `ACC-038`, `ACC-041`–`ACC-043`, `ACC-046`,
`ACC-048`–`ACC-051`, `ACC-053`, `ACC-055`, `ACC-056`. New end-to-end views are
`J-14`, `J-15`, `J-17`, `J-23`, `J-24`, `J-25` and `J-27`; rights/deletion
uses `CTR-042`, while device/key evidence uses `CTR-043`. Physical-device evidence includes encrypted/iTunes/iCloud-style
backup extraction as applicable, packet capture proving no presentation-triggered
phone-home, colluding-verifier transcript comparison, export cancel/wrong-key/
tamper and post-delete filesystem/share/cache inspection.
Distribution evidence additionally records the exact simulator `.app.tar`
digest and deterministic/safe-archive verification, extracted tree/bundle/
version, `simctl` clean install and replacement, blocked/below-minimum and
allowlisted/non-allowlisted rollback. The physical lane verifies exact
protected-stream `.ipa` bytes before install and records only their digest in
public/general evidence; it never copies the bytes into public release history.
It also records development/ad-hoc certificate chain, issued public-key/signature
algorithm and DER digest, profile/device scope, entitlement, nested-code and
cleanup evidence. It explicitly
asserts no App Store, TestFlight or production-distribution claim.

## Decisions, risks and deviations

- `DEC-004`, `DEC-015`, `DEC-023` и `DEC-029` затварят synthetic
  device/offline/platform/recovery semantics. `CAP-001` additionally fixes the
  deterministic simulator `.app.tar` verification/safe extraction/`simctl` and
  exact `.ipa` qualified-runner development/ad-hoc physical lanes plus
  the signed `.test` policy manifest; production App Store/TestFlight, device,
  certification и background-execution evidence остава gated.
- Identity-document provider extension remains unselected. `SYNTHETIC_E2E_V1` keeps Q-26/Q-27 disabled; FULL uses DEC-026/DEC-027 scoped core/web states,
  with actual W2W execution on the two Android KVM peers; iOS native/hardware or unmodified cross-wallet assurance is not inferred.
- Platform-specific deviations require their own ADR and independent evidence.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).

FULL не изисква native iOS archive/simulator/device qualification: таванът
е web rendering върху IOSWalletCore, без Secure Enclave/VoiceOver/platform
claim. av-lib-ios-longfellow-zkp v0.15.0 е native candidate; unavailable
proof generation се показва като typed unsupported, не fake demo PASS.
