# SVC-PID — PID Provider

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | project-owned synthetic PID issuer; real PID Provider mandate remains Q-01/G5 admission |
| Target path / work package | `services/pid-provider/` / `WP-40` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-05`, `Q-06`, `Q-07`, `Q-14`, `Q-24`, `Q-29` |
| Primary contracts | `CTR-002`–`CTR-004`, `CTR-010`, `CTR-013`; FULL synthetic / SYNTHETIC_E2E_V1 disabled `CTR-032` |

## Purpose and boundary

`SVC-PID` is the authoritative PID issuance service inside the selected profile.
It coordinates synthetic proofing/source lookup for `SYNTHETIC_E2E_V1` and,
only after promotion, an approved LoA High route, canonical source lookup/matching,
wallet evidence validation, two-format initial issuance and ordinary
reissuance, activation and revocation.

- **Owns:** exact PID mdoc/SD-JWT wire mapping, initial/ordinary reissuance
  transaction, atomic pair activation/receipt, privacy-safe PoA predicate grant,
  issuer lifecycle/trigger policy and atomic PID-pair status/revocation decisions
  within the approved issuer authority.
- **Does not own:** authentic-source data, wallet unit lifecycle, device keys,
  generic EAA issuance or national identity-proofing system behavior.
- **Invariant:** both formats represent the same reviewed source record and no
  credential is issued from ambiguous/partial matching or invalid WIA/KA.

```mermaid
flowchart LR
    Wallet[APP-AND / APP-IOS] -->|CTR-002| PID[SVC-PID]
    PID -->|CTR-004| IDP[ADP-IDPROOF]
    PID -->|CTR-003| REG[ADP-REG]
    PID -->|FULL CTR-032 synthetic matching; E2E disabled| MATCH[ADP-MATCH]
    PID -->|CTR-010| STATUS[SVC-STATUS]
    PID -. CTR-013 only for enabled CAP-050 PID type .-> TLOG[SVC-TLOG]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-PID-001` | issuance request and wallet proof | LoA route, canonical-source result, WIA/KA, target wallet key, exact issuance transaction and the fresh normalized proofing result when required by the selected initial/reissuance profile validate as one purpose-bound operation | `SRV-001`, `SRV-020`, `SRV-026`, `WAL-017` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-039`, `ACC-059` |
| `CAP-SVC-PID-002` | active exact `CTR-003` synthetic source lookup; FULL DEC-030 synthetic matching; real matching only after promotion | provenance-bound `CanonicalPidRecord` or hard failure on incomplete/mismatched source input; SYNTHETIC_E2E_V1 has no matching engine, remediation process, external route or matching state. FULL DEC-030: scoped synthetic matching through CTR-032; exact MATCH bound to the same issuance transaction may continue, AMBIGUOUS/NO_MATCH/INSUFFICIENT block without manual merge. | `SRV-001`, `SRV-026`; `SRV-027` FULL branch / E2E negative gate | `ACC-002`, `ACC-042`, `ACC-054` FULL suite / E2E disabled gate, `ACC-059` |
| `CAP-SVC-PID-003` | canonical record, one exact OpenID4VCI authorization/token transaction with one one-process WIA, approved ordinary trigger or separately gated migration metadata, and two fresh target keys | ordered idempotent pair issuance through exact per-format Nonce → fresh nonce-bound single-key KA under the same WIA → Credential subflows; ordinary successor stays pending while predecessor remains unchanged, then activation atomically commits successor active + predecessor both-format invalid status outbox + opaque lineage/receipt. Lost-unit replacement invalidates predecessor before new issuance and permits no overlap. FULL DEC-027 admits metadata-triggered fresh issuance after destination activation and normal subject/source/key checks; migration is not identity proof or authority to reuse private keys. | `SRV-002`, `SRV-003`, `SRV-020`, `SRV-025`, `WAL-003`, `WAL-023` | `ACC-002`, `ACC-011`, `ACC-022`, `ACC-033`, `ACC-039`, `ACC-053` |
| `CAP-SVC-PID-004` | two target-key activation proofs; after activation, exact PoA request with wallet-generated fresh 16-octet `issuance_request_id`, WIA/KA and ordered 30-key set | one pair receipt; then true yields one five-minute ES256 `age_over_18=true` grant, while false/unknown yields fixed padded HTTP 200 `PREDICATE_NOT_SATISFIED` with only outcome/request ID after atomic family revocation and committed SVC-WP-owned WIA/KA cleanup. SVC-PID generates the separate fresh 16-octet `derivation_reference` only in the first atomic true-grant commit; request binding excludes it, and same binding replays the stored typed result without re-evaluation. No DOB/exact-age/PID/source/person/account data or source lookup; neither PID format activates separately and no identity graph is created | `SRV-002`, `SRV-021`, `WAL-017` | `ACC-003`, `ACC-016`, `ACC-046` |
| `CAP-SVC-PID-005` | issuer/user/underlying WIA/KA status event or missed ≤24h check | one semantic decision/outbox atomically updates both PID formats as `VALID`, `SUSPENDED` or terminal `INVALID`; SVC-STATUS publishes both type-separated list objects under one signed `STATUS_PID_PAIR_SNAPSHOT` epoch and consumers never commit a mixed epoch | `SRV-016`, `SRV-020` | `ACC-030`, `ACC-032`, `ACC-039` |
| `CAP-SVC-PID-006` | prepared credential artefact while the PID `CAP-050` event type is enabled | final result only after exact-hash transparency finalization; no log call when the type is disabled | `SRV-018` | `ACC-011`, `ACC-012` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-PID-001` | Issuance API | wallet-initiated auth code, PKCE/PAR/DPoP/one-process WIA client-attestation PoP and two ordered standard Nonce/KA/Credential subflows; one permitted authenticated `invalid_nonce` restart is scoped only to the affected subflow | stateless API plus transaction store |
| `ELM-SVC-PID-002` | Proofing/source coordinator | identity proof and exact synthetic source lookup; SYNTHETIC_E2E_V1 matching rejects before call/state; FULL DEC-030 invokes only transaction-bound generated matching | transient minimum provenance; E2E has no matching store; FULL raw matching input ≤15m and opaque replay marker ≤24h/no backup, no person index or manual merge |
| `ELM-SVC-PID-003` | Canonical mapper | versioned national-source-to-PID schema mapping | reviewed mapping artefact |
| `ELM-SVC-PID-004` | Credential builder | exact `pid_mdoc_v1` and `pid_sd_jwt_vc_v1` claim/type/status serialization; tag-24 MSO/ES256/DS-leaf issuerAuth | signing operation through `OPS-KEYS`; runtime random from OS CSPRNG |
| `ELM-SVC-PID-005` | Lifecycle/status worker | initial/ordinary/lost-replacement activation receipt, predecessor/successor cutover, ≤24h WIA/KA checks and one atomic both-format status outbox; it does not publish a list/snapshot head itself | issuer lifecycle/opaque-lineage store |
| `ELM-SVC-PID-006` | Predicate-grant issuer | validates wallet-owned request ID and exact WIA/KA/key set and evaluates once. True atomically generates/stores server-owned reference, `jti`, exact compact grant and consumption state. False/unknown atomically stores terminal typed result and revokes the family, commands SVC-WP cleanup, waits for its committed `CTR-010` receipt, then stores/returns the exact padded response | transient≤15m/no-backup; same live binding returns the stored grant/reference or no-grant typed result without reevaluation/duplicate cleanup; conflict rejects |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-002` | bidirectional | wallet apps | `001`, `003`, `004` | ordinary PID accepts one authorization/token transaction and two ordered exact Nonce → nonce-bound fresh single-key KA → Credential subflows under the same valid one-process WIA. One authenticated `invalid_nonce` restarts only the affected subflow with the same still-unissued key and new nonce/KA/proof; it never repeats PAR, Token or the other format. Second `invalid_nonce`, expired WIA/access token, insufficient time, mixed/reused key/KA/proof or other/ambiguous failure rejects and compensates any partial pair. Wrong pair order/digest/thumbprint/challenge, partial activation, replay, timeout/pending or idempotency conflict rejects success or leaves the whole pair pending. The PoA-grant sub-exchange is exact 16,384-byte request and response; duplicate same binding is idempotent, conflict or wrong padding/frame/header/timing shape rejects |
| `CTR-004` | bidirectional | `ADP-IDPROOF` | `001` | cancelled/failed/ambiguous/expired/wrong-audience-state-nonce-transaction proof produces no PID |
| `CTR-003` | bidirectional | `ADP-REG` | `001`, `002` | partial/stale or issuance-transaction/key-mismatched exact synthetic source result fails closed |
| `CTR-032` | FULL synthetic / SYNTHETIC_E2E_V1 disabled | `ADP-MATCH` | `002` FULL / E2E negative gate | E2E rejects before call/state. FULL synthetic-cross-border-match-v1 accepts exact MATCH only; NO_MATCH/AMBIGUOUS/INSUFFICIENT, wrong actor/purpose, stale provenance or endpoint failure blocks issuance. No manual result/merge, stable identifier or real-source route; real matching remains promotion-gated |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | `SVC-CATALOG` | `003` | E2E invocation rejects before resolver/cache/call/state; its embedded PID/RP/PoA manifest still validates locally. FULL DEC-022/DEC-030 consumes only exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest and authenticated provider projection where applicable; missing, stale, unknown, conflicting or rollback input blocks use, with no new signer, presentation-time fetch or real-authority route. |
| `CTR-010` | publish/read | `SVC-STATUS` | `001`, `005` | one owner command must cover both format transitions; partial/mixed command stays pending/non-success. SVC-STATUS returns/publishes one signed snapshot epoch binding all current mdoc/SD list JWS digests; mixed/missing/unpublished epoch never becomes issuer or consumer success |
| `CTR-013` | outbound | `SVC-TLOG` | `003`, `006` | when PID transparency is enabled, no successful issue result precedes finalization; when disabled, the issuer neither calls nor waits for the log |
| `CTR-036` | bidirectional | `OPS-KEYS` | `003` | key/algorithm/policy failure prevents signing |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| issuance/reissuance transaction and predecessor/provenance linkage | D3 | issuer transaction store | `DEC-014` synthetic schedule; real issuance policy pending G5 | workload identity; field encryption |
| canonical mapping version | D1–D2 | exact unsigned RFC 8785 JCS policy/profile bytes embedded in the verified release artefact | baseline/change control | SHA-256 digest bound by the signed release manifest; no independent mapping/config signer |
| PID lifecycle/status decision and both-format outbox; signed list/snapshot projection | D2–D3 | issuer store / SVC-STATUS store | issuer policy and maximum referenced status expiry | SVC-PID semantic authority / `pid-status-signer` publication custody in SVC-STATUS |
| PID signing key | D4 | HSM/KMS boundary | key policy | `OPS-KEYS`; no plaintext export |

## Security, privacy and failure handling

Project-only activation и PoA-grant artefacts са exact
`bgow-project-wire-v1`, не library-default JSON. Activation proofs са два
compact JWS-а върху идентичен JCS payload, с target-key RFC 7638 thumbprint в
`kid`; ordered-pair digest е domain-separated JCS aggregate в mdoc/SD-JWT
ред. Identical proof payload-ът bind-ва exact `profile_id`, base64url/no-
padding 16-octet `run_id`, issuance/activation IDs, challenge, activation kind,
opaque predecessor reference и ordered pair digest;
receipt-ът използва `pid-activation-receipt-signer` и включва digest-ите на
двата proof JWS-а, същия exact `run_id`, predecessor disposition,
status-outbox commit reference, `activated_at` и `expires_at=activated_at+24h`.
Wallet-ът приема само receipt за exact locally pending profile/run/
issuance/challenge/pair и двата target keys преди expiry. Първият fresh
acceptance atomically вдига gate-а, same-receipt retry до expiry е
idempotent no-op, а expired receipt остава само lineage/evidence и никога
не activate-ва/re-activate-ва. Cross-run/nonpending/conflicting receipt rejects.
PoA grant-ът използва `pid-poa-grant-signer`. Wallet-ът генерира fresh
`issuance_request_id` per epoch като base64url/no-padding exactly 16 OS-CSPRNG
octets. Binding-ът е profile/run/request ID + WIA/KA/ordered-key-set digests и
изрично не съдържа `derivation_reference`. Само след true predicate SVC-PID
генерира reference-а като отделни exactly 16 OS-CSPRNG octets и atomically
commit-ва binding digest/reference/`jti`/exact compact JWS/consumption state
before response. Same binding replay-ва stored grant/reference без new predicate
evaluation или reference; conflict rejects.
При false/unknown exact padded grant response-ът е HTTP 200,
`application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json`, и
съдържа само `outcome=PREDICATE_NOT_SATISFIED` и същия
`issuance_request_id`; grant и `derivation_reference` липсват. Body size-ът
и release window-ът са същите като при true. SVC-PID atomically commit-ва
terminal result-а и family revocation, после изпраща една idempotent exact
WIA/KA cleanup command. `SVC-WP`, не `SVC-PID`, е owner на `CTR-010`
WIA/client-status и per-KA key-storage-status invalidation outbox-а; SVC-PID
чака committed cleanup receipt преди да запише/върне terminal response-а.
Ambiguous response replay-ва same binding по fixed grant schedule и връща
byte-identical stored outcome без predicate reevaluation или duplicate cleanup.
След това се пази само SHA-256 на terminal request binding-а и typed
outcome до min(first-attempt+24h,teardown). Re-enrollment изисква new
explicit initial authorization, current PID policy decision и fresh family/WIA/
KA/DPoP/target keys.
WIA/KA са
digest-нати по exact ASCII compact JWT, а 30-key set е exact domain-separated
JCS aggregate. Source-profile snapshot digest е forbidden claim. SVC-PID пази
source evidence само protected-internal, bound към `jti`, request и random
reference; reference-ът не е source/person handle и SVC-ATTEST lookup е
забранен. Всички SHA-256 fields са 64 lowercase hex.

PoA token-rotation leg е exact 65,536-byte request/32,768-byte response към
`pid.bg-open-wallet.test/oauth/{run_id}/token`. Ordered headers носят
fresh RFC 9449 DPoP proof without `ath`, exact fresh WIA client attestation и
fresh request-bound client-attestation PoP; server DPoP nonce е disabled за този
deterministic maintenance profile. Atomic binding включва profile/run/epoch,
prior refresh-token digest, exact WIA digest и family
`dpop_jkt`. Token Endpoint никога не приема expired WIA/KA. Same padded request
body се retry-ва само на UTC minute boundaries с fresh proofs; committed
response replay е byte-identical само до earliest first-request+24h, teardown,
pre-rotation refresh absolute expiry, `WIA.exp` и `KA.exp`, след което е
terminal `GONE` и idempotency не съживява expired artefact.

PoA-grant request/response използват HTTP/2 over TLS 1.3, dynamic table size 0 и
exact `bgow-pad-v1`: ASCII `BGOWPAD1`, uint32BE inner length, exact RFC 8785 JCS
inner bytes и uninterpreted OS-CSPRNG padding до точно 16,384 bytes, без
compression. Content length и 16,384-byte DATA-frame shape са exact. HPACK е
literal never-indexed/Huffman-disabled. Release-bound versioned policy bundle-ът
pin-ва exact authority `pid.bg-open-wallet.test` и path
`/proof-of-age/v1/{run_id}/derivation-grants`, като run segment-ът е exactly
22 base64url characters decoding to 16 octets. Request headers са exact ordered
POST/https/authority/path, `Authorization: DPoP <exact access token>`, fresh
RFC 9449 DPoP proof с `ath=base64url(SHA-256(ASCII access-token bytes))`, после
content-type/content-encoding/content-length/no-store;
response headers са separate exact ordered 200/content-type/content-encoding/
content-length/no-store. Само run-id content може да варира и не зависи
от pool state; optional identity/tracing/cookie/pool header, query, fragment и
redirect са забранени. Всеки grant exchange отваря нова dedicated
non-coalesced/non-multiplexed TLS connection с exactly one HTTP/2 stream и
след отговора я затваря. Response-ът се
release-ва между 5,000 и 5,100 ms inclusive след complete request body, round
trip-ът е ≤30 s. Header-block byte length и TCP/TLS fragmentation не са oracle.
Wrong magic/length/DATA-frame/header-set/compression/inner schema/oversize не се
retry-ва до следващия permitted bootstrap/daily epoch; padding bytes никога не
се log-ват или reflect-ват. Само ambiguous valid grant exchange се retry-ва на
UTC minute boundaries със same padded body/fresh DPoP proof до 5-minute grant
expiry; после target keys се destroy-ват и epoch-ът приключва без batch.

- No best-effort identity match, natural-key URL, cross-wallet tracking or
  retention of full source responses without an approved basis.
- Proofing subject, source result and wallet-key correlation uses opaque,
  transaction-scoped references; no reusable source/person identifier or PID
  attribute is copied into a Wallet Provider account.
- Replays return the same transaction result or a safe conflict, never a second PID.
- Wallet Unit activation does not supply reusable WIA/KA. Ordinary PID first
  obtains the mdoc issuer nonce, then a fresh one-process WIA and nonce-bound
  single-key KA; that WIA authenticates PAR and Token. The mdoc Credential call
  consumes its KA, after which the SD-JWT subflow obtains its own issuer nonce
  and fresh single-key KA under the same still-valid WIA before its Credential
  call. One authenticated `invalid_nonce` may repeat only those three affected
  legs with the same still-unissued target key and fresh nonce/KA/proof. It never
  repeats authorization, Token or the already issued other format; second nonce
  failure, expired WIA/access token, insufficient time or ambiguity fails closed
  and runs partial-pair revocation/deletion compensation.
- PID lifecycle commit emits one atomic both-format outbox. The signed
  `STATUS_PID_PAIR_SNAPSHOT.sequence` is the shared `pid_status_epoch`; every
  referenced PID list carries the same claim and matching URI/exact compact-JWS
  digest. `SVC-PID` accepts/uses only a complete atomically published snapshot,
  never a mixed, missing or partially visible mdoc/SD epoch.
- Mdoc is exact `pid_mdoc_v1`/`pid_mdoc`/`eu.europa.ec.eudi.pid.1`; SD-JWT
  is `pid_sd_jwt_vc_v1`/`pid_sd_jwt_vc`/`dc+sd-jwt`/`urn:eudi:pid:1`,
  `_sd_alg=sha-256`, 128-bit salts, exact canonical mapping and only
  `iss`/`iat`/`nbf`/`exp`/`vct`/`cnf.jwk`/`status` clear; `sub`/`jti` reject.
- Mdoc issuerAuth requires MSO1.0/SHA-256/P-256, absent
  `keyAuthorizations`/`keyInfo`, OS-CSPRNG 32-byte item random, deterministic
  digest IDs, tag-24 MSO in ES256 COSE_Sign1, one DS leaf directly under the
  synthetic IACA and non-stale DS CRL (`nextUpdate`≤24h). MSO `signed` и
  `validFrom` са една и съща authenticated document-signer key-version
  activation timestamp, shared by every credential under that version — не UTC
  day/issuance time. `validUntil=min(validFrom+30d,environment teardown,DS
  notAfter,IACA notAfter)` и `expectedUpdate` липсва. Initial DS activation е
  след IACA/DS `notBefore` и преди wallet issuance; DS replacement in-run е
  забранен, а compromise/expiry fail-ва closed и reseed-ва domain-а с нов signer
  само в нов run.
  `environment teardown` тук е exact verified trust-bootstrap `expires_at`,
  paired с отделното bootstrap `run_start`; `generated_at < run_start <
  expires_at`, а duration-ът от run start е immutable `>24 часа`/≤30 дни.
  Local service clock/config не може да го derive-не, override-не или
  extend-не, early shutdown не пренаписва issued validity, а issuance
  след planned teardown е забранено.
  Issuance приема WIA `client_status.exp` и KA
  `key_storage_status.exp` само ако са exact teardown+31d, capped by
  status-root `notAfter`, поне 31 дни след WIA/KA issuance/use и strictly
  after maximum bound PID/PoA `validUntil`. Final status/trust/time public
  root/leaf/key intervals могат да покриват `run_start..teardown+31d`
  само по explicit final-publication exception и с maximum 61 days; това не
  удължава credential issuance или identity retention след teardown.
- Initial PID authorization създава PoA refresh family само ако PAR
  съдържа ordinary `dpop_jkt` плюс exact release-bound
  `proof_of_age_replenishment_dpop_jkt` и
  `proof_of_age_replenishment_dpop_proof`. Dedicated compact ES256 proof-ът
  свързва и двата JKT, exact client/profile/run/scope и PAR endpoint; accepted
  proof digest-ът и двата JKT се bind-ват в consent/PAR/authorization
  code/token transaction. Token Request-ът трябва да има ordinary RFC 9449
  DPoP proof и fresh `proof_of_age_replenishment_dpop_proof`, signed by същия
  dedicated key за exact Token Endpoint. PID access token-ът е bound към
  ordinary transaction JKT, а narrow rotating PoA refresh token family-то — само
  към dedicated JKT. Family-то е inactive до atomic pair activation и expiring
  at teardown; ordinary PID/друг scope е забранен. Wrong endpoint/time/JKT,
  proof replay/substitution или един key в двете roles reject-ват без token/
  family; failed/denied/abandoned authorization destroy-ва dedicated key-а.
  Dedicated protected P-256 DPoP key-ът е отделен от WIA,
  KA, PID/PoA credential и device-signing keys и остава само за token family-а.
  Всеки epoch token leg приема fresh 15m WIA и family DPoP proof, atomically
  consumes prior refresh token и stores successor, ≤15m teardown-capped DPoP
  access token и exact padded response. Binding-ът е exact profile/run/epoch,
  prior-token digest, WIA digest и DPoP thumbprint; KA и ordered-key digest
  не участват в token binding-а, а се bind-ват в последващия grant;
  expired WIA/KA reject-ват; same binding replay-ва response body само до
  earliest first-request+24h, teardown, pre-rotation refresh absolute expiry,
  `WIA.exp` и `KA.exp` с
  fresh DPoP/client-attestation PoP
  headers, conflict/reuse revoke-ва family и fail-ва run-а. Token bytes никога
  не влизат в logs/backup/evidence; at/after teardown и late replay връщат
  terminal `GONE`, никога new grant/issuance. Normal PoA order е exact fresh
  nonce→nonce-bound WIA/KA→token rotation→grant→standard Credential Endpoint.
  WIA няма nonce claim; KA съдържа `nonce=<exact c_nonce>`. Credential request-ът
  има exactly one `proofs.jwt`, подписан от `attested_keys[0]`; JOSE protected
  header-ът има exact `alg=ES256`, `typ=openid4vci-proof+jwt`,
  `jwk=<exact crv/kty/x/y-only public projection of KA attested_keys[0]>`,
  `key_attestation=<exact KA>`, а
  body-то има exact `aud`, `iat`, `nonce`; issued, KA и proof nonce са equal и
  top-level/separate non-standard KA field е забранен.
  Един authenticated padded `400 invalid_nonce` от Credential Endpoint може да
  terminalize-ва old uncommitted grant и да запази само current rotated refresh
  token/dedicated family key за точно един full fresh five-leg restart. SVC-PID
  не издава new grant преди durable old-grant terminalization и fresh
  nonce/WIA/KA/token rotation; insufficient deadline, друг protocol error,
  втори `invalid_nonce` или ambiguous restart fail-ват closed без adaptive retry.
- The PoA grant never exposes PID/source/person/account identity to
  `SVC-ATTEST`; it contains only the predicate result and opaque transaction/
  artefact digests needed to prevent substitution and replay.
- Issuer signing and backend custody require separate approved evidence from
  wallet WSCD assurance.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| issuance API, lifecycle worker and mapper | wallet-facing plus protected adapters | multi-zone API/workers; serialized transaction | active synthetic engineering targets са в `docs/delivery/operations.md`; production issuance/status SLO `OPEN — PROMOTION ONLY` | synthetic state няма application backup и се rebuild/reseed-ва; encrypted production restore `OPEN — PROMOTION ONLY`; key-aware rotation е задължителна |

## Verification and traceability

Primary coverage: `SRV-001`–`SRV-003`, `SRV-016`, `SRV-020`, `SRV-025`,
`SRV-026`, `SRV-027`, `WAL-003`,
`WAL-017`, and `ACC-002`, `ACC-011`, `ACC-016`, `ACC-030`, `ACC-032`,
`ACC-033`, `ACC-038`, `ACC-039`, `ACC-041`–`ACC-043`, `ACC-053`,
`ACC-059`. In `SYNTHETIC_E2E_V1`, `ACC-054` proves the disabled
`CTR-032` no-route gate; `SYNTHETIC_FULL_V1` exercises the DEC-030 synthetic positive/negative J-19 suite. Real cross-border matching remains promotion-gated.

## Decisions, risks and deviations

- `DEC-005`/`DEC-006` fix the synthetic proofing/source and `SVC-PID`/`CTR-002`
  activation path; `DEC-029` prohibits account confirmation in this profile.
  Real national proofing/authority/source contracts, LoA High evidence,
  production retention and cross-border matching remain promotion gates.
- PID format/profile claims remain gated by the pinned PID Rulebook review.

## SYNTHETIC_FULL_V1 scope

`DEC-013`/`DEC-022`/`DEC-027`/`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md)
добавят само горните synthetic branches. Parent no-route restrictions остават
E2E-only за тези additions; real authority и всички останали inactive routes
не се активират. Use-independent refresh, semantic-owner status updates,
unit/key isolation, no subject graph и no issuer phone-home се запазват.
