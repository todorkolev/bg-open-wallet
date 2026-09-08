# Интерфейси и договори

[← Архитектура](README.md) · [Wiki начало](../README.md) ·
[Външни системи](../integrations/README.md) · [Потоци →](journeys.md)

Тази страница е единственият каноничен каталог на външните протоколи и
вътрешните service contracts. Конкретните версии и cryptographic options се
активират само чрез exact stage projection в
[conformance profile](../../baseline/conformance-profile.md).
`SYNTHETIC_E2E_V1` е approved engineering projection; pilot/production
projection остава `PENDING`.

За project-defined JSON artefacts в `CTR-002`, `CTR-005`, `CTR-009`,
`CTR-021`, `CTR-026`, `CTR-028`, `CTR-038` и `CTR-044` wire truth е exact
`bgow-project-wire-v1` от machine profile-а: RFC 8785 JCS UTF-8/no BOM,
compact embedded JWS с JCS protected header от точно `alg=ES256`, exact
purpose-bound `kid` и per-artefact `typ`, base64url без padding, P1363
64-byte `R||S` и high-S rejection. SHA-256 е 64 lowercase hex символа без
prefix; raw wire, JCS payload и ASCII compact-JWS inputs са отделни, а ordered
hashes са domain-separated JCS aggregates. Evidence/audit използват exact JCS
payload в standard DSSE v1/PAE envelope. Пиннатите WIA/KA, DPoP, Status List
JWT, mdoc/ReaderAuth, JAR, CRL/PDF, DSSE envelope и transparency wire formats
не се предефинират.

Точно пет project JWS artefacts използват общ run-scoped monotonic-chain
contract: `PROJECTION_RP_REGISTRY`, `PROJECTION_TRUST`,
`RELEASE_SIGNED_MANIFEST`, `STATUS_PID_PAIR_SNAPSHOT` и
`TRUSTED_TIME_SIGNED_ANCHOR`. Namespace е exact artifact/profile/run; genesis е
`sequence=0` iff `previous_digest` са 64 нули, а successor е prior+1 и bind-ва
SHA-256 на ASCII exact prior compact JWS. Recovery първо capture-ва current
head чрез exact compact-JWS response ≤262 144 bytes. И петте current heads
имат `expires_at=issued_at+24h`. Authorized decision-content change издава
successor незабавно; unchanged content пак издава нов chained heartbeat не
по-късно от 15 min за RP/trust/PID-status/time и 720 min за release. PID
heartbeat republishes двата complete list sets с new epoch преди snapshot CAS;
release heartbeat става current само с new Rekor checkpoint binding и new
2-of-3 witness bindings. Missed heartbeat не удължава/reuse-ва старите bytes:
consumer fail-ва при signed expiry, а recovery е normal chained successor.
Recovery fetch-ва byte-aware exact JCS pages от ≤120 contiguous objects, всеки
≤262 144 bytes и page ≤33 554 432 bytes, от trusted genesis или exact local
head, като every page е bound към същия captured target.
Expired links удостоверяват само historical chain и никога current decision
data; partial/gap/fork/reset/cross-run/stale head не advance-ва local state. След
complete trusted-time recovery live refresh POST-ва profile/run и fresh
32-octet OS-CSPRNG challenge и приема само `CURRENT` signer proof, bound към
challenge/current anchor sequence+digest/server time, ≤30-second monotonic RTT
и 60-second proof validity. Този control-plane traffic е use-independent и не
е допустим в presentation path.

```mermaid
flowchart LR
    Wallet[Wallet] -->|OpenID4VCI| PID[PID Provider]
    Wallet -->|OpenID4VP / HAIP / SD-JWT VC| RP[Relying Party]
    Wallet -->|ISO 18013-5| Reader[Proximity reader]
    Wallet -->|CSC API v2| QTSP[QTSP adapter]
    Producer[Project service A] -->|OpenAPI 3.1 + mTLS| Consumer[Project service B]
    Producer -->|CloudEvents schemas| Events[Event consumers]
```

## Contract register

Това е удобен за преглед control plane за project-controlled runtime, adapter,
shared-package и platform границите. `Artifact`
стойност с префикс `planned:` е целеви path, не твърдение, че schema/API вече
съществува. Exact versions и algorithms идват само от
[conformance profile](../../baseline/conformance-profile.md); `BLOCKED` contract
не се имплементира по предположение. Data class-овете са дефинирани в
[security модела](security-and-privacy.md#класификация); location правилата са в
[съседния contract](security-and-privacy.md#data-location-contract).

Каноничната `Status` колона е specification/planning state и остава immutable
по време на implementation campaign; тя е отделна от profile-qualified
executable readiness и evidence status:

- `PLANNED` — boundary е идентифицирана, но няма reviewed artifact;
- `PENDING PIN` / `PENDING AUTHORITY` — липсва exact profile или competent
  external owner/route;
- `BLOCKED` — посочен governing decision не е приет за нито един допустим scope;
- `READY` — canonical row вече има owner, reviewed artifact, exact profile и
  contract tests. За immutable campaign snapshot еквивалентният executable
  verdict се носи от G1 contract-readiness manifest-а, без да се rewrite-ва
  тази колона.

Преминаване към `READY` изисква всички изброени gates, не само schema файл.
Readiness е profile-qualified: G1 може да направи contract `READY` за exact
`SYNTHETIC_E2E_V1`, докато real provider/authority projection остава
`PENDING AUTHORITY`. Това не е simulator bypass — reviewed artifact, owner,
profile digest и passing portable contract tests са задължителни и се записват
в versioned schema под
`packages/contracts/readiness/contract-readiness/v1/` и exact instance
`packages/contracts/readiness/synthetic-e2e-v1.json`.

Manifest-ът pin-ва `bgow-canonical-input-set-v1`, canonical snapshot digest и
собствения schema/profile digest. Schema-та има две отделни collections; status
от едната никога не се overload-ва като status от другата:

1. `contracts[]` съдържа точно по един entry за всеки `CTR-001`–`CTR-044` с
   `contract_id`, digest на exact canonical row, owning component,
   `active_profile_invoked`, implementation artifact URI/version/digest, exact
   execution profile/digest, compatibility baseline, `required_reviewer_role`,
   immutable candidate contract-test evidence и `execution_disposition` от `READY`,
   `SPEC_FROZEN`, `DISABLED_GATE`, `PROMOTION_BLOCKED`. Всеки contract, invoked
   от G2/feature task, има `active_profile_invoked=true` и ТРЯБВА да е `READY`;
   всички artifact/profile/test fields са non-placeholder и digest-bound.
   `SPEC_FROZEN` е само за unresolved execution option/schema/decomposition или
   missing executable input. Canonical future-only boundary остава
   `DISABLED_GATE` с executable no-route evidence или `PROMOTION_BLOCKED` с
   exact accepted-overlay/promotion trigger.
2. `external_standard_dispositions[]` съдържа точно по един entry за всеки
   standard, referenced от selected machine profile или active canonical
   contract: `standard_id`, exact designation, sorted unique
   `impacted_contract_ids`, `implementation_disposition` от
   `LOCKED_PROJECT_PROFILE`, `SPEC_FROZEN`, `DISABLED_GATE`, отделен
   `promotion_disposition` от `READY`, `PROMOTION_BLOCKED`, `NOT_APPLICABLE`,
   controlled-artifact checksum/status, exact project-profile digest, reason,
   required evidence и `required_reviewer_role`. `LOCKED_PROJECT_PROFILE` е
   допустимо само когато machine profile exhaustively задава всички invoked
   options, contract suite ги проверява и release/evidence забраняват external
   conformity claim. Липсващ execution choice/input е `SPEC_FROZEN`; липсващ
   licensed normative artefact при otherwise exhaustive project profile е
   `PROMOTION_BLOCKED`, не втори contract status.

Manifest-ът е candidate assertion и не може да съдържа бъдещия review на
собствения си commit. `READY` става effective за downstream dependency едва
след fresh campaign review `PASS` върху exact G1 candidate и отделния
evidence-bearing G1 `Done` task commit; manifest-ът bind-ва parent/source
lineage, candidate artifact/test digests и изискваната reviewer role, а exact
reviewed SHA/verdict остава в Backlog Final Summary. Missing/duplicate CTR или
standard entry, row/snapshot drift, unknown artifact, owner/required-role
conflict, unsorted/unknown impacted contract, unexplained placeholder,
failed/mutable evidence или invoked non-`READY` contract fail-ват G1/G2/G3. За
ISO 18013-5 active project QR/BLE contracts са `READY` само срещу
exact machine profile/project suite, standard entry е
`LOCKED_PROJECT_PROFILE + PROMOTION_BLOCKED` с `artifact_checksum=PENDING`, и
ISO conformity/interoperability claim е забранен. ISO 18013-7 е
`DISABLED_GATE + NOT_APPLICABLE` с exact no-route evidence и няма implementation
dependency. Final result index bind-ва exact contract-readiness manifest и само
prior accepted task lineage; неговият собствен WP-90/final review остава външен.
Release evidence следва отделния acyclic index-signature contract по `DOD-007`.

Всички implementation/evidence rows остават `NOT_ASSESSED`, докато нямат
реални artefacts и резултати. `CTR-###` са design boundary IDs, не нормативни
requirements. В G1 те се свързват към canonical child requirements/ACC чрез
task `contract_ids`, control-plan manifest и `control_id` в immutable
traceability; missing canonical child остава specification blocker, а
`control_id=PENDING` не се прикрива с generated readiness.

| ID | Посока | Owning component | Contract / artifact | Version/profile gate | Data | Errors / events | Status |
|---|---|---|---|---|---|---|---|
| <a id="ctr-001"></a>CTR-001 | `APP-AND/APP-IOS ↔ SVC-WP` | `SVC-WP` | Wallet Unit activation/lifecycle plus opaque 128-bit account, independent WebAuthn confirmation and keystore/user-control verification; activation authorizes future attestation capability but issues no credential-flow WIA/KA; `planned: packages/contracts/wallet-provider/v1/` | TS3 1.5.2: WP signs ES256, PID/AP verify ES256/384/512; 15-minute one-use WIA+KA. WIA is `oauth-client-attestation+jwt`; KA is exact `key-attestation+jwt`; both use exact leaf-to-root `x5c`/claims/status. No-hyphen `keyattestation+jwt` from the TS3 example erratum rejects. Every active OID4VCI request obtains the target-issuer `c_nonce` before its fresh one-use KA; required KA `nonce` equals it (single-key per PID format, ordered 30-key for PoA), and the PID pair shares one still-valid one-process WIA. The sole `proofs.jwt` is signed by `attested_keys[0]`; protected JOSE header exact `alg,typ,jwk,key_attestation` carries `jwk=attested_keys[0]` as the exact same four-member public JWK with only `crv,kty,x,y` and no `alg,use,key_ops,kid`, plus the exact KA, body exact `aud,iat,nonce` carries the same nonce. Top-level/separate KA, mismatch or extra protected/body field rejects. `iso_18045_high` is synthetic fixture only | D2–D3 opaque account/unit/WebAuthn state and bounded device evidence; D4 private keys never cross | stable `WUA_*`; duplicate/replay/cancel/abandon reconciliation; no identity-adjacent transparency event | `PLANNED` |
| <a id="ctr-002"></a>CTR-002 | `APP-AND/APP-IOS ↔ SVC-PID` | `SVC-PID` | OpenID4VCI PID initial/ordinary reissuance, atomic pair activation and wallet↔SVC-PID PoA grant; `planned: packages/contracts/pid-issuance/v1/`. Claimed HTTPS callbacks are exact `https://wallet.bg-open-wallet.test/oauth2/android/callback` and `/oauth2/ios/callback`. Android uses the per-run package `bg.openwallet.synthetic.r<32-lowercase-run-hex>.wallet`, publishes its release-digest-bound exact `assetlinks.json`, uses an exported `autoVerify=true` activity, and before OAuth the manager provisions the synthetic transport root into the dedicated emulator/managed-device OS trust store, configures run split DNS, restarts domain verification, runs `adb shell pm verify-app-links --re-verify <exact-run-package>` and requires `adb shell pm get-app-links <exact-run-package>` state `verified` for the exact host; app Network Security Config alone is insufficient. iOS uses exact app ID `TEAMID.bg.openwallet.synthetic.r<32-lowercase-run-hex>.wallet`, publishes exact AASA and entitlement `applinks:wallet.bg-open-wallet.test?mode=developer`; the development-signed app runs with Developer Mode, direct-origin AASA fetch (no Apple CDN), manager-provisioned system trust root and run split DNS, and must prove successful OS associated-domain fetch plus link opening into that exact app before OAuth; app `SecTrust` custom anchors alone are insufficient. Association bytes/digests/app identity/platform/run/state/redirect binding are exact and teardown removes OS CA, split DNS, verification state, developer-mode test profile and app | PKCE S256 authorization uses an ordinary fresh P-256 transaction DPoP key. Ordinary PAR has `dpop_jkt` (or supported RFC 9449 header alternative; simultaneous mechanisms require matching thumbprints). With consented `proof_of_age_replenishment`, wallet creates a distinct protected P-256 family key and PAR additionally has exact `proof_of_age_replenishment_dpop_jkt` and fresh compact ES256 `proof_of_age_replenishment_dpop_proof` (`typ=application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt`, exact `alg,jwk,typ` header and both-JKT/profile/run/client/scope/endpoint/method/time/fresh-`jti` payload). Consent/PAR/code bind both JKTs and accepted PAR-proof digest. Token Request carries the ordinary proof without `ath` plus a fresh dedicated proof for the exact Token Endpoint. PID access token is `token_type=DPoP` with ordinary `cnf.jkt`; only PID Credential requests use it/ordinary key with mandatory `ath`. Narrow PoA family is dedicated-key-bound; PoA rotation/grant/batch/retirement never uses ordinary key. Nonce is unauthenticated/no-DPoP. Same WIA is at PAR/token with fresh client-attestation PoP. Ordered mdoc then SD-JWT requests each run standard PID Nonce Endpoint → fresh nonce-bound single-target-key KA for the same unissued key under the same valid one-process WIA → standard Credential Endpoint with exactly one JWT proof whose protected header is exact `alg,typ,jwk,key_attestation` (`jwk=attested_keys[0]` as the exact four-member `crv,kty,x,y` object, no `alg,use,key_ops,kid`), body is exact `aud,iat,nonce`, and proof/KA nonce equal `c_nonce`; exact MSO/DS/CRL and no in-run DS replacement apply. One `invalid_nonce` restarts only that affected three-leg subflow with new nonce/replacement KA/proof, never PAR/token/other format; second/expiry fails and triggers partial compensation. Two-key activation binds profile/run/IDs/challenge/kind/predecessor/pair digests and atomically cuts over exact pending pair/status/lineage; receipt expires +24h and cannot lift a different/expired gate. PoA grant uses exact release-bound endpoint and 16 384-byte bodies | D2–D3 minimised issuance/activation/lineage and protected internal derivation evidence; receipt retains digest+lineage only; grant has random one-time `derivation_reference`, never source/person/account/PID data | wrong `ath`/endpoint/key/JKT/token/proof, one key for both roles, replay/substitution, mixed/reused/partial/divergent pair or cross-run receipt rejects; partial credential is revoked/deleted. PoA grant uses a dedicated one-stream connection, exact padding/headers/framing/timing and idempotent binding; conflict rejects without pool oracle | `PLANNED` |
| <a id="ctr-003"></a>CTR-003 | `SVC-PID/SVC-ATTEST ↔ ADP-REG ↔ EXT-AUTH-SOURCE` | `ADP-REG` | issuer-domain canonical authentic-source lookup; `planned: packages/contracts/authentic-source/v1/`; [adapter model](#authentic-source-adapter) | `synthetic-registry-v1` under [Q-05](../governance/decision-register.md#q-05); Q-22 real generic authentic-source routes remain promotion-gated; FULL DEC-022 membership uses its separate internal fixture/CTR-026 branch | D3 minimised and transient; opaque issuance-transaction binding; no generic source dump | match/provenance/authority/freshness/transaction-binding errors; no public event and no credential issuance on partial source result | `PLANNED` |
| <a id="ctr-004"></a>CTR-004 | `SVC-PID/SVC-ATTEST ↔ ADP-IDPROOF` | `ADP-IDPROOF` | issuer-to-proofing request and normalized purpose-/audience-/state-/nonce-/expiry-/transaction-bound result; `planned: packages/contracts/identity-proofing-result/v1/` | `synthetic-proofing-v1` + [Q-06](../governance/decision-register.md#q-06); no LoA claim | D3 minimised request/result and opaque subject/evidence reference; raw ceremony artefacts and reusable cross-system subject IDs prohibited | cancelled/failed/ambiguous/downgraded/expired/wrong-binding/replay; no issuer success | `PLANNED` |
| <a id="ctr-005"></a>CTR-005 | `EXT-RP/registrar clients/FULL APP-OPERATOR ↔ SVC-RPREG; signed/versioned registry projection → APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `SVC-RPREG` | registration/admin API plus ES256 signed/cacheable least-data projection; `planned: packages/contracts/rp-registry/v1/` | envelope binds profile, monotonic sequence, issue/expiry, previous and payload digests; refresh 15m, validity ≤24h; exact RP/service/instance/purpose/attribute policy and `synthetic-assisted-web-v1`; registration certificate disabled; FULL DEC-030: MAKER/CHECKER JWS to /v1/admin/lifecycle, SUSPENDED/CANCELLED projection status; verifier /v1/admission over current service-side admission snapshot yields RP_REVOKED, no presentation-triggered registry fetch | D2–D3 protected registrar records; D1–D2 projection with `NOT_APPLICABLE_SYNTHETIC` marker | rollback/chain-break/stale/unknown/revoked/mismatch; age check permits only `eu.europa.ec.av.1/age_over_18`; no per-presentation lookup or usage event | `PLANNED` |
| <a id="ctr-006"></a>CTR-006 | `SVC-RPREG ↔ ADP-RP-ACCESS-CA; signed/status artefacts → APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `ADP-RP-ACCESS-CA` | isolated synthetic RP access-certificate lifecycle/CRL; real `EXT-RP-ACCESS-CA` is promotion-only; `planned: packages/contracts/rp-access-ca/v1/` | P-256/SHA-256 leaf ≤30d, `digitalSignature`, EKU `1.0.18013.5.1.6`, AKI/SKI/run-scoped CN, leaf-to-root chain without root and exact projection binding; CRL v2 publication ≤15m and `nextUpdate` ≤24h | D2 certificate/status refs; no per-presentation subject or RP usage signal | wrong chain/order/key/algorithm/EKU/RP binding, invalid/revoked/unknown/stale/timeout hard-rejects; no per-use CA call | `PLANNED` |
| <a id="ctr-007"></a>CTR-007 | active: no route; future: `SVC-RPREG ↔ ADP-RP-REGCERT-CA ↔ EXT-RP-REGCERT-CA; signed/status artefacts → consumers` | `ADP-RP-REGCERT-CA` | Active scope is only schema/models plus a negative no-route fixture; no process, image, endpoint, CA identity, credential, egress, cache or state. Future optional registration-certificate lifecycle/status ingestion and signed/cacheable validation artefacts are `planned: packages/contracts/rp-registration-ca/v1/` | active registration certificate disabled; future national mandate + [Q-10](../governance/decision-register.md#q-10) | active: none; future D2 certificate/policy refs with no transaction lookup | active invocation rejects before call/state; future absent/invalid/mismatch/revoked/stale/timeout semantics | `BLOCKED` |
| <a id="ctr-008"></a>CTR-008 | `SVC-VERIFIER/APP-VERIFIER/EXT-RP ↔ APP-AND/APP-IOS`; FULL DEC-026 Holder Wallet Unit ↔ Verifier Wallet Unit (`APP-AND ↔ APP-AND`, verifier-unit genuineness/status from the wallet-side `CTR-009`/`CTR-010` reads, never `CTR-028`) | `PKG-CONTRACTS` | Inherited SYNTHETIC_E2E_V1 lanes retained in FULL: online branch is exact same-device OpenID4VP/HAIP/SD-JWT VC: `vp_token`, `direct_post.jwt`, DCQL AKI and a 300-second `.test` `request_uri` whose idempotent pre-terminal GETs return the byte-identical `application/oauth-authz-req+jwt` object without reissuing keys/nonce/state/times until first accepted response or expiry, after which GET returns fixed 410/GONE without session/presentation information; other methods reject. ES256 JAR has `typ=oauth-authz-req+jwt`, leaf-to-root `x5c` without root and uses the online RP access-certificate leaf private key `verifier-request-signer`; signed projection DER/SPKI/key/policy bindings match and `client_id=x509_hash:<base64url-no-padding SHA-256(exact leaf DER)>`. `ECDH-ES` P-256 verifier advertises A128/A256GCM, wallet prefers A256 then A128, and CEK is respectively 128/256 bits with a fresh response key/request and same-session redirect. Metadata images are never rendered. Proximity branch is one `eu.europa.ec.av.1` DocRequest over wallet-owned QR-forward/BLE-GATT wallet-peripheral/reader-central, cipher suite 1 and one round trip | Inherited RP presentation lanes: four distinct purposes—online response ECDH, proximity reader ECDH, distinct device-local RP ReaderAuth and single-use credential DeviceAuth; detached ES256 ReaderAuth over exact transcript/items request with validated RP access x5chain/projection; DeviceSignature ES256 only; `intentToRetain=false`. Wallet final `SessionData status=20` contains encrypted `DeviceResponse status=0`; separate reader termination is prohibited. Trusted time is monotonic-bound; in SYNTHETIC_E2E_V1 remote mdoc/cross-device/DC API/NFC/Wi-Fi/L2CAP/reverse/server retrieval are absent. FULL DEC-026/DEC-030 adds scoped W2W, browser/combined/intermediary, TS12 and remote AgeAtLeast18V1 contracts from [FULL execution contracts](synthetic-full-v1.md); parent absent-channel rules remain E2E-only; qualified/representation and other unselected transports stay absent | Inherited RP proximity age-check result: only age_over_18=true may cross; raw mdoc/PID/DOB/exact age/other elements/stable metadata are prohibited in that RP result. FULL DEC-026 W2W instead uses its exact PresentationOffer/ReaderAuth and explicitly authorised attribute subset, with local type-specific history and no WIA/KA disclosure; other FULL results follow their separate DEC-030 contracts | non-GET or post-terminal non-GONE request fetch, URI/TTL/content-type/JAR header/x5c/key/SPKI/leaf/client-id/policy mismatch, stale/revoked certificate, wrong `enc`/CEK size or replay rejects. Inherited RP age-check proximity rejects malformed/reused engagement/session/UUID/key purpose, missing/bad/stale/wrong-RP ReaderAuth, DeviceMAC, extra request/element, false/non-boolean result, wrong inner/outer status or termination sender, ambiguous send, network call or downgrade; consuming is committed before first response byte and every post-byte/ambiguous/crash outcome consumes | `PLANNED` |
| <a id="ctr-009"></a>CTR-009 | active `synthetic roots → SVC-TRUST core publisher/validator → consumers`; real `EXT-EU-TRUST` ingestion promotion-only | `SVC-TRUST` | ES256 projection envelope with profile/sequence/issue/expiry/previous/payload digests; `planned: packages/contracts/trust/v1/`; no active external-fetch worker/process/image/credential/egress | refresh 15m, maximum validity 24h, rollback/chain-break reject; generated roots materialise at G1; real actor/root and separately isolated source worker remain Q-01 promotion admission | D1–D2 signed synthetic material; no external-source state in active | signature/version/staleness/rollback errors; trust publication audit | `PLANNED` |
| <a id="ctr-010"></a>CTR-010 | active `SVC-WP/SVC-PID/SVC-ATTEST → SVC-STATUS → consumers`; FULL DEC-022 generic-membership and DEC-030 SVC-PREG-owned synthetic provider namespaces; original signed internal PSP inputs stay type-separated; SYNTHETIC_E2E_V1 keeps those branches disabled, real external namespaces remain promotion-gated | `SVC-STATUS` | Inherited PID/WIA/KA/PoA branch: draft-14 `application/statuslist+jwt` ES256, type-separated signed/cacheable lists of 16 384 entries: 1-bit WIA/KA/PoA and separate 2-bit PID mdoc/SD-JWT lists. Every list has exactly 4 096 immutable `RESERVED_DECOY` and 12 288 allocatable positions; one-bit decoys are 4 096 code-1, PID decoys are 2 048 code-1 + 2 048 code-2 randomly permuted. Allocation is CSPRNG from `UNUSED_ALLOCATABLE` with atomic CAS collision retry/no reuse; rollover seals exactly on assignment 9 216. Contract also registers exact WIA+KA→ordered 30 PoA status-reference associations before batch release and executes padded all-30 generation retirement; exact signed `STATUS_PID_PAIR_SNAPSHOT`; `planned: packages/contracts/status/v1/`; FULL generic status is two-bit with separate owner/namespace/key; provider lifecycle/CTR-040 projection is not qualification or TS2 receipt, and PSP input never transfers issuer authority; no real external-fetch worker or per-use status call | list JWT has exact `iss`/URI `sub`/`iat`/`exp=iat+2678400` (31d)/numeric `ttl=900`/`status_list`/profile/run, pinned type `kid` and leaf-to-root `x5c`; producer key state is `CURRENT`, verifier allows `CURRENT` or time-valid/fresh `RETIRED_VALIDATION_ONLY`. Snapshot is exact 24 h, `typ=application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws`, with profile/run/monotonic `sequence`/times/previous digest and ordered URI+compact-JWS-digest arrays for both PID formats; each list carries equal `pid_status_epoch=sequence` and exact matching-array membership. Authorized change/≤15m heartbeat republishes both complete current list sets with new epoch, then atomically CAS-publishes the head; consumer atomically commits complete snapshot+lists+trust/CRLs only. Confirmed invalidity of either associated WIA/KA, or unverifiable max-24h lifecycle deadline, atomically invalidates all unexpired associated PoA indices in the same durable outbox. `ttl` schedules refresh, hard age≤31d; LOW/ELEVATED 24h/1h presentation freshness is independent; no presentation API | D2–D3; PoA association stores only profile/run/random batch association ID, exact upstream/downstream status refs and times—no person/PID/credential/derivation ref and no external lookup. Teardown deletes mappings≤24h but retains non-identity tombstone/list/trust through maximum referenced expiry | wrong decoy count/value/state, allocation from decoy/non-unused, rollover before/after 9 216, mixed/missing/unpublished epoch, partial CDN/process/association/cascade state, stale/invalid/unknown/`NEXT`/`REVOKED` signer, profile/URI/digest/membership/chain/rollback mismatch never commits; retain prior complete unexpired cache or reject. Same association/exact 30 refs is idempotent; conflict rejects. Teardown invalidates all allocated indices; no reuse | `PLANNED` |
| <a id="ctr-011"></a>CTR-011 | `APP-AND/APP-IOS/SVC-VERIFIER/APP-VERIFIER/authorised RP client → SVC-VAL` | `SVC-VAL` | machine-readable validation report; `planned: packages/contracts/validation/v1/` | `DEC-021`: PID mdoc/SD-JWT VC, WIA, KA, trust/status, release evidence and active synthetic device signing; QES/qseal/timestamp/preservation unsupported | D3 request/report transiently for ≤15m job envelope; D4 never crosses; no default report storage or caller-controlled URL fetch | `VALID`/`INVALID`/`INDETERMINATE`/`UNSUPPORTED`; exact versions and stable findings; `INDETERMINATE` is never success | `PLANNED` |
| <a id="ctr-012"></a>CTR-012 | active: no route; future `APP-AND/APP-IOS → ADP-QTSP → EXT-QTSP` | `ADP-QTSP` | Active scope is only schema/models plus negative no-route fixtures; no process, image, endpoint, provider credential, egress, queue or state. Future profile is CSC API v2/ETSI + [Signature / Seal Provider](#signature-и-seal-provider-plug-in) | Active V1-A invocation rejects before call/state; future V1-B requires at least two independently accepted external provider profiles under equal admission criteria and explicit neutral user choice; [Q-11](../governance/decision-register.md#q-11), [Q-18](../governance/decision-register.md#q-18), [Q-20](../governance/decision-register.md#q-20); separate natural-person QES and legal-entity seal credentials/profiles | active: none; future D3 DTBS/R, represented-entity/capacity context and authorization evidence; keys stay in provider D4 boundary | active invocation rejects; future typed `QES_*` or `QSEAL_*` evidence rejects missing/ambiguous/preselected provider, automatic switch/downgrade and credential-role substitution | `BLOCKED` |
| <a id="ctr-013"></a>CTR-013 | `OPS-PLATFORM release controller/CI → SVC-TLOG` | `SVC-TLOG` | binary `release` CloudEvents/JSON Schema commitment API; `planned: packages/contracts/transparency/v1/` | [Transparency](transparency.md) + `DEC-017`; every identity-adjacent producer/type is executable-disabled by `DEC-008` | D0 public release commitment after integrity review; no identity-adjacent data, handle, schema branch or precomputed commitment | exact-manifest-hash finalization; identity-adjacent call/wait/queue/retry/event substitution rejected | `PLANNED` |
| <a id="ctr-014"></a>CTR-014 | `SVC-TLOG ↔ SVC-WIT/peer witnesses → OPS-PLATFORM release verifier/auditors/public verifiers; findings → OPS-EVIDENCE/SVC-INCIDENT` | `SVC-WIT` | signed checkpoints, inclusion/consistency proofs, 2-of-3 cosignature/gossip and split-view finding references; `planned: packages/contracts/witness/v1/` | `DEC-017`: three distinct key/tenant/process domains, checkpoint ≤15m, no emergency bypass; real organisations remain promotion evidence | D0 public checkpoints/proofs; D1 protected witness operational journal and finding refs | below-quorum/stale-or-unknown-key/inconsistent/split-view/timeout/untrusted-witness blocks release; duplicate domain does not count | `PLANNED` |
| <a id="ctr-015"></a>CTR-015 | FULL APP-SELFCARE and mailbox viewer consume one-time-challenge reads at mailbox.bg-open-wallet.test; active logical boundary terminates at `PKG-TESTKIT synthetic-notification-sink-v1`; future only `SVC-WP/APP-AND/APP-IOS → ADP-NOTIF → EXT-NOTIFY` | active implementation owner `PKG-TESTKIT`; future adapter owner `ADP-NOTIF` | exact `.test` mailbox API with run-scoped 128-bit destination and one-time reference; `planned: packages/contracts/notification/v1/`; no active adapter process/image/provider endpoint/credential/external queue | template `UNIT_REVOKED_BG_EN_V1`; enqueue≤60s, ack≤30s, retries 0/60/300/900/3600, max5, terminal≤24h; optional QES and all real e-mail/SMS/push/provider plug-ins disabled | payload only static bilingual text + reference, TTL24h; receipt metadata TTL30d; no backup, wallet/credential/RP/activity/stable origin | `QUEUED`/`HANDED_OFF`/`DELIVERED`/`FAILED_RETRYABLE`/`FAILED_FINAL`/`EXPIRED`/`DELETED`; delivery never changes revocation result or proves human/external receipt | `PLANNED` |
| <a id="ctr-016"></a>CTR-016 | `APP-AND/APP-IOS/APP-SELFCARE → ADP-SUPPORT ↔ synthetic support .test sink`; real `EXT-SUPPORT` promotion-only | `ADP-SUPPORT` | support/vulnerability/security-case API with local preview/redaction and run-scoped handle; `planned: packages/contracts/support/v1/` | `synthetic-institutional-handoffs-v1`: payload≤24h, metadata≤30d, no backup/external/human delivery or authority claim | deliberately supplied synthetic minimum; D4, automatic logs, credentials and unrelated history prohibited | queued/handed-off/received/retry/final/expired/deleted remain distinct; no cross-case identity/activity graph | `PLANNED` |
| <a id="ctr-017"></a>CTR-017 | `APP-AND/APP-IOS → SVC-RPREG → synthetic DPA .test sink`; real browser/e-mail/phone route promotion-only | `APP-AND/APP-IOS` | pinned TS8 recipient/contact semantics through `synthetic-institutional-handoffs-v1` | run-scoped 128-bit address, payload≤24h, metadata≤30d, no backup/external/human delivery; real competent authority remains `PENDING AUTHORITY` | generated request metadata without claim values | cancelled/no-contact/lookup-failed/queued/handed-off/received/failed/expired/deleted; no real delivery/action claim | `PLANNED` |
| <a id="ctr-018"></a>CTR-018 | `PKG-CONTRACTS → all components` | `PKG-CONTRACTS` | versioned OpenAPI/AsyncAPI/JSON Schema release | reviewed baseline commit | no runtime data | compatibility/breaking-change result | `PLANNED` |
| <a id="ctr-019"></a>CTR-019 | `PKG-POLICY → consuming components` | `PKG-POLICY` | intended-use, classification, lawful-purpose/basis, identifier/observer scope, retention, backup/deletion, rights, risk and lifecycle schemas | governing DEC/policy version | no runtime data in package | unknown field owner/basis/retention/identifier scope, unsafe default or schema/policy-version rejection | `PLANNED` |
| <a id="ctr-020"></a>CTR-020 | `PKG-TESTKIT ↔ components` | `PKG-TESTKIT` | synthetic fixtures, simulators and conformance result schema | pinned test artifacts | synthetic only | immutable pass/fail result + evidence URI | `PLANNED` |
| <a id="ctr-021"></a>CTR-021 | `OPS-PLATFORM ↔ deployed components` | `OPS-PLATFORM` | deployment/runtime configuration, immutable bootstrap run horizon and exact release policy/artifact admission; `planned: packages/contracts/platform/v1/` | Manifest is exact machine JWS/24h/current≤262144 and binds one unsigned 21-row/20-family JCS set. Successor XOR and separate policy/artifact admission apply; valid policy-only kill yields `KILLED`. Each sequence has a ≤4MiB digest-addressed immutable JCS bundle: exact parsed Rekor v2 C2SP note/proof under distinct current P-256 type0x02 external key plus ordered 2..3 full UTF-8 C2SP signature lines under distinct-domain current Ed25519/`CKM_EDDSA` type0x04 keys, all distinct from paired ES256 project JWS keys. Exact key name/ID/version/time binding requires `issued_at≤integrated_at≤witnessed_at≤expires_at`, in-key-interval/run times and durable 2-of-3≤15m. Exact manifest+bundle are durable/fetchable before atomic head CAS. Rollback selects earliest genesis/artifact-changing tuple origin and original bundle, never later heartbeat. Complete transitive artifact/SBOM/provenance/evidence/OCI closure is retained through later of teardown+31d and last referencing expiry and only deletes without current head/rollback reference; release/transparency D0 history is indefinite. Simulator/IPA/platform IDs/OCI exact byte contracts apply; `.test` only | D1 configuration/health/build metadata; no business payload | invalid/stale/chain-break, wrong/missing bundle/key/time/quorum, early head CAS, partial tuple change, policy/artifact confusion, non-origin rollback, early GC, local/bootstrap/initial/artifact-set mismatch, row/lane/template/digest/size/media/platform/signature mismatch, unsafe archive, mutable OCI tag/index/nested/foreign URL/incomplete closure rejects before traffic. A valid kill policy blocks execution rather than being treated as invalid | `PLANNED` |
| <a id="ctr-022"></a>CTR-022 | `SVC-INCIDENT/SVC-WP → ADP-INCIDENT-NOTIF ↔ synthetic incident .test sink`; real authority/RP channels promotion-only | `ADP-INCIDENT-NOTIF` | deadline-state exercise via `synthetic-institutional-handoffs-v1`; `planned: packages/contracts/regulatory-incident-notification/v1/` | run-scoped address, payload≤24h, metadata≤30d/no backup; real Q-01/Q-16 authority and dispatch remain promotion gates | generated protected incident/recipient data; no real identity | queued/handed-off/received/failed/expired states and deadline evidence; never claims regulatory receipt or decides lifecycle | `PLANNED` |
| <a id="ctr-023"></a>CTR-023 | `APP-AND/APP-IOS → SVC-RPREG → synthetic rights .test sink`; real RP browser/e-mail/phone promotion-only | `APP-AND/APP-IOS` | TS7/TS5 semantics through `synthetic-institutional-handoffs-v1`; `planned: packages/contracts/data-erasure/v1/` | run-scoped one-time address, payload≤24h, metadata≤30d, no backup/external/human delivery; real controller route remains promotion gate | synthetic local RP/claim identifiers and state; no attribute values | cancelled/no-channel/registry-denied/lookup-failed/queued/handed-off/received/failed/expired; never claims RP authentication or completed erasure | `PLANNED` |
| <a id="ctr-024"></a>CTR-024 | `APP-SELFCARE ↔ SVC-WP` | `SVC-WP` | independent WebAuthn holder authentication, recovery-method lifecycle, SYNTHETIC_E2E_V1 single-unit inventory; SYNTHETIC_FULL_V1 DEC-013 inventory of at most two independently activated units, lost-device hold/terminal revocation and one-for-one successor initiation; `planned: packages/contracts/holder-selfcare/v1/` | `DEC-029`: random opaque 128-bit account, ≥1 independent credential (2 recommended), no key restore; simultaneous units remain disabled in SYNTHETIC_E2E_V1; FULL DEC-013 requires separate keys/lifecycles, no primary/cloning/SVC-WUS; real entitlement/funding remains promotion-gated | D2–D3 opaque unit/account/recovery state and one-time challenge/receipt; no credential/history/PID/key data | unauthenticated/replay/rate-limited/wrong-origin-or-RP-ID/factor-unavailable/held/revoked/recovery-pending; one-for-one replacement successor only after terminal revocation; FULL second-unit activation is the distinct DEC-013 branch and never bypasses the two-unit ceiling | `PLANNED` |
| <a id="ctr-025"></a>CTR-025 | active: no route; future `APP-AND/APP-IOS ↔ optional SVC-WUS ↔ SVC-WP` | `SVC-WP` | Active scope is only schema/models plus a negative no-route fixture: there is no `SVC-WUS` module, process, image, endpoint, credential, egress, queue/journal, database or state. A future optional delegated Wallet Unit backend transaction/result contract is `planned: packages/contracts/wallet-unit-service/v1/`. | active invocation rejects before call/state; future promotion requires a reviewed WUS privacy/certification/degraded-mode and exclusive-producer decision | active: none; future D2–D3 opaque device-bound transaction/projection only, with D4 and credential vault prohibited | active invocation rejects immediately; future disabled/unavailable/stale/device-binding-failed/authority-mismatch remains explicit and only WP advances authoritative lifecycle state | `BLOCKED` |
| <a id="ctr-026"></a>CTR-026 | `APP-AND/APP-IOS → SVC-ATTEST` | `SVC-ATTEST` | active narrow branch: wallet presents the one-time SVC-PID grant obtained through `CTR-002`; SVC-ATTEST consumes it in one standard OpenID4VCI Credential Endpoint request (no separate batch endpoint) that returns exactly 30 single-use `eu.europa.ec.av.1` mdocs in KA order and, before release, registers its exact WIA+KA→30 PoA status association through `CTR-010`; generic EAA/PuB-EAA/QEAA offer/deferred/reissuance remains blocked; `planned: packages/contracts/attestation-issuance/v1/` | ES256 grant TTL5m, `aud=SVC-ATTEST`, bound to profile/request/run, random one-time 16-octet base64url `derivation_reference`, WIA/KA and ordered-key-set digests; source-snapshot digest/reference lookup is prohibited; only `age_over_18=true`, no DOB/exact age/PID/source/person/account ID. A fresh five-minute `c_nonce` precedes the fresh WIA and 30-key KA; KA `nonce` and the sole proof JWT body `nonce` both equal it. The proof is signed by `attested_keys[0]`, with exact protected `alg,typ,jwk,key_attestation`, where `jwk=attested_keys[0]` is the exact same four-member `crv,kty,x,y` public object with no `alg,use,key_ops,kid`, and exact body `aud,iat,nonce`; no top-level/separate KA. IssuerAuth is exact tag-24 MSO with `signed=validFrom=authenticated DS-version activation timestamp`, one DS leaf/direct IACA and fresh CRL≤24h; DS replacement in-run and qualification claims are prohibited. Release-bound policy fixes the one standard credential route `https://attest.bg-open-wallet.test/openid4vci/{22-char-run_id}/credential`; exact padded request/response are 65 536/1 048 576 bytes. FULL DEC-022 additionally admits separate synthetic-generic-attestation-v1 issuance with its own type/key/status and route; fixed PoA grant/batch/padding rules stay PoA-only, with AgeAtLeast18V1 as a single-use remote consumer under DEC-030 | generated issuance/session/provenance and hidden device-bound pool; grant payload transient≤15m/no backup; status association has independent random ID, exact upstream refs + ordinals 0..29 URI/index/valid-until only, and no person/PID/credential/derivation ref; SVC-PID source evidence remains internal | wrong/replayed/conflicting/expired grant or nonce/count/key/KA/proof/schema, source-snapshot claim/lookup, extra element, partial association/credential set or wrong padding magic/length/semantic-header/DATA-frame/timing yields no usable pool. Each PID/ATTEST/STATUS service exchange uses a new dedicated non-coalesced TLS1.3 connection with one HTTP/2 stream then closes; HPACK is literal-never-indexed/no-Huffman/table-zero, compression/optional identity headers/query/redirect reject, response release is 5000–5100ms. Local `AVAILABLE→RESERVED→CONSUMING→CONSUMED` commits consuming before first byte; post-byte failure/timeout/disconnect, ambiguity and crash recovery consume, only pre-consuming failure/denial releases. Low-watermark/presentation/reconnect network trigger and, on the PoA branch, every generic route reject; scheduled retry waits for the next allowed attempt | `PLANNED` |
| <a id="ctr-027"></a>CTR-027 | `RP/APP-VERIFIER ↔ embedded PKG-RP-SDK ↔ SVC-VERIFIER` | `SVC-VERIFIER` | 5-minute RP request/session and one-time minimised result API; `planned: packages/contracts/verifier/v1/` | online raw response and decryption key one-time/delete-after-parse/absolute≤15m/no-backup; result one-time/delete-after-committed-delivery/≤15m; replay cache24h. FULL: exact actor-separated browser/combined/intermediary and TS12 sessions plus profile/version/circuit-bound AgeAtLeast18V1 request and minimal findings under [FULL contract](synthetic-full-v1.md); no reusable proof digest or business-success coercion | no cross-RP stable ID; only digest+typed outcome may reach 180d evidence | expiry/replay/policy/validation/linkability/persistence/second-read rejects; crash/ambiguity never extends TTL or creates a second result | `PLANNED` |
| <a id="ctr-028"></a>CTR-028 | `SVC-VERIFIER online or APP-VERIFIER local proximity → signed SVC-TRUST/SVC-STATUS artefacts`; validation calls/results use separate `CTR-011` | `SVC-VERIFIER` | exact ES256 trust/time projection envelope, RP access CRL, mdoc DS CRL and type-separated signed status artefacts; validation policy is exact unsigned compiled/embedded release input whose digest is bound by the signed release manifest; there is no `SVC-VAL` projection, policy signer or reusable report cache; `planned: packages/contracts/verifier-validation/v1/` | `DEC-015` plus `synthetic-trusted-time-v1`: LOW≤24h/ELEVATED≤1h/HIGH prohibited; signed UTC+OS monotonic delta, ±5m, reboot/loss hard-fail until online refresh. RP/DS CRLs publish≤15m and `nextUpdate`≤24h; token-status numeric `ttl=900`/HTTP caching is refresh scheduling, JWT `exp=iat+2678400` and hard age≤31d; LOW/ELEVATED 24h/1h presentation freshness remains a separate consumer gate; `CTR-011` report is transient authenticated/request-bound. FULL AgeAtLeast18V1: exact release-bound definition/state/deployment references; startup circuit SHA-256 verification, cached immutable circuit instance and transient SVC-VAL findings through CTR-011; unresolved holder/status gives INDETERMINATE and overall NON_PRODUCTION, never a reusable projection | signed artefact/status refs only (transient validation reports travel over `CTR-011`); no stable subject query, presentation-triggered fetch, offline telemetry or report reuse | stale/unknown/invalid/revoked/rollback/chain-break/time-uncertain hard reject; `CTR-011` typed non-success never coerced | `PLANNED` |
| <a id="ctr-029"></a>CTR-029 | `ADP-IDPROOF ↔ EXT-IDPROOF` | `ADP-IDPROOF` | provider-specific proofing session/callback and assisted-remediation boundary; `planned: packages/contracts/identity-proofing-provider/v1/` | `synthetic-proofing-v1` + [Q-06](../governance/decision-register.md#q-06); real LoA profile is G4/G5 admission | D3 minimised provider ceremony/result; raw provider secrets and unnecessary artefacts prohibited | cancelled/expired/replay/downgraded/ambiguous/remediation-required | `PLANNED` |
| <a id="ctr-030"></a>CTR-030 | E2E: no route; FULL DEC-030: SVC-PREG ↔ ADP-PROVIDER-NOTIF ↔ PKG-TESTKIT synthetic TS2 receiver, never Commission; future `SVC-PREG ↔ ADP-PROVIDER-NOTIF ↔ EXT-TS2` | `ADP-PROVIDER-NOTIF` | E2E scope is only schema/models plus a negative no-route fixture; no registry/adapter process, image, endpoint, TS2 credential, egress, queue or state. Future TS2 provider package submission, version and receipt evidence is `planned: packages/contracts/provider-notification/v1/` | E2E invocation rejects before call/state. FULL dispatches exactly WRP registrar, Wallet Provider/solution, PID Provider and RP Access-CA to the internal synthetic receiver; PubEAA is a negative route until its separate 2025/1569 Article 5/Annex III real-actor promotion gate. Future official 2024/2980 + pinned TS2 routes require [Q-01](../governance/decision-register.md#q-01) authority | FULL: generated provider package/receipt only; E2E: none; future D2 provider/certification/contact data | E2E invocation rejects; future rejected/queued/accepted/superseded/withdrawn remain distinct and adapter cannot approve provider | `PLANNED` — FULL synthetic contract materialisation under DEC-030; E2E `BLOCKED`; real TS2 promotion-only |
| <a id="ctr-031"></a>CTR-031 | E2E: no route; FULL DEC-022/DEC-030: pinned synthetic fixture source ↔ SVC-CATALOG → approved consumers; future: `EXT-TS11/EXT-EU-TRUST/national catalogues ↔ SVC-CATALOG → approved consumers` | `SVC-CATALOG` | Active `SYNTHETIC_E2E_V1` accepts only release-bound local PID/RP manifests and contains no catalogue resolver, external fetch, cache, service deployment or catalogue state; future TS11 attribute/attestation/schema/rulebook snapshots and read API are `planned: packages/contracts/catalogue/v1/` | E2E exact `SRV-025-C01`/`ACC-053` no-route gate; future pinned TS11 + approved publisher/trust roots | FULL: namespaced synthetic metadata/version/digest only; E2E: none; future D1–D2 catalogue metadata and signatures | E2E invocation rejects before call/state; future invalid-signature/rollback/conflict/stale/unknown-schema and exact-snapshot pin | `PLANNED` — FULL exact synthetic snapshot/contract materialisation; E2E and authoritative TS11 `PENDING PIN` |
| <a id="ctr-032"></a>CTR-032 | E2E: no route; future `SVC-PID/SVC-ATTEST ↔ ADP-MATCH ↔ EXT-AUTH-SOURCE`; FULL: SVC-PID ↔ ADP-MATCH ↔ PKG-TESTKIT synthetic foreign source | `ADP-MATCH` | E2E scope is schema/models plus a negative no-route fixture, with no matching process/endpoint/credential/egress/remediation/state; future cross-border matching decision/provenance and remediation is `planned: packages/contracts/identity-matching/v1/` | E2E invocation rejects; future 2025/846 actor/profile and national procedure; FULL DEC-030: synthetic-cross-border-match-v1; MATCH/NO_MATCH/AMBIGUOUS/INSUFFICIENT; only exact MATCH continues, no manual/silent merge; [bounded contracts](synthetic-full-v1.md) | E2E: none; future D3 minimised matching attributes with restricted stable IDs | E2E invocation rejects before call/state; future match/no-match/ambiguous/unauthorised/expired-source with no silent merge | `PLANNED` — FULL synthetic materialisation; E2E `BLOCKED`, real actor/profile promotion-only |
| <a id="ctr-033"></a>CTR-033 | E2E: no route; future `EXT-PAYMENT ASPSP/payment RP ↔ ADP-SCA/PKG-RP-SDK/SVC-VERIFIER ↔ APP-AND/APP-IOS`; FULL: PKG-TESTKIT synthetic PSP/payment RP ↔ ADP-SCA/PKG-RP-SDK/SVC-VERIFIER ↔ wallet | `ADP-SCA`; FULL synthetic, real authority promotion-only | E2E scope is schema/models plus an immediate negative no-route fixture: no SCA credential configuration, adapter/client process, payment-RP endpoint, provider credential, egress, factor evaluator, queue or state. Future TS12 SCA Attestation metadata, JAR-capable encrypted/signed OID4VP request, HAIP SD-JWT VC/KB-JWT and four transaction schemas are `planned: packages/contracts/payment-sca/v1/`. | E2E invocation rejects before external call or wallet authorization; future requires pinned TS12/SCA Rulebook, approved ASPSP Attestation Provider/payment-RP actors, trust/status and conformance review; external issuance uses future `CTR-039`; FULL DEC-030: synthetic-ts12-sca-v1; TS12 1.0.1, four schemas, independent factor categories and exact request/transaction binding; PSP outcome separate; [bounded contracts](synthetic-full-v1.md) | E2E: none; future D3 minimised SCA Attestation/presentation and transaction payload, never account credential, factor secret or account/payment history | E2E invocation rejects before call/state; future wrong category/type/schema/policy/signature/encryption/binding, replay, duplicate `jti` or missing distinct-factor `amr` rejects without provider downgrade | `PLANNED` — FULL synthetic materialisation; E2E `BLOCKED`, real actor/profile promotion-only |
| <a id="ctr-034"></a>CTR-034 | `project services/OPS-OBS/FULL APP-OPERATOR ↔ SVC-INCIDENT → SVC-WP/ADP-INCIDENT-NOTIF` | `SVC-INCIDENT` | incident finding, assessment, authority-decision intake, action/deadline and immutable timeline; `planned: packages/contracts/incident-orchestration/v1/` | synthetic incident roles; real authority/RACI remains Q-01/Q-16 promotion gate | D2–D3 protected findings, scope and decision refs | duplicate/out-of-order/authority-missing/deadline-breach/action-failed; no inferred decision; authoritative unit status is subsequently published by `SVC-WP` through `CTR-010` | `PLANNED` |
| <a id="ctr-035"></a>CTR-035 | `human/admin surfaces including FULL APP-OPERATOR and workloads ↔ OPS-IAM` | `OPS-IAM` | OIDC/workload identity, RBAC/ABAC, PAM, four-eyes and break-glass claims; `planned: packages/contracts/iam/v1/` | logical synthetic separation matrix; FULL DEC-030 five roles including REGISTRAR scoped to distinct MAKER/CHECKER approvals; institutional role/RACI is a production gate | D2 identity/role/session/approval metadata | denied/step-up-required/approval-pending/break-glass-expired; immutable audit ref | `PLANNED` |
| <a id="ctr-036"></a>CTR-036 | `key-bearing components ↔ OPS-KEYS ↔ test or future HSM/KMS provider` | `OPS-KEYS` | provider-neutral key lifecycle, signing/unwrap, secret lease and ceremony evidence; `planned: packages/contracts/key-management/v1/` | G1 `READY` means provider-neutral schema/fixture compatibility only and rejects unresolved active runtime pins. BGOW-001.22 resolves exact SoftHSM/OpenBao/plugin pins in `infra/key-management/locks/synthetic-key-provider-v1.lock.json`, consumes the BGOW-001.05 Nginx/OpenSSL3/provider lock read-only from `infra/platform/local/locks/synthetic-run-transport-v1.lock.json`, never writes `baseline/versions.lock`, and supplies component-runtime proof; integrated startup proof is BGOW-001.09, while real HSM/KMS plus optional `tee_required` deployment remain Q-25 admission | D4 keys never exported; D2 key/ceremony metadata; TEE quote is never domain authorization | denied/non-exportable/rotation-pending/revoked/provider-unavailable/unpinned-active-input; no plaintext, production-to-test or TEE-to-non-TEE fallback | `PLANNED` |
| <a id="ctr-037"></a>CTR-037 | `all components → OPS-OBS; FULL APP-OPERATOR AUDITOR protected module-scoped read` | `OPS-OBS` | field-allowlisted OpenTelemetry, security-audit/WORM ingestion and SIEM alert contract; `planned: packages/contracts/observability/v1/` | Q-14 per-field purpose/retention plus observer/join and incident policy | D1–D2 bounded metadata; body sampling, caller ID propagation and IP/UA/TLS/path/time graph prohibited | dropped/redacted/coarsened/quarantined/alerted/pipeline-unavailable; hop-local IDs expire and application truth is never inferred | `PLANNED` |
| <a id="ctr-038"></a>CTR-038 | `CI/test/components/reviewers → OPS-EVIDENCE; FULL APP-OPERATOR AUDITOR protected module-scoped read` | `OPS-EVIDENCE` | content-addressed evidence submission, provenance, privacy classification, review and bounded lifecycle contract; `planned: packages/contracts/evidence/v1/` | evidence schema, reviewer roles, Q-14 purpose/access/retention and personal-data exception decision | D1–D3 bounded artefacts; synthetic/minimised by default; no wallet private data or identity-search index | digest/provenance/schema/reviewer/privacy/retention failures; immutable supersession plus policy-controlled deletion/crypto-erasure, no overwrite | `PLANNED` |
| <a id="ctr-039"></a>CTR-039 | E2E: no route; future `APP-AND/APP-IOS ↔ EXT-ATTEST-ISSUER`; FULL: wallet ↔ PKG-TESTKIT synthetic ASPSP/PSP issuer only (DEC-022 membership issuance stays `SVC-ATTEST` through `CTR-026`) | `PKG-CONTRACTS` | E2E generic issuance is executable-disabled and retains schema/models plus a negative no-route fixture only; the narrow PoA path is separate internal `CTR-026` and makes no catalogue/external-issuer call. Future OpenID4VCI EAA/PuB-EAA/QEAA profile is `planned: packages/contracts/external-attestation-issuer/v1/` | E2E invocation rejects before call/state; future approved issuer authority/qualification, rulebook, trust/status and immutable profile; FULL DEC-030: synthetic-ts12-sca-v1 internal ASPSP issuer only; DEC-022 membership remains SVC-ATTEST through CTR-026; separate type/key/status/lifecycle, no real EAA/QEAA/PSP authority; [bounded contracts](synthetic-full-v1.md) | E2E: none; future D2–D3 minimised issuance/session/provenance; D4 never crosses | E2E invocation rejects; future unsupported issuer/rulebook/qualification, invalid proof, stale status, deferred expiry, duplicate/partial batch yields no usable credential | `PLANNED` — FULL synthetic materialisation; E2E `BLOCKED`, real actor/profile promotion-only |
| <a id="ctr-040"></a>CTR-040 | E2E: no route; FULL DEC-030: APP-OPERATOR/provider clients ↔ SVC-PREG → SVC-CATALOG/approved consumers; future `authorised provider/admin clients ↔ SVC-PREG → authorised consumers` | `SVC-PREG` | E2E scope is only schema/models plus a negative no-route fixture; no process, image, endpoint, credential, egress, registry/discovery state or projection. Future provider application/admin lifecycle and constrained discovery API is `planned: packages/contracts/provider-registry/v1/` | E2E invocation rejects before call/state; future competent registrar, actor/type allowlist, role model, retention and publication decision | FULL: synthetic provider records and authenticated versioned least-data projection; E2E: none; future D2–D3 protected application/evidence refs and D1–D2 signed least-data discovery projection | E2E invocation rejects; future unauthorised/duplicate/conflicting-role/stale/version-mismatch/withdrawn rejects without local qualification/certification inference | `PLANNED` — FULL synthetic registrar/discovery contract materialisation; E2E `BLOCKED`; real authority promotion-only |
| <a id="ctr-041"></a>CTR-041 | active: no route; future `SVC-VAL/OPS-EVIDENCE ↔ ADP-QTSP ↔ EXT-QTSP qualified preservation service` | `ADP-QTSP` | Active scope is only schema/models plus a negative no-route fixture and has no adapter runtime/state. Future qualified-preservation submission, renewal, proof/status retrieval, independent validation hand-off and export is `planned: packages/contracts/qualified-preservation/v1/` | active invocation rejects before call/state; future preservation scope decision, qualified-service/trust entry, retention/lawful-basis policy and exact standards profile | active: none; future D2–D3 document/signature or seal package, validation material and evidence refs; provider keys remain D4 | active invocation rejects; future not-qualified/stale-trust/unsupported-format/policy-expired/renewal-failed/export-incomplete never reports preserved success | `BLOCKED` |
| <a id="ctr-042"></a>CTR-042 | `APP-AND/APP-IOS/APP-SELFCARE or alternative ↔ each controller/service → stores/processors` | `PKG-POLICY` vocabulary; each controller owns outcome | synthetic intake/handoff uses `synthetic-institutional-handoffs-v1`; controller-scoped verification/disposition/deletion propagation remains exact; `planned: packages/policy-model/data-rights/v1/` | run-scoped address, payload≤24h, metadata≤30d/no backup/no shared graph; real controller map/rights route remains Q-01/Q-14 promotion gate | minimum synthetic scope/one-time handles; no central rights/identity/activity graph | intake/verification/scoped/store/processor/backup/partial/retained/completed remain distinct; `.test` receipt or active-row deletion is never real completion | `PLANNED` |
| <a id="ctr-043"></a>CTR-043 | `APP-AND/APP-IOS/APP-VERIFIER ↔ EXT-DEVICE or manifest-selected synthetic adapter` | `PKG-CONTRACTS` | secure-key/sign/user-auth/device-evidence plus ReaderAuth signer operations; `planned: packages/contracts/device-evidence/v1/` | physical Android/iOS hardware boundaries; synthetic opaque non-exportable-through-contract keys and deterministic fresh auth with assurance NONE/production reject; ReaderAuth P-256 ES256 over exact ISO bytes; signed manifest selects exactly one lane | bounded capability/key/platform/RP binding only; private keys never cross | wrong lane/key/app/RP/operation, export, auth failure, missing ReaderAuth signer or library no-op rejects; no fallback | `PLANNED` |
| <a id="ctr-044"></a>CTR-044 | `APP-AND/APP-IOS/SVC-WP/SVC-VAL ↔ PKG-TESTKIT synthetic-signing-ca-v1` | `PKG-TESTKIT` simulator; `PKG-CONTRACTS` schema | synthetic CSR/PoP issuance, renewal, revocation, CRL; `planned: packages/contracts/synthetic-signing-ca/v1/` | 256-bit base64url challenge/5m; exact `bgow-project-wire-v1` compact JWS by the CSR target key binds domain+profile+raw-DER CSR SHA-256+request+run+the exact challenge; replay retained24h; same idempotency binding returns same result, conflict rejects; never QTSP/QC/AdES/production CA | test chain/CRL/opaque handle and CSR/public key/challenge only; no identity/document/private key | invalid/expired/replayed/misbound challenge, non-canonical/wrong-`typ`/wrong-`kid` proof, CSR/PoP/SPKI/profile/key-usage conflict, revoked/stale CRL or production admission yields no usable certificate | `PLANNED` |

### Fixed PoA replenishment authorization and transport

Before PAR, the wallet creates one protected P-256 PoA-family DPoP key distinct
from the ordinary PID transaction key. The accepted PAR contains exact
`proof_of_age_replenishment_dpop_jkt` and
`proof_of_age_replenishment_dpop_proof`; the compact ES256 proof binds both
JKTs, exact profile/run/client/scope/PAR endpoint/method, a 60-second `iat` and
fresh 128-bit `jti`. Consent, PAR and authorization code bind both JKTs and the
accepted PAR-proof digest. The Token Request contains the ordinary RFC 9449
proof plus a fresh dedicated `proof_of_age_replenishment_dpop_proof` bound to
the exact Token Endpoint. Reuse, wrong endpoint/time/JKT, substitution or one
key in both roles rejects without issuing either token family.

Initial PID authorization provisions that dedicated key with one
narrow rotating refresh token. The token remains inactive until atomic PID-pair
activation, is scoped only to the fixed nonce/WIA/KA/token/grant/credential/
retirement workflow, and expires exactly at planned teardown; general PID or
other-credential refresh is prohibited. Each initial/daily epoch creates 30
fresh keys and executes, without overlap: standard unprotected empty
SVC-ATTEST Nonce Endpoint request/fresh five-minute `c_nonce` → SVC-WP fresh
15-minute WIA plus one KA binding the ordered 30-key set and carrying a required
`nonce` equal to that `c_nonce` → SVC-PID atomic refresh-token rotation and DPoP
access token → SVC-PID grant exchange → one standard SVC-ATTEST Credential
Endpoint request. Daily alone adds SVC-STATUS retirement at cutover+120s. The
active request has exactly one `proofs.jwt`, signed by `attested_keys[0]`; its
protected JOSE header has exactly `alg,typ,jwk,key_attestation`, with
`jwk=attested_keys[0]` as the exact same four-member public object containing
only `crv,kty,x,y` and no `alg,use,key_ops,kid`, and
`key_attestation=<exact key-attestation+jwt KA>`, and
its body has exactly `aud,iat,nonce`, with the same fresh `c_nonce` as the KA.
Separate/top-level KA, missing/different nonce, extra protected/body member or
no-hyphen KA `typ` rejects; that TS3 example spelling is an erratum. The
non-active attestation-proof interoperability lane follows the same
nonce-bound-KA rule. Only authenticated `age_over_18=true` admits credential
issuance and the daily schedule.
False/unknown ends terminal non-enrolled after four normal connections with a
fixed padded HTTP 200
`application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json` response
containing only `outcome=PREDICATE_NOT_SATISFIED` and
`issuance_request_id`; grant/reference are absent. SVC-PID atomically commits
that result plus family revocation, emits one idempotent exact WIA/KA cleanup
command and waits for SVC-WP's committed receipt; SVC-WP alone owns the
`CTR-010` WIA and all per-KA invalidation outbox rows. Only then does SVC-PID
store/return the terminal bytes. Same grant binding replays byte-identically
without predicate evaluation or cleanup repetition. After authenticating it,
the wallet atomically marks non-enrolled, deletes all 30 target private keys,
WIA, KA, access/refresh tokens and the dedicated DPoP key, and disables the
daily schedule. Re-enrollment requires a new explicit initial authorization,
current PID-policy decision and fresh family/WIA/KA/DPoP/target keys. There is
no credential issuance, pool, cutover, retirement, daily schedule, dummy credential or fake
success; the branch is outside the pool-consumption unlinkability claim.

The rotated access token is not RFC 9068. It is a project-private ES256 compact
JWS with exact
`typ=application/vnd.bg-open-wallet.proof-of-age-replenishment-access-token+jwt`
and exact claims `iss,aud,iat,exp,jti,scope,cnf,profile_id,run_id,epoch_id`.
`sub`, `client_id` and every person/account/unit/credential claim are
prohibited. The wallet treats it as opaque; only release-bound SVC-ATTEST and
SVC-PID validate signature, current `kid`, issuer, audience, time, scope,
profile/run/epoch and dedicated-key `cnf.jkt` locally, with zero introspection
or other network call. SVC-STATUS never receives this access token: retirement
uses the separate status-signed authorization receipt plus matching family DPoP.
Refresh, grant, credential and retirement DPoP proofs use only this dedicated
family key; PID Credential requests use only the ordinary transaction key.

The ordered exact padded request/response sizes are respectively 16 384/16 384,
65 536/65 536, 65 536/32 768, 16 384/16 384, 65 536/1 048 576 and
32 768/32 768 bytes. Every leg has one new dedicated one-stream connection;
admitted-true initial has exactly five and daily exactly six normal connections. Exact
message-class headers require a fresh wallet-unit request proof,
client-attestation PoP and/or RFC 9449 DPoP proof with `ath` where applicable;
the padded/form body—not the cryptographic request proof—is replayed. The nonce
exception has no authorization/idempotency binding: ambiguity sends a new
standard empty request and accepts a fresh nonce. No later leg starts before
authenticated durable acceptance of the prior response. Nonce, WIA/KA, token
and grant ambiguity recover only at UTC minute boundaries; retirement alone
uses the UTC five-minute schedule. The Token Endpoint never accepts expired
WIA/KA. Its exact committed result replays only until the earliest of first
request+24h, teardown, pre-rotation refresh absolute expiry, `WIA.exp` and
`KA.exp`. A committed Credential Endpoint body may replay at most in its first
next UTC-minute slot, while access token, KA, `c_nonce` and proof (`iat+60s`)
all remain valid and nonce state is unused or committed only to that identical
request digest. An authenticated
`invalid_nonce` response is recoverable only when it proves that no credential,
status association, grant consumption or batch commit occurred. Before that
response SVC-ATTEST terminalizes the old request and commands SVC-PID to
terminalize its old grant and SVC-WP to invalidate the old WIA/KA. After
authentication the wallet destroys the old 30 keys, nonce, WIA, KA, access
token, grant and proof, retains only the current successor refresh token and
dedicated family DPoP key, and may make at most one complete restart in the
exact five-leg order with entirely fresh material. Its five connections are
protocol recovery outside the normal 5/6 count. A second nonce error, any other
protocol error, old-material reuse, ambiguous recovery error or a missing
150-second initial/300-second daily restart window terminalizes the epoch
fail-closed. A never-sent offline initial
binding arms only the next UTC five-minute boundary after verified connectivity
and never sends immediately; a missed daily epoch has no catch-up. Initial
remaining-time gates before nonce/WIA/token/grant/credential are exactly
150/120/90/60/30 seconds; daily gates are 300/270/240/210/180 seconds and
retirement additionally requires 30 seconds. Insufficient time terminates
without the later request. At or after teardown no new commit is allowed. The
Credential Endpoint never accepts expired access token/KA/nonce/proof. After
its single permitted slot, or on any expiry/different nonce binding, the fixed
padded terminal response fails the run, deletes raw credential-response bytes
and invalidates every committed-unclaimed credential. There is no credential
recovery endpoint or 24-hour credential replay. Token bytes obey only the
narrower token horizon above; idempotency never revives expired WIA/KA.

The wallet generates one fresh base64url/no-padding 16-octet
`issuance_request_id` before the first grant attempt. The exact grant-request
binding contains profile/run/request ID and WIA/KA/ordered-key-set digests and
excludes `derivation_reference`. SVC-PID generates that separate fresh 16-octet
reference only after a true predicate and atomically commits binding digest,
reference, `jti`, exact compact grant bytes and one-time state before response.
Same-binding replay returns the stored bytes/reference without re-evaluation;
conflict rejects.

### CTR-026/CTR-010 durable recovery contract

`CTR-026` durably binds exactly `profile_id`, `run_id`,
`derivation_grant_jti`, ordered-target-key-set digest and 30 canonical P-256
public keys in credential ordinal order. Server state is `PREPARED` exact
credential/status/padded-response bytes → durably committed `CTR-010` status
association → one local atomic commit of receipt, all 30 credentials, the
exact padded response and consumed grant `jti`. The standard Credential
Endpoint rejects an expired access token, KA, `c_nonce` or proof. After commit,
the identical 1 048 576-byte body may replay only in the first next UTC-minute
slot while all four remain valid (proof expiry `iat+60s`) and nonce state is
unused or already committed only to the identical request digest; same `jti`
with a conflicting binding rejects. Precommit expiry destroys staged target
keys and waits for the next fixed epoch.

After an ambiguous committed `CTR-026` exchange the wallet may resend only the
exact original padded body with a fresh required DPoP proof at that first next
UTC-minute slot. Immediate, later, adaptive and pool-state-driven retries are
prohibited. A missed slot, expiry or nonce divergence returns the fixed padded
terminal outcome, fails the run, blocks PoA presentation, invalidates every
committed-unclaimed credential and deletes raw response bytes. There is no
separate recovery endpoint and no 24-hour credential replay.

The fixed prior-generation `CTR-010` operation at cutover+120 seconds durably
binds profile/run/generation, ordered 30 status references and target `INVALID`.
One atomic SVC-STATUS commit stores all 30 transitions, status-publication outbox
and exact padded response before success. The binding and response bytes may be
retained internally through confirmation+24 hours, but same-binding HTTP
retry/replay is allowed only strictly before planned teardown; conflict rejects.
Precommit failure remains one pending binding with no partial success;
postcommit crash/timeout/lost response creates no new transition/outbox row.
Client retry starts only at the first UTC five-minute boundary strictly after
the trigger and repeats at those boundaries until confirmation or teardown. At
or after teardown SVC-STATUS returns the fixed padded terminal-gone response and
performs no replay or status mutation. Until confirmation all PoA presentation
and every later daily credential cutover/new-generation creation fail closed.
Recovery must not create a second active or stacked prior generation, duplicate
outbox, credential reuse, double use or early key deletion.

Every authorized recovery slot above is a separate dedicated one-stream
connection carrying exactly one original-body replay with fresh authorization
proof and one byte-identical response. It is outside the exact five/six
normal-epoch connection counts and cannot replace
or increment them; its only permitted oracle is prior transport ambiguity.

### CTR-021 release-verification capsule

Every release sequence has one pre-manifest immutable content-addressed RFC8785
JCS capsule≤1MiB. It carries only exact bootstrap compact JWS,
bootstrap-signer SPKI digest, exact initial trust-projection compact JWS, exact
required-head sequence/digest/compact JWS, `created_at=manifest.issued_at`, and
exactly
`release-manifest-signer`, `transparency-log-c2sp-note-signer`,
`transparency-log-signer`, `witness-audit`, `witness-audit-c2sp`,
`witness-independent-review`, `witness-independent-review-c2sp`,
`witness-release-operator`, `witness-release-operator-c2sp`. Manifest and
transparency bundle both bind its digest. Every intervening projection is a
separate immutable content-addressed object≤262 144 bytes, fetched backward by
`previous_digest` and verified forward from sequence zero through the required
head; it is never embedded in the capsule. Capsule and projection-object history
are indefinite D0 and byte-identical; expired material verifies historical
signature namespace/sequence/digest/time intervals only. Caller trust requires
an independently
durable expected bootstrap-signer SPKI pin. Capsule discovery/content is never
self-authenticating; missing objects/links/keys/times reject and an unanchored pin is
`INDETERMINATE`.

### CTR-010/CTR-009 final teardown publication set

The status root/four WIA/KA/PID/PoA leaves and trust/time public-key history are
valid exactly run-start→planned-teardown+31d, maximum61d. WIA/KA references end
at that final instant, at least 31d after every in-run issuance/presentation and
strictly after bound credential validity. At exact teardown SVC-STATUS and
SVC-TRUST freeze allocation/issuance/reactivation. They prepare, sign, persist
and expose every all-invalid final list with unchanged fixed decoys, one final
PID-pair snapshot and one final trusted-time anchor; then SVC-TRUST creates one
projection successor binding every digest. Every final `iat`/`issued_at` is the
same exact teardown second and every `exp`/`expires_at` is teardown+31d.

Only after every referenced immutable object is durable/fetchable may one CAS
advance the trust current head from its exact predecessor. This CAS is the sole
public atomic commit point. Consumers validate projection, status lists,
snapshot and time anchor as one candidate and commit all or none; failure keeps
the prior complete unexpired snapshot. After commit no successor, status
mutation, signing, allocation, issuance, reactivation or non-identical
republication is allowed. Custody is policy-sealed, exact bytes replay through
expiry and restricted status/trust/time custody is then destroyed. Identity
mappings still delete within 24h. Early shutdown deletes identity state but
keeps only the anonymous prepare/sign/publish plane to the original horizon.
Missed/partial exact-second preparation or CAS fails closed, never backdates and
never publishes a partial current set.

### External device contract

`CTR-043` registers the client↔device boundary and е `PLANNED`: Q-04/Q-23 са
приети, но още няма reviewed artefact, G1 platform pin или passing contract
suite. `CTR-001` stops at the Wallet Provider boundary; future `CTR-025` would
stop at the Wallet Provider/WUS boundary, while its active route is absent.
Neither can be reused as proof for mobile OS, WSCA/WSCD,
platform attestation or verifier reader-device behavior. Before feature
implementation, the `CTR-043` artefact pins exact operations, API versions and
negative behavior. Physical wallet branch pins Android API 29+ hardware-backed
Keystore/StrongBox-when-available or iOS 17+ Secure Enclave P-256 and fresh OS
authorization. The synthetic branch uses only opaque non-exportable-through-
contract keys and deterministic fresh test authorization with
`assurance_claim: NONE`; non-synthetic admission rejects it. Signed manifest
selects exactly one branch and runtime fallback is prohibited. The verifier
branch adds a non-exportable P-256 ReaderAuth signer because the selected stock
Android verifier library has no enforcing ReaderAuth implementation; iOS app
logic requires `readerAuthResults.isValidated == true` before disclosure.
D4 wallet/reader private keys remain non-exportable; only bounded,
minimised attestation/capability evidence may cross. Synthetic device evidence
е допустимо само чрез exact manifest и никога като fallback/assurance evidence.

### Synthetic signing CA contract

`CTR-044` е единственият active certificate-lifecycle boundary за
`synthetic-device-signing-v1`. Signed manifest избира physical или synthetic
lane по `CTR-043`; и в двата private key остава зад opaque operation handle.
Wallet-ът подписва PKCS#10 CSR и връща exact `bgow-project-wire-v1` target-key
compact JWS за domain-separated 256-bit challenge, валиден 5 минути и обвързан
с domain, `profile_id`, raw-DER `csr_sha256`, `request_id`, `run_id` и exact
`certificate_challenge`.
Challenge replay state се пази 24 часа; повторение със същата idempotency binding
връща същия result, а conflicting binding се отхвърля. Testkit simulator-ът
проверява PoP/profile и връща X.509 v3 leaf, chain и opaque
revocation handle. Wallet-ът отказва certificate, ако leaf SPKI не съвпада с
локалния key, serial-ът не е random 128-bit, subject-ът носи identity,
`KeyUsage` не е само `digitalSignature`, има QCStatements или validity е над 30
дни, след environment teardown или issuer `notAfter`. Credential/device
synthetic CA roots са profile/run-scoped, non-rotating и следват своя exact
31-day machine template; те не се удължават от final status horizon-а.
Отделно status root/leaves и transport root/edge leaf са valid до
teardown+31d/max61d за final verification/static publication only.
Compromise reseed-ва whole domain в new run;
няма root successor или certificate issuance след teardown. При ≤7 оставащи
дни leaf renewal изисква fresh key/CSR само ако текущият certificate не
покрива environment teardown; иначе scheduled renewal се suppress-ва.
Единственият explicit clock-injected early-renewal drill издава replacement,
ограничен до teardown/root `notAfter`, и второ renewal в run-а е забранено.
`SVC-WP` изпраща
terminal unit revocation само по opaque certificate handle; `SVC-VAL` проверява
chain и CRL v2, публикуван до 15 минути с `nextUpdate` ≤60 минути. Stale/unknown
status е `INDETERMINATE`, revoked е `INVALID`. При environment teardown root
private issuance се прекратява, leaves се revoke-ват и final CRL/tombstone се
публикува; public verification history остава само до maximum referenced
expiry/final horizon, след което се purge-ва. DOD-009 доказва, че contract
endpoint, roots и trust не присъстват в production artefact.

## Active synthetic HTTPS transport

Every active `bg-open-wallet.test` authority uses exact
`synthetic-run-transport-v1`. TLS minimum and maximum are 1.3, cipher suites are
only `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`, ALPN is
`h2,http/1.1`, PoA cover exchanges are `h2` only, and both 0-RTT and session
resumption are disabled. Therefore every new connection performs one fresh
server `CertificateVerify`; no coalesced PoA exchange changes that contract.

The separate `TRANSPORT_TLS` trust domain contains one run-scoped self-signed
P-256/SHA-256 pathLen0 root and one direct serverAuth/digitalSignature edge
leaf, both exact-valid run-start→teardown+31d and at most 61d. The manager
delivers `transport-root.der` out of band beside the bootstrap JWS, never by
network discovery. Clients first authenticate the bootstrap with their external
bootstrap-signer SPKI pin, then match exact root DER digest, parsed SPKI,
validity, logical key, purpose and bootstrap trust row before run/authority-
scoped installation. Exact hostname/SAN/path validation has no CN, wildcard,
global trust-store or user-bypass fallback.

The machine profile's 24 exact lowercase DNS authorities are the sole SAN and
CoreDNS split-zone inventory. TTL is 30; unknown names are authoritative
`NXDOMAIN`; wildcard, delegation, public fallback and in-run record change are
prohibited. One Nginx/OpenSSL3 edge uses only the opaque non-exportable
`transport-tls-edge-signer` in its isolated SoftHSM token, under the exact
read/sign-only PKCS#11 exception. SNI must equal HTTP/2 `:authority` or HTTP/1.1
`Host`; static routing goes over SPIFFE mTLS with no forwarded identity trust.

At exact teardown every dynamic route is removed atomically. Until
teardown+31d only GET/HEAD for exact final status/trust/time/certification,
release and content-addressed history is available; every other request is
fixed `GONE`. At that final horizon DNS resolution, listener acceptance and
edge private operation stop and custody is destroyed. A missing/mismatched
root, certificate, SAN, SNI, hostname, provider/PIN/token/key, upstream identity
or bootstrap/release binding fails before HTTP with no plaintext/file fallback.

## Post-run release-history archive boundary

`synthetic-release-history-archive-v1` is an out-of-band file/object boundary,
not a trusted API and not dependent on the run's `.test` DNS/TLS edge. Strictly
before teardown, the manager copies the complete D0 release manifest,
candidate-cut record/proof, transparency, trust capsule/projection and
manifest-required retained-object closure to one new external run-scoped
staging prefix, stream-verifies every bounded object and exact RFC 8785 JCS
`release-history-index.jcs`≤16MiB, then atomically exposes the immutable final
prefix and performs a second full read.
The index has only `profile_id,run_id,created_at,releases`; release rows and
their exact five fields are unique/sorted and bounded to 10 000, and each row's
sorted unique digest set is bounded to 1 000 000. Objects are byte-identical
regular files only at `sha256/{first_two_hex}/{remaining_62_hex}`; links,
devices, aliases, unreferenced files, rewrite/recompression, partial index and
mutable `LATEST`/overwrite/delete reject.

The caller's independent durable anchor—not the archive or its delivery—binds
exact profile/release/signed-manifest/bootstrap-signer-SPKI/trust-capsule
digests. A consumer verifies those anchors, every digest/signature, witness
quorum and the complete projection chain. Byte-preserving offline/object-store
or untrusted HTTP delivery is allowed, and retention is indefinite D0. A fresh
isolated verifier without access to run private keys, dynamic DNS/TLS routes or
the control plane must reverify a fresh copy from only the external anchor and
archive bytes; this gate does not wait for the separate 31-day listener/key
destruction horizon. Otherwise the release/run history is incomplete and
completion is blocked. Final status/trust/time tombstones remain on their
separate 31-day static-publication boundary unless directly referenced by a
release manifest.

## Вътрешни API правила

За всички project-owned HTTP API:

- OpenAPI 3.1 е source of truth;
- TLS 1.3 е задължителният minimum; project-owned endpoints приемат само
  `TLS_AES_128_GCM_SHA256`/`TLS_AES_256_GCM_SHA384`, а вътрешните
  привилегировани връзки изискват SPIFFE X.509 SVID mTLS workload identity;
- OAuth access token не е доказателство за user intent или signature authorization;
- write operations изискват `Idempotency-Key` и връщат стабилен transaction resource;
- optimistic concurrency използва `ETag`/version field;
- clock-sensitive операции включват server time, max skew и nonce;
- external identifiers са random/opaque; ЕГН и natural keys не са URL/resource IDs;
- pagination е cursor-based;
- dynamic responses имат server-generated hop-local `request_id`,
  `policy_version` и `schema_version`; caller/edge ID не се приема или
  препредава, hop ID не става business/event/evidence key и изтича с краткия
  diagnostic window; cacheable public artefact не получава per-client unique ID
  в payload само за observability;
- няма shared database между services;
- breaking change изисква нов major API version и migration window.

## Унифициран error model

Следващият payload е само илюстративен. Реалният `type` base URI и policy ID
са versioned полета на съответния contract и не се извеждат от примера.

```json
{
  "type": "https://errors.example.org/rp/requested-attribute-not-allowed",
  "title": "Requested attribute is not permitted",
  "status": 403,
  "code": "RP_ATTRIBUTE_NOT_ALLOWED",
  "request_id": "01J...",
  "retryable": false,
  "policy_version": "example-rp-policy-v1",
  "details": []
}
```

Кодовете са стабилни и машинно четими. Human-readable текстът не съдържа
секрети, subject identifiers или stack traces.

## Събития

Събитията използват CloudEvents-compatible envelope и versioned schema.
Минимални полета:

- `event_id`, `event_type`, `occurred_at`;
- `producer`, `schema_version`, `policy_version`;
- `transaction_id` или opaque correlation handle;
- `artifact_hash`, когато е приложимо;
- `classification` и `retention_class`.

Забранени в събитията: credential payload, EGN/LNCh, full name, date of birth,
document content, requested/released attributes и stable cross-service subject
identifier.

## Signature и Seal Provider plug-in

Active `V1-A SYNTHETIC_SIGNING_ONLY` не експонира external provider plug-in към user flow.
Неговият enabled synthetic signing boundary е local `CTR-043` operation,
`CTR-044` test-certificate lifecycle и final `CTR-011` validation: generated
PDF, PAdES Baseline B-B mechanics и ECDSA P-256/SHA-256. Signed manifest избира
точно една lane: physical hardware-backed key/fresh OS authorization или
synthetic opaque non-exportable-through-contract key/deterministic fresh test
authorization с assurance `NONE` и production rejection; fallback няма.
Synthetic certificate/root result-ът не носи
timestamp, QES/QC, qseal, legal-effect, qualified-service или production claim.
`CTR-012` не участва и test material се отказва извън synthetic manifest.
Бъдещото V1-B provider registry публикува поне два independently
accepted provider profiles, минали еднакви admission criteria. Wallet-ът
изисква изричен неутрален user choice преди provider-specific
enrollment и не допуска preselection или automatic switching.

Всеки допуснат QTSP adapter имплементира еднаквия логически
договор:

1. `discoverCapabilities()` — algorithms, explicitly typed signature/seal credential roles, CSC/SCAL profile, formats, TSA, preservation and evidence support;
2. `startEnrollment()` / `completeEnrollment()` — отделен, user-initiated lifecycle;
3. `createAuthorizationChallenge(dtbsr, keyRef, context)`;
4. `sign(authorizationEvidence, dtbsr, formatProfile)` или `seal(entityMandate, authorizationEvidence, dtbsr, formatProfile)`; входовете, credentials и legal effects са type-separated;
5. `getTransactionEvidence(transactionRef)`;
6. `getCredentialStatus()` / `suspend()` / `revoke()` когато договорът го позволява;
7. `health()` без user-specific probes.

Wallet UI не съдържа provider-specific logic извън branded transaction authorization и
capability-driven fields. Natural-person QES credential/key никога не се
преименува или reuse-ва като legal-entity seal credential. Seal flow изисква
отделно проверими represented-entity, representative-capacity, mandate,
certificate/service qualification и validation резултати.

## Authentic Source Adapter

Adapter-ът връща versioned canonical PID model, provenance и freshness:

```text
PidSourceProfileSnapshot
- domain = BGOW_PID_SOURCE_PROFILE_SNAPSHOT_V1
- source_profile
- source_record_version
- canonical_pid_record
  - source_id
  - retrieved_at
  - valid_from
  - valid_until
  - match_result
  - claims {family_name, given_name, birth_date, birth_place, nationality,
            issuing_authority, issuing_country, portrait,
            personal_administrative_number?}
  - provenance {for every exactly-present claim:
                {source_field, source_record_version}}
```

Optional claim-ът се кодира чрез липсващ member, никога `null`; provenance
keys са точно keys на присъстващите claims. Purpose, authorization и opaque
issuance-transaction binding са полета на `CTR-003` request/result envelope, не
се смесват в source snapshot-а. Lawful-basis/controller data остава в отделния
policy contract и `NOT_APPLICABLE_SYNTHETIC` test declaration; не се представя
като provenance от регистъра.

`SVC-PID` не приема „best effort“ partial match за mandatory PID fields.
Ambiguous match е hard failure и се насочва към assisted remediation.
