# APP-AND — Android Wallet

[← Components](README.md) · [Architecture](../architecture/README.md) · [Journeys](../architecture/journeys.md)

| Field | Value |
|---|---|
| Kind / ownership | Android application / project-owned |
| Target path / work package | `apps/android-wallet/` / `WP-20` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-04`, `Q-06`, `Q-11`, `Q-13`, `Q-14`, `Q-15`, `Q-20`, `Q-23`, `Q-26`, `Q-27`, `Q-29` |
| Upstream candidates | [Upstream adoption map](../upstream/README.md#candidate-component-adoption-map) |

## Purpose and boundary

`APP-AND` е Android Wallet Unit client: държи user-controlled wallet keys и
credentials, показва wallet disclosure authorization и WYSIWYS, изпълнява
issuance/presentation, active synthetic signing и само изрично включени
отделни future device-AdES/QC и QES protocol-и, и пази local history.

- **Owns:** Android UX, device-bound key calls, encrypted local stores, local
  policy enforcement, protocol client state и user-initiated hand-offs.
- **Does not own:** civil-identity proofing, issuer truth, RP registration,
  qualified-signature creation, public status, central history или authority
  decisions.
- **Invariant:** private keys и credential payload не напускат позволената
  device/WSCD boundary; backend reachability никога не замества disclosure authorization,
  verifier trust или status validation.

```mermaid
flowchart LR
    User[User] --> AND[APP-AND]
    AND -->|CTR-043| Device[Android OS / WSCA / WSCD]
    AND -->|CTR-001| WP[SVC-WP]
    AND -. future/disabled CTR-025; no active route .-> WUS[SVC-WUS]
    AND -->|CTR-002| PID[SVC-PID]
    AND -->|CTR-026| ATT[SVC-ATTEST]
    AND -->|CTR-008| RP[APP/SVC-VERIFIER]
    AND -->|FULL DEC-026 CTR-008 W2W| ANDPEER[Verifier Wallet Unit APP-AND]
    AND -. future/disabled CTR-012; no active route .-> QTSP[ADP-QTSP]
    AND -->|CTR-017/023/042| Rights[Reporting and controller-scoped rights boundaries]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-AND-001` | install, activation or recovery | unit stays locally gated until `CTR-001` confirms approved keystore/user-control challenge evidence, future-attestation-capability authorization and successful idempotent enrollment of an independent recovery method; activation accepts no credential-flow WIA/KA. Duplicate, cancelled or abandoned bootstrap remains non-operational; the app never persists/logs/exports factor secrets, and a factor available only in this unit/device cannot count as independent. FULL DEC-013: up to two independent units, never cloned keys; DEC-027 selected-scope migration. | `WAL-001`, `WAL-002`, `WAL-010`, `WAL-017`, `WAL-022`, `WAL-023`, `SRV-023` | `ACC-001`, `ACC-008`, `ACC-016`, `ACC-021`, `ACC-022`, `ACC-038`, `ACC-043`, `ACC-055`, `ACC-056` |
| `CAP-APP-AND-002` | PID/narrow-PoA issuance/local deletion; FULL synthetic membership offer; real generic EAA only after promotion | active validated PID/narrow-PoA credential is stored or removed locally under its exact profile without implying issuer revocation. In SYNTHETIC_E2E_V1, generic EAA/PuB-EAA/QEAA offer/deferred/reissuance/catalogue paths are executable-disabled and reject before source/catalogue/issuer call or state. FULL DEC-022: generic membership issuer picker, policy, immediate/deferred/batch/reissue through the common catalogue. | `WAL-003`, `WAL-017`, `WAL-025`, `WAL-034`, `SRV-021`, `SRV-026` | `ACC-002`, `ACC-016`, `ACC-024`, `ACC-039`, `ACC-046`, `ACC-053`, `ACC-059` |
| `CAP-APP-AND-003` | direct native online/proximity request; FULL scoped browser/combined/intermediary/W2W/ZKP; representation remains disabled in both profiles | active trusted request, minimisation and fresh wallet disclosure authorization precede disclosure with no presentation-triggered control-plane/status/telemetry call. In SYNTHETIC_E2E_V1, every disabled channel has no entry point/bridge/prover/route/state and rejects before request, call or disclosure. FULL DEC-026/DEC-030: W2W, browser/combined/intermediary and local AgeAtLeast18V1 ProofEngine; representation remains disabled. | `WAL-004`–`WAL-008`, `WAL-016`, `WAL-018`, `WAL-025`, `WAL-026`, `WAL-029`–`WAL-031`, `WAL-033`, `DAT-002` | `ACC-003`–`ACC-007`, `ACC-017`, `ACC-025`, `ACC-027`, `ACC-030`, `ACC-036`, `ACC-048`, `ACC-049`, `ACC-051`, `ACC-063`, `ACC-064`, `ACC-067` |
| `CAP-APP-AND-004` | active synthetic signing or separately enabled future device-AdES/QC, QES or seal request | `synthetic-device-signing-v1` uses generated-PDF PAdES Baseline B-B and signed-manifest exactly one lane: physical hardware-backed non-exportable key + fresh OS authorization, or synthetic-adapter opaque non-exportable-through-contract test-key handle + deterministic fresh test authorization/`NONE` assurance/production reject; there is no runtime fallback, success requires typed final validation and disabled future device-AdES/QC/QES/seal branches expose no entry point or claim | `WAL-011`, `WAL-012`, `WAL-015`, `WAL-021`, `WAL-027`, `WAL-035` | `ACC-009`, `ACC-010`, `ACC-031`, `ACC-034`, `ACC-037`, `ACC-038`, `ACC-060` |
| `CAP-APP-AND-005` | completed/failed operation, local credential deletion, selected-scope export or controller-scoped rights action | protected local history records truthful state; export requires fresh authorization and authenticated encryption without plaintext temp; deletion/rights preserve separate hand-off, partial, retained and completed receipts | `WAL-009`, `WAL-019`, `WAL-020`, `WAL-024`, `WAL-028`, `WAL-034`, `WAL-036`, `DAT-001` | `ACC-018`, `ACC-023`, `ACC-028`, `ACC-042`, `ACC-045`, `ACC-046`, `ACC-066`, `ACC-068` |
| `CAP-APP-AND-006` | startup/update, scheduled privacy refresh and critical UX | signed use-independent cache refresh, privacy-safe telemetry, explicit backup exclusion, bilingual accessible UX, freshness explanation and safe upgrade; active synthetic install/upgrade is an exact signed APK delivered by the `adb` harness, while the `.test` manifest only enforces minimum/blocked/compatible-rollback policy and never self-installs | `WAL-013`, `WAL-014`, `WAL-016`, `WAL-036`, `SUP-001`, `OPS-001` | `ACC-013`, `ACC-014`, `ACC-029`, `ACC-030`, `ACC-038`, `ACC-042`, `ACC-043`, `ACC-066` |
| `CAP-APP-AND-007` | FULL synthetic-ts12-sca-v1 request under DEC-030; real ASPSP/PSP only after promotion | target behavior is category/type, policy, signature/encryption, exact-payload and two-factor validation; SYNTHETIC_E2E_V1 exposes no entry point, route, process or state and retains only contract/negative no-route fixtures. FULL DEC-030: execute synthetic-ts12-sca-v1 on the pinned KVM lane; this no-route description remains E2E-only. | `WAL-032`, `SRV-031` | `ACC-050` FULL positive/negative suite; E2E disabled gate |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-AND-001` | Wallet shell and navigation | lifecycle-safe UX, accessibility and locale routing | Android process; no business payload telemetry |
| `ELM-APP-AND-002` | Secure key facade | Android Keystore/StrongBox/WSCD calls and key non-export policy | Physical lane: Android 10/API 29+, hardware-backed Keystore/StrongBox when available and fresh OS authorization per operation. Synthetic lane: opaque handle non-exportable through contract, deterministic fresh test authorization, `assurance_claim: NONE`, production reject. Signed manifest selects exactly one; no fallback. |
| `ELM-APP-AND-003` | Credential and protocol engine | issuance, presentation, status and disclosure-policy processing, including durable at-most-once PoA refill epochs and crash-safe staged/active/draining pool generations. FULL: local ProofEngine/Multipaz adapter for exact AgeAtLeast18V1 profile/circuit, private witness buffers, fresh proof and single-use consumption. | encrypted device-local store plus monotonic scheduler/cutover journal |
| `ELM-APP-AND-004` | Disclosure-authorization/signature/seal surface | wallet disclosure authorization, typed signer/entity/capacity, WYSIWYS and authorization evidence; GDPR consent appears only for an independently approved RP basis | transient render state; secrets excluded from logs |
| `ELM-APP-AND-005` | Local history and rights module | transaction records, fresh-authorized encrypted export, forensic delete, TS7/TS8/support and `CTR-042` controller receipts | encrypted, integrity-protected device-local store; no plaintext export temp |
| `ELM-APP-AND-006` | Update, cache and policy verifier | release manifest, minimum version, schema migration and scheduled/bucketed signed trust/status/registry refresh gates; rejects an expired head and atomically recovers its normal chained successor | signed metadata cache plus durable accepted-head digest; no private-key export or use-triggered refresh |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-001` | bidirectional | `SVC-WP` | `001` | missing/ambiguous recovery-enrollment or keystore/user-control/capability confirmation, duplicate/cancel/abandon, activation-time WIA/KA or activation failure leaves the unit non-operational; no factor secret or invented unit state |
| `CTR-025` | future/disabled | `SVC-WUS` | `001` negative gate only | active invocation rejects before any call, queue or state; activation proceeds directly through `CTR-001` and never depends on `SVC-WUS` |
| `CTR-043` | local/platform boundary | `EXT-DEVICE` Android OS/WSCA/WSCD/keystore | `001`, `004`, `006` | unsupported API/profile, stale/invalid evidence, wrong app/key binding, failed user control or unapproved test/software fallback leaves the sensitive operation unavailable; private key never crosses |
| `CTR-044` | bidirectional synthetic-only | `PKG-TESTKIT synthetic-signing-ca-v1` | `004` | challenge is one-time 256-bit/5-minute and signed by the target key with domain separation over `profile_id+csr_sha256+request_id+run_id+certificate_challenge`; replay state is 24 hours, exact same binding returns the same result and conflicting binding rejects. Renewal stages a fresh non-selectable key/CSR/certificate, blocks new signing and waits up to 120s for every predecessor operation to become terminal, then the wallet atomically leaves exactly one successor handle plus a predecessor-certificate revocation-command outbox before destroying the old handle. `PKG-TESTKIT` idempotently consumes predecessor/orphan commands, durably revokes and publishes its own CRL outbox ≤15m; completion evidence waits for a fresh CRL containing the old serial. There is zero selectable-handle/private-operation overlap, though a prior unexpired status cache may temporarily validate the predecessor until the fresh CRL. Untimestamped B-B then validates `INVALID_REVOKED`, never as inferred pre-revocation signing. Abort destroys the staged key and revokes any already-issued orphan certificate; crash/retry recovers idempotently. Invalid CSR/PoP/challenge/profile, returned SPKI mismatch, expired/revoked/stale status or test-root escape blocks signing |
| `CTR-002` | bidirectional PID flow and PoA-grant request/result | `SVC-PID` | `002` | active release-bound local PID schema/profile, issuer/status or activation mismatch blocks use. Pair proofs and receipt bind the exact 16-octet base64url run ID; only a fresh receipt for the exact locally pending profile/run/pair lifts the atomic gate, same receipt is idempotent through activated-at+24h, and an expired/cross-run receipt is historical-only/non-success. Only this contract requests/receives the one-time PoA grant; request and response must each be exact 16,384-byte `bgow-pad-v1`, same-binding retry is idempotent and conflict/deviation rejects |
| `CTR-026` | PoA grant/batch branch plus FULL DEC-022 generic-membership issuance/lifecycle | `SVC-ATTEST` | `002` | For the inherited PoA branch, only this contract presents/consumes the SVC-PID grant. Batch request/response must be exact 65,536/1,048,576 bytes with fixed HTTP/2 framing/header/timing shape; wrong grant/profile/status/cardinality/padding rejects without unscheduled retry and cannot fall back to `CTR-002`. FULL generic immediate/deferred/batch-of-two/reissue is a separate synthetic-generic-attestation-v1 branch and never consumes or alters the PoA grant/padding/cardinality. |
| `CTR-031`, `CTR-039` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | FULL SVC-CATALOG and internal synthetic PSP issuer under CTR-039; real external issuers only after promotion | `002` | SYNTHETIC_E2E_V1 rejects before call/resolver/cache/state. FULL DEC-022/DEC-030 validates release-bound catalogue snapshots and type-separated internal PSP issuance/status under synthetic-ts12-sca-v1; generic membership remains SVC-ATTEST CTR-026. Unknown/stale/rollback/issuer/profile mismatch rejects; no real issuer route or per-use fetch. |
| `CTR-006`, `CTR-008`–`CTR-009` | bidirectional/local-read | RP request plus signed registry, access-CA and trust artefacts; FULL DEC-026: Holder Wallet Unit ↔ Verifier Wallet Unit (APP-AND ↔ APP-AND) over CTR-008, with verifier-unit genuineness/status from the wallet-side CTR-009/CTR-010 reads | `003` | unknown, stale, revoked or embedded-policy mismatch blocks/risk-gates accurately. Control artefacts are prefetched independently with no per-use lookup/telemetry |
| `CTR-010` | status read plus outbound fixed PoA-generation retirement | `SVC-STATUS` | `003` | PID cache stages one signed pair snapshot, all exact-digest member lists and required trust/CRLs and atomically commits only a complete equal `pid_status_epoch`; mixed/partial/CDN-race state retains the prior complete unexpired cache or rejects. Retirement uses exact profile/run/generation/ordered-30 binding and fixed padded request; presentation and later batch/generation progress stay blocked until byte-identical committed response confirms the atomic status/outbox transition |
| `CTR-007` | future/disabled | registration-certificate schema/no-route fixture | `003` negative gate only | invocation rejects before adapter call/state; absence does not block active access-certificate/registry validation |
| `CTR-011` | transient authenticated request/result | `SVC-VAL` | `003`, `004` | typed non-success is never coerced and no signing success exists before exact `VALID`; report is not a signed reusable projection/cache and input/result follow the ≤15-minute no-backup boundary |
| `CTR-012` | bidirectional, future/conditional | `ADP-QTSP` | `004` | absent/disabled in active V1-A; no QES/seal success before typed authorization and final validation when later enabled; mandatory lost-unit notice originates from `SVC-WP`, not the app |
| `CTR-033` | SYNTHETIC_FULL_V1 synthetic TS12; SYNTHETIC_E2E_V1 disabled | `ADP-SCA`, `SVC-VERIFIER` and authorised payment RP boundary | `007` FULL; E2E negative gate | E2E invocation rejects before call/session/state. FULL DEC-030 synthetic-ts12-sca-v1 uses separate internal ASPSP/payment-RP actors, four pinned schemas and original signed type-separated PSP status; invalid category/type/schema/policy/signature/encryption, altered payload, duplicate jti, wrong holder/request/factor binding or stale/unknown status fails closed. SCA authentication is separate from simulated PSP/payment outcome; real authority remains promotion-gated. |
| `CTR-016`, `CTR-017`, `CTR-023`, `CTR-042` | outbound/user hand-off or controller-scoped request | support, DPA, RP and accountable-controller boundaries | `005` | one-time minimum-scope request; hand-off/acceptance/partial/retained/processor-pending/completed remain distinct and no central rights payload is created |
| active synthetic distribution boundary | local install/update policy | `EXT-DISTRIBUTION`, manager-owned Android harness | `006` | wallet application ID is exactly `bg.openwallet.synthetic.r{run_suffix}.wallet`, where `run_suffix` is all 32 lowercase-hex nybbles of the decoded 16-octet run ID; only its APK row from the exact manifest-bound 21-row artifact set, with verified stored bytes/SBOM/provenance/signature evidence, canonical `versionCode` and continuous `android-synthetic-apk-signer`, may be installed/upgraded by `adb`. Cross-run in-place upgrade/rollback, unsigned/invalid/stale manifest, artifact-set/template/signer/digest mismatch, blocked/below-minimum version or unlisted rollback rejects without store/self-update fallback |

## State, data and trust

Unit, PID/attestation and transaction states follow the canonical lifecycle
diagrams in [Journeys](../architecture/journeys.md); this page does not create a
second state machine.

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| wallet private keys | D4 | approved WSCD/keystore | key lifecycle profile | user-controlled device boundary |
| credentials and disclosure policies | D3/D4 | encrypted local store | issuer/user lifecycle | app encryption plus device key |
| local transaction history | D3 | encrypted local store | `DEC-014` synthetic deletion tests; real-data profile pending | user controls export and deletion |
| trust/status/policy cache | D1–D2 | local cache | profile-specific freshness | signed artefact verification |
| encrypted export and local deletion receipts | D2–D3 | user-selected destination plus bounded local receipt index | expiry/controller profile | fresh user authorization; no plaintext temp, private key or returned-rights payload in receipt index |

`ELM-APP-AND-005` реализира `synthetic-history-export-v1` само след fresh
reauthentication: RFC 7516 compact JWE с точно пет base64url/no-padding
segments, `PBES2-HS256+A128KW`, `A128GCM`, `p2c=600000`, `p2s` като
base64url/no-padding encoding на точно 16 OS-CSPRNG octets, 96-bit IV, 128-bit
tag и password с 14–128 Unicode scalar values след NFC, encoded в ≤512 UTF-8
bytes; invalid UTF-8, NUL, C0/C1 control се reject-ва. PBES2 salt input е exact
UTF-8 ASCII `PBES2-HS256+A128KW`, `00`, decoded `p2s`; PBKDF2-HMAC-SHA256
извежда 16-octet key.
RFC 8785 JCS UTF-8/no-BOM protected header има exact fields
`alg,enc,p2s,p2c,typ,crit,profile_id,schema_version,created_at,scope_digest`,
`typ=application/vnd.bg-open-wallet.synthetic-history-export.v1+jwe`,
`crit=[profile_id,schema_version,created_at,scope_digest]` и RFC 3339
UTC-seconds-`Z` time.
`scope_digest` е lowercase-hex SHA-256 върху RFC 8785 JCS UTF-8 object с точно
`domain=BGOW_HISTORY_EXPORT_SCOPE_V1` и 1–10,000 `selected_record_ids`, които са
unique, UTF-8-lexicographically ascending и всеки е ASCII-visible 1–128 octets.
Plaintext е exact RFC 8785 UTF-8/no-BOM
object само със
`schema_version,profile_id,created_at,selected_record_ids`, а metadata
съвпада с header-а. Header/plaintext/file limits са 4,096/1,048,576/2,097,152
bytes. Import проверява file size и exact five segments преди decode, после
bounded header и exact crypto parameters преди password prompt/PBKDF2, и stream
decrypt-ва в bounded memory без temp file. Unknown/unprotected header, scope/
order/metadata mismatch, wrong crypto parameters/password, tamper, oversize,
resource limit или credential/private-key content се reject-ва възможно най-рано;
Android temp/share/cache/WAL residue не остава при никой outcome. Mandatory KDF
fixture използва password/p2s/salt-input/derived-key hex съответно
`636f727265637420686f727365206261747465727920737461706c65`,
`000102030405060708090a0b0c0d0e0f`,
`50424553322d48533235362b413132384b5700000102030405060708090a0b0c0d0e0f`,
`bb450600eef5dab9fd561d6ee79d8dd2`.

Wallet Unit activation проверява отделен fresh keystore/user-control challenge,
enroll-ва independent WebAuthn recovery и authorise-ва future attestation
capability, но не pre-issue-ва credential-flow WIA/KA. Ordinary PID използва
един still-valid 15-minute one-process WIA за PAR/Token и за двата ordered
formats. Всеки format изпълнява exact target PID Nonce Endpoint → fresh
nonce-bound single-target-key KA за същия still-unissued key под тази WIA →
standard Credential Endpoint с one exact JWT proof. Един authenticated
`invalid_nonce` може да restart-не само засегнатия three-leg subflow със същия
target key и new nonce/KA/proof, без PAR, Token или other-format repeat. Втори
nonce error, expired WIA/access token, insufficient time или друг/ambiguous
error terminates и прилага partial-pair revocation/deletion compensation.

Before initial PID PAR wallet-ът генерира dedicated protected P-256
PoA-family DPoP key, различен от ordinary authorization-transaction DPoP
key-а. PAR подава exact release-bound
`proof_of_age_replenishment_dpop_jkt` и
`proof_of_age_replenishment_dpop_proof`; compact proof-ът е signed от
dedicated key-а и bind-ва и двата JKT, profile/run/client/scope и exact PAR
endpoint. Consent, accepted PAR, authorization code и token transaction bind-ват
и двата keys. Token Request-ът изпраща ordinary RFC 9449 proof и fresh
`proof_of_age_replenishment_dpop_proof` за exact Token Endpoint. PID access
token-ът остава bound към ordinary key-а; единствено narrow rotating
refresh family-то е bound към dedicated key-а, inactive до atomic PID-pair
activation и с `exp=planned teardown`. One-key/two-role, wrong endpoint/JKT,
replay, denial или abandoned authorization не създават family; dedicated key-ът
се destroy-ва. Family-то е само за exact PoA replenishment saga и никога
за ordinary PID/друг credential. PoA bootstrap се изпълнява точно
веднъж след activation. Wallet-ът първо генерира 30 fresh target keys, после
последователно и без overlap получава fresh 5-minute standard unprotected
`c_nonce` от `SVC-ATTEST` чрез exact empty Nonce Endpoint request; изпълнява
fresh 15-minute WIA+KA exchange със `SVC-WP`, bound към същия exact `c_nonce`,
като WIA няма nonce claim, а KA bind-ва ordered 30 keys и съдържа
`nonce=<exact c_nonce>`; rotates DPoP-bound refresh/access token при `SVC-PID`;
получава derivation grant от `SVC-PID`; и изпраща един standard Credential
Endpoint request към `SVC-ATTEST`, който връща точно 30 credentials. Daily
epoch добавя retirement след
cutover+120s. Следващ leg не се изпраща преди authenticated durable acceptance
на предишния. Never-sent offline initial binding остава visible pending;
connectivity event само arm-ва първата следваща UTC 5-minute boundary и никога
не изпраща веднага. След първия network attempt важат само per-leg recovery
schedules, а PoA presentation остава blocked.

Нито bootstrap, нито daily batch става usable, преди `SVC-ATTEST`
да е получил durable `CTR-010` confirmation за exact WIA/KA status pair
и всичките 30 ordinal-ordered PoA status references. Pending/failed,
partial/duplicate или conflicting association държи целия batch
non-selectable и не връща credential към wallet-а.
Wallet-ът приема WIA `client_status.exp` и KA `key_storage_status.exp`
само ако са exact teardown+31d, capped by status root, поне 31 дни след
issuance/use и strictly after maximum bound PID/PoA `validUntil`; legacy +24h,
equality или insufficient public-key interval reject-ват.
Всеки `CTR-026` batch attempt пази durable exact binding на `profile_id`,
`run_id`, grant `jti`, ordered-key-set digest и точно 30 canonical P-256 public
keys в credential-ordinal order. Server phases са `PREPARED` exact credential/
status/response bytes → durable status association → един atomic batch/grant
commit; едва последният записва receipt, 30 credentials, exact padded response
и consumed grant `jti`. Credential Endpoint не приема expired access token,
KA, `c_nonce` или proof. Same committed body replay-ва byte-identical response
само в first next UTC-minute slot, докато всички са valid (proof `iat+60s`) и
nonce е unused или identical-digest committed. Same `jti` с друг binding,
later slot или expiry е fixed terminal, fail-ва run-а и invalidates committed-
unclaimed credentials; няма recovery endpoint/24h replay. При ambiguity wallet-
ът resend-ва exact body с fresh DPoP само в този slot. Uncommitted grant expiry прекратява staged attempt-а, унищожава target
private keys и чака следващия fixed epoch. Неизяснена ambiguity при recovery horizon-а
fail-ва synthetic run-а, блокира всяка PoA presentation и изисква invalidation
на евентуално committed, но unclaimed server batch преди teardown.
След това WorkManager планира точно един epoch за UTC ден от `00:00:00Z` плюс
independent per-wallet OS-CSPRNG offset `0..86399`, persisted за run-а. Due time
идва само от accepted trusted time и persisted at-most-once epoch journal;
reboot/clock jump/duplicate fire не изпраща epoch два пъти. Всеки epoch иска
exact fresh nonce→WIA+KA→token rotation→grant→standard Credential Endpoint
chain и получава exactly 30 credentials независимо от 0/1/all prior uses.
Nonce, WIA/KA, token-refresh и grant ambiguous legs retry-ват само на UTC
minute boundaries. Nonce ambiguity изпраща new empty request и приема един new
nonce; WIA/KA и grant ползват същото padded body съответно до 15m/5m expiry, а
request-bound proof/DPoP headers са fresh. Token refresh atomically consumes prior token и stores
successor+access token+exact response; expired WIA/KA reject-ват и same binding
replay-ва response само до earliest first-request+24h, teardown, pre-rotation
refresh absolute expiry, `WIA.exp` и `KA.exp` с fresh DPoP/client-attestation-PoP headers, а conflict/replayed
binding revoke-ва family и fail-ва run-а. Refresh/access token не се log-ва,
backup-ва или включва в evidence. Ако rotation е confirmed, но WIA/KA expire
преди later commit, epoch-ът се terminate-ва и successor refresh token остава
current/unchanged за следващия fixed epoch; никой leg не се backdate-ва.
Нито low watermark, presentation, нито
reconnect задейства daily refill/catch-up; missed/offline daily epoch е terminal
и се чака следващият scheduled epoch. Initial start трябва да е strictly before
`teardown-150s`, daily start — before `teardown-300s`; иначе epoch-ът е
terminal skipped с zero network. На/след teardown няма new request, commit или
replay. Matching family key е mandatory; token idempotency не съживява expired
WIA/KA, а credential late/expired/different binding е terminal и destroy-ва raw
response/client material. Predicate `false`/`unknown` завършва terminally
след grant leg 4 с exactly four normal connections, без batch/retirement; 5/6
normal counts важат само за admitted `true` и това разграничение е извън
pool-consumption oracle-а. Terminal grant response-ът е fixed padded HTTP
200 с exact typed body `outcome=PREDICATE_NOT_SATISFIED` и
`issuance_request_id`, без grant/reference. SVC-PID първо terminalize-ва
grant result-а и refresh family-то, после command-ва SVC-WP-owned
`CTR-010` invalidation на exact WIA/per-KA status refs и връща response-а
само след committed cleanup receipt. След authentication wallet-ът
atomically маркира `NON_ENROLLED`, destroy-ва 30 target private keys,
WIA/KA, access/refresh tokens и dedicated family DPoP private key-а и disable-ва
daily schedule. Ambiguity replay-ва same grant binding по fixed schedule за
byte-identical stored outcome без reevaluation/duplicate cleanup. Re-enrollment
изисква fresh explicit initial authorization и current PID policy decision.

Шестте request/response message classes използват exact `bgow-pad-v1` body
sizes в normal order: nonce 16,384/16,384, WIA+KA 65,536/65,536, token refresh
65,536/32,768, grant 16,384/16,384, standard Credential Endpoint
65,536/1,048,576 и retirement
32,768/32,768 bytes върху HTTP/2-over-TLS1.3. Dynamic table е 0, HPACK е literal
never-indexed/Huffman-disabled, DATA frames са 16,384 bytes освен final
remainder. Release-bound policy pin-ва exact authorities/paths respectively
`attest.bg-open-wallet.test/openid4vci/{run_id}/nonce`,
`wallet-provider.bg-open-wallet.test/proof-of-age/v1/{run_id}/wallet-attestations`,
`pid.bg-open-wallet.test/oauth/{run_id}/token`,
`pid.bg-open-wallet.test/proof-of-age/v1/{run_id}/derivation-grants`,
`attest.bg-open-wallet.test/openid4vci/{run_id}/credential` и
`status.bg-open-wallet.test/proof-of-age/v1/{run_id}/prior-generation-retirements`, с exact
22-character base64url run segment decoding to 16 octets. Ordered header sets
са message-class exact: exact empty nonce request няма access-token/
authorization/DPoP header; WIA+KA носи fresh `CTR-001` request proof и exact
`c_nonce`; token refresh
носи fresh DPoP without `ath` + fresh WIA/client-attestation PoP; grant и
credential носят `Authorization: DPoP <exact access token>` + fresh RFC 9449
proof с `ath` върху access token-а. Retirement вместо access token носи
`Authorization: DPoP <exact status-signed retirement authorization receipt>` и
fresh proof от същия family key с `ath` върху exact receipt-а.
Standard Credential Endpoint request-ът има exactly one `proofs.jwt` entry.
JOSE protected header-ът има exact members `alg=ES256`,
`typ=openid4vci-proof+jwt`, `jwk=<exact crv/kty/x/y-only public projection of
KA attested_keys[0]>` и
`key_attestation=<exact KA>`; body-то има exact claims `aud`, `iat` и
`nonce=<exact c_nonce>` и JWT-ът е signed от `attested_keys[0]`. KA има същия
exact `nonce` като proof body-то; WIA няма nonce claim; top-level/separate
non-standard KA field е забранен. `attestation` proof е
само non-active test lane и не променя normal counts. Fresh cryptographic header values могат да варират само
independent от pool/use; optional user/device/credential/cookie/tracing/pool
headers, query/fragment, redirect и compression са забранени. Всеки leg отваря
нова dedicated non-coalesced/non-multiplexed one-stream TLS connection и я
затваря: initial admitted-true epoch има exactly five в order nonce→WIA+KA→
token→grant→standard Credential Endpoint, daily има exactly six с retirement
last след fixed 120s barrier.
Recovery connection-ите са отделни и не променят normal count. Response release
window е inclusive 5,000–5,100 ms, round trip ≤30 s. Header-block byte length и
TCP/TLS record fragmentation не са oracle/claim; сравняват се exact body,
DATA-frame size/count и response timing per class.

При authenticated padded OpenID4VCI `400 invalid_nonce`, който доказва zero
credential/status association, grant consumption и batch commit, wallet-ът
може да изпълни най-много един full five-leg restart за epoch-а. SVC-ATTEST
преди error response durably terminalize-ва old uncommitted request-а и
command-ва SVC-PID old-grant terminalization и SVC-WP old WIA/KA invalidation.
След authentication wallet-ът destroy-ва old 30 target private keys, WIA/KA,
nonce, access token и grant, но запазва current successor refresh token и
dedicated family DPoP key. Само ако преди първата restart connection остават
поне 150s за initial или 300s за daily и всеки recalculated leg gate побира
целия restart (плюс barrier и retirement за daily), той генерира 30 new keys и
изпълнява fresh nonce→nonce-bound WIA/KA→token rotation from current successor→
grant→Credential Endpoint. Old material не се reuse-ва. Друг protocol error,
insufficient gate, втори `invalid_nonce` или ambiguous restart error
terminalize-ва и cleanup-ва epoch-а без adaptive retry; петте restart
connections са recovery и не променят normal 5/6 count.

Нов PoA batch е staged с run-scoped monotonic `uint64 generation_id` от 1 и не
е selectable преди проверка на всичките 30 credentials, keys, status bindings и
grant receipt. Atomic cutover оставя точно една active selectable generation и
прави prior generation draining; нови reservations са само от active. Prior
`AVAILABLE` entries стават pending fixed-generation retirement без per-item
network/variable outbox. Prior `RESERVED` lease е maximum 120 s и може да
завърши, но denial/failure преди `CONSUMING` invalidates вместо да връща entry-то
available; prior `CONSUMING` завършва terminally. Точно cutover+120 s draining
barrier force-ва всеки останал nonterminal lease към terminal recovery и
`CTR-010` изпраща всичките 30 prior indices в credential-ordinal order с target
`INVALID`; fixed 32,768-byte response има 30 ordered rows без count summary и
idempotent fixed result за already-invalid/consumed. Old keys/generation остават
до terminal leases, durably committed status invalidation и completed status
response. Retirement journal-ът bind-ва exact profile/run/generation ID,
ordered 30 status references и target `INVALID`. `SVC-STATUS` atomically
commit-ва всичките 30 transitions, publication outbox и exact padded response;
same binding и exact response bytes се пазят through confirmation+24h, а
conflicting generation binding reject-ва. HTTP same-binding recovery replay-ва
byte-identical response само strictly before teardown; at/after teardown връща
terminal `GONE`, независимо от retention horizon-а. При timeout/lost response
wallet-ът retry-ва същото padded body с fresh DPoP authorization/proof
headers на първата UTC 5-minute boundary strictly after trigger и всяка
следваща до confirmation, но само strictly before teardown. До confirmation цялата PoA
presentation fail-ва closed и не се допуска later daily batch cutover или new
generation creation; crash recovery replay-ва cutover/lease/retirement journals
без second active generation, stacked prior generation, reuse, double use или
active-key deletion.

## Security, privacy and failure handling

Synthetic Android build-ът trust-ва само exact bootstrap-bound transport root
DER за exact `.test` authority set чрез generated Network Security Config;
system/global CA fallback, wildcard/CN fallback и user bypass са забранени.
Това app-level trust не удовлетворява отделния OS claimed-HTTPS gate. Synthetic
OAuth callback-ът е exact
`https://wallet.bg-open-wallet.test/oauth2/android/callback`; run-specific
package-ът е exact `bg.openwallet.synthetic.r<32-lowercase-run-hex>.wallet`, а
release-digest-bound RFC 8785 `assetlinks.json` се regenerate-ва per run с exact
package и APK signer-certificate fingerprint. Преди OAuth manager-ът provision-
ва verified synthetic transport root в dedicated emulator/managed-device OS
trust store, конфигурира run split DNS, рестартира domain verifier, изпълнява
`adb shell pm verify-app-links --re-verify <exact-package>` и изисква
`adb shell pm get-app-links <exact-package>` state `verified` за exact host;
Network Security Config сам по себе си е недостатъчен. Teardown премахва OS CA,
split DNS, domain-verification state и app или destroy-ва ephemeral device.
За active remote OpenID4VP 300-second `request_uri` wallet-ът допуска duplicate
pre-terminal GET само ако връща exact byte-identical JAR; fetch-ът не може да
regenerate key, nonce, state или time. След first accepted response или expiry
всеки GET трябва да е fixed 410/GONE без session/presentation information, а
non-GET или различни pre-terminal bytes reject-ват.
Transport root/edge и final status/trust/time public keys са validation-valid
`run_start..teardown+31d` (maximum 61 days). След teardown app-ът не може
да изпълнява authenticated/dynamic workflow и може само да fetch-не
exact read-only final status/trust/time/certification/release/history bytes до
teardown+31d. Identity/mapping state остава deleted до 24h; signed public
horizon-ът не го възстановява.

Wallet project proofs използват exact `bgow-project-wire-v1`: PID activation
JCS payload се подписва отделно от двата target keys като compact JWS с RFC
7638 `kid`, а `CTR-044` challenge proof — от CSR target key с отделен `typ` и
payload, който включва самия 32-byte base64url challenge. Credential/CSR
digests използват посочените exact raw bytes и lowercase hex; library JSON
order, concatenated aggregate и implicit challenge binding са забранени.

Device-signing rotation има staged non-selectable fresh key/CSR/verified
certificate. Wallet-ът блокира new signing admissions и чака до 120 s
всички predecessor operations да станат success/failure/durably
ambiguous terminal; иначе abort-ва, destroy-ва staged key и commit-ва
idempotent orphan-certificate revocation command, ако leaf вече е issued.
Една wallet-local atomic transaction превключва exactly one active
handle, прави predecessor-а terminal и commit-ва predecessor-certificate
revocation-command outbox; след това old private handle-ът се destroy-ва и
absence-ът се проверява. `PKG-TESTKIT` консумира predecessor/orphan
commands idempotently, маркира certificate-а revoked durably и commit-ва
своя CRL-publication outbox. Cutover completion/evidence чака verified fresh
CRL, който съдържа predecessor serial-а; successor може да се използва
без external-cache propagation wait, защото private predecessor-ът е destroyed.
Няма selectable-handle/private-operation overlap или private predecessor
operation след commit. Certificate-status convergence е ≤15 min: prior
unexpired cache може временно да валидира old leaf, но fresh CRL-ът го
revokes. Понеже B-B няма trusted timestamp, validation след fresh
CRL връща `INVALID_REVOKED`, без да infer-ва pre-revocation signing time.
Same binding е idempotent; crash recovery избира predecessor-only
преди commit и successor-only след него, replay-вайки key deletion,
revocation command и CA-side CRL outbox.

- No credential, disclosure-authorization contents, presentation-pair or identity-derived analytics.
- Production manifest and data-extraction/backup rules exclude wallet databases,
  keys, history, protocol state, caches and export working material from Android
  Auto Backup, cloud/device transfer and default sync. Restore/extraction tests
  must show absence; explicit user migration remains separately Q-27-gated.
- Export uses a fresh user-presence/authentication gate, selected scope, fresh
  salt/nonce and approved authenticated encryption. Cancel, share failure and
  expiry leave no plaintext file; deletion covers Room/SQLCipher database,
  WAL/SHM/journal, cache, thumbnails, clipboard and share-provider remnants.
- Presentation and local-history actions do not schedule or accelerate
  status/trust/registry refresh or health telemetry. Direct issuer/status fetch
  in the presentation path is forbidden in every profile; a future profile may
  only select a different use-independent scheduled/batched signed-cache refresh.
- Rooted/compromised-device, overlay, screen-capture, replay, downgrade and
  rollback behavior require platform-specific threat-model evidence.
- Release recovery accepts each manifest sequence or compatible rollback target
  only with the immutable transparency bundle at the exact run/compact-manifest-
  digest path and a valid Rekor plus 2-of-3 witness binding. It verifies the
  distinct project/external keys, exact C2SP note/cosignature bytes and
  origin/tree/root/timestamp bindings, signed-time order/key intervals/run
  horizon and durable-by-15m bundle before accepting the head. A policy-only
  successor keeps the exact version/build/source-commit/artifact-set/
  implementation-lock-index/candidate-cut-record tuple; an artifact change must
  strictly increment both version and build ID and bind exact source/index/cut
  record. Source-only, lock-only, cut-record-only and other partial tuple
  changes fail. Rollback selects that complete tuple's
  earliest accepted genesis/artifact-changing
  origin and original bundle, never a later same-tuple heartbeat, and fetches
  the full transitive digest closure including index/baseline/every indexed
  lock; missing/changed/early-collected content rejects the rollback.
  Valid policy-head acceptance is separate from whether its artifact is
  admissible: an explicit signed policy-only kill is accepted but moves the app
  to `KILLED`, blocking install/update/run until a later valid signed restore or
  admissible artifact successor; local/unsigned bypass is impossible.
- W2W, migration, browser/combined/ZKP/payment/representation profiles and
  optional second-channel notice remain disabled until their applicable
  decision/profile gates close. Legacy/project AER remains optional
  evidence-only and cannot become a signing or validity dependency.
- `DEC-004` фиксира Android 10/API 29+ physical-device lane с hardware-backed
  key и fresh OS authorization. Отделният synthetic adapter има само opaque
  non-exportable-through-contract test-key handle, deterministic fresh test
  authorization, `assurance_claim: NONE` и production reject; signed manifest
  избира точно една lane без runtime fallback. Certified WSCA/WSCD и production
  attestation evidence остават promotion gates.
- BGOW-001.48 freeze-ва pre-build lock преди първия APK build. Той bind-ва
  exact domain-separated Git-index trees
  `ANDROID_WALLET→apps/android-wallet` и
  `ANDROID_VERIFIER→apps/verifier`, decided
  Kotlin/AGP/Gradle/Temurin/JVM/SDK stack, complete native locks, fixed
  retrievable qualification harness/device policy, current non-exportable
  signer и byte-identical authoritative MobSF row. Output digests не се
  backfill-ват. `.45` rebuild-ва exact C, за двата APK-а издава separate
  request-и, които bind-ват artifact/qualification/toolchains/time-proof,
  independent raw apksigner reports и MobSF results, после DSSE qualification
  result; native evidence сочи result-а, без обратна digest връзка. Request,
  time proof, result и redaction evidence се пазят content-addressed за replay.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| synthetic-signed Android APK | Android emulator or declared physical test device through manager-owned `adb` harness | one run/application ID and continuous `android-synthetic-apk-signer`; no Play track | clean install, in-place upgrade, blocked/below-minimum rejection and exact allowlisted compatible rollback | harness/OS performs install; `.test` manifest is policy only, not self-update. No automatic/cloud/device-transfer backup of wallet data; transactional schema upgrade; explicit encrypted export only. |
| future production Android package | approved production distribution channel | promotion-only | store/device matrix and production signing evidence required | no claim from the synthetic APK/`adb` lane; Play publication and Play App Signing remain gated |

## Verification and traceability

All `WAL-001`–`WAL-036` scenarios are applicable unless an accepted profile
explicitly narrows a platform capability. Cross-cutting gates are `GOV-003`,
`DAT-001`, `SEC-001`, `SUP-001` and `OPS-001`; evidence is recorded through
their mapped `ACC-013`, `ACC-014`, `ACC-026`, `ACC-029`, `ACC-035`,
`ACC-038`, `ACC-041`–`ACC-043`, `ACC-046`, `ACC-048`–`ACC-051`,
`ACC-053`, `ACC-055` and `ACC-056` results. New end-to-end views are `J-14`, `J-15`,
`J-17`, `J-23`, `J-24`, `J-25` and `J-27`; rights/deletion uses `CTR-042`,
while device/key evidence uses `CTR-043`.
Physical-device evidence includes Android backup extraction/device-transfer,
packet capture proving no presentation-triggered phone-home, colluding-verifier
transcript comparison, export cancel/wrong-key/tamper and post-delete filesystem
inspection covering database auxiliaries and share/cache remnants.
Distribution evidence additionally records `apksigner` verification, exact APK
digest/application ID/`versionCode`, signer continuity, `adb` clean install and
upgrade, blocked/below-minimum rejection and allowlisted/non-allowlisted rollback.
It explicitly asserts no Play Store, Play App Signing or production-distribution
claim.

## Decisions, risks and deviations

- `DEC-004`, `DEC-015` и `DEC-029` затварят synthetic device,
  offline и WebAuthn/recovery semantics. `CAP-001` additionally fixes the active
  APK/`adb` lane and signed `.test` policy manifest; production biometric,
  certification, background execution, Play Store and Play App Signing evidence
  remain gated.
- In `SYNTHETIC_E2E_V1`, Q-26/Q-27 capabilities remain disabled; `SYNTHETIC_FULL_V1` executes DEC-026 W2W and DEC-027 migration with their synthetic-only limits, while real cross-wallet promotion remains open.
- Any upstream divergence requires an explicit ADR/deviation and new evidence.

## SYNTHETIC_FULL_V1 emulator qualification

`DEC-030` accepts hardware-accelerated KVM Android emulator qualification as
a run-context input for FULL. Use pinned SDK platform 37, build-tools,
platform-tools, emulator and `system-images;android-37.0;google_apis;x86_64`;
record exact installed revisions, image/tool digests and KVM acceleration
before qualification. The two APK lanes are the Compose wallet shell and
Android proximity verifier. Core ownership remains `apps/android-wallet/`;
the deployable shell may use the bounded WP-20 target
`apps/android-wallet-app/` and the verifier belongs to APP-VERIFIER/WP-50.

Install/upgrade/compatible rollback and the eight ACC-029 critical flows
execute on the emulator, including Compose semantics/Espresso and human
demo plus smoke. An emulator is sufficient for FULL synthetic qualification;
no physical-only lock, MobSF or DSSE chain is required for the UI task.
Explicit test secure-area selection remains non-exportable through contract
with `assurance_claim: NONE`, never evidence of StrongBox/certified WSCD or
a runtime fallback. Missing KVM/image/binary pin or failed execution remains
a task blocker, not a reason to report a fixture as an emulator result.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).

`ProofEngine` е local Multipaz adapter, избира exact installed profile,
пази witness buffers локално и използва single-use PoA lifecycle. W2W
изпълнява holder и verifier wallet на два KVM emulators по `DEC-026`.
