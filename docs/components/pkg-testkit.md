# PKG-TESTKIT — Conformance and Integration Test Kit

[← Component catalog](README.md) · [Delivery assurance](../delivery/README.md) ·
[Onboarding lab plan](../delivery/onboarding-implementation-plan.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/testkit/` / `WP-00` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-020`, `CTR-042`, `CTR-044` |

## Purpose and boundary

`PKG-TESTKIT` provides deterministic semantic oracles and non-security synthetic fixtures,
simulators, protocol drivers, negative cases and result schemas. It is
evidence-producing test support, not a production identity, issuer, verifier,
QTSP or trust authority. Under accepted `SYNTHETIC_E2E_V1` it is the only
permitted source of external-role simulation; feature components still execute
their real domain/contracts and never import oracle logic.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-TESTKIT-001` | pinned schema/profile | visibly synthetic valid, linked/unlinked and adversarial onboarding, processing, presentation, status, metadata, backup, export, rights and deletion fixtures are generated | `SEC-001`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-035`, `ACC-041`, `ACC-042`, `ACC-055`, `ACC-059`, `ACC-062`–`ACC-070` |
| `CAP-PKG-TESTKIT-002` | component, shared-contract or enabled-profile run | simulators cover exact WIA/KA, PID wire/atomic pair activation, privacy-safe PoA grant and crash-safe 30-item pool, mdoc issuerAuth/CRLs, OpenID4VCI DPoP/client-attestation/proofs/offers, OpenID4VP HAIP A128/A256, QR/BLE four-key/inner-outer-status semantics, exact lists/tombstones, verifier retention, the exact five-segment `synthetic-history-export-v1` JWE/header/scope/plaintext and residue negatives, signing CA, hand-off sinks and disabled profiles | `GOV-003`, `GOV-004`, `SRV-015`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-009`, `WAL-036` | `ACC-001`–`ACC-007`, `ACC-016`–`ACC-018`, `ACC-028`, `ACC-032`, `ACC-033`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-046`–`ACC-070` |
| `CAP-PKG-TESTKIT-003` | interoperability, downgrade, replay, resilience, privacy-adversary or disabled-profile scenario | protocol, clock, network, observer, collusion, onboarding cancellation/abandonment, dependency outage, backup/restore, intermediary crash and other failures are injected reproducibly and an unapproved/disabled profile remains unreachable | `GOV-004`, `SEC-001`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-017`, `ACC-032`, `ACC-035`, `ACC-036`, `ACC-039`, `ACC-046`–`ACC-070` |
| `CAP-PKG-TESTKIT-004` | G1 planning or completed test execution | versioned control-plan schema/instance first joins every canonical atomic child to its row/snapshot digest, concrete component, ACC/oracle and expected evidence; runs then produce signed results, profile/gate verdict, control-level coverage and privacy-minimised immutable evidence without raw subject identifiers or payloads | `GOV-003`, `GOV-004`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`, `ACC-062`–`ACC-070` |
| `CAP-PKG-TESTKIT-005` | approved defect reproduction request | redacted synthetic replay bundle recreates the scenario without production data, stable identifiers or secrets | `SEC-001`, `SUP-001` | `ACC-035`, `ACC-042` |
| `CAP-PKG-TESTKIT-006` | FULL lifecycle notice or mailbox view | active synthetic-notification-sink-v1 receiver and one-time-challenge viewer display only the bounded generic notice, without real delivery or recovery-authority claim | `SRV-017`, `SRV-029`, `WAL-014`, `DAT-001` | `ACC-029`, `ACC-044`, `ACC-055`, `ACC-042` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-TESTKIT-001` | Fixture factory | creates schema-valid and deliberately invalid synthetic inputs, unlinkability transcripts and deletion/restore canaries | local/CI test artefacts |
| `ELM-PKG-TESTKIT-002` | Protocol and synthetic peer simulators | expose PID/PoA issuer, exact ISO reader/wallet, trust/status/time, `.test` notification/handoff and signing-CA state machines; `synthetic-signing-ca-v1` alone owns its test hierarchy. FULL: additional isolated synthetic TS2 receiver, generic issuer source fixture for SVC-ATTEST under DEC-022, PSP/payment RP and foreign matching source; no real authority or shared business data. | isolated `.test` containers; never production authority/CA/QTSP trust |
| `ELM-PKG-TESTKIT-003` | Scenario and observer orchestrator | controls clock, network, edge logs, colluding actors, ordering, backup images and failure injection | local/CI runner |
| `ELM-PKG-TESTKIT-004` | Control-plan, result and replay packager | validates the bijective canonical-child plan, signs privacy-minimised manifests and creates redacted synthetic reproduction bundles | versioned control plan and immutable evidence artefacts |
| `ELM-PKG-TESTKIT-005` | Semantic oracle | evaluates reviewed contract/profile rules, state transitions and expected results without exposing a network endpoint | versioned local/CI test library |
| `ELM-PKG-TESTKIT-006` | FULL synthetic mailbox receiver | receives CTR-015 notices at mailbox.bg-open-wallet.test under synthetic-notification-sink-v1; bounded queue/retry/receipt/TTL | isolated testkit service/state; no real provider plugin |
| `ELM-PKG-TESTKIT-007` | FULL mailbox viewer | one-time-challenge access to generic bilingual notice and truthful receipt state | separate browser page; no cross-mailbox list/search or persistent browser storage |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-018` | read | `PKG-CONTRACTS` | `001`–`003` | unknown or mismatched digest blocks the run |
| `CTR-019` | read | `PKG-POLICY` | `001`–`003` | unknown policy model or applicability blocks the run |
| `CTR-020` | bidirectional | every component under test | `001`–`005` | simulator/driver mismatch or non-determinism invalidates the result |
| `CTR-038` | publish | `OPS-EVIDENCE` | `004`, `005` | failed integrity/provenance validation leaves evidence visibly unaccepted |
| `CTR-042` | read/test | accountable controllers and wallet/self-care clients | `001`–`005` | an unknown controller, ambiguous disposition, missing processor confirmation or restore resurrection fails the scenario |
| `CTR-044` | bidirectional synthetic-only | `APP-AND`, `APP-IOS`, `SVC-WP`, `SVC-VAL` | `001`–`004` | enforce 256-bit/5m domain-separated target-key challenge bound to profile/CSR digest/request/run/the exact challenge, 24h replay state and same-binding-idempotent/conflict-reject behavior; invalid CSR/PoP/SPKI/profile/status or teardown yields no certificate/fallback |

Publishing a result artefact never directly changes canonical traceability
assessment status. G1 emits
`packages/testkit/control-plans/synthetic-e2e-v1.json`; WP-90 joins its exact
digest and every typed result into the derived implementation evidence index.

## State, data and trust

Fixtures are synthetic and visibly namespaced per run and actor. Production
keys, accounts, endpoints and personal data are prohibited. Correlation labels
exist only inside the isolated oracle and are stripped from published evidence.
Test roots and certificates cannot be accepted by production configurations.
The [`onboarding-synthetic-v1`](../../baseline/test-profiles/onboarding-synthetic-v1.yaml)
profile additionally pins an injectable clock and, only for non-security
fixture generation, an optional fixed fixture seed, plus contract/profile
digests, initial state, injected failure, expected state trace/result code and
applicable requirement/ACC IDs. Runtime keys, salts, nonces, challenges,
identifiers, certificate serials, mdoc random and status indices use
unseeded/unrecorded OS CSPRNG; the run records only uniqueness/entropy-shape
verdicts, never a security seed.

## Security, privacy and failure handling

Portable suite-ът съдържа byte fixtures за `bgow-project-wire-v1` и отказва
duplicate/extra JSON member, non-JCS payload/protected header, padded base64url,
wrong `typ`/`kid`, high-S, uppercase/base64 digest, raw-vs-JCS-vs-compact-JWS
input substitution, wrong aggregate domain/order и chain rollback. `CTR-044`
proof-ът е compact JWS от target CSR key и включва самия fresh 32-byte
base64url challenge заедно с profile, DER-CSR digest, request и run; само
references без challenge не могат да минат positive oracle.
Device-signing rotation fixtures stage a fresh non-selectable key/CSR/certificate,
hold new admissions for a maximum 120 seconds and exercise success, failure and
durably ambiguous in-flight operations. They require one wallet-local atomic
exactly-one-handle cutover with a predecessor-certificate revocation-command
outbox, verified old-handle destruction and zero selectable-handle/private-
operation overlap. The test CA consumes every predecessor/orphan command
idempotently, durably marks the serial revoked and commits its own CRL outbox;
completion evidence waits for a verified fresh CRL containing the predecessor.
Before convergence, a prior unexpired cache may still validate its certificate;
after the fresh CRL every untimestamped pre-cutover PAdES B-B fixture returns
`INVALID_REVOKED` without inferring a pre-revocation signing time.
Timeout destroys the staged key and sends an orphan-revocation command for any
issued staged certificate, without partial cutover. Same-binding retry and crash
immediately before/after commit recover respectively predecessor-only or
successor-only and replay key deletion, revocation command and CA CRL work.

Unexpected non-determinism in semantic/non-security fixtures, hidden network
dependency, unpinned clock, fixture
schema drift, test-only trust in production or missing negative coverage block a
testkit release. Deterministic security randomness is itself a failure: runtime
security material must vary under OS CSPRNG and must not be reproducible from a
recorded seed. Production packet captures, identifiers and payloads are never
accepted as fixture shortcuts. Simulator success is not evidence of an external
provider's production enforcement. There is no production runtime `mock=true`
branch or automatic fallback: production admission rejects simulator images and
routes, `.test` endpoints, synthetic provider/profile identifiers, test trust
roots and synthetic credentials before serving traffic.

### Synthetic E2E topology

The provider-neutral lab uses the same reviewed schemas and stable failure
vocabulary as future provider adapters. Its isolated roles include device
evidence, holder authentication/recovery, identity proofing, authentic source,
PID activation, RP registrar/access CA, RP/verifier, trust/status, validation,
notification/authority recipients and binary-release witnesses. Disabled
QES/EAA/W2W/migration/identity-transparency roles expose only negative admission
gates, not success simulators. The semantic oracle, manifests, scenarios,
fixtures and protocol simulators are maintained together under
`packages/testkit/onboarding/`. The
source directory is not major-versioned: released test packages/images and run
manifests carry the exact testkit version and digest, while each contract,
policy and profile keeps its independent version and digest. Their executable
implementation starts only after the WP-10 build foundation is ready. Before
that milestone, G1 may prepare only data-only manifests and reference traces
under the same package ownership.

The oracle is a pure evaluator used to check scenario and state semantics. The
prototype calls the simulator endpoints, not the oracle. Cross-component
startup and end-to-end composition belong under `integration/onboarding/` and
consume the testkit without becoming a second owner of its semantics. Exact
topology, mandatory scenarios, promotion stages and provider-integration
package are defined in the
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md).
The same versioned lab is reused for implementation, local and CI runs
and portable provider-sandbox tests; it is not discarded after the first
vertical slice.

An onboarding run is invalid unless its manifest records its scenario-schema
version, exact testkit package/image version and digest, fixed injectable clock
and, when used, a seed explicitly scoped to non-security fixture data,
all contract/policy/profile versions and digests, synthetic namespace/roots,
initial state, injected failure, expected state trace/result code and
control/acceptance coverage. It must prove runtime security material came from
OS CSPRNG without recording/replaying a seed. Published evidence retains those
versions, digests and verdicts but strips oracle-only subject-correlation labels.

## Deployment and operations

Runs locally and in isolated CI/staging. Images and artefacts are digest-pinned;
parallel executions use isolated tenants/namespaces, reproducible non-security
fixtures and independent OS-CSPRNG runtime security material.

## Verification and traceability

Self-tests validate oracle/reference-trace consistency, fixture
validity/invalidity, simulator state machines, repeatability, result signatures,
the exact one-to-one canonical-child→control-plan→result coverage join and
absence of secrets/PII. A missing/duplicate child, row/snapshot digest drift,
non-concrete accountable component, missing ACC/oracle/evidence target or
unknown/mutable result evidence invalidates the package/release.
WIA/KA wire fixtures accept only KA `typ=key-attestation+jwt` from OpenID4VCI
Final. They treat the TS3 no-hyphen example `keyattestation+jwt` as a
non-normative erratum and require it to reject in every parser/validator lane.
They require WIA `client_status.exp` and KA `key_storage_status.exp` to equal
teardown+31d, remain status-root capped, be at least 31 days after issuance/use
and strictly exceed maximum bound PID/PoA `validUntil`; equality, +24h legacy
values and an insufficient maximum-61-day public root/leaf interval reject.
Activation fixtures prove that the dedicated keystore/user-control challenge,
independent WebAuthn recovery and future-attestation-capability authorization
commit atomically without emitting WIA or KA. They reject any activation-time
credential-flow attestation. Ordinary PID fixtures then obtain a fresh issuer
nonce, one 15-minute one-process WIA and a nonce-bound single-key mdoc KA, use
that same WIA at PAR and Token, consume the mdoc KA at Credential, and execute a
second Nonce → fresh single-key KA under the same WIA → Credential subflow for
SD-JWT VC. Exactly one authenticated `invalid_nonce` may repeat only the
affected three legs with the same still-unissued target key and new
nonce/KA/proof. Tests reject PAR/Token/other-format repeat, second nonce error,
expired WIA/access token, insufficient time, ambiguity or missing partial-pair
revocation/deletion compensation.
OpenID4VP request-object fixtures require every duplicate pre-terminal GET of
the 300-second `request_uri` to return the byte-identical
`application/oauth-authz-req+jwt` JAR without regenerating key, nonce, state or
time. The first accepted presentation response or expiry makes every later GET
a fixed 410/GONE with no session/presentation information; non-GET rejects.
Claimed-HTTPS fixtures regenerate and digest-bind both association documents per
run. Android uses exact package
`bg.openwallet.synthetic.r<32-lowercase-run-hex>.wallet`, exact APK signer
fingerprint and requires manager-provisioned OS CA/split DNS plus
`pm verify-app-links --re-verify` and `pm get-app-links` state `verified` before
the exact callback opens; app Network Security Config alone must fail the gate.
iOS uses exact app ID
`TEAMID.bg.openwallet.synthetic.r<32-lowercase-run-hex>.wallet`, development
signing, entitlement `applinks:wallet.bg-open-wallet.test?mode=developer`,
Developer Mode, direct-origin AASA fetch, system CA/split DNS and a successful OS
associated-domain open; app-only `SecTrust` custom anchoring must fail. Cross-run
package/team/signer/association reuse rejects and teardown removes all OS trust,
DNS, association state, test profile and app state.
Required adversarial suites cover the PoA batch/single-use lifecycle, QR/BLE
engagement, ReaderAuth/DeviceSignature/transcript/termination, trusted-time
rollback/reboot boundaries, colluding RP/verifier/intermediary transcripts,
no-phone-home, status enumeration/timing, mobile backup/export, deletion/restore
and absence of every disabled `CAP-050` call/queue/retry/precomputation.
PoA cover tests compare exact nonce, WIA+KA, token, grant, standard Credential
Endpoint and fixed-retirement request/response bodies at respectively
16,384/16,384, 65,536/65,536, 65,536/32,768, 16,384/16,384, 65,536/1,048,576 and
32,768/32,768 bytes, plus HTTP/2 DATA-frame size/count and 5,000–5,100 ms
response window across 0/1/all use.
They enforce the fixed semantic ordered header set, dynamic table zero,
never-indexed/Huffman-disabled HPACK and dedicated connection, but make no
header-block-byte or TCP/TLS-record unlinkability claim. At cutover+120s they
require all 30 ordinal-ordered prior indices and 30 fixed results regardless of
lease/use state, with no per-item callback/count oracle.
The endpoint oracle obtains only the exact release-bound versioned-policy bytes
and requires respectively
`attest.bg-open-wallet.test/openid4vci/{run_id}/nonce`,
`wallet-provider.bg-open-wallet.test/proof-of-age/v1/{run_id}/wallet-attestations`,
`pid.bg-open-wallet.test/oauth/{run_id}/token`,
`pid.bg-open-wallet.test/proof-of-age/v1/{run_id}/derivation-grants`,
`attest.bg-open-wallet.test/openid4vci/{run_id}/credential` and
`status.bg-open-wallet.test/proof-of-age/v1/{run_id}/prior-generation-retirements`,
where the substituted run segment is exactly 22 base64url characters decoding
to 16 octets. It validates the separate exact ordered request and response
header sets and one new one-stream non-coalesced/non-multiplexed connection per
service exchange. The exact empty standard nonce request rejects auth/access-
token/DPoP headers. WIA+KA requires a fresh `CTR-001` request proof and the
exact issued `c_nonce`; token refresh requires fresh DPoP without `ath` plus
fresh WIA/client-attestation PoP; grant and credential require the exact DPoP
access token and a fresh proof with `ath` over it. Retirement instead requires
the exact status-signed retirement authorization receipt and a fresh family-key
DPoP proof with `ath` over that receipt. The normal initial
admitted-true order/count is exactly five
nonce→WIA+KA→token→grant→standard Credential Endpoint; daily is exactly six with retirement last after
the fixed 120-second barrier. Recovery connections neither add to nor replace
these normal counts.
Authorization-bootstrap tests generate distinct ordinary-transaction and
dedicated PoA-family P-256 DPoP keys before PAR. They require ordinary
`dpop_jkt` plus exact form fields `proof_of_age_replenishment_dpop_jkt` and
`proof_of_age_replenishment_dpop_proof`; the compact ES256 proof binds both
JKTs and exact client/profile/run/scope/endpoint. Consent, accepted PAR,
authorization code and token transaction must retain both JKTs and the accepted
proof digest. Token Request must carry the ordinary RFC 9449 proof plus a fresh
dedicated `proof_of_age_replenishment_dpop_proof` for the exact Token Endpoint.
The PID access token binds only the ordinary JKT and the narrow refresh family
only the dedicated JKT. Wrong endpoint/time/JKT, replay/substitution, omitted
proof, or one key proving both roles yields no token/family; denial or abandoned
authorization destroys the dedicated key.
Saga tests prove the initial PID response contains one narrow DPoP-bound
rotating refresh token inactive before atomic PID-pair activation, expiring at
teardown and unusable for ordinary PID/any other scope. Every epoch generates
30 keys then accepts fresh standard unprotected nonce via exact empty request→
fresh WIA+30-key-bound KA exchange bound to that nonce→atomic refresh/access-
token rotation→grant→one standard Credential Endpoint request strictly in
order. WIA has no nonce claim; KA contains `nonce=<exact c_nonce>`. The active
credential request must contain exactly one `proofs.jwt` entry. Its JOSE
protected header has exactly `alg=ES256`, `typ=openid4vci-proof+jwt`,
`jwk=<exact crv/kty/x/y-only public projection of KA attested_keys[0]>` and
`key_attestation=<exact KA>`; its body has exactly `aud`, `iat` and
`nonce=<exact c_nonce>`; and it is signed by `attested_keys[0]`. The proof nonce
must equal the KA nonce and issued nonce; any top-level/separate non-standard KA
field must reject. Non-active
`attestation` proof fixtures must follow the same nonce-bound KA rule
but never alter normal counts. Nonce, WIA/KA, token and grant
ambiguous transport retries occur only on UTC minute boundaries with the same
padded body and fresh required proof/DPoP headers; their horizons are 5m, 15m,
24h and 5m. A conflicting/replayed refresh binding revokes the token family and
fails the run; no token bytes enter logs, backup or evidence. Credential body
replay uses at most the first next UTC-minute slot; retirement remains on UTC
five-minute recovery slots. Never-sent initial connectivity only
arms the first UTC five-minute boundary. A confirmed token rotation followed by
WIA/KA expiry must terminate the epoch while leaving the successor refresh token
current and unchanged; no backdated/repeated rotation is allowed. Daily
offline/missed epochs never catch up on reconnect. Initial/daily starts at or
after teardown−150s/−300s
must record terminal skipped with zero network. No request, commit or replay is
accepted at/after teardown. Token Endpoint rejects expired WIA/KA and a committed
token result replays only with the same DPoP key until earliest first-request+24h,
teardown, pre-rotation refresh absolute expiry, `WIA.exp` and `KA.exp`. Credential
Endpoint rejects expired access token/KA/`c_nonce`/proof; identical committed body
replays only in its first next UTC-minute slot while all remain valid (proof
`iat+60s`) and nonce is unused or identical-digest committed. Later access is
fixed terminal, fails the run and invalidates committed-unclaimed credentials;
there is no credential recovery endpoint or 24h replay. Predicate false or
unknown terminates after grant leg 4 with exactly four normal connections and no
batch/retirement; five/six is asserted only for admitted true, separately from
the pool-consumption oracle. Negative-predicate fixtures require fixed padded
HTTP 200 with exact media type and body containing only
`outcome=PREDICATE_NOT_SATISFIED` plus the same `issuance_request_id`, without a
grant/reference. They crash-test SVC-PID's atomic terminal-result/family-
revocation commit, its one idempotent cleanup command, SVC-WP ownership of the
`CTR-010` WIA/per-KA invalidation outbox and the rule that PID stores/returns the
response only after the committed cleanup receipt. Client tests authenticate
that response, atomically enter `NON_ENROLLED`, destroy all 30 target private
keys, WIA/KA, access/refresh tokens and dedicated family DPoP key, and disable
the schedule. Ambiguity must same-binding replay the byte-identical result on
the fixed grant schedule without predicate reevaluation or duplicate cleanup;
only a bounded request-binding digest+typed outcome remains, and re-enrollment
requires fresh explicit authorization/current PID policy/family material.
Invalid-nonce recovery fixtures permit at most one full restart per epoch and
only after an authenticated padded OpenID4VCI `400 invalid_nonce` proving zero
credential/status association, grant consumption and batch commit. Crash tests
prove SVC-ATTEST durably terminalizes the old request and commands SVC-PID old-
grant terminalization plus SVC-WP old-WIA/KA invalidation before the response.
Client tests then destroy the old 30 private keys, nonce, WIA/KA, access token
and grant while retaining only the current successor refresh token and dedicated
family DPoP key. Restart is admitted only with ≥150s initial or ≥300s daily
before its first connection and with every recalculated leg gate covering the
whole five-leg restart plus daily barrier/retirement when applicable. It uses 30
new keys and exact fresh nonce→nonce-bound WIA/KA→token rotation from current
successor→grant→Credential Endpoint; any old material reuse rejects. Another
protocol error, insufficient gate, a second `invalid_nonce` or ambiguous
restart error must durably terminalize/clean the epoch without adaptive retry;
the five recovery connections must not affect the normal five/six count.
PoA lifecycle tests reject a partial or duplicate 30-row association, prove
same-binding retry returns the committed result, and scan the durable row for
absence of person/PID/credential/derivation references. They prove that no
credential is released before association durability and that confirmed WIA or
KA invalidity—including an offline lost unit—invalidates every still-unexpired
associated PoA index within 24 hours without device contact. Any missed source
check fails closed; duplicate cascade is idempotent, and terminal-unit completion
and successor admission wait for the durable cascade outbox.
Batch-recovery tests bind exact profile/run/grant `jti`, ordered-key digest and
30 canonical public keys, then crash at every `PREPARED` → association → atomic
batch/grant-commit boundary. They prove recovery reuses the same prepared
credential/status/response bytes, association receipt and consumed grant;
same-binding replay is byte-identical only in the first next UTC-minute slot
while access token, KA, nonce and proof remain valid and nonce binding is exact;
a conflicting/late/expired binding returns fixed terminal, fails the run and
creates nothing new. Client ambiguity resends the exact padded body with fresh
mandatory DPoP proof header only in that slot; grant expiry destroys uncommitted
target keys, and exhaustion fails the run,
blocks PoA presentation and invalidates any committed-unclaimed batch before
teardown. Immediate/adaptive/pool-state retry must fail.
Retirement tests bind exact profile/run/generation/ordered-30 refs/`INVALID` and
crash before and after the single 30-transition+outbox+response commit. They
require durable retention of the exact binding/response through
confirmation+24h, conflict rejection, byte-identical HTTP replay only strictly
before teardown, terminal `GONE` at/after teardown, and fixed UTC five-minute
recovery of the same padded body with fresh DPoP auth/proof headers beginning
strictly after the trigger and ending strictly before teardown. Until
confirmation, all PoA presentation and later batch cutover/generation creation
remain blocked; no partial transition, duplicate outbox or stacked prior
generation is possible.
Monotonic availability tests inject time for unchanged 15-minute RP/trust/PID-
status/trusted-time and 720-minute release successors, immediate content change,
CAS race, restart-persisted next-due, missed-expiry rejection and exact-expired-
head recovery. Every normal pre-teardown one of the five signed heads has exact
24-hour signed validity; the single final teardown trust/time/status head is the
explicit `exp=teardown+31d` exception. Current compact-JWS responses reject
above 262,144 bytes. PID tests
require both complete list sets at the new epoch before
snapshot CAS; release tests require a new Rekor binding plus new 2-of-3 witness
bindings. Bootstrap tests require durable JWS write before private-key destroy,
terminal `RETIRED_VALIDATION_ONLY` history with zero `CURRENT`/`NEXT`, no further
operation/replacement and the same terminal row in initial trust projection.
They require exact immutable sequence-zero RP-registry, PID-status-snapshot and
trusted-time JWS bytes to be staged before bootstrap signature, with effective
`issued_at=run_start`, all three exact digests in the bootstrap and no
current-head visibility/consumer acceptance before start; missing, mutated or
early-published genesis bytes reject the run.
They reject any trust-successor generation or `NEXT` row before that terminal
transition. The bootstrap signs at exact `generated_at`; terminal transition
and successor generation/staging must commit strictly after it and before
`run_start`. Rotation tests require the initial projection to be signed/issued
at exact `run_start` and prepublish the only
system-wide `NEXT` for `trust-projection-signer`, retain it in every accepted
pre-cutover projection and cut over atomically at exact `run_start+24h` with
zero predecessor signing/private-operation overlap and a strictly positive
successor interval before teardown. They reject a missing/substituted `NEXT`, a
cutover at any other signed instant, timestamp compression and a synthesized
cutover after early shutdown; only the first chain-preserving successor may use
the explicit prepublished-`NEXT` verification exception.
Run-horizon tests bind exact run start/planned teardown to verified bootstrap
`run_start`/`expires_at` and separately authenticate bootstrap `generated_at`.
They require `generated_at < run_start < expires_at`, reject run duration ≤24
hours or >30 days, any
cross-component mismatch, local override or in-run extension, and block all
traffic/issuance/current-head publication before start and complete verification.
A missed pre-run transition or exact run-start signature rejects the run and
requires a new ID/triple; a backdated repair must fail. An injected early
shutdown deletes immediately but leaves signed crypto/status/retention horizons
unchanged and never permits reissuance; every root, leaf, status reference,
credential and retention cap must resolve to the same immutable pair.
PID-pair activation tests require the exact same base64url 16-octet `run_id` in
both target-key proofs, issuer receipt and locally pending pair binding. They
accept one fresh exact receipt with `expires_at=activated_at+24h`, prove retry is
one idempotent gate lift/no-op, and reject cross-run, nonpending, conflicting or
expired activation; an expired receipt may authenticate historical lineage only.
Mdoc issuerAuth tests pin `signed==validFrom` to authenticated DS-version
activation (not UTC day/issuance), shared across that version, exact validUntil
minimum and absent expectedUpdate; only new-run reseed may replace a DS. Status
tests construct exactly 4,096 reserved decoys +12,288 allocatable slots per
16,384 list, including one-bit 4,096 code1 and PID 2,048 code1+2,048 code2.
They force UNUSED-only CAS collisions, reject every decoy as credential index,
prove no issued credential points at nonzero decoy and roll over exactly on
assignment 9,216 with sealed zero remainder.
Token Status List JOSE negatives require exact protected RFC 8785
`alg`,`kid`,`typ`,`x5c`, ES256 and literal `statuslist+jwt`, exactly one direct
signer leaf with root omitted and exact key-version/SPKI/status-type binding.
They reject unprotected/missing/extra/duplicate members, `b64`/`crit`, embedded
`jwk`, remote `jku`/`x5u`, root injection and every network key lookup.
History-export coverage fixes exact RFC 7516 five-segment serialization,
PBES2/A128GCM parameters, RFC 7518 salt construction and PBKDF2-HMAC-SHA256
16-octet derivation, 14–128 Unicode-scalar/≤512-byte UTF-8 NFC passwords, RFC
8785 exact header/plaintext members, exact `typ`/`crit`/UTC time,
domain-separated sorted-unique scope digest, 1–10,000 ASCII-visible 1–128-octet
IDs and metadata equality. It verifies the machine-profile password/p2s/
salt-input/derived-key hex fixture and the 4,096-byte header, 1,048,576-byte
plaintext and 2,097,152-byte file caps. Import tests enforce size/segment checks
before decode, bounded exact-header/crypto checks before password/PBKDF2 and
streamed bounded-memory decryption without temp files. They reject unknown/
unprotected headers, non-canonical bytes, invalid UTF-8/NUL/C0/C1, duplicate/
unsorted/out-of-scope IDs, wrong salt/iteration/IV/tag/password, tamper/
wrong-password, oversize/resource exhaustion, credential/private-key content and
any plaintext temp/share/cache residue after success, cancellation or failure.
Distribution fixtures derive Android/iOS identity from all 32 lowercase-hex
nybbles of decoded run ID (`bg.openwallet.synthetic.r{run_suffix}.*`) and reject
truncation or cross-run in-place update. Simulator ustar negatives cover
100-byte name/155-byte prefix, unique longest-valid slash split and exactly two
terminal 512-byte zero blocks with no trailing octet. OCI negatives require a
single schema-2 image manifest with no artifactType/subject/index/nested
manifest, exact image-config media/schema with duplicate members rejected,
linux/amd64/no variant, user `65532:65532`, one-element entrypoint
`/opt/bgow/bin/entrypoint`, empty Cmd, working directory `/opt/bgow`, empty
Env/history, only the four exact release/source/artifact/profile-digest labels,
and byte-identical unsigned JCS active profile manifest at
`/opt/bgow/profile/active-local-profile-manifest.json`. They verify one ordered
rootfs `diff_id` per manifest layer over the exact uncompressed tar stream,
stream decompression/size bounds and the safe in-order OCI filesystem changeset:
no escaping path, invalid whiteout, conflicting duplicate/type, special device,
setuid/setgid or world-writable entry; the root-owned non-symlink entrypoint and
profile have exact 0555/0444 modes. Any mismatch deletes the partial closure.
Release-chain fixtures fetch one immutable exact-JCS transparency bundle for
every recovered manifest sequence from the run-scoped path keyed by SHA-256 of
that exact compact manifest JWS. They verify the ≤4 MiB exact schema/path/
manifest binding. For every sequence they also fetch the ≤1 MiB immutable
content-addressed release-verification trust capsule, verify its exact digest in
both manifest and bundle, exact bootstrap bytes/SPKI digest, exact initial
projection, exact manifest-required trust head, UTF-8-ordered release key IDs
and `created_at=manifest.issued_at`. The size limit is ≤1 MiB; the capsule must
not embed intermediate history. Fixtures fetch every intervening projection as
a separate immutable content-addressed compact-JWS object ≤262,144 bytes,
follow `previous_digest` backward from required head and verify forward from
sequence zero.
Historical verification starts from an independently supplied durable expected
bootstrap SPKI pin; capsule-only or discovered-anchor substitution is
indeterminate, a missing chain link/key version rejects, and expired capsule
material must fail every current policy/install/update/runtime authorization
test. The capsule must carry exactly the nine machine-profile release/log/
witness project and external key IDs in UTF-8 lexical order, with no missing,
extra or duplicate ID. Fixtures then verify the project checkpoint JWS,
external Rekor checkpoint note and
inclusion proof, ordered unique allowlisted witness domains, each project witness
JWS/external OmniWitness cosignature binding, and a 2-of-3 distinct-domain
quorum. The external checkpoint key is the distinct
`transparency-log-c2sp-note-signer` with exact run-scoped name and C2SP `0x02`
P-256 signature; each domain uses its distinct `witness-{domain}-c2sp` key and
C2SP `0x04` timestamped Ed25519 cosignature. Fixtures resolve the exact current
external and project key versions at authenticated `integrated_at` or
`witnessed_at`, reject any key/private-object reuse, parse note origin/tree
size/root hash against the project JWS and bind every cosignature to those same
exact note bytes and to a timestamp equal to project `witnessed_at`. They enforce
`manifest.issued_at ≤ integrated_at ≤ witnessed_at ≤ manifest.expires_at`, each
signature time inside its key-version interval and run horizon, and durable
complete bundle/quorum by `issued_at+15m` and before expiry. Publisher fixtures
cannot CAS-advance current head until that durable bundle exists. Missing
intermediate-heartbeat bundle, wrong path, external bytes/key name/C2SP key ID,
note field/cosignature timestamp/time-order/interval binding, duplicate domain
or rollback target without its original bundle and bound capsule rejects the
whole chain without changing accepted history or current head. Every retained
historical sequence must remain byte-identically reverifiable with its capsule
and external expected pin after teardown.

Final-status tests use a maximum 30-day run and require the status root plus
four distinct leaves to cover exact `run_start..teardown+31d` (maximum 61 days).
At exact teardown they require one atomic freeze/all-assigned-invalid/
fixed-decoy-unchanged JWT-set+PID-snapshot+outbox commit with `iat=teardown`,
`exp=teardown+31d` and `ttl=900`. They also require a prepared final trusted-
time anchor and one final trust-projection successor that digest-binds every
status object and becomes current only by exact-predecessor CAS after all bytes
are durable/fetchable; consumers commit that whole candidate atomically or keep
the prior complete unexpired snapshot. They prove byte-identical replay without
resigning, policy-sealed custody and no operation until expiry destruction, and
reject every post-teardown allocation, issuance, reactivation or nonidentical
successor. Early-shutdown fixtures delete identity state but keep only anonymous
status/trust/time/static-transport publication state to the original horizon;
at teardown all dynamic routes disappear and only exact read-only GET/HEAD
final/history bytes remain reachable until +31d, when listener/key custody ends.
Missing the exact signature second
must fail closed without backdating.
Successor tests enforce the exclusive tuple branches: policy-only preserves
exact version/build/source-commit/artifact-set/implementation-lock-index/
candidate-cut-record
identity, while an artifact-set change requires both version and build ID to
increase strictly and binds exact source/index/cut record; every source-only,
lock-only, cut-record-only or other partial change rejects. Every compatible
rollback resolves to the lowest
accepted sequence with that exact complete tuple, which must be sequence zero or
an artifact-changing successor, and uses that origin's original verified
bundle. A later policy-only/heartbeat
sequence with the same tuple is never an alternative origin or bundle selector.
Policy-head cryptographic/chain/time/profile/run/transparency/schema acceptance
is tested independently from artifact admissibility. A valid signed policy-only
kill may block its current artifact or set a future minimum: the client accepts
the head but enters explicit `KILLED` and cannot install, update or run until a
later valid signed policy restore or admissible artifact successor. No local or
unsigned override can clear the state.
Retention fixtures re-fetch and byte-verify the implementation-lock index,
baseline, every indexed lock input and the remaining complete transitive
content-addressed closure for every current/compatible tuple. Removing any
artifact-set row object, artifact, SBOM, provenance, signature evidence, OCI
config or layer before both the last referencing manifest expiry and
teardown+31d—or while a current/rollback reference remains—fails the gate.
Lock fixtures additionally generate both exact Trivy pending/accepted schema
variants, recompute the exact self-reference-free preactivation projection,
reject every illegal transition, arbitrary feed source, missing OCI/time-proof
closure and aggregate-newest freshness bypass, and verify candidate-cut plus
manifest time against each exact official OSV/Trivy row's individual 24-hour
window. OSV safe-ZIP fixtures stream a valid archive whose uncompressed total
exceeds the obsolete 4-GiB boundary, enforce compressed≤4 GiB,
entries≤2 000 000, entry≤64 MiB and uncompressed≤16 GiB, and reject every
cap+1, encrypted/link/device/path/duplicate/non-UTF8 or schema-invalid case
without unbounded extraction.
Mobile fixtures prove that `.02` alone owns the byte-identical MobSF
image/policy/config/command/rule/request-schema/result-schema row, Android/iOS
owner locks contain no post-build/sign output, and each exact-C mobile artifact
has one request binding artifact filename/digest, accepted
qualification/toolchains locks and trusted-time proof before its redacted
normalized result. That result must copy the exact authoritative MobSF row
byte-identically from both accepted locks and carry literal `outcome=PASS`;
wrong tool bytes or any other outcome reject before platform DSSE/native
evidence. Native evidence binds the separate DSSE qualification result, never
the request/result in a reverse cycle. Fixtures also reject
orphan/swapped request or proof, duplicated-field/digest mismatch, swapped
Android source roots/tree modes, decided toolchain drift, missing fixed runner
inputs, MobSF platform/rule/severity/count/redaction drift, any nonempty
allowlist or incomplete manifest/config/layer/request/result closure. Android
fixtures prove the acyclic raw-apksigner-report → qualification-result →
native-evidence chain; iOS fixtures prove post-provisioning trusted
`input_qualified_at`, complete certificate paths, exact signed-device hash
projection/membership and complete xcarchive→IPA entitlement projection.
Cache lifetime cannot authorize deletion; private closure removal never deletes
the indefinite non-identity manifest/checkpoint/proof/cosignature history.
The project portable positive/negative producer/consumer suite is mandatory
`CAP-055` release evidence and passes only through `ACC-036`; it is not
independent and cannot be replaced by generic unit/integration tests. The pinned
EUDI ITB snapshot supplies limited fixtures and functional assessment supplies
oracle input. OpenID Foundation, independent ISO 18013-5 and certification
suites remain separately selected promotion evidence; their absence does not
disable `CAP-055`, and project PASS makes no interoperability/certification claim.

Primary coverage: `GOV-003`, `GOV-004`, `SEC-001`, `SUP-001`, `ACC-001`,
`ACC-002`, `ACC-016`, `ACC-017`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-036`,
`ACC-039`, `ACC-041`, `ACC-042`, `ACC-046`–`ACC-070`, `J-02`, `J-27`,
`CTR-001`–`CTR-004`, `CTR-020`, `CTR-024`, `CTR-029`, `CTR-043`, `CTR-044`.

## Decisions, risks and deviations

- `DECIDED`: synthetic execution semantics are governed by `DEC-003`; the
  mandatory project portable suite is active through `CAP-055`/`ACC-036`.
- `OPEN` only for promotion: exact external OpenID/ISO/certification suites,
  independent implementation set and authority accepting a production
  conformance result still require baseline/CAB approval.
- Risk: simulator agreement can mask a shared defect; protocol claims require
  at least one independently implemented target and negative interoperability.

## Upstream references

- [Functional conformance assessment](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)
- [E2E testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)
- [Interoperability Test Bed](../../upstream/eu-digital-identity-wallet/eudi-itb)
- [Wallet tester](../../upstream/eu-digital-identity-wallet/eudi-app-web-wallet-tester-py)

## SYNTHETIC_FULL_V1 active demo peers

`DEC-030` enables mailbox receiver/viewer as active overlay elements, owned
by PKG-TESTKIT through logical `ADP-NOTIF`/`CTR-015`. Exact host is
`mailbox.bg-open-wallet.test`; one-time OS-CSPRNG 256-bit challenge expires
in five minutes and binds run, destination and read action. Consumed/expired,
wrong-run/destination and guessed challenges reveal no content. Challenge
values never enter URLs, referrers, logs or browser storage. A short-lived
view does not mint a reusable mailbox access token or complete recovery.

Parent notice template, enqueue≤60s, bounded retry/deadline, payload≤24h,
receipt≤30d and no-backup rules remain. Viewer uses no-store responses,
strict origin/CSRF policy and no analytics, subject search or mailbox index.
Human viewing is a demo action, not proof of institutional delivery; lifecycle
success remains separate from delivery. Unit keys/credentials/PID/RP/history
are never payload. The receiver/viewer have human demo/smoke and web axe.

FULL test peers also include synthetic TS2 receiver, catalogue fixture source,
generic issuer source, PSP/ASPSP and foreign matching source. They use isolated
`.test` identities and never route to the Commission, real provider or
authoritative national registry. E2E no-route fixtures remain profile-scoped.
