---
id: BGOW-001.14
title: Implement dual-format PID issuance and atomic pair activation
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-07-30 20:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.10
  - BGOW-001.12
  - BGOW-001.13
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/svc-pid.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-005.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/decisions/DEC-007.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/pid-provider
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 15000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement SVC-PID one-authorization dual-format OpenID4VCI issuance, exact DPoP/WIA/KA proof binding, partial compensation and atomic mdoc plus SD-JWT VC pair activation.
requirement_ids: WAL-003; WAL-017; SRV-001–SRV-004; SRV-020–SRV-021; SRV-025–SRV-027
control_ids: SRV-001-C01; SRV-021-C02–C03
acceptance_ids: ACC-001–ACC-003; ACC-011; ACC-013–ACC-014; ACC-016; ACC-019; ACC-033; ACC-039; ACC-041; ACC-046; ACC-053–ACC-055; ACC-059; ACC-063–ACC-064; ACC-066; ACC-070
contract_ids: CTR-002–CTR-004; CTR-010; CTR-026; CTR-029
capability_ids: CAP-006; CAP-008–CAP-009
component_ids: SVC-PID
journey_ids: J-02
risk_ids: R-04–R-05; R-17; R-19; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 One PAR/code/token authorization covers both exact PID configurations with distinct ordinary and PoA DPoP keys and ordered mdoc then SD-JWT single-format credential subflows
- [x] #2 Each format uses fresh issuer nonce, fresh nonce-bound single-key KA and exact JOSE proof; wrong endpoint/key/JKT/time/ath/header/body, key reuse, mixed batch or replay rejects, as does a proof bound to another run
- [x] #3 One authenticated invalid_nonce restarts only the affected three-leg subflow with the same unissued target key; second/other/ambiguous failure applies complete partial compensation
- [x] #4 Exact two-key receipt atomically activates the pair and predecessor status; pending, cross-run, expired, conflicting or partial activation never exposes one usable credential; retrying the same fresh receipt lifts the gate exactly once and is idempotent, and a retry that lifts it twice or activates a second time fails
- [x] #5 Issued mdoc credentials satisfy the exact issuerAuth contract: MSO 1.0 with SHA-256 and P-256, absent keyAuthorizations and keyInfo, 32-byte OS-CSPRNG item random, deterministic digest identifiers, tag-24 MSO in ES256 COSE_Sign1, one document-signer leaf directly under the synthetic IACA and a non-stale document-signer CRL with nextUpdate at most 24 hours; MSO signed and validFrom are the one authenticated document-signer key-version activation timestamp shared by every credential under that version, validUntil equals the minimum of validFrom plus 30 days, environment teardown, DS notAfter and IACA notAfter, expectedUpdate is absent, and in-run document-signer replacement rejects while compromise or expiry fails closed
- [x] #6 Both PID configuration identifiers, scopes, docType and vct, claim names, types and clear-policy and status bindings round-trip from one canonical record
<!-- AC:END -->

## Authorities and scope, settled before dispatch

**Scope is `services/pid-provider` only.** If the attempt believes it needs a
path outside it, stop and say so rather than widen the diff.

**Enumerate before implementing.** This task has six criteria across two
protocols, a compensation model, an atomic activation and a byte-level credential
contract. Before writing code, enumerate and put in the report: every endpoint
in the authorisation and issuance flow; every rejection case criterion 2 names;
every state the pair can be in and which transitions are permitted; and every
field of the mdoc issuerAuth contract in criterion 5 with the canonical source
for each. Attempts on this campaign that skipped enumeration spent their rounds
discovering one missed field at a time.

**Criterion 5 is where the mdoc contract is established, and nothing else
establishes it.** The Implementation Notes record that the G2 semantic lab leaves
five CTR-002 identities undecided — `CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL`,
`CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM`,
`CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT`, `CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY`
and `CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME` — because their subject sits
inside a CBOR credential and the lab carries no decoder. The property must be
verified at the producer that creates the bytes. Prove each by decoding the
issued credential with a real CBOR/COSE decoder, never by asserting the value the
encoder was handed.

**The authorities that determine the answers:**

- `docs/components/svc-pid.md:64` (CTR-002) — one authorisation and token
  transaction with two ordered exact Nonce → nonce-bound fresh single-key KA →
  Credential subflows under the same valid one-process WIA. One authenticated
  `invalid_nonce` restarts **only** the affected subflow with the same
  still-unissued key and a new nonce, KA and proof, and never repeats PAR, Token
  or the other format. A second `invalid_nonce`, an expired WIA or access token,
  insufficient time, a mixed or reused key, KA or proof, or any other or
  ambiguous failure rejects and compensates any partial pair. Wrong pair order,
  digest, thumbprint or challenge, partial activation, replay, timeout, pending
  or idempotency conflict rejects success or leaves the whole pair pending.
- `docs/components/svc-pid.md:46` (CAP-SVC-PID-003) — the ordinary successor stays
  pending while the predecessor remains unchanged; activation then **atomically**
  commits successor active, the predecessor both-format invalid status outbox, and
  the opaque lineage and receipt. Lost-unit replacement invalidates the
  predecessor before new issuance and permits no overlap.
- `docs/components/svc-pid.md:53` (ELM-SVC-PID-001) — the single permitted
  authenticated `invalid_nonce` restart is scoped only to the affected subflow.
- `docs/components/svc-pid.md:57` (ELM-SVC-PID-005) — the lifecycle worker commits
  one atomic both-format status outbox and does **not** publish a list or
  snapshot head itself.
- `docs/governance/decisions/DEC-005.md`, `DEC-006.md` and `DEC-007.md` are cited
  by this task; read them and state in the report what each fixes for this
  implementation.

**The rules this campaign has paid for, restated as requirements.** No security
decision may rest on a value the caller asserts. The oracle must not import from
the implementation and must never supply the answer it is checking — a helper
that takes an expected value as a parameter and reports it as proof is banned.
Every canonical literal a test asserts is read at test time from `docs/` or
`baseline/`. No byte array crosses an API boundary without a defensive copy in
both directions. No state-mutating method commits state until every fallible step
has succeeded, and a guard must cover every path that can reach the state, not
only the paths under discussion.

## Blockers resolved after attempt 1

Attempt 1 produced no candidate and reported two blockers rather than widening
scope or inventing a security-sensitive route. Both were correct to raise, and
both are settled here.

**Scope widened by three paths.** `SVC-PID` is not registered in
`settings.gradle.kts`, and the verification runner builds only registered
projects, so the module cannot build without it. Canon names no CBOR or COSE
library for this component — `docs/architecture/implementation-technology-stack.md:439`
names the EUDI trust manager for SVC-VAL's mdoc *validation*, not for issuance —
so the mdoc encoder needs a dependency that must be pinned through
`gradle/libs.versions.toml` and `gradle/verification-metadata.xml`, as
BGOW-001.58 made legitimate. All three are declared now.

**The activation route is a stated decision, not a canon literal.**
`baseline/test-profiles/onboarding-synthetic-v1.yaml:1255-1266` closes
`endpoint_templates` over metadata, JWKS, PAR, authorization, token and the two
nonce and credential pairs, with no activation route, while
`docs/architecture/implementation-technology-stack.md:1713` states that SVC-PID
"owns `CTR-002` request-/credential-/wallet-key-bound activation". So activation
belongs to the wallet-facing `CTR-002` exchange and its payload, binding and
behaviour are fixed, but its URI is not.

The attempt must therefore choose one URI consistent with the established
`/openid4vci/{run_id}/…` shape, use it consistently, and record the choice
explicitly in its report as a decision canon does not fix — exactly as
BGOW-001.10 had to justify the PostgreSQL driver coordinate. The neighbouring
`alternate_HOST_PATH_QUERY_FRAGMENT_PORT_OR_REDIRECT: PROHIBITED` governs how the
enumerated templates are instantiated by a caller; it does not forbid the
component from serving the activation route canon requires it to own. Do not
advertise the route in issuer metadata, whose advertised set canon does fix.

**The CBOR and COSE library choice is likewise a stated decision.** Canon pins no
coordinate, so the attempt must name the one it selects, justify it, and pin it
with verification metadata. State it in the report rather than leaving it to be
discovered in review.

## Faults from review 1

Review 1 of candidate `f4d5e56e` confirmed the hardest part. Real CBOR and COSE
decoding established all five undecided CTR-002 identities and the remaining MSO
properties, and independently breaking each made its exact named test fail. All
eleven rejection inputs returned distinct reasons. The ordinary invalid-nonce
first retry, reversed activation proof order, cross-run proof, expired receipt
retry, pending gate and second-lift rejection all held, and the thirteen
committed regressions were shown load-bearing. Both decisions canon leaves open
were judged sound: the activation route is used consistently and is absent from
issuer metadata, and the `cose-java:1.1.0`, `cbor:4.0.1` and `numbers:1.4.3`
closure is checksum-pinned and resolves in the sealed offline build. Six faults
block, and the first five share one cause — the component is a library with an
invented surface rather than the service canon specifies.

**1. BLOCKING — it is not a runnable service and its HTTP contract is invented.**
`build.gradle.kts:1` applies only `base`; there is no application entry point, and
`:svc-pid:bootRun` reports `task 'bootRun' not found`. Only direct Kotlin calls
can be exercised. `Api.kt:16`, `:82` and `:105` accept invented JSON DTOs —
including JSON PAR and token bodies, a `configurations` list and a single `proof`
— instead of the canonical form fields, WIA headers, authorization redirect
parameters, `credential_configuration_id` and `proofs.jwt[]` that CTR-002 fixes.
Canon sets the technology at
`docs/architecture/implementation-technology-stack.md:1713`: Spring WebFlux,
R2DBC and PostgreSQL.

**2. BLOCKING — WIA and KA verification are reduced, and the one-process WIA rule
is absent.** `PidIssuanceService.kt:265` accepts a WIA carrying only header
`{alg,typ}` and payload `{cnf,exp,run_id,sub}`; a minimal hand-made WIA was
accepted, and the same exact WIA was then reused across two issuance processes.
The canonical `x5c`, issuer, audience, time, status and profile claims and
one-process admission are all missing. KA verification is reduced the same way at
`:291`.

**3. BLOCKING — exact KA and proof reuse is misclassified and leaves a partial
pair.** Issuing MDOC and then reusing its exact KA and proof for SD-JWT with a
fresh DPoP returned `INVALID_NONCE` and left state `READY_TO_ISSUE` with a
partial `[MDOC]` pair. The used-nonce check at `:154` runs before the key-reuse
check at `:157`. It must return the distinct reuse rejection and then compensate
completely, since criterion 3 permits the restart only for a genuine
`invalid_nonce`.

**4. BLOCKING — activation idempotency is not bound to the issuance transaction.**
`:193` returns a prior result after comparing only a proof-list digest, before
validating the transaction, payload or issuance binding. Submitting transaction
A's exact proofs and key against a different pending transaction B returned A's
successful receipt.

**5. BLOCKING — issuance and activation state are neither durable nor connected to
the schema.** Transactions, status, receipts, nonces and used keys are in-memory
maps at `:74`. After activating a pair, a fresh service instance with the same run
and signer material could not find it. `V1__pid_provider.sql:8` already defines
saga, status-outbox and receipt tables that no path uses.

**6. BLOCKING — the oracle can agree with the producer while both disagree with
canon.** `BaselineOracle` at `PidProviderTest.kt:66` reads only selected fields,
while the activation domain is hardcoded separately at `:412`. Changing
`pid.activation_payload_domain` in the baseline left the full suite passing. Every
canonical value the implementation depends on must be read from the authority at
test time; prove it by changing any one of them and requiring the suite to fail.

## Faults from manager triage of attempt 3

Candidate `3319aa22` was triaged by the manager against the source rather than
sent to an independent reviewer, because three blocking faults were established
directly from the committed code. Attempt 3 genuinely fixed four of review 1's
six faults, and those fixes must survive attempt 4 unchanged — see "Preserve"
below. Three faults block.

**1. BLOCKING — the state semantics are implemented twice, and the gate verifies
only the copy the deployed service never uses.** `StateStore.kt` defines the
contract `PidStateStore` and two independent implementations of it.
`Main.kt:33` wires `R2dbcPidStateStore` — that is the only store the service
runs. Every committed test uses the other one: `PidProviderTest.kt:155`
defaults `Fixture` to `MemoryPidStateStore()`, `HttpContractHarness.kt`
excludes `R2dbcAutoConfiguration` from the running context, and `main()`
selects only `TESTS` when invoked without arguments while the two durable
tests live in a separate `SPECIAL_TESTS` map. The gate task passes no
argument, so `make verify` executes sixteen memory-backed tests and nothing
that touches `R2dbcPidStateStore`. The durability evidence in the attempt
report was produced by ad-hoc scratch invocations against a container that no
longer exists. That is not committed, repeatable evidence, and it is the same
objection recorded against BGOW-001.63 review 1 fault 2.

The two implementations already disagree observably, which is what makes this
structural rather than cosmetic. Under `MemoryPidStateStore.commitCredential`
an already-used nonce raises `INVALID_NONCE`; under
`R2dbcPidStateStore.commitCredential` the identical condition is caught by a
blanket handler and raised as `KEY_REUSE`. Review 1's fault 3 was precisely
this misclassification, and the fix reached only the store the tests exercise.
On the deployed path the defect is still present, inverted.

Do not resolve this by running PostgreSQL inside the gate. The gate is
hermetic and no component in this repository proves a real database there;
requiring one would change the build image, which this task may not touch.
Resolve it by removing the second implementation of the semantics. Every
decision — which condition is `KEY_REUSE`, which is `INVALID_NONCE`, which is
`CONFLICT`, which is `WIA_REUSE`, and what is committed atomically with what —
must exist once, above the storage layer, so the suite that runs in the gate
exercises the same decision code the deployed service runs. The storage layer
beneath it performs mechanical persistence and reports structured outcomes
identifying which constraint was violated; it must not decide domain meaning.
What then remains un-gateable is only that PostgreSQL enforces the declared
constraints, which is reviewable in the migration DDL.

**2. BLOCKING — the durable store manufactures domain refusals from arbitrary
exceptions.** This is a class, not a list. `R2dbcPidStateStore` maps every
throwable from a database call onto a protocol reason: `create` and
`activateAtomically` to `CONFLICT`, `reserveWia` to `WIA_REUSE`,
`commitCredential` to `KEY_REUSE`, and `createWithWia` to `CONFLICT` on any
failure it cannot attribute. A lost connection, a serialization failure, a
driver error or a constraint violation on an unrelated column is therefore
reported to the caller as a definite statement about the request. For
`activateAtomically` the consequence is material: an infrastructure failure
during activation returns `CONFLICT`, which a caller is entitled to read as
"this pair is already activated".

Find every site where a caught throwable becomes a domain reason, including any
not named here, and make each refusal follow from an identified condition. A
failure that cannot be attributed must surface as a failure, not as a refusal.

**3. BLOCKING — review 1 fault 6 stands. The canonical constants are hand-typed
in three places and canon feeds none of them.** `BaselineOracle` is genuinely
improved and now parses a wide set of fields from the profile, but the values it
parses are never compared with the producer. The activation domain is written by
hand three times: the producer requires the literal
`"BGOW_PID_PAIR_ACTIVATION_V1"` at `PidIssuanceService.kt:498` and emits the
receipt literal at `:355`; the test's proof builder writes the same literal at
`PidProviderTest.kt:284`, with the proof type at `:290` and the profile id at
`:286`; and the oracle assertion at `:757` compares the parsed baseline value
with a fourth copy of the same literal rather than with anything the producer
uses.

The mutation reported in the attempt does not discriminate. Changing the value
in `baseline/` fails the oracle assertion at `:757` because that line compares
canon with a test literal — it demonstrates that the file is opened, not that
the producer is bound to it. The failure a developer would then repair is the
test literal, after which the service still emits the superseded domain and the
suite is green. The producer and the oracle can still agree while both disagree
with canon.

Exactly one hand-typed copy of each canonical value may exist in the repository,
and it must be the one in `docs/` or `baseline/`. The producer and the tests
must both derive their value from the authority. The discriminating proof is a
mutation of the **canonical file** that fails a test asserting **issued output**,
not a test asserting a constant.

**Preserve, do not "fix".** Attempt 3 fixed four of review 1's six faults and
each fix was confirmed in the source. The component is now a runnable Spring
WebFlux service with a working `bootRun` and the canonical CTR-002 HTTP surface,
and the tests drive it over real HTTP with credential bytes taken from the
response. The WIA payload profile is enforced and a WIA presented to a second
issuance process is refused as `WIA_REUSE`. Key and artifact reuse is now tested
before the nonce is loaded at `PidIssuanceService.kt:284`, so exact reuse
compensates as `KEY_REUSE` instead of consuming the single permitted restart.
Activation idempotency is bound to the transaction: every proof is fully
verified before the prior receipt is consulted, and the stored receipt is
returned only when both the issuance transaction and the request binding match.
All five undecided CTR-002 identities remain decoded from issued bytes with each
producer mutation failing only its named test, and the eleven distinct rejection
reasons remain covered.

## Faults from review 2

Review 2 of candidate `e49dcb6f` confirmed the substance of attempt 4. The
single-classifier refactor holds, the throwable audit found no remaining
arbitrary infrastructure failure converted into a protocol refusal, the staged
canonical resource is a `Sync` task whose input is the baseline file so a stale
copy cannot survive a rebuild, and an independently reproduced mutation of
`mdoc_issuer_auth.mso_version` failed at an assertion over decoded issued mdoc
bytes after the credentials were obtained over HTTP. The runnable entry point,
canonical HTTP surface, WIA profile and reuse refusal, key-before-nonce
ordering, five decoded MSO identities and eleven typed rejections all remain.
The declared verification passed with exit 0. Three faults block. A fourth
finding is rejected; see below.

**1. BLOCKING — activation is not atomic against a second caller, because the
state is committed without guarding the condition it was checked under.**
`PidIssuanceService.kt:357` decides on `transaction.state`, read from the
snapshot loaded at `:329`. The commit at `StateStore.kt:280` then issues
`UPDATE pid_issuance_saga SET state=... WHERE issuance_id=:id` with no predicate
on the current state, and `V1__pid_provider.sql:47` makes only
`idempotency_key` unique. Two service instances can load the same pair in
`ISSUED_PENDING_ACTIVATION`, both pass the check, and both commit an activation
with different idempotency keys, producing two distinct receipts for one pair.
The `@Synchronized` on `activate` serialises one JVM only, which is why the
memory-backed suite cannot see it.

This is a class, not one line. Every place where a decision is taken on a loaded
snapshot and then committed must make the commit conditional on the condition
still holding — a compare-and-set whose affected-row count is checked — or must
hold a lock that spans both. Find every such site in the component, not only the
activation path, and state how each one is now guarded.

**2. BLOCKING — the canonical digest behaviour is hand-typed, and the oracle
computes its expected values with the producer's own helper.** `Crypto.kt:26`
fixes `MessageDigest.getInstance("SHA-256")` for the digests that actually go
into the mdoc issuer-signed items and the SD-JWT disclosures. Only the
*advertised* labels — the MSO `digestAlgorithm` and `_sd_alg` — are derived from
baseline. A change to the canonical digest algorithm would therefore leave the
service advertising the new label while still computing the old digest.

The suite cannot catch it, because `PidProviderTest.kt:787` verifies the issued
digests by calling the production `sha256` helper. Producer and oracle share one
implementation, so they agree by construction whatever canon says. That is the
answer-channel defect: the thing being judged supplying the standard it is
judged by.

Derive the digest *function* from the authority, not only its label, so that the
bytes the service computes follow from canon. The test must obtain its expected
digests independently of the production helper. The discriminating proof is a
change to the canonical digest algorithm that fails an assertion over decoded
issued bytes after a normal rebuild.

**3. BLOCKING — the two persistence adapters do not return the same mechanical
outcomes, so the tested configuration and the deployed one still differ.** This
was the whole purpose of the attempt-4 refactor and it is not yet achieved.

Two confirmed divergences. With a missing saga and fresh artifacts, the memory
adapter reaches its named `ISSUANCE_MISSING` at `StateStore.kt:150`, while the
R2DBC adapter inserts artifact rows first at `:239` and the foreign key at
`V1__pid_provider.sql:32` raises before the named check at `:245`, so it
propagates a database exception instead of a named outcome. Separately, when an
ordinary activation's receipt and status-outbox row both exist, the memory
adapter reports `RECEIPT_EXISTS` (`:168`, tested first) and the R2DBC adapter
reports `STATUS_OUTBOX_EXISTS` (`:269`, tested last). Both currently map to
`CONFLICT`, so no caller sees a difference today, but the equivalence the design
depends on is false and the next reason mapping would expose it.

Establish the equivalence rather than asserting it: for every
`PersistenceOutcome`, both adapters must return it under the same conditions and
in the same precedence order. Commit a test that drives both adapters through
the same condition table and requires identical outcomes, so a future divergence
fails rather than hides.

**Finding rejected.** Review 2 also reported as blocking that the prior receipt
is consulted before the activation proofs are verified, citing the load at
`PidIssuanceService.kt:332`. This is not a defect. The value is read into a
local at `:331` but nothing branches on it until `:353`, by which point every
proof has been decoded, header-checked, key-matched, signature-verified and
payload-verified, and the two payloads compared byte for byte. The review itself
records that the cross-transaction bypass remains fixed. Reading a value before
the checks is not the same as acting on it before the checks, and the property
that matters — a stored receipt is never returned to a caller whose proofs have
not been fully verified — holds. No change is required.

## Faults from review 3

Review 3 of candidate `249b6830` confirmed that all three of review 2's faults
are fixed. The activation race is closed: every state-changing path now carries a
revision compare-and-set, the R2DBC adapter takes row locks, and a second caller
with a different idempotency key receives `SNAPSHOT_CHANGED` and writes no
receipt. The digest function is selected from the canonical algorithm and the
review independently reproduced the `SHA-256`/`SHA-384` mutation, failing at an
assertion over decoded issued mdoc value-digest bytes. Both named adapter
divergences are gone, and reversing receipt/outbox precedence fails the shared
table. The declared verification passed at exit 0 over a 319-artifact pinned
closure. Every previously confirmed property still holds.

Three faults block. Part of a fourth finding is rejected; see below.

**1. BLOCKING — a decision is committed before the work its premises depend on
has succeeded. One class, two forms.** The revision compare-and-set solved this
for saga state and must now be extended to the two premises it does not cover.

*Replay admission is committed before later fallible steps.* PAR commits the
reservation at `PidIssuanceService.kt:213` before `createWithWia` at `:214`;
token at `:251` before the guarded save at `:258`; credential at `:307` before
issuer and signing work at `:308`-`:311` and `commitCredential` at `:321`;
first-invalid-nonce at `:560` before its save at `:564`. Two concrete harms, one
of which needs no concurrency at all. With concurrency: instance A admits a
proof, instance B advances the saga, A permanently inserts the replay row and
then receives `SNAPSHOT_CHANGED`; A's request never applied, yet repeating it now
returns `REPLAY`. Without concurrency: a signer failure after `:307` consumes the
proof although nonce, artifacts and saga never commit.

*Expiry is checked and then not revalidated at the commit.* Credential checks
access-token expiry at `:280` and nonce expiry at `:303`, then signs, then
commits at `:321`; memory persistence checks only `used` and revision
(`StateStore.kt:155`) and the R2DBC nonce lock has no `expires_at` predicate
(`:267`). Activation checks challenge expiry at `:342` and commits at `:394`
under revision predicates only. If the signing or verification work crosses the
boundary, an expired token, nonce or challenge still commits.

Fix the class, not the eight lines. Every premise a decision rests on —
admission, expiry, state — must still hold at the moment of commit, or the commit
must fail. Audit every state-mutating path and report, per path, which premises
it decided on and what makes the commit fail if each has since changed.

**2. BLOCKING — canonical values are parsed and then ignored by the producer.**
This is the residue of the earlier canonical-authority fault: attempt 5 bound the
digest algorithm but left other parsed values decorative.

The device curve is parsed at `Profiles.kt:91` and ignored; `MdocIssuer.kt:86`
always writes the COSE EC2/P-256 numeric values, and the tests always generate
`secp256r1` and assert those same numeric constants at `PidProviderTest.kt:329`
and `:956`. Claim types are selected by hand-typed canonical claim names at
`MdocIssuer.kt:148` rather than from the parsed mapping type. The SD-JWT
clear-claim policy is parsed at `Profiles.kt:87` but the payload structure is
hardcoded at `:171`-`:178`, and the test at `PidProviderTest.kt:1054` checks only
that configured clear claims are present rather than that the set is exactly the
canonical one. `Main.kt:80` and `PidProviderTest.kt:385` duplicate the synthetic
canonical record.

A parsed value that no output depends on is not a binding to canon. For each
canonical value the component reads, either the issued output must change when it
changes, or the value must not be read at all. Prove it the same way the digest
algorithm was proved: change the canonical device curve and require an assertion
over decoded issued bytes to fail.

**3. BLOCKING — the test signs a producer-supplied answer.** The activation proof
copies the `orderedPairDigest` the service returned in its challenge
(`PidProviderTest.kt:250`-`:253` and `:312`-`:321`) instead of recomputing it
from the two credential byte strings the HTTP responses returned. An error in the
producer's ordered-pair digest is therefore unobservable: the test signs whatever
the producer says, and the producer verifies what it said. Recompute the digest
in the test from the returned credential bytes and the canonical ordering rule.

**4. BLOCKING — the adapter equivalence table has a gap that hides a live
divergence.** The row `predecessor-missing-before-status-outbox`
(`PidProviderTest.kt:515`) supplies a fresh absent outbox reference, so reversing
the predecessor and outbox checks would not fail it. And for a transaction with a
non-null predecessor but a null `statusOutboxCommit`, the memory adapter skips the
outbox and returns `APPLIED` (`StateStore.kt:186`) while the R2DBC adapter throws
on the forced `!!` at `:311`. The table never supplies that condition. The
service currently populates the field, but the persistence contract accepts the
input and the adapters do not agree on it.

Close the gap and remove the `!!`. Then check the table the same way you check
the producer: for every precedence pair it claims to pin, reversing that pair
must fail a row. Report any pair for which it does not.

**Finding partially rejected.** Review 3 additionally listed as answer channels
the tests' use of the production `Jose`, `PublicJwk` and `B64` helpers, the
`wireId` accessor, and endpoints obtained from the service. These are rejected.
The test acts as a protocol client, and a client legitimately uses a JOSE
library to sign its own proofs and a base64 codec to encode them; the endpoints
are separately asserted against canon by the round-trip test. The answer-channel
defect is the producer supplying an *expected value*, not a shared library
computing a signature. Only the `orderedPairDigest` item from that list is a real
instance, and it is carried above as fault 3. Do not reimplement JOSE, base64 or
key handling in the test suite.

## Faults from review 4

Review 4 confirmed every review-3 fault fixed. The atomicity repairs hold for
PAR, authorize, token, ordinary credential issuance, compensation and
activation; all 58 canonical leaf values trace to credential bytes, metadata,
endpoints or accept/reject behaviour with no parsed-but-unused value remaining;
the equivalence table's 19 rows cover every outcome, a precedence reversal fails
it on execution, and the null-outbox divergence is gone with the `!!` removed.
Defensive copies now cover nested canonical-record arrays and `CompactJws`. The
declared verification passed at exit 0 over the pinned 319-artifact closure, and
the commit boundary is exact.

Three faults block. A fourth finding is rejected; see below.

**1. BLOCKING — the mdoc signing key is not bound to the certificate it
embeds.** `Main.kt:45` loads the signer key pair independently of the DS
certificate. `MdocIssuer.kt:124` validates the chain and the CRL but never
compares `material.keyPair.public` with the DS certificate's public key, then
embeds the certificate at `:113` and signs with the unrelated key at `:115`. A
valid DS certificate combined with any other P-256 private key is therefore
accepted, and the component emits an `issuerAuth` signature that cannot validate
under its own embedded leaf. The review established this by execution: a check
requiring the mismatch to be refused failed, exit 1.

Bind the key to the certificate before any signing occurs, and fail closed when
they differ. Apply it as a class — every place the component signs with a key
while presenting a certificate, chain or key identifier must verify that the
presented material belongs to the signing key.

**2. BLOCKING — signed and hashed JSON is not RFC 8785 JCS, and the oracle
repeats the producer's ordering.** `docs/architecture/interfaces.md:15-20` fixes
the machine profile `bgow-project-wire-v1` as RFC 8785 JCS, UTF-8 without BOM,
compact embedded JWS with a JCS protected header, and states that ordered hashes
are domain-separated JCS aggregates. The component does not do this.

`PidIssuanceService.kt:567` builds the ordered-pair object as `domain` then
`credentials` and hashes default Jackson bytes at `:574`-`:575`; JCS orders those
root members `credentials` before `domain`. `Crypto.kt:97` signs default Jackson
serialization. Activation accepts a parsed and reserialized payload at
`PidIssuanceService.kt:353` without checking its exact JCS bytes, and the receipt
built at `:378` is signed in insertion order at `:389`.

The test does not catch it because it repeats the same mistake: the ordered-pair
recomputation at `PidProviderTest.kt:326` uses independent HTTP bytes, its own
`ObjectMapper` and its own `MessageDigest` — but reproduces the producer's
insertion order at `:336`-`:337`. The review changed only the oracle's root order
to the canonical one and `atomic-activation` failed with `WRONG_BODY`, exit 1.
The recomputation is cryptographically independent and still not independently
conformant.

Serialize every signed or hashed JSON artefact as RFC 8785 JCS. Because producer
and test will share the ordering rule, pin that rule to the specification rather
than to either implementation: commit a conformance test that runs the RFC 8785
test vectors and asserts exact output bytes. Then the shared rule is canon's, not
the producer's.

**3. BLOCKING — the R2DBC invalid-nonce paths commit on negative premises that
are not held.** Both invalid-nonce routes mutate the saga and commit replay
admission through `PidIssuanceService.kt:578`. The R2DBC guard at
`StateStore.kt:505` establishes artifact absence with `SELECT EXISTS` and checks
the nonce at `:513`-`:519`; neither absence is locked or reserved, and the
transaction then commits at `:329`-`:331`. Under the configured default
isolation another transaction can insert that artifact, or create the previously
absent nonce, between the check and the commit, and the restart or rejection
commits anyway. The memory adapter is atomic under its lock, so the two adapters
differ under this interleaving.

This is the Class A pattern applied to a *negative* premise, which the earlier
audit did not cover: proving something is absent and then acting on that absence
requires a reservation, not a read. Establish absence by attempting the insert
and handling the conflict, or by locking, so the commit fails when the absence
ends. Audit every other negative premise in the component the same way and report
each.

**Finding rejected.** Review 4 reported as MINOR that the five CTR-002 producer
mutations do not fail *only* their named test, because `mdoc-contract` reasserts
`expectedUpdate`, signed/`validFrom` and `validUntil` at
`PidProviderTest.kt:1118`-`:1120`. This is not a defect. The ownership criterion
is that every canonical key has a named owning test which fails when the
production behaviour for that key changes; that holds. Additional coverage
failing alongside it is redundancy, not a fault, and removing it would weaken the
suite. The review also notes it did not rerun the five mutations. No change.

## Faults from review 5

Review 5 confirmed the hardest parts of attempt 7. The JCS implementation is
RFC 8785-correct rather than merely self-consistent: beyond the committed vector
the reviewer independently passed UTF-16 ordering across control, ASCII, BMP and
astral member names, literal U+2028/U+2029 with unescaped solidus, duplicate-name
rejection and recursive object sorting. The nine negative-premise categories are
complete, artifact identities are sorted with the nonce always last, and no
bypassing writer exists. The gate passed at exit 0 over the pinned 321-artifact
closure with 23 PID tests green, and the raw-signer malformed activation vector
still reaches the exact-byte rejection it claims to test.

Seven faults block. Several were proved by execution.

**1. BLOCKING — the receipt `kid` is a bare logical ID, not the key-version ID
canon computes from the key.** `Crypto.kt:217` validates a named `kid` only
against the caller-supplied string, and `PidIssuanceService.kt:388` supplies
`pid-activation-receipt-signer`. `baseline/test-profiles/onboarding-synthetic-v1.yaml`
fixes `key_version_id_formula:
ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER`. Replacing
the receipt key pair while keeping that string still signs and still presents the
same `kid`. Derive the key-version ID from the signing key's exact SPKI DER and
verify it before signing. This is the one path the otherwise-correct binding work
missed — mdoc certificate, SD-JWT JWK, generic JWK/x5c and thumbprint-`kid` paths
are all bound correctly.

**2. BLOCKING — acceptance criterion 3 is not met: several second-subflow
failures skip compensation.** After mdoc issuance, the DPoP, mixed-batch,
ordering, credential-proof, restart-target and issuer-signing failures at
`PidIssuanceService.kt:283` throw directly instead of calling `compensate`.
Proved over real HTTP: after a successful mdoc issuance, a second SD-JWT request
carrying a prohibited proof-body member returned `WRONG_BODY` and the transaction
remained `READY_TO_ISSUE` instead of becoming `REJECTED`. Every second-subflow
failure must apply complete partial compensation, not only the ones already
wired to it.

**3. BLOCKING — the SD-JWT VC presents an invented issuer key profile.**
`Profiles.kt:190` emits `{alg,typ,jwk}` and `Main.kt:43` loads no SD-JWT
certificate or key-version ID. Canon requires `issuer_x5c:
REQUIRED_LEAF_TO_ROOT_WITH_TRUST_ROOT_OMITTED` and `producer_issuer_kid:
CURRENT_IMMUTABLE_KEY_VERSION_ID_FOR_PID_SD_JWT_SIGNER_AT_ISSUANCE`. The
reference fork emits both. The committed test checks only `typ` and payload
fields (`PidProviderTest.kt:1282`), which is why the divergence survived.

**4. BLOCKING — the `mso_mdoc` credential has the wrong outer wire object.**
`MdocIssuer.kt:117` wraps `IssuerSigned` in a document carrying `docType`; the
reference fork serializes `mdoc.issuerSigned` directly, and
`docs/architecture/interfaces.md:21-23` states that the pinned mdoc wire format
is **not redefined** by this project. No pair-activation rule overrides it. The
decoder at `PidProviderTest.kt:1131` assumes the producer's wrapper, so the
oracle again repeats the implementation instead of checking the adopted contract.

**5. BLOCKING — JCS was applied too widely and makes valid standard tokens
unreachable. This one is my fault, not the attempt's.** My attempt-7 brief said
to serialize every signed or hashed JSON artefact as JCS and not to limit the
search. `Crypto.kt:112` duly applies exact-JCS protected-header validation to
every decoded JWS, including WIA, WIA-PoP, KA, credential proofs and DPoP.
`docs/architecture/interfaces.md:21-23` says the pinned WIA/KA, DPoP, Status List
JWT, mdoc/ReaderAuth, JAR, CRL/PDF, DSSE and transparency wire formats are not
redefined. Proved by execution: signing an otherwise identical, valid WIA with
`typ` before `alg` made PAR return `WRONG_BODY`.

The correct boundary: JCS governs **BGOW project-wire artefacts we define** — the
ordered-pair digest, activation proofs and receipts, the idempotency binding,
thumbprint objects and our own compact-JWS payloads. It must not be imposed on
inbound standards-defined tokens, which are accepted in their standard form.

**6. BLOCKING — two mandatory project-wire rules are unenforced.**
`Crypto.kt:23` decodes with a padding-tolerant Base64 decoder and
`Crypto.kt:127` verifies length and cryptographic validity but not low-S. Canon
fixes `base64url: RFC4648_URL_NO_PADDING`, `signature_encoding:
IEEE_P1363_FIXED_64_BYTE_R_CONCAT_S` and `high_s_signature: REJECT`. A probe
confirmed both gaps: a valid high-S twin verified, and padded compact segments
verified. Signing also performs no low-S normalisation, so our own receipts are
not guaranteed canonical. Reject padding and high-S on input, and normalise to
low-S on output.

**7. BLOCKING — signing-probe infrastructure failures are reported as protocol
refusals.** `Crypto.kt:227` catches every exception from provider lookup, private
key initialisation, signing and verification and converts it to the supplied
protocol reason; on the receipt path that becomes `WRONG_KEY`, which `Api.kt:183`
returns as HTTP 400. A signer or provider outage is thereby attributed to the
caller's request. This is the unattributed-failure class, reintroduced by the
fault-1 binding work — verify it has not appeared anywhere else the same fix
touched.

**Note for the implementer.** Faults 6 and 7 are the same classes an independent
reference audit found in SVC-WP (see BGOW-001.64). Where a canon rule is
project-wide — low-S, no padding, key-version IDs — assume it binds every
component, not only the one under review.

## Faults from review 6

Review 6 confirmed six of review 5's seven faults fixed, each with an independent
0/1/0 control: key-version IDs derived from exact SPKI DER and bound on receipt,
SD-JWT and mdoc material; the SD-JWT header exactly `alg,kid,typ,x5c` with the
root omitted and `jwk` gone; raw `IssuerSigned` with the decoder expecting exactly
`issuerAuth,nameSpaces`; the JCS boundary correct in both directions with no
project-wire input released; padding and high-S rejected on input with low-S
P1363 output; and signer infrastructure failures propagating unattributed while
genuine mismatches stay protocol failures. The five decoded CTR-002 identities
still consume issued bytes through the new decoder. Gate exit 0; commit boundary
exact. AC #2, #4 and #5 are met.

Three faults block and one is minor.

**1. BLOCKING — compensation is still bypassed, one layer further out, and the
committed control hides it.** `Api.kt:145` rejects an array-valued configuration,
missing proofs or a malformed proof array *before* the compensation wrapper at
`PidIssuanceService.kt:274` is entered. After a successful mdoc issuance, a
well-formed authenticated request carrying a mixed configuration array therefore
returns `MIXED_BATCH` and leaves the transaction `READY_TO_ISSUE` holding the
partial mdoc. Proved by execution: changing only the test's call from
`f.service.credential` to `f.http.credential` produced HTTP 400 and then failed
the state assertion, exit 1; restoring the direct call passed.

Two defects, and the second is the more important. The bypass is one thing; the
reason five reviews missed it is that the committed control at
`PidProviderTest.kt:1170` calls the service object directly instead of going over
HTTP, so it never exercises the boundary the fault lives at. A test that reaches
around the transport cannot see a transport-layer bypass. Every compensation case
must be driven over HTTP, and any other test that calls `f.service.*` where a
real client would use `f.http.*` must be moved to the transport path or justified
individually.

Fix the class: any request that is authenticated and identifiable to a
transaction must reach compensation when it fails after the first subflow
succeeded, whatever layer rejects it. Enumerate every rejection site in `Api.kt`
that can fire for an identifiable transaction and state what each now does.

**2. BLOCKING — the dedicated proof-of-age authorization proof is implemented as
ordinary DPoP, so its canonical bindings are absent.** PAR
(`PidIssuanceService.kt:206`) and Token (`:240`) both call the generic verifier,
which requires only `htm,htu,iat,jti` (`Crypto.kt:196`).
`docs/architecture/interfaces.md:151` (CTR-002) requires a distinct protected
P-256 family key with `proof_of_age_replenishment_dpop_jkt` and a fresh compact
ES256 `proof_of_age_replenishment_dpop_proof` carrying
`typ=application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt`,
an exact `alg,jwk,typ` header, and a payload binding both JKTs, profile, run,
client, scope, endpoint, method, time and a fresh `jti`. It further requires that
consent, PAR and the authorization code bind both JKTs **and the accepted
PAR-proof digest**; the transaction stores no such digest today. The happy-path
fixture submits the reduced proof at `PidProviderTest.kt:262` and `:269`, so the
gate accepts it. AC #1 is not met.

**3. BLOCKING, WITH SCOPE NARROWED BY THE MANAGER — status indices are fixed and
reused.** Every mdoc is issued at index 17 and every SD-JWT at 29, always in
`list-1` (`PidIssuanceService.kt:321`), with the test enshrining 17 at
`PidProviderTest.kt:1443`; WIA and KA verification uses one process-wide
configured index (`Main.kt:65`). Two pairs therefore share status entries, which
is wrong however allocation is organised.

The scope ruling: canon assigns allocation — "CSPRNG only from unused allocatable
with atomic CAS collision retry/no reuse" — to **SVC-STATUS**
(`docs/architecture/data-and-events.md:59`), reached over `CTR-010`, and
SVC-STATUS is owned by BGOW-001.20 which is still To Do. This task cannot
implement a handshake with a service that does not exist, and must not invent
one.

What BGOW-001.14 owns and must fix: no credential may reuse another credential's
status index. Select each index by CSPRNG from the unused allocatable range,
record the ones taken within the run, retry on collision, and never reuse. Bind
the resulting reference into the credential so it round-trips from the canonical
record, which is what AC #6 requires. Leave the CTR-010 CAS handshake to
BGOW-001.20 and say plainly in the report where the boundary was drawn.

**4. MINOR — three parsed canonical rule tokens are decorative.**
`Profiles.kt:101` parses `issuer_x5c`, `producer_issuer_kid` and
`key_version_id_formula`, but output construction never consults them; the test
oracle parses the same strings at `PidProviderTest.kt:157` and then prints them
while asserting hardcoded semantics at `:1497`-`:1501` and `:1525`. Changing any
of those canonical tokens would neither alter output nor fail the suite. Current
output is correct and implementation mutations are detected, so no wire mismatch
exists today — but this is the parsed-but-not-binding class that has already
produced two blocking faults on this task, so close it while the code is open.

## Faults from review 7

Review 7 confirmed acceptance criteria #4, #5 and #6 met. Status indices are now
CSPRNG-selected in range, persisted, collision-retried, never reused within the
run's list and encoded into both credentials, with the deterministic collision
test passing; the three canonical rule tokens are load-bearing, proved by an
`issuer_x5c` mutation failing issuance. The four named HTTP compensation cases —
mixed configuration array, missing proofs, malformed proof array and wrong
content type — all compensate correctly over the transport. The full PoA proof
profile is enforced apart from the digest binding below. Gate exit 0; commit
boundary exact.

Two faults block, both proved by execution, and one minor.

**1. BLOCKING — the credential route checks an endpoint it computes itself
instead of the one the client actually called.** `Api.kt:137` ignores the request
URI and builds `service.credentialEndpoint(runId)` at `:147`; the fallback at
`:182` covers only a single alternate path segment. Two consequences, both
demonstrated over sealed HTTP:

- `/credential?unexpected=1` returned HTTP 200 and issued the SD-JWT rather than
  `WRONG_ENDPOINT`. Canon prohibits alternate host, path, query, fragment, port
  or redirect (`endpoint_and_metadata_contract`), so a query-bearing endpoint
  must be refused. AC #2 is not met.
- After a successful mdoc issuance, `/credential/extra` returned a framework 404
  before any compensation ran, leaving the transaction `READY_TO_ISSUE` with its
  partial credential. AC #3 is not met.

This is the answer-channel defect living in production code rather than in a
test: the service asks *itself* which endpoint was called, so every
`WRONG_ENDPOINT` check has been comparing a value against its own source. Derive
the effective endpoint from the actual request — scheme, authority, path, and the
absence of query and fragment — and compare that against canon. Then make sure
every alternate-shape rejection is reachable for an authenticated transaction and
compensates, including shapes the framework would otherwise refuse first, as was
already done for content type.

**2. BLOCKING — the accepted PAR-proof digest is recorded but never bound.**
`PidIssuanceService.kt:210` stores the SHA-256 digest, but authorization checks
only `isEmpty()` at `:228` and the token exchange repeats that presence check at
`:249`. No immutable authorization-code commitment is compared against it. Proved
by mutation: replacing the stored digest with a different non-empty value after
authorization still yielded HTTP 200 at the token endpoint. CTR-002
(`docs/architecture/interfaces.md:151`) requires consent, PAR and the
authorization code to bind both JKTs **and the accepted PAR-proof digest**.
AC #1 is not met.

A value that is recorded and only ever tested for presence is not a binding. Bind
the digest into the authorization code commitment and compare it at token
exchange, and prove it with a mutation that alters the stored digest and requires
refusal.

**3. MINOR — part of the round-trip evidence still observes internals rather than
the wire.** Metadata is obtained by invoking the controller directly
(`PidProviderTest.kt:1628`), and `HttpContractHarness.kt:102` reconstructs the
returned `IssuedCredential` from `storeView`, so the status-URI assertions at
`PidProviderTest.kt:1696` are internal-state assertions while only the indices are
decoded from credential bytes. Source inspection confirms both formats serialise
the URI correctly today, so this is an evidence weakness rather than a present
conformance failure — but it is precisely the shape that concealed review 6's and
review 7's blocking faults, so close it: assert the status URI from the decoded
credential bytes and obtain metadata over HTTP.

## Faults from review 8

Review 8 confirmed acceptance criteria #1, #2, #4 and #5 met. The effective-URI
fix is load-bearing: query, one and multiple extra path segments, alternate
scheme, authority and port, wrong terminal component, trailing slash and
fragment-bearing DPoP `htu` are all refused and compensate, and the reviewer's
own additional probes — case-varied path, percent-encoded separator, duplicated
query delimiter and matrix parameter — were refused too. The strengthened query
control genuinely isolates endpoint validation. The PAR-proof digest is bound by
exact equality inside an authorization-code commitment covering the code, both
JKTs, the digest and the request URI, and the token request cannot supply the
committed value. Credential bytes and status references now come from the HTTP
response, proved by a wire-only divergence failing the round trip. The
independent audits found no further self-referential comparison, presence-only
binding, premature commit, unbound parsed value, missing defensive copy or
invented standard element.

Two faults block and one is minor.

**1. BLOCKING — a required request body lets the framework refuse before
compensation.** `Api.kt:143` requires a non-empty `@RequestBody` before the
credential handler runs. After a successful mdoc issuance, an empty JSON body
with valid Authorization and DPoP headers produced a framework HTTP 400 before
either `rejectCredentialRequest` or `credential` executed, leaving the partial
mdoc with the transaction in `READY_TO_ISSUE`. AC #3 is not met.

This is the third instance of one class: the framework rejecting an
authenticated, transaction-identifiable request before the compensation-aware
code runs. Attempt 9 removed the `consumes` constraint for content type; attempt
10 removed catchall body binding for 415. Stop fixing instances. Take the
credential route's request as raw and optional, perform every shape check inside
the compensation-aware path, and enumerate exhaustively what the framework can
still reject before your code for an authenticated request — headers, method,
body presence, body size, encoding, malformed JSON — and prove each compensates.

**2. BLOCKING — issuer metadata is not RFC 8785 JCS.** `Api.kt:58` emits metadata
from insertion-ordered maps: `proof_signing_alg_values_supported` precedes
`key_attestations_required`, and configuration-specific `doctype`/`vct` are
inserted after later-sorting fields.
`baseline/test-profiles/onboarding-synthetic-v1.yaml:1313` fixes
`response_serialization: RFC8785_JCS_UTF8_NO_BOM` for these endpoints, and
`artifact_binding_by_endpoint` binds
`OAUTH_AUTHORIZATION_SERVER_METADATA`, `OPENID4VCI_PID_CREDENTIAL_ISSUER_METADATA`
and `OPENID4VCI_PROOF_OF_AGE_CREDENTIAL_ISSUER_METADATA` to exact response bytes.
Proved by instrumenting the HTTP-received bytes with the production
`Jcs.requireExact`. AC #6 is not met.

**This corrects the boundary I gave in attempt 8.** I said JCS governs artefacts
we define and never standards-defined formats. That heuristic is wrong at the
edges: issuer metadata is a standard OpenID4VCI document whose *response bytes*
canon nonetheless places under JCS. The rule is not a heuristic — it is canon's
explicit per-endpoint declaration. Re-derive the JCS set from canon's own
`response_serialization` and wire-profile statements rather than from any
general principle, and report the resulting set with the canon line for each
entry. `HttpContractHarness.kt:143` parses metadata fields without checking
received-byte canonicality; assert the exact bytes.

**3. MINOR — the test harness attributes failures it has not identified.**
`HttpContractHarness.kt:182` maps every HTTP 404 to `WRONG_ENDPOINT` and defaults
unrecognised 4xx responses to `WRONG_BODY`, so an unrelated framework failure is
reported as a definite protocol refusal. State assertions kept this from masking
the credential-route work, but it is the unattributed-failure class living in the
oracle, and it would make a future framework-level rejection look like a
conformant refusal — exactly the shape of fault 1 above. Attribute only what the
response actually identifies and fail loudly otherwise.

## Faults from review 10

Review 10 re-executed every committed proof rather than carrying prior results
forward, and confirmed acceptance criteria #2, #3, #4, #5 and #6 met against this
exact commit, with 32 SVC-PID tests and the declared gate at exit 0. It confirmed
the commit boundary, and it correctly excluded the owner-adjudicated unframeable-
message category. A credential request of exactly 65,536 bytes succeeded; wrong
types, null recognised members, empty arrays, duplicate recognised members,
replay and mixed batches all rejected.

One fault blocks, and nine previous reviews missed it.

**1. BLOCKING — the credential endpoint rejects unrecognised request members that
canon requires it to ignore.** An otherwise valid, authenticated credential
request carrying an unrecognised top-level member, or an unrecognised member
inside the `proofs` object, receives `WRONG_BODY` and compensates the partial
pair. `baseline/test-profiles/onboarding-synthetic-v1.yaml:1590` fixes the
opposite behaviour:

`credential_issuer_unknown_request_member_handling:
IGNORE_UNRECOGNIZED_TOP_LEVEL_OR_PROOFS_OBJECT_MEMBERS_WITHOUT_TRUSTING_PERSISTING_OR_REFLECTING_THEM_BUT_REJECT_DUPLICATE_MALFORMED_OR_UNSUPPORTED_RECOGNIZED_MEMBERS`

So an unrecognised top-level or `proofs` member must be **ignored** — not trusted,
not persisted, not reflected back — while duplicate, malformed or unsupported
**recognised** members must still be rejected. A conforming wallet sending a
forward-compatible extension member currently has its issuance refused and its
partial pair destroyed. AC #1 is not met.

**Scope this precisely; do not over-relax.** Three distinct rules are in play and
only the first changes:

- The **credential request JSON body** — top-level members and members of the
  `proofs` object. Unrecognised members here must be ignored. This is the defect.
- **Recognised** members anywhere — duplicates, wrong types, malformed or
  unsupported values must continue to reject exactly as they do now. Review 10
  verified these all reject today; that must not regress.
- The **JOSE structures** — WIA, WIA-PoP, KA, credential proofs, activation
  proofs and receipts. Canon fixes exact member sets for these, and
  `Jose.exact(...)` must keep enforcing them unchanged. The long-standing
  `WRONG_BODY` rejection for an extra member in a credential *proof payload* is
  correct and stays. Do not confuse the proof payload with the request body.

The committed suite enshrines the defect by asserting the wrong behaviour for the
request body, so the oracle again agrees with the producer against canon. Correct
the assertion, and add a positive case proving an unrecognised member is ignored
while issuance still succeeds — then prove it is not persisted or reflected by
checking the stored transaction and the response for any trace of it.

`wallet_unknown_response_member_handling` on the following line governs the
wallet, not SVC-PID, and is out of scope here.

## Faults from review 11

Review 11 re-executed every acceptance criterion against this exact commit and
found **all six MET**, with no criterion resting solely on carried-forward
evidence. The unknown-member fix is confirmed with the reviewer's own markers:
unknown top-level and `proofs` members are ignored and issuance succeeds, with no
trace of any marker name or value in the serialised transaction or the complete
response. Every no-widening case rejects — duplicate recognised members including
identical values, wrong-typed and null recognised members, unsupported recognised
values, and an extra member in a credential proof payload — as do additional JOSE
header and payload members on WIA, WIA-PoP, KA, credential proofs and activation
proofs, with the receipt carrying exactly its canonical sets. A case-colliding
`Credential_Configuration_Id`, an unknown null-valued member and an unknown
nested object inside `proofs` were all ignored correctly. 33 tests, gate exit 0,
commit boundary exact.

One fault remains. It is fixed on class grounds, not because a criterion requires
it.

**1. Arbitrary internal body-stream failures are reported as a definite client
refusal.** `Api.kt:182` catches every error from the request-body publisher and
converts it to `WRONG_BODY`, which `Api.kt:284` renders as HTTP 400. Independent
fault injection supplied an authenticated, transaction-identifiable exchange
whose body publisher failed with an arbitrary `IllegalStateException`; the
implementation reported `WRONG_BODY` and `PidIssuanceService.kt:340` terminally
compensated the partial pair.

The compensation is correct and AC #3 is met — an ambiguous failure must
compensate. The defect is the attribution: a transient connection reset, timeout
or internal pipeline error is asserted to the caller as a malformed request, and
the wallet loses its partial pair over a fault that was never its own. This is
the unattributed-failure class, which this campaign has already corrected three
times — the blanket R2DBC persistence handlers, the signing-probe handlers, and
the harness 404 mapping — and which BGOW-001.64 records against SVC-WP. Accepting
it here would be incoherent with all four.

Keep compensating. Distinguish a body-read or pipeline failure from malformed
body content, and let the unattributed failure surface as a failure rather than
as a statement about the request. Prove it with the same fault injection: an
arbitrary publisher error must compensate without claiming `WRONG_BODY`, while
genuinely malformed content must still return it.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Spring WebFlux/R2DBC PID provider with PAR/token/nonce/credential and activation endpoints, canonical claim/format encoders, DPoP and WIA/KA validators, durable idempotency/compensation and pair state. Add protocol vectors, crash/replay/nonce tests, dossiers, migrations and Docker verification.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 13
Worker branch: codex/bgow-001-14-attempt-13
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check

Link recorded from the G2 semantic lab. The lab leaves exactly five semantic rule identities undecided, all on CTR-002 and all about mdoc MSO validity: CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL, CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM, CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT, CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY and CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME. Their subject sits inside a CBOR credential and the lab carries no decoder, so each is emitted typed with its identifier and rationale and never as a pass, with the exact set pinned by a gate so a row entering or leaving it fails loudly.

The substance those five encode is this task's acceptance criterion on mdoc issuerAuth, and this is where it is proven: the property is verified at the producer that creates the bytes rather than at an oracle that would have to reparse them. None of the seven classes the G2 criterion names is semantic-layer, so the lab's coverage is not reduced by leaving them undecided - but the contract must hold, and nothing else in the profile establishes it.

Whoever implements this task should treat those five as the specific properties the mdoc criterion has to demonstrate, and should not assume the semantic lab covers them.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 13
Assigned base: 209ad627f492c4f14092887390cd1b3967e3f4cd
Candidate commit: fedd8934d1b9af859ec7f0dee03b422c03bb7213
Reviewed candidate: fedd8934d1b9af859ec7f0dee03b422c03bb7213
Review verdict: PASS
Verification result: PASS
Integration commit: fedd8934d1b9af859ec7f0dee03b422c03bb7213
<!-- SECTION:SUMMARY:END -->
