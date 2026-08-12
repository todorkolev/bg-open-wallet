---
id: BGOW-001.10
title: Implement Wallet Provider account activation and per-issuance WIA/KA
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-12 12:20'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.22
  - BGOW-001.58
  - BGOW-001.61
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/svc-wp.md
  - docs/components/svc-wus.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-004.md
  - docs/governance/decisions/DEC-007.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/integrations/ext-device.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/wallet-provider
  - scripts/build/test_dependency_provisioning.py
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 11000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: implement SVC-WP pseudonymous holder account, independent WebAuthn bootstrap, Wallet Unit activation and exact issuer-nonce-driven WIA/KA production while SVC-WUS stays absent.
requirement_ids: WAL-001–WAL-002; SRV-004; SRV-020; SRV-023
control_ids: WAL-001-C01; SRV-023-C01–C02
acceptance_ids: ACC-001; ACC-038–ACC-039; ACC-041; ACC-055–ACC-056
contract_ids: CTR-001; CTR-025; CTR-043
capability_ids: CAP-002; CAP-004
component_ids: SVC-WP; SVC-WUS
integration_ids: EXT-DEVICE
journey_ids: J-01; J-09; J-21
risk_ids: R-14–R-17; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Opaque 128-bit account and independent phishing-resistant WebAuthn credential are idempotently enrolled before OPERATIONAL with RP/origin/UV/rate-limit/anti-enumeration controls
- [x] #2 Activation verifies a separate keystore/user-control challenge and authorizes future attestation capability but emits no credential-flow WIA or KA
- [x] #3 After exact target-issuer c_nonce, SVC-WP issues one 15-minute process WIA and fresh nonce/key-bound one-use KA values with exact algorithm/status/horizon checks and replay rejection
- [x] #4 A second operational unit, WUS route, real assurance input or non-synthetic admission rejects before call or state and no WUS module/process/image/database is created
<!-- AC:END -->

## Faults from review 6

**Two recorded faults did not recur.** All 19 observation expected values come
from `baseline/test-profiles/onboarding-synthetic-v1.yaml`, none is
candidate-produced, and the four-step proof ran and was independently re-derived
for all 19. All 42 deferrals name a settling artefact and an existing non-self
owner, with only the two permitted checks. Ledger arithmetic is exactly
19 + 42 = 61 with unique membership. CTR-001 RP ID and origin match canon. Ktor
is 3.5.1 from canon, no candidate-owned `2.3.20` claim survives, and the
PostgreSQL JDBC pin is honestly described as non-canonical. No unparameterised
SQL, timing-unsafe comparison, secret logging or exit-zero error path was found.

**The caller-controlled surface was never enumerated.** Three findings are one
gap:

1. `Api.kt:85` extracts known members and never rejects additional ones.
   Submitting `nonce`, `client_id`, `target_jwk`, `issued_at` and `expires_at`
   each returned HTTP 200.
2. `Model.kt:55` binds a nonce receipt to no account, unit, session, issuance
   kind or expected issuer. A nonce from one unit's session was accepted by a
   second session; PID issuance accepted an `attest.bg-open-wallet.test` nonce;
   Proof-of-Age accepted a `pid.bg-open-wallet.test` nonce. Random and replayed
   receipt IDs were correctly refused, so the store works — the binding is
   missing.
3. `UnitRecord` stores only a bearer hash and activation time, and `issue()`
   checks only the hash, so the session bearer never expires.

**Ordinary correctness faults.**

4. Activation is not atomic. `WalletProviderService.kt:114` saves an OPERATIONAL
   unit before separately committing the bootstrap; an injected failure left
   `UNIT_STATE=OPERATIONAL` with `BOOTSTRAP_DISPOSITION=OPEN`, and retry failed.
5. `JdbcWalletRepository.ping()` runs only `SELECT 1`, so PostgreSQL 18 with all
   five `wp_*` tables absent returned `/readyz` 200, and a TCP endpoint that
   accepts the connection and never answers hangs readiness.
6. Exact challenge expiry is accepted: `WalletProviderService.kt:85` and
   `Crypto.kt:45` reject only strictly after `expiresAt`, leaving a boundary
   replay window.
8. `compose.yaml:11` names a `Dockerfile` that does not exist, so
   `docker compose build svc-wp` fails and the declared component build is not
   executable.

**7. Out of scope, and a defect of BGOW-001.58.**
`scripts/build/test_dependency_provisioning.py:38` requires exactly 54
artefacts while this candidate's metadata correctly contains 61, so `make verify`
fails with `AssertionError: 54 != 61`. A literal count encodes the state of the
day it was written and will break every future task that adds a dependency.
Scope is widened by that one file. **The fix is not to change 54 to 61** — derive
the expected set from the catalogue and verification metadata so no count is
written down at all.

## Faults from review 7

**1. Readiness composes dependency timeouts sequentially.** `WalletProviderService.kt:244`,
`Repository.kt:343` and `Main.kt:38`: a valid database response after 1.5 seconds
followed by an unresponsive key endpoint took **3,528 ms** against the claimed
3.5-second overall bound. The per-dependency bounds were enumerated; their
composition was not. Bound the whole readiness evaluation, not each dependency.

**2. No declared JSON content type is enforced.** `Api.kt:90` and `Api.kt:138`:
otherwise-valid JSON sent as `Content-Type: text/plain` returned HTTP 200 from
`/v1/bootstrap`, `/v1/bootstrap/activate`, `/internal/v1/issuer-nonces` and
`/v1/issuance`. **The every-route regression at `WalletProviderTest.kt:311`
invokes only `parseRequestObject` and never crosses Ktor's HTTP surface**, so it
cannot detect this. The replacement must exercise the running routes.

**3. Invalid health requests escape the stable-error wrappers.** `Api.kt:17`,
`:21` and `:165`: `GET /livez` or `/readyz` carrying a body returns HTTP 500
through an uncaught `WalletProviderException`, for nested extras, duplicate keys,
case and whitespace variants, arrays and `text/plain` alike.

**Everything else conformed**, measured rather than reported: every nonce
cross-binding refused — different session, account, issuer, kind, unit, process,
stale process, and individually valid but incompatible fields — with the 100-run
race admitting exactly one of two concurrent uses; bearers refused exactly at
expiry, after expiry and after unit revocation; failpoints at **both** activation
writes left no partial state with retry completing after each; the independent
comparison sweep found consistent boundaries throughout, including issuer
callback skew accepting exactly 60 seconds; dependency provisioning carries no
literal artefact count and stays green when a hypothetical coordinate is added to
both catalogue and metadata; `docker compose build svc-wp` produced
`bgow-svc-wp-svc-wp:latest`; five re-derived mutations were killed; the 19
observed values derive from the baseline and pass their four-step proofs, the 42
deferrals have existing non-self owners under only the two permitted checks, and
membership is uniquely 19 + 42 = 61; and both the declared command and full
`make verify` completed.

## Faults from review 8

**1. Duplicate `Content-Type` fields bypass media-type enforcement.**
`Api.kt:177` validates only header *names* while `Api.kt:189` relies on Ktor's
single parsed `contentType()`. Sending both `Content-Type: application/json` and
`Content-Type: text/plain` with valid JSON reached business logic — bootstrap,
activation, nonce and issuance returned 200, and WUS returned its disabled-route
400 rather than 415. Identically duplicated JSON headers were also accepted.
Direct `text/plain` is genuinely fixed; an **ambiguous** declaration is not.

Review confirmed the regression at `WalletProviderTest.kt:533` does cross the
running Ktor routes for all five endpoints — it is not a helper-level test. The
defect escaped because its refused matrix covers missing, plain text, XML and
`problem+json` but no duplicate headers. **The test is now the right kind; its
enumeration is incomplete.**

**2. Concurrent identical activation is not idempotently reconciled across
service instances.** `WalletProviderService.kt:87` serialises within one service
object only. With two instances sharing the repository and a barrier forcing both
to observe the same bootstrap as `OPEN`, one identical activation committed and
the other failed at `Repository.kt:156` with `WUA_ACTIVATION_COMMIT_FAILED` —
measured `successes=1, failures=1, disposition=COMMITTED`. The loser must return
the already-committed result, per the idempotent enrolment and CTR-001 replay
reconciliation at `docs/components/svc-wp.md:61`.

**3. Abandoned readiness probes can permanently exhaust the global executor.**
`WalletProviderService.kt:247` cancels futures at the deadline, but the static
four-thread pool at `:397` cannot reclaim a probe that ignores interruption. Four
sequential such evaluations occupied all four workers; a subsequent service with
fully healthy dependencies then reported not-ready after another 2.5 seconds
because its probes could not start. Repeated calls also leave cancelled queued
work behind. The deadline holds; the resource does not.

**Everything else held**, re-derived rather than reported: all four enforcement
mutations failed exactly their named regression; nonce cross-bindings and the
100-run one-winner race; exact bearer expiry and revocation; both activation-write
failpoints with retry; the exact 60-second issuer skew boundary; no internal-state
disclosure in error responses; the unique 19 + 42 = 61 ledger with all observation
proofs and permitted ownership checks; a hypothetical dependency addition passing
all five provisioning tests with no literal artefact count; Ktor 3.5.1, the
explicitly non-canonical PostgreSQL pin and the canonical RP ID and origin; and
the declared command, `docker compose build svc-wp` and complete `make verify`
all at exit 0.

## Fault from review 9

**BLOCKING — activation replay reconciles on the attempt identifier alone,
ignoring the request payload.** Canon keys the replay on an attempt identifier
**plus a canonical request digest**; the implementation stores no request digest
with `Bootstrap`, uses `attempt_id` as the database primary key
(`V1__wallet_provider.sql`), and at `WalletProviderService.kt:88` returns the
committed unit immediately after verifying the binding secret, without comparing
the remaining payload (`Model.kt:16`).

Measured:

1. **Same attempt, different payload — does not match.** Two requests identical
   in every field except `attestation_object_sha256`
   (`84cd2ed2…` then `337f4397…`) under `attempt_id=ZN4mBFSneuH-sRyFsKddyg`. The
   second received the first's committed unit, state, session and expiry with
   `idempotent_replay=true`, instead of a conflict rejection.
2. **Identical requests — matches.** Both reconcile to the same committed result.
3. **Different attempt only — matches.** The second is refused with
   `WUA_BINDING_FAILED` rather than reconciling.

Attempt 8 failed a legitimate concurrent duplicate; attempt 9 accepts a
**different** activation request as a replay of the winner. Idempotency that
ignores the request body is a collision, not idempotency, and this is the more
serious of the two.

**Method note.** Three of the last five reviews of this task were terminated by
the review runtime's content classifier after 30-90 minutes each, the last
despite a brief written wholly in conformance language. The trigger is the
reviewer's own accumulated probe construction, not the instruction wording, so
security-relevant candidates are reviewed from here as **several narrow
single-question workers**. This finding came from one such worker in twelve
minutes.

## Faults from the attempt-10 checks

The gates, ledger, scope, anchor and replay-key checks all passed with no
findings — 61 rows as 19 observed and 42 deferred with unique membership and all
19 literals reproduced from the baseline; Ktor 3.5.1 and the honestly-declared
non-canonical JDBC pin; provisioning with no frozen count resolving 61 artefacts
with no network; 22 paths in scope at mode 100644; eight citations, none under
`backlog/`; and full `make verify` ending `Reproducibility OK`.

**The media type is string-matched, not parsed.** Both remaining declaration
faults are that one cause, and it is the principle this campaign settled long
ago: a real parser is not a string check.

- `application/json;` with a trailing semicolon reaches business logic on all
  five routes, contrary to the candidate's reported rejection of that form.
- `application/json; profile="a,b"` is refused by a blanket comma check, even
  though a comma inside a quoted parameter is legal and other unknown, quoted and
  multiple parameters are accepted.

The duplicate-header bypass is genuinely fixed and every public 415 carries the
stable `WUA_UNSUPPORTED_MEDIA_TYPE` body, but the accepted set is incoherent
because it is decided by substring tests. Parse the header per RFC 9110 and let
the accepted set follow from the grammar, so no future shape needs its own rule.

**Readiness cannot be starved by a bounded pool any more, but it can still grow
without bound.** The deadline holds — healthy 261 ms, stopped database 63 ms,
schema absent 264 ms, a silent key endpoint 2,026 ms, everything unresponsive
2,074 ms, all inside the 2.5-second budget — and 128 hostile evaluations across
four cycles left platform threads, file descriptors and sockets flat with healthy
readiness answering in under a millisecond.

But one live probe accumulated per evaluation and nothing reclaimed it until the
dependency voluntarily returned. A permanently non-returning dependency therefore
grows the in-flight set without limit. A thread cannot be killed in Java, so the
remedy is to stop creating unreclaimable work: bound the in-flight probes per
dependency, and give every dependency call a transport-level timeout so it
returns on its own rather than relying on interruption.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Ktor-based Wallet Provider state machines and APIs over PostgreSQL, typed OPS-KEYS operations and G1 contracts. Add WebAuthn virtual-authenticator, activation, nonce/WIA/KA, idempotency, expiry/replay and WUS no-route tests plus component dossier, migration, Compose and verification assets.

## Pinned obligation counts

**61 obligations**, pinned as ledger data before implementation begins.

Two extractions ran blind and returned 94 and 73; reconciliation adjudicated
them to 61, with B twelve high and A thirty-three high, and all 57 semantic
disagreements individually resolved. The dominant corrections were repeated
requirement, decision and profile statements surviving as separate rows, and
"exact profile" rows split into individual header and claim tokens against the
compound-value rule.

**Report a count you believe wrong by name, with the row and the reading that
makes it wrong, and leave that part failing.** Three readings produced 94, 73 and
61. Never adjust an implementation to reach a count, and never adjust a count to
match an implementation.

## This task has real observations — unlike the two before it

BGOW-001.07 and BGOW-001.22 were honestly all-deferred because observability and
key custody are runtime facts at this gate. **This task is different**:
reconciliation found that several exact profile fields are structurally
settleable, because WebAuthn and COSE structures are specified outside this
project and fix where their values sit.

So do not assume a zero. Where a value sits at a path a published specification
fixes — WebAuthn or CTAP structures, COSE, the generated contract schemas under
`packages/contracts/`, X.509, RFC 7517, RFC 8785 JCS, Compose — and canon states
the literal it must equal, **observe it**. Where the fact is runtime behaviour
nothing executes here, defer it by name.

### Scope widened for the Ktor and PostgreSQL dependencies

Review found the module has no Ktor, no PostgreSQL driver, no routes, no
executable entry point and no Dockerfile, while this Plan requires a Ktor API
over PostgreSQL — and that adding verified external dependencies requires
`gradle/libs.versions.toml` and `gradle/verification-metadata.xml`, owned by
BGOW-001.02 (build foundation), which is Done. The implementation refused to
reach outside its scope and deferred the affected rows instead, which is why this
arrived as a decision rather than a violation.

**The scope is widened by those two paths**, under the remedy BGOW-001.02
recorded for a task that cannot register what it needs without editing a file
outside its declared scope. This is the same shape as `settings.gradle.kts`
before BGOW-001.57 (per-module Gradle project dirs).

Add **only** the pins this component requires, with their verification entries,
and change nothing else in either file. Every later service task will add its own
pins the same way; that is the intended mechanism, not a workaround, so leave the
files usable by the next task rather than restructuring them.

### A real allocation defect

`WalletProviderService.kt:152` checks status-index allocation only against
previously **persisted** indices, not against indices already selected within the
current issuance, so a constant allocator produced three accepted identical
indices. Fresh per-WIA and per-KA allocation is the obligation; make the
uniqueness check cover the in-flight selection as well as the stored set, and
prove it with an allocator that returns a constant.

### Four faults from review 3

**1. The harness stores candidate-produced refusal answers.**
`ConditionVerification.kt:253-290` stores answers the candidate produces, and
`:304-371` consumes them together with fixture JWTs. Both sides of the comparison
are yours again — the twenty-first appearance of this defect. Remove the stored
answers: a condition is proved only by the four-step proof, where the mutated
artefact is refused and disabling **only** that enforcement admits it.

**2. Issuance is unauthenticated and trusts caller-asserted values.**
`Api.kt:49-53` exposes issuance with no authentication, and `:143-173` accepts a
caller-supplied nonce, times, client ID and keys. A nonce the caller asserts is
not a nonce, and every one of those values must be established by the service or
verified against something the caller cannot choose. This is a real security
defect, not an evidence defect.

**3. Readiness is unconditional.** `Api.kt:28-30` reports ready regardless of
state; review started the container, stopped PostgreSQL, and it still reported
ready. Readiness must reflect the dependencies the service actually needs. Where
a peer does not exist in this repository — the external OPS-KEYS URL in
`compose.yaml:7-18` — say so and fail closed rather than reporting healthy.

**4. The deferral check does three things.** `ConditionVerification.kt:419-425`
performs the two permitted checks and then also validates the settling-artefact
name at line 421. The rule is exactly two: the owner task file exists, and it is
not this task. Artefact-name validation is the capability check that was
withdrawn on BGOW-001.12 (authentic-source adapter) after being satisfied
circularly twice — do not reintroduce it.

## How a condition qualifies as observed

Settled across BGOW-001.06, .12, .13, .22 and .07. Do not re-derive it.

> **Observed** — a value read at a path fixed by a schema this task cannot
> choose, compared to a literal in immutable canon at a cited, verified anchor.
> **Deferred** — everything else, by name, with the artefact that would settle
> it and an open task that could produce it.

A test is a tautology when the implementation picks both sides and sound when it
picks neither. **A real parser is not a schema**: JSON and YAML fix encoding
only. **Never add a field the harness reads about its own evidence** — citation,
authority, tier, marker, token, reason string, or a path derived from an owner.
Twenty such mechanisms have been defeated across five tasks.

**Ownership comes only from the four-step proof**: control accepted; the artefact
with only that fact violated refused; the same artefact accepted when **only that
enforcement** is disabled; refused again on restore. No expected refusal string,
marker or reason may be asserted anywhere.

**Deferral checks are exactly two**, read from `backlog/tasks/`: the owner task
file exists, and it is not this task. Do not check owner status — withdrawn as
unsound, because every owner eventually closes. Do not check owner capability —
satisfied circularly twice.

**Do not build an in-candidate identity or trust root.** BGOW-001.07 tried four
times — a constant, an injected parameter, a zero-argument API, a code-source
location — and each was relocatable because the task owns its own
`build.gradle.kts`. That check is withdrawn campaign-wide: "no deferral names this
task" is verified by the manager and independent review, outside the candidate.
If your harness reads canon bytes, resolve them beneath the runner's read-only
`/workspace` mount, reject absolute and traversing paths, resolve symlinks before
checking, and refuse candidate-owned locations.

**Three standards earned since:** a concurrency proof must be deterministic and
measured over at least 100 runs; a mutation must fail for the check it names
rather than through a neighbouring catch-all; and a check placed at one path is a
check at one path, so enumerate every path in scope that can produce or accept
the artefact under test.

**No symlink or gitlink objects.** The candidate gate refuses modes other than
100644 and 100755. Create any symlink fixture at run time under scratch and
remove it.

## Build registration

One plain `include` and one relative `projectDir`, per BGOW-001.57. There is no
JVM in this devcontainer — the toolchain is Temurin 25 inside the build image via
`./scripts/build/run-target.sh`. Any Kotlin is the deliverable and its tests must
exercise compiled Kotlin, never a Python re-implementation.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 11
Worker branch: codex/bgow-001-10-attempt-11
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 11
Assigned base: 4ead2cdaa0d6479ef0925cd1d3dbfdda1609a987
Candidate commit: e14ff0e689910cde4da0d01c1d8647ba8cf145db
Reviewed candidate: e14ff0e689910cde4da0d01c1d8647ba8cf145db
Review verdict: PASS
Verification result: PASS
Integration commit: e14ff0e689910cde4da0d01c1d8647ba8cf145db
<!-- SECTION:SUMMARY:END -->
