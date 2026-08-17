---
id: BGOW-001.25
title: Implement RP registry lifecycle and signed projection
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-27 17:33'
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
  - BGOW-001.24
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-rpreg.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/rp-registry
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 25000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement SVC-RPREG for the exact two synthetic relying parties, lifecycle transitions, purpose/attribute policy and chained signed projections without a usage graph.
requirement_ids: WAL-005; WAL-006; WAL-008; WAL-020; WAL-026; WAL-028; SRV-007; SRV-008; SRV-022; SRV-025; DAT-001; DAT-002
contract_ids: CTR-005–CTR-007; CTR-017; CTR-023; CTR-042
acceptance_ids: ACC-003; ACC-004; ACC-005; ACC-020; ACC-023; ACC-025; ACC-040; ACC-045; ACC-047; ACC-052; ACC-053; ACC-062; ACC-064
component_ids: SVC-RPREG
journey_ids: J-06; J-08; J-27
risk_ids: R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Materialize exactly RP-SYN-EGOV-LOGIN and RP-SYN-AGE-CHECK with channel-discriminated schemas, purpose, allowed attributes and REGISTERED/SUSPENDED/CANCELLED lifecycle
- [x] #2 Publish immediate content successors and unchanged heartbeats within 15 minutes, each valid at most 24 hours and strictly chained by digest with fail-closed recovery
- [x] #3 Bind access-leaf SPKI, RP, purpose and attribute policy; provide explicitly authorized TS7/TS8 lookups without a per-use lookup, activity graph or stable cross-RP join key
- [x] #4 Registration-certificate CA, provider registry, catalogue runtime/source worker and provider notifications have no process, image, endpoint, credential, cache, queue or state and are proven no-route
- [x] #5 Each RP projection carries identity_required, its registered attributes and predicates, and a separately sourced synthetic lawful-basis marker, and admission enforces requested-intersect-registered with raw-versus-derived rules; an identity, pseudonym or excess-attribute request outside the exact approved or alternative path is rejected, and a lawful-basis marker sourced from the request itself fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Authorities and scope, settled before dispatch

**A new first-party component.** `services/rp-registry` does not exist. A new
Gradle component must register in `settings.gradle.kts`, and any new dependency
must be pinned in `gradle/libs.versions.toml` and
`gradle/verification-metadata.xml` so the sealed offline build resolves it.
`modified_files` is widened accordingly; as written it declared only the service
directory, which would have made the component unbuildable. Model the build on
`services/pid-provider/build.gradle.kts`, a working example in this tree.

**Canon calls this a project module, not a fork.**
`docs/architecture/implementation-technology-stack.md` for SVC-RPREG: "project
Kotlin/Spring module; owns signed/versioned/cacheable two-RP projection with exact
purpose/attribute-or-predicate policy and `NOT_APPLICABLE_SYNTHETIC`; separate
access CA, registration certificate disabled; **Python EU service is reference
only**." So consult
`upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py/`
in the MAIN tree for shape and semantics, and do not fork it. Canon wins.
Read `docs/components/svc-rpreg.md` and CTR-005 in
`docs/architecture/interfaces.md` in full before writing anything, and report the
canon line for each obligation implemented.

**Boundaries.** AC #4 requires the registration-certificate CA, provider
registry, catalogue runtime and source worker, and provider notifications to have
**no** process, image, endpoint, credential, cache, queue or state, proven
no-route. Retain only schema, models and negative no-route fixtures. The access
CA is a separate component (ADP-RP-ACCESS-CA, BGOW-001.24, Done) — bind to its
access-leaf SPKI, do not reimplement it.

**AC #5 states the answer-channel defect as a criterion.** "A lawful-basis marker
sourced from the request itself fails." The marker must be separately sourced and
the test must prove that a request-supplied marker is rejected. This is the class
that has cost this campaign more than any other; here it is an explicit
acceptance requirement rather than a review finding.

**Rulings inherited from BGOW-001.14, BGOW-001.15 and BGOW-001.16.**

- A test acting as a protocol client may use production JOSE, base64, key and
  wire-id helpers to build its own requests. The defect is the producer supplying
  an *expected value*.
- Protocol behaviour is proved over HTTP against the **deployed application
  composition**, never a hand-built fixture. That distinction was the last defect
  closed on BGOW-001.15 and was found again on BGOW-001.16.
- A decision canon says you must determine must be **computed, not configured**.
  BGOW-001.15 needed three attempts to stop reading a predicate from
  configuration, and BGOW-001.16 repeated it with a document-signer activation
  timestamp taken from the environment.
- A framework layer that refuses an authenticated request before the component's
  own response path runs is a defect; BGOW-001.14 fixed that class three times and
  it reappeared on both later tasks. Take requests raw and enumerate every
  framework-level rejection reachable for an authenticated request.
- Any value canon fixes must be **parsed from canon**, not hardcoded. A
  hand-chosen constant is the invented-value class.

**The defect classes to audit against**, including ones already fixed elsewhere,
because new code reintroduces them: a decision committed before its premises
hold, positive or negative; the oracle taking its expected answer from the thing
being judged, including agreeing on field order; a canonical value parsed but not
binding on output; two implementations of one contract that can diverge; a guard
another route walks around; byte arrays crossing a boundary without a copy at both
ends; an unattributed failure reported as a definite refusal.

**Evidence standard.** Every guard needs a negative control: break it, show the
named test exits 1, restore, show 0. Expected values come from canon or an
independent computation, never from the producer. Where a counterpart component
is unfinished, define the verifiable artefact required from it and fail closed
without it; never self-acknowledge and never stand up a hand-built peer and call
it evidence.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the RP registry as a new first-party component registered in the root build. Materialize exactly the two synthetic relying parties with channel-discriminated schemas, purpose, allowed attributes and the REGISTERED/SUSPENDED/CANCELLED lifecycle. Publish immediate content successors and unchanged heartbeats within fifteen minutes, each valid at most twenty-four hours and strictly chained by digest, with fail-closed recovery. Bind access-leaf SPKI, relying party, purpose and attribute policy, and serve explicitly authorized TS7/TS8 lookups without a per-use lookup, an activity graph or a stable cross-RP join key. Prove the registration-certificate CA, provider registry, catalogue runtime and source worker, and provider notifications have no process, image, endpoint, credential, cache, queue or state, keeping only schema, models and negative no-route fixtures. Carry identity_required, registered attributes and predicates, and a separately sourced synthetic lawful-basis marker in each projection, and enforce requested-intersect-registered admission with raw-versus-derived rules so that an identity, pseudonym or excess-attribute request outside the exact approved or alternative path is rejected and a lawful-basis marker sourced from the request itself fails. Prove every guard with a negative control over HTTP against the deployed composition.
<!-- SECTION:PLAN:END -->


## Faults from review 1

Review 1 confirmed the candidate boundary, the gate at exit 0, that all twelve
tests genuinely drive `RpRegistryApplication` over HTTP, and that RP/SPKI/purpose
and attribute binding, lookup authorization, sequence, previous-compact-JWS
digest, payload digest, 24-hour expiry and gap rejection all work. Two faults
block; one is minor.

**1. BLOCKING — replay protection creates the cross-RP join key AC #3 forbids.**
`Crypto.kt:123` accepts any caller-signed `jti` of 16–128 characters,
`Registry.kt:218` treats it as replay state, and `Registry.kt:226` with
`Model.kt:126` retain it indefinitely in shared registry state. Proved by
execution against the deployed application: authorized TS7 and TS8 lookups for
the two different RPs, using distinct JTIs that embedded a common caller-chosen
stable marker, both returned HTTP 200, and the persisted state retained both
strings. Exact-`jti` replay prevention does not stop a caller embedding the same
join value inside otherwise unique identifiers.

This is the tension the criterion exists to resolve: replay protection wants to
remember what the caller sent, and unlinkability forbids retaining anything the
caller can choose. Retain a value the *component* derives — for example a
salted digest under a run-scoped secret the caller cannot influence, or a
window-bounded structure that cannot be joined across RPs — and retain it only as
long as replay protection requires. Prove the fix the way the review broke it:
two lookups for different RPs carrying a common caller-chosen marker must leave
nothing joinable in state.

**2. BLOCKING — the projection chain is not monotonic and recovery does not fail
closed.** `Registry.kt:124` checks lifecycle `effective_at` against the current
clock and the run horizon but never against the prior projection, and
`Registry.kt:248` validates expiry duration and digests during recovery while
omitting predecessor time ordering. Canon fixes
`GREATER_THAN_OR_EQUAL_PRIOR_ISSUED_AT` at
`baseline/test-profiles/onboarding-synthetic-v1.yaml:2305`. Proved by execution:
a successor published at run start +1 hour, the injected clock moved back to +30
minutes, a second successor published — both HTTP 200 — and a fresh
`RpRegistryApplication` then recovered the decreasing-time chain and served
`/current` at HTTP 200. AC #2's fail-closed recovery is unmet.

**3. MINOR — unexpected internal failures are reported as definite caller
refusals.** `Api.kt:109` converts every non-`RegistryRefusal` exception to
`WRONG_BODY`, which `Api.kt:121` returns as HTTP 403. Proved by making
persistence throw during an otherwise valid signed lifecycle request: the
component asserted a definite request refusal for an internal failure. No
acceptance criterion requires correct unexpected-failure classification, so this
is minor — but it is the unattributed-failure class this campaign has corrected
four times elsewhere, and it should be closed while the code is open.


## Faults from review 2

Review 2 confirmed the gate at exit 0, the commit boundary, that the replay
secret is a component-generated caller-uninfluenceable 32-byte CSPRNG value, and
that RP domain separation produces unequal tokens. Three faults block, each
proved by execution.

**1. BLOCKING — the join key is recoverable because the secret is stored beside
the tokens.** `Model.kt:132` persists the raw `replaySecret` in the same state
object that holds the derived tokens (`Registry.kt:355`), and `Registry.kt:325`
defines an HMAC input whose other components are all known. The reviewer dumped
the secret, recomputed both persisted tokens exactly from its own caller-chosen
marker plus the known profile, run, purpose and RP fields, and joined the TS7 and
TS8 entries.

The construction was right; its storage defeats it. A derived value is only
unlinkable while the derivation cannot be reproduced, so the secret must not be
recoverable from the same state the tokens live in — keep it out of persisted
state entirely, or make the retained value non-invertible without something the
state does not contain. The candidate test at `RpRegistryTest.kt:248` inspects
only token strings and never the secret needed to reverse them, which is why it
passed; the test must attempt the reconstruction the reviewer performed.

**2. BLOCKING — recovery serves a canon-invalid future-dated chain.** Canon
requires `issued_at` to be monotonic **and no more than five minutes in the
future** (`baseline/test-profiles/onboarding-synthetic-v1.yaml:2305`).
`CanonicalProfile.kt:99` enters the chain section but never parses or binds
`issued_at_rule`, and recovery at `Registry.kt:271` checks only duration and
decreasing timestamps. Proved by execution: a head persisted at 13:00, restart
with the clock at 12:30, and `/current` returned that future head at HTTP 200.
The monotonicity half of the rule was implemented and the freshness half was
never read — the parsed-but-not-binding class in its starkest form, where the
canonical rule is not parsed at all.

**3. BLOCKING — lifecycle idempotency replay state never expires or prunes.**
`Model.kt:129` gives idempotency entries no expiry and `Registry.kt:338` prunes
only the approval and lookup replay maps. Proved by execution: two lifecycle
proofs published, the clock advanced past their proof window, pruning triggered —
approval replay entries gone, both idempotency entries still persisted. This
breaks the retention limit set when fault 1 was first ruled on: derived values
are kept only as long as replay protection requires. The candidate test at
`RpRegistryTest.kt:266` never advances the lifecycle clock and then asserts
expiry at `:276`, so it claims a property it does not exercise.


## Faults from review 2 (second round)

The declared gate passes at exit 0 and the earlier fixes hold. Two faults block.

**1. BLOCKING — the join key moved rather than being eliminated: caller-signed
`exp` is retained beside the opaque token.** The reviewer submitted TS7 and TS8
lookups for the two different RPs with distinct JTIs but the **same unusual
caller-signed `exp`**; both returned HTTP 200 and the persisted map held two
opaque keys carrying an identical timestamp (`2026-08-16T12:02:17Z`).
`Crypto.kt:121` accepts the caller-signed expiry, `Registry.kt:275` persists it,
`Model.kt:166` exposes the token-to-expiry map, and the lifecycle replay maps
retain signed expiries the same way at `Registry.kt:180`.

Hashing the identifier was necessary and not sufficient. The ruling this task has
been working to is a retained structure that **cannot be joined across RPs**, not
merely one whose obvious field is opaque. Any caller-chosen value kept alongside
the token — expiry, ordering, cardinality, arrival time at second granularity —
reconstitutes the join. Derive the retention window from something the component
controls, quantise or bucket it so it carries no caller-selected entropy, and
then enumerate every field persisted next to a replay token and show, for each,
that a caller cannot set it to a distinguishing value. Expiry and restart
protection currently work and must survive the change.

**2. BLOCKING — the every-rule control does not exercise every rule.**
`RpRegistryTest.kt:91` enumerates a subset of the chain section yet reports at
`:141` that every chain scalar and list is covered; it omits at least
`run_id_encoding`, `current_response_maximum_bytes` and
`chain_object_cardinality_maximum` from
`baseline/test-profiles/onboarding-synthetic-v1.yaml:2297`.

The reviewer's independent mutations proved the implementation does bind all
three, so this is an **evidence defect, not a runtime defect** — the behaviour is
correct and the control that claims to guarantee it is not. That distinction
matters because the control was introduced precisely to close the
parsed-but-not-binding class as a class; a claim of completeness that is not
complete restores the very gap it was meant to remove. Enumerate the section
programmatically from canon rather than by hand, so a rule added to canon and not
bound by the component fails the test automatically.


## Faults from review 3: the fourth join form, found in the mitigation itself

**1. BLOCKING — the decoy bucket is shared across both RPs, so it is a cross-RP
activity oracle at capacity.** `Registry.kt:438` keeps one purpose-wide lookup
bucket for both RPs, removes a decoy per accepted proof, and fails at `:446` when
none remain. Proved by execution: 127 fresh RP1 lookups succeeded, one RP2 lookup
took the last slot and returned 200, and the next fresh RP2 lookup returned 500.
Activity in one RP directly changes an observable result in the other.

This is the fourth form of the same defect, and the most instructive: the fixed
cardinality was added to *hide* activity, and a shared finite pool converts hidden
activity into an observable failure. A privacy mitigation with a global budget is
a covert channel whenever the budget can be exhausted. Partition per RP so no
RP's activity can affect another's outcome, or make the structure unbounded in
the dimension a caller can drive. The claimed control at `RpRegistryTest.kt:303`
inserts twice and never drives exhaustion, which is why it passed.

**2. BLOCKING — publication is not compare-and-swap, so parallel current heads are
possible.** `@Synchronized` at `Registry.kt:136` protects one service object,
`:495` calls a blind `save`, and the persistence contract at `Model.kt:185` has no
expected-namespace or prior-digest operand. Proved by execution: two live
instances loaded the same genesis and each published a distinct sequence-1 current
head. This is the state-committed-without-guarding-its-premise class, and canon's
rule is one the parser already claims to bind at `CanonicalProfile.kt:237`.

**3. BLOCKING — parsed retrieval restrictions are not enforced by the route.** The
parser asserts GET-only (`CanonicalProfile.kt:244`) and prohibited credentials
(`:279`), but `Api.kt:23` explicitly admits `HEAD` and `Api.kt:105` rejects only
query, fragment and cookies. Proved by execution: both `HEAD /current.jws` and
`GET /current.jws` with an `Authorization: Bearer` header returned 200. The
parsed-but-not-binding class again — and the regression test at
`RpRegistryTest.kt:537` exercises only a credentialed `POST`, so it touches
neither restriction.

**The pattern across this task.** Six of the last eight findings were controls
that asserted more than they exercised: two insertions standing for exhaustion, a
credentialed POST standing for two different restrictions, a token test that never
touched the secret, an expiry test that never advanced the clock. The code has
been closer to correct than the evidence for it. Every new assertion must drive
the condition it names, and where a limit exists the test must reach it.


## Faults from review 4, and a manager assessment of the pattern

Review 4 found the **fifth** distinct cross-RP observable-influence form, plus
three related faults. All were proved by execution.

**1. BLOCKING — one RP can permanently poison an instance serving the other.**
Replay partitions are fields inside a single `PersistedRegistry` aggregate
(`Model.kt:188`), every lookup replaces the whole aggregate (`Registry.kt:290`),
and CAS requires full expected-state equality (`Model.kt:231`). A conflict sets a
permanent flag (`Registry.kt:516`) after which every operation refuses (`:522`).
Executed: one RP1 lookup forced a previously-live RP2 instance to return
persistent 503, including its current-head route and scheduled heartbeat.

**2. BLOCKING — lazy per-RP bucket creation is itself an activity graph.**
`ReplayBucket` persists `useCaseId` and `expiresAt` (`Model.kt:149`) and a bucket
is created only after activity in that RP (`Registry.kt:457`). After one RP1
request exactly one bucket named RP1 existed; after RP2 activity both names
appeared, each with a caller-driven five-minute window. Fixed cardinality hides
the count inside a bucket, not whether an RP was active or when.

**3. BLOCKING — crossing the per-RP decoy capacity exposes within-RP activity.**
`Registry.kt:460` throws when all 128 decoys are consumed. Executed: requests
1–128 succeeded, request 129 returned `500 INTERNAL_FAILURE`. The committed
control stops exactly at capacity (`RpRegistryTest.kt:386`) and never crosses the
limit it claims to make private. The same finite mechanism applies to the
lifecycle approval and idempotency buckets.

**4. BLOCKING — canonical origin and TLS values are parsed but bind nothing.**
The parser asserts canonical origins (`CanonicalProfile.kt:266`) and TLS 1.3 with
hostname validation (`:291`), while the application routes on path alone
(`Main.kt:47`) with no scheme or authority binding, and retrievals are served
over plain `http://127.0.0.1`.

## Manager assessment: the approach, not the patches, is what needs revisiting

The cross-RP join has now been found five times, each in the mitigation added for
the previous one: the raw `jti`; the secret stored beside its tokens; the
caller-signed `exp`; the shared decoy pool; and now the shared persisted
aggregate. Findings 2 and 3 show the same thing again — a per-RP bucket that
exists only when an RP is active, and a finite pool whose exhaustion is
observable.

That is not five unlucky bugs. It is one structural fact: **a mutable, shared,
persisted replay store cannot satisfy AC #3's no-activity-graph requirement by
local patching.** Every fix so far has preserved the store and hidden one of its
observable dimensions, and each time a different dimension remained — existence,
cardinality, timing, capacity, failure propagation.

The next attempt should not be another patch. It should establish, from canon,
what replay protection this component actually owes and over what horizon, and
then choose a structure whose observable surface is independent of caller
activity by construction — for example a fixed-shape, fully pre-materialised
per-RP structure that exists identically whether or not an RP is ever used, sized
and rotated on component-controlled time alone, with capacity behaviour that
cannot differ between an active and an idle RP. If canon's replay obligation and
its unlinkability obligation cannot both be met, that conflict must be reported
rather than resolved by choosing one silently.

Finding 4 is independent of that and should be fixed directly: bind the parsed
origin and transport values to the routes, and re-check every parser assertion
against actual route enforcement rather than only the chain section.


## Faults from review 5

**The structural decision is confirmed.** Review 5 tested the canon reading that
SVC-RPREG owes no replay detection, persistence or one-time lookup proofs, and
found no canon statement requiring them. It also retracted part of its earlier
transport concern: TLS 1.3 and hostname validation now execute correctly. The
replay store that produced five successive cross-RP join vectors is gone, and no
sixth form was found. Three faults block.

**1. BLOCKING — privileged lifecycle retries are not idempotent and the durable
write record is missing.** `Api.kt:49`-`:55` accepts an idempotency key but no
request ID; `Registry.kt:132`-`:146` validates and proof-binds the key, then
decides from current lifecycle state; `PersistedRegistry` (`Model.kt:133`) stores
neither the key nor an append-only audit record. Executed: after a successful
transition, an identical body, key and approvals returned `409
INVALID_TRANSITION` instead of the already-committed result. That breaks SRV-013
and the four-eyes durable lifecycle-record contract for any client that loses the
first response and retries — the ordinary case this rule exists for.

**2. BLOCKING — the origin binds the hostname but not the port.** Canon fixes the
origin as `https://trust.bg-open-wallet.test` with implicit port 443
(`baseline/test-profiles/onboarding-synthetic-v1.yaml:2347`).
`CanonicalProfile.kt:266`-`:276` parses that exact origin, but `Api.kt:107`-`:110`
compares only the hostname. Executed: HTTP 200 served at
`https://trust.bg-open-wallet.test:<random-port>`. Another authority on the
canonical hostname but a noncanonical port therefore serves the retrieval
contract. Bind the complete origin — scheme, host and port — not its hostname
component.

**3. BLOCKING — the projection-limit control cannot detect loss of the limit it
names.** `RpRegistryTest.kt:158`-`:179` requests only genesis through sequence 0
and then asserts the resulting one-object page is within the 120-object and byte
caps. In scratch the reviewer replaced the production truncation at
`Registry.kt:99` with an unbounded `targetSequence` and `retrieval-restrictions-http`
still passed at exit 0.

**This class has now produced seven of the last thirteen findings on this task**:
two insertions standing for exhaustion, a credentialed POST standing for two
restrictions, a token test that never touched the secret, an expiry test that
never advanced the clock, a capacity test that stopped exactly at capacity, and
now a limit test that never approaches the limit. The code has been consistently
closer to correct than the evidence for it.

The remedy is mechanical, not exhortative: for every assertion naming a limit,
window, capacity or cap, the test must produce input that crosses it, and the
attempt must show — by mutating the production guard away and observing the named
test fail — that each control detects the loss of the thing it claims to protect.
A control that survives deletion of its own guard is not evidence.


## Faults from review 6

Review 6 confirmed the reintroduced lifecycle audit record is keyed by privileged
lifecycle operations rather than caller lookups and could not be used to correlate
across RPs, verified the complete-origin binding including port, and confirmed
idempotent retries return the committed result across a restart. One fault blocks.

**BLOCKING — recovery accepts a truncated lifecycle audit.** `Registry.kt:306`
compares only the final signed decision against stored statuses, and
`validateLifecycleChanges` (`:363`) validates only the audit rows that remain; it
never requires every signed lifecycle content change to have a corresponding row.
Executed against this candidate: publish `REGISTERED → SUSPENDED → REGISTERED`,
retain all three signed projections and the final statuses, delete both audit
rows, restart — recovery succeeded and `/current` returned HTTP 200.

The mechanism is worth naming: **compensating transitions net to the initial
status, so a comparison against the final state cannot see the history that was
removed.** The idempotency bindings carried by those rows are lost with them, so
a retry after the truncation would also behave differently.

This is the fail-closed-recovery obligation applied to the record added in attempt
7 — the risk that accompanies any reintroduced state. Recovery must reconcile the
projection's status deltas against the complete audit and fail closed on missing,
extra, reordered or mismatched rows, not merely agree about the endpoint. Prove it
by deleting, duplicating, reordering and altering a row in turn and showing
recovery refuses in each case.


## Faults from review 7

Review 7 confirmed the delta-reconciliation fix for the compensating-pair case and
found no regression in the properties six earlier reviews accepted. Two faults.

**1. BLOCKING — audit-only fields are unauthenticated against the signed
projection.** `Registry.kt:371` validates `requestId`, `idempotencyKey`, the body
digest and the approval digests only for uniqueness or syntax, never against the
signed projection. Proved by execution: replacing a committed row's idempotency
key with another valid key survives recovery, after which the retry path at
`Registry.kt:145` cannot find the original committed binding and silently loses
its idempotency semantics.

The delta reconciliation added in attempt 8 anchors every field the projection
correlates — and these are precisely the fields it does not. The committed tamper
control at `RpRegistryTest.kt:358` alters only the projection-correlated
`targetStatus`, so it cannot see this. Bind the audit-only fields to the signed
projection so an altered row is detectable, and extend the tamper control to
mutate each audit-only field in turn, not just the correlated one.

**2. BLOCKING BY THE LETTER OF THE GATE, LIKELY ENVIRONMENTAL — the required
verification did not succeed on this run.** A request at `RpRegistryTest.kt:439`
timed out through `TestSupport.kt:206`, giving exit 1. The reviewer judged
concurrent review load the likely cause and correctly declined to assume it,
recording the completion condition as unproved for that exact run rather than
waving it through.

The manager's note: several sealed builds and reviews were running concurrently on
this machine, and this repository's verification is resource-heavy. That is my
scheduling error, not a defect in the candidate. The next attempt must re-run the
declared gate on an otherwise quiet machine and report the result; if it times out
again with nothing else running, the timeout is real and belongs to the component.


## Faults from review 8, and the canon clause that resolves the series

**1. BLOCKING — the audit evidence reintroduced the cross-RP join, and canon
already says where the audit belongs.** `Registry.kt:174`-`:179` persists the
exact request and both compact approvals, and `Model.kt:148` places them in the
same `PersistedRegistry` aggregate as RP status and projections.
`Crypto.kt:147` accepts caller-selected JTIs subject only to length and
per-transition maker/checker inequality. Proved by execution: the same legitimate
maker and checker JTIs were accepted for transitions on both RPs, and decoding
the persisted compact approvals produced an exact cross-RP join — while the
public projection stayed clean.

This is the sixth form, and it appeared because attempt 9 solved audit-field
authentication by retaining the payloads themselves. **The resolution is in canon
and the series should have gone here earlier:**
`docs/architecture/security-and-privacy.md:166` requires security audit to live in
a **separate protected store without payload**.

So the audit record must not sit in the registry aggregate and must not retain
request or approval payloads. Keep only what authenticates a row — digests bound
to the signed projection, computed over values a caller cannot select — in a
store separate from RP status and projections. That satisfies the authentication
fault from review 7 and the unlinkability requirement together, which retaining
payloads never could.

**2. BLOCKING — the live write path can commit state that recovery rejects.**
`Registry.kt:138` checks only request-ID syntax and retry lookup is exclusively by
idempotency key (`:145`), while recovery requires every request ID to be globally
unique (`:373`). Proved: two independently valid signed transitions sharing a
request ID but with distinct idempotency keys both returned HTTP 200 and
persisted; restart then failed with `RECOVERY_CHAIN_INVALID`.

A legitimate privileged request can therefore render the registry unrecoverable —
a self-inflicted denial of service, and the write-versus-recovery divergence class:
two implementations of one contract that disagree. Enforce the same uniqueness at
write time that recovery demands, and check every other invariant recovery
enforces for the same asymmetry. Where the two must differ, recovery must be the
more permissive side, never the stricter.


## Faults from review 9 — all three predicted risks materialised

The review was directed at the three risks this design creates rather than only at
the fix. All three were real.

**1. BLOCKING — seventh correlation form: a pre-authentication collision oracle.**
`Registry.kt:157` resolves idempotency digests and `:168` checks request-ID
digests globally **before** either approval is validated at `:171`. Proved by
execution: an invalidly signed request carrying a marker committed for the *other*
RP returns `409 IDEMPOTENCY_CONFLICT`, while the same invalid request with an
unused marker returns `403 INVALID_APPROVAL`. HMAC secrecy does not prevent
probing whether caller-chosen material was previously used — the response code
answers the question. This is also a decision taken before its authentication
premises hold: nothing should be looked up, still less answered about, until the
request is authenticated.

**2. BLOCKING — the "separate protected store" is separate only in the type
system.** `Model.kt:186` recombines all three contracts into `RegistryStores`;
`InMemoryRegistryStores` (`:188`) holds registry and audit state in one object and
assigns them sequentially at `:215`-`:217`; the deployed test composition passes
that same instance as registry, audit and committer (`TestSupport.kt:150`).
Separate data classes and interfaces are not a protection or storage boundary,
which is what `security-and-privacy.md:166` requires. The concurrency control
proves one synchronized in-memory winner and the persistence-failure control
throws before entering the committer, so neither exercises a failure *between* two
stores. The reviewer explicitly retracted a narrower concern about concurrent
readers, which the synchronized single object does prevent.

**3. BLOCKING — non-persisted key material makes restart recovery and post-expiry
retry unproved.** `AuditDigestKey` (`Crypto.kt:76`) only copies supplied bytes
into process memory, while recovery re-authenticates every row with that material
(`Registry.kt:423`) and retry recomputes its idempotency digest (`:153`). Proved:
restarting the composition over the persisted aggregates with fresh key material
fails with `RECOVERY_CHAIN_INVALID`. No derivation, external custody or
re-provisioning mechanism exists. The committed "restart" control reuses one
`TestEnvironment` including its original key, so it never tested a restart at all.

## Manager assessment before attempt 11

Ten attempts and nine reviews. The correlation channel has now been found seven
times, and findings 2 and 3 show the same shape as the earlier rounds: a property
asserted structurally (separate stores, unlinkable digests) without the mechanism
that would make it true (a real boundary, restart-stable key custody).

The next attempt must settle three questions from canon **before writing code**,
and report the citations:

- Where does key material for the audit digests live across a restart? Canon
  fixes typed key custody elsewhere in this system; find what it says for this
  component. If nothing does, say so — that is a canon gap of the same kind
  BGOW-001.16 is blocked on, and it should be recorded, not invented around.
- What does "separate protected store" require concretely here — a distinct
  persistence contract, a distinct backing store, distinct credentials? Implement
  what canon states, not a type-level analogue of it.
- Must a lookup that answers *anything* about prior state happen only after
  authentication? Finding 1 says yes on privacy grounds; confirm canon agrees and
  order every check accordingly.

If any of the three has no canonical answer, report the gap rather than choosing
one silently. Two canon gaps have already been found in this campaign by exactly
that discipline.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 11
Worker branch: codex/bgow-001-25-attempt-11
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 11
Assigned base: ff509a223e1554b4fb4543ec191afcc1b8541212
Candidate commit: b4fb820842c041c8b5af69ef20e3a11f2a2e3412
Reviewed candidate: b4fb820842c041c8b5af69ef20e3a11f2a2e3412
Review verdict: PASS
Verification result: PASS
Integration commit: b4fb820842c041c8b5af69ef20e3a11f2a2e3412
<!-- SECTION:SUMMARY:END -->
