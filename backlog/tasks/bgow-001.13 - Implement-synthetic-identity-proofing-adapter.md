---
id: BGOW-001.13
title: Implement synthetic identity-proofing adapter
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-09 09:15'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.12
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.57
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/adp-idproof.md
  - docs/components/adp-match.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/decisions/DEC-014.md
  - docs/governance/risks.md
  - docs/integrations/ext-idproof.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - adapters/identity-proofing
  - adapters/authentic-sources
  - packages/contracts/identity-proofing-result
  - packages/testkit/onboarding/reference-traces
  - packages/testkit/onboarding/scenarios
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 14000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement ADP-IDPROOF synthetic-only proofing result normalization and full cancellation, replay, downgrade, ambiguity and mismatch matrix; real LoA High and matching remain promotion-only.
requirement_ids: SRV-021; SRV-026–SRV-027
control_ids: SRV-026-C01–C04; SRV-027-C01
acceptance_ids: ACC-041–ACC-042; ACC-054; ACC-059
contract_ids: CTR-004; CTR-029; CTR-032
capability_ids: CAP-006–CAP-007
component_ids: ADP-IDPROOF; ADP-MATCH
integration_ids: EXT-IDPROOF
journey_ids: J-02; J-19
risk_ids: R-17; R-20–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Normalized positive output is visibly SYNTHETIC_ONLY and binds exact route, profile, purpose, freshness, opaque transaction and source/key provenance
- [x] #2 Cancellation, expiry, replay, liveness/device/evidence failure, wrong audience/state/nonce/transaction/source/key, incomplete, ambiguous and downgrade inputs never become issuance success
- [x] #3 Remediation is separately authenticated and rate limited and raw ceremony or reusable subject identifiers do not cross the boundary
- [x] #4 Real LoA High and ADP-MATCH invocation reject before external call, egress, queue, state, remediation or PID mutation
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the proofing simulator adapter and normalized signed result with bounded transaction state. Drive all negative branches through G2 fixtures, prove privacy/minimization and rate limits, and include component dossier, contract tests and Docker profile without real-provider code.

### The "owner must be open" rule is withdrawn — it cannot hold

Attempt 7 fixed the self-owner assertion and immediately exposed a deeper fault
in a rule I wrote. BGOW-001.12's `F-24` deferral names BGOW-001.13 as its owner
and requires that owner's status to be `To Do` or `In Progress`. Reopening this
task to `Rework` broke it; returning it to `Done` will break it again.

The rule is unsound by construction. **Every owner eventually closes**, so a
ledger that demands open owners is guaranteed to fail as the campaign advances —
and would fail completely at the moment the campaign succeeds. It also silently
excluded `Rework`, which is an open state here.

Its purpose was to stop a deferral pointing at a task that can never run. Task
existence and non-self-ownership already achieve that: a named task that exists
is either open, or Done with its obligations discharged or inherited by a
successor, which is what BGOW-001.56 was created to hold.

**The deferral checks are now exactly two**: the owner names a task file that
exists, and it is not this task. Remove the status check and its mutation from
this task and from BGOW-001.12, whose harness carries the same rule — the scope
is widened by `adapters/authentic-sources` for that repair only. Keep both
remaining checks with their negative proofs.

### Reopened: a proof that broke when this task closed

`test_self_owner_attack` asserts `owner_checks(TASK_ID) == (True, True, False)`
at `adapters/identity-proofing/scripts/test_conditions.py:36`. The middle member
is "the owner task's status is open", which was true while this task was open
and became false the moment it was marked Done. The suite now receives
`(True, False, False)` and fails, blocking the declared verification of every
later task.

The test encoded three intermediate values when what it actually proves is one
thing: **self-ownership is rejected**. Assert that conjunction, so the proof
holds whether this task is open, in rework or Done, and keep the row-level
negative proof that exactly the self-owned row fails.

This is the same family as a deferral naming its own closing task: a check that
is correct until a state transition and invisible to every review that runs
before it. Do not assert any task's status directly in a test that outlives the
task.

## Pinned obligation counts

111 obligations, pinned as ledger data before implementation begins.

| Acceptance criterion | Conditions |
|---|---:|
| AC#1 normalized result and bindings | 24 |
| AC#2 fail-closed matrix | 40 |
| AC#3 no real route or leakage | 9 |
| AC#4 disabled matching and promotion-only | 38 |
| **Total** | **111** |

**How this number was reached, because it is not either extraction's answer.**
Two extractions ran blind against the same canon and disagreed badly: one
reported 330, the other 185. A reconciliation adjudicated them to 111 under
four rules — out-of-scope obligations are excluded from the count and named with
their owner; a sentence listing N independently violable things is N
obligations; canon that repeats itself is counted once at its earliest source,
though a behaviour and canonically required evidence *of* that behaviour stay
separate; and every clause is read to its terminating punctuation before its
requirement is decided. The 330 was inflated by counting the same condition
across requirement, component, journey and risk layers and by including rows it
had itself marked out of scope.

**Report a count you believe wrong by name, with the row and the reading that
makes it wrong, and leave that part failing.** Three readings have now produced
330, 185 and 111; a fourth may find more. Never adjust an implementation to
reach a count, and never adjust a count to match an implementation.

## How a condition qualifies as observed

Settled by BGOW-001.06 over sixteen attempts and carried by BGOW-001.12. Do not
re-derive it.

> **Observed** — a value read at a path fixed by a schema this task cannot
> choose, compared to a literal in immutable canon at a cited, verified anchor.
> **Deferred** — everything else, by name, with the artefact that would settle
> it and an open task that could produce it.

A test is a tautology when the implementation picks both sides and sound when it
picks neither. **A real parser is not a schema**: JSON and YAML fix encoding
only, so a document whose member names you invent leaves both sides yours.

**Never add a field the harness reads about its own evidence.** Defeated so far:
predicates from identifier spelling, the canon phrase as the compared value,
literals beside the predicate, precomputed observations, properties named after
conditions, exact-values tables, name-synthesised expectations, project-authored
whitelists, specification citations, project-invented JSON, truthy exemption
fields, seedable execution records, owner-derived artefact paths, and behaviour
markers chosen by the assertion they qualify. Presence is checkable; aboutness
never is.

**What survives is the four-step proof**, because it names an enforcement in the
source rather than comparing data this project writes: the control artefact is
accepted; the artefact with only that fact violated is refused; the same
artefact is accepted when **only that enforcement** is disabled; and it is
refused again on restore. Ownership comes from the disable step. No expected
refusal string, marker or reason may be asserted anywhere.

**Deferral checks are limited** to facts read from `backlog/tasks/`, which this
task cannot write: the owner task file exists, its status is open, and it is not
this task. Do not check owner capability — that was tried twice and satisfied
circularly both times, and it is a judgement for the manager and review.

### Deferral enforcement reads backlog files and nothing else, after attempt 4

The Plan already said deferral checks are limited to facts read from
`backlog/tasks/`. Attempt 4 kept those three checks and added candidate-authored
evidence beside them — `canon`, `status`, `predicate`, `isolated_failing_case`,
`artefact_description`, specification citations, and a project-authored
forbidden-name set — so enforcement again consults data this project writes.
That is the expected side relocated into new evidence fields, the fourteenth
distinct location across three tasks.

**Apply exactly three checks to every one of the 111 rows, and consult nothing
else**: the owner names a task file that exists, its status is open, and it is
not this task. Delete the rest. No enforcement may read a field this project
authors — not prose, not a citation, not a status, not a predicate description,
not a name list. Descriptive prose may exist for a human reader, and no code may
read it.

### The remediation rate limit must be atomic

`SyntheticIdentityProofingAdapter.kt:455` guards a maximum of three remediation
attempts with unsynchronized mutable maps and lists inside a
`ConcurrentHashMap`. Two simultaneous requests with two attempts recorded can
both observe size two and admit, yielding four accepted attempts; `getOrPut` and
the audit-list appends are unsafe the same way. The tests exercise only
sequential calls, so the limit is asserted rather than enforced.

Make the check-and-record atomic and prove it under actual concurrency, not by
inspection. This is an ordinary defect and the most valuable finding of the
review: it is a real fault in the deliverable rather than in the evidence
apparatus.

### The concurrency proof must be deterministic, after attempt 5

The implementation is fixed: check, insert and audit share one critical section.
The **proof** is not. Its barrier releases contenders before they enter the
store, so removing the lock still passed 98 of 100 runs; the mutation that does
kill adds a sleep after the check, which widens the window by scheduling luck
rather than forcing the race. A test that catches a violation two times in a
hundred is not evidence.

**The rendezvous must happen after the check and before the insert**, so more
than one thread provably observes the pre-insertion count. Two acceptable routes:

- Give the guarded operation a test-visible seam — a hook or injected strategy
  the production path calls with a no-op default and the test replaces with a
  rendezvous. The seam must not change production behaviour or relax the lock.
- Drive the interleaving directly by exercising the guarded operation itself
  with a controlled scheduler, rather than through the public request path where
  authentication serialises the contenders first.

Whichever you choose, the lock-removal mutant must be killed deterministically —
100 of 100, not 98 of 100 — and you must report the observed kill rate rather
than asserting it.

**If neither route works without weakening the design**, say so plainly with
what you tried, keep the strongest proof you have, and state its exact kill rate
in the component README so the limitation is recorded rather than implied. A
known-probabilistic proof that is labelled is acceptable; one presented as
deterministic is not.

## The CTR-004 outcome gap, and the scope widened for it

`SRV-026-C03` requires the normalized **outcome** to carry `assurance_claim:
SYNTHETIC_ONLY`. `packages/contracts/identity-proofing-result/v1/contract.schema.json`
gives `proofing_outcome` exactly `binding_digest`, `evidence_digest`, `outcome`,
`proofing_transaction_id` and `reason_code`, with `additionalProperties: false`,
and carries `assurance_claim` only on `proofing_request`. So the outcome cannot
express what canon and AC#1 require, and `production_claim: false` is a
different literal that does not discharge it.

`packages/contracts` belongs to BGOW-001.01 and BGOW-001.02, both Done, so this
task's scope is widened by `packages/contracts/identity-proofing-result` — the
remedy BGOW-001.02 recorded for a later task that cannot register itself without
editing a file outside its scope, and the one that resolved `settings.gradle.kts`
for BGOW-001.12. Add the member to the outcome payload, change nothing else in
that package, and record in the component README why a G1 contract gained a
field, since every CTR-004 consumer sees it.

**Amended after attempt 1: the change must be made coherent.** Attempt 1
judged the gap real and added the member, then hit a wall my own instruction
created. "Change nothing else in that package" was meant to forbid redesign, not
to forbid completing the edit: adding the member makes
`contract-fixtures.json` stale, and regenerating it moves a pinned digest in
`packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json`.

The worker left the declared gate visibly failing rather than weaken the
contract or silently edit outside its scope, which was the right call and is
what I want in that situation. The scope is therefore widened by
`packages/testkit/onboarding/reference-traces` so the change can be completed:
regenerate the fixture and the derived vector, and change nothing in either
package beyond what adding this one member requires.

**Amended again after attempt 2: the blast radius is three file sets.** Adding
one member to a G1 contract invalidates the package fixture, the testkit
reference vectors, and two BGOW-001.03 scenarios that pin the model digest. All
three are mechanically derived from the contract, so the scope now covers
`packages/testkit/onboarding/scenarios` as well. Regenerate the pinned digests
and nothing else; if regeneration wants to alter a scenario's substance rather
than its digest, stop and report it.

That radius is itself worth recording: a G1 contract change is not a local edit,
and any later task proposing one should expect to widen by every derived
artefact before dispatch rather than discover them one gate at a time.

**Zero observations is not accepted without an argument.** Attempt 2 returned 0
observed and 111 deferred. That may be honest — this gate has no running system,
no real provider and no downstream services — but BGOW-001.12 settled 9 of 245
against the same kind of contract schema, and the newly added
`assurance_claim` is itself a canon literal at a path this task does not choose.
Either observe what the emitted artefacts and canon literals genuinely settle,
or state per candidate condition why the path or the literal is not what it
appears to be. Do not manufacture observations, and do not tune toward any
number: an argued zero is acceptable, an unexamined zero is not.

**The residual risk, stated rather than hidden.** The same shape proved false on
BGOW-001.12, where an apparent CTR-003 gap dissolved once its sentence was read
to the end. Here the sentence is quoted whole and names the outcome, and the
schema is closed, so I judge it real. If on reading canon you conclude the
request-side `assurance_claim` plus the envelope already discharges
`SRV-026-C03`, say so and leave the schema untouched — that finding is worth
more than the change.

## Build registration

BGOW-001.57 made this simple. Register with one plain `include(":adp-idproof")`
and one relative `projectDir`; no container path, no conditional, no
settings-time copy. There is no JVM in this devcontainer — the toolchain is
Temurin 25 inside the build image, reached only through
`./scripts/build/run-target.sh`. The Kotlin is the deliverable and the tests must
exercise the compiled Kotlin, never a Python re-implementation; any Python may
only be an oracle.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 10
Worker branch: codex/bgow-001-13-attempt-10
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 10
Assigned base: 643fcd72adfd04e7618a19154c4d556aecf39abf
Candidate commit: f481ca92539346fe2940a9276d8f6daef3dc1e0a
Reviewed candidate: f481ca92539346fe2940a9276d8f6daef3dc1e0a
Review verdict: PASS
Verification result: PASS
Integration commit: f481ca92539346fe2940a9276d8f6daef3dc1e0a
<!-- SECTION:SUMMARY:END -->
