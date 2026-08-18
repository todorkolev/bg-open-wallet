---
id: BGOW-001.65
title: >-
  Remove ambient wall-clock time from clock-injected PID and attestation
  components
status: Done
assignee: []
created_date: '2026-08-18 20:48'
labels:
  - feature
  - implementation
  - security
dependencies:
  - BGOW-001.14
  - BGOW-001.16
milestone: m-0
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/requirements/services.md
modified_files:
  - services/pid-provider
  - services/attestation-provider
type: task
parent_task_id: BGOW-001
ordinal: 65000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: remove ambient wall-clock time from two components that otherwise take an
injectable clock, so behaviour is computed from the time source the caller
supplies rather than from whenever the process happens to run. Fixes a declared
gate that fails in a window every night.
component_ids: SVC-PID; SVC-ATTEST
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Signer material validation at construction uses the component's injected time source, not ambient wall time, in both services/pid-provider and services/attestation-provider, while still failing closed on invalid material
- [x] #2 Durable StateStore timestamps and evaluatedAt derive from the injected clock, or each retained wall-clock use is justified by a canon citation
- [x] #3 No Instant.now, LocalDate.now, System.currentTimeMillis or argless Date remains in either component's src/main, proven by grep in the evidence table
- [x] #4 A controlled reproduction fails before the fix and passes after, using certificate material whose validity window brackets a fixture instant far from real wall time
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

Two `Done` components share one defect: they judge time from the ambient clock
inside code that otherwise takes an injected one. It surfaced as a repository gate
that fails in a window every night.

**Owner ruling, 2026-08-18:** a `Done` task found defective is fixed immediately
rather than batched, because `Done` must mean working.

**Why a new task rather than reopening BGOW-001.14.** Reopening it was tried and
reverted: BGOW-001.15 is `Done` and depends on `.14`, so setting `.14` back to
`To Do` made `.15` a Done task with an unfinished dependency, which
`automation/validate.py` correctly rejects. The defect also spans two components
owned by two different tasks. Neither task's original acceptance criteria are
affected, so retroactively un-Done-ing them would misstate the ledger; a dedicated
task fixed now satisfies the ruling without cascading.

### The evidence

BGOW-001.16's attempt-14 worker lost two consecutive declared-gate runs at
`23:46Z` to `SIGNER_UNAVAILABLE` in `:svc-pid`, while implementing an unrelated
component. The same unchanged gate passed after UTC rollover. Review 8
independently confirmed the code reading. This is observation plus code analysis,
not yet a controlled reproduction — producing one is part of the fix below.

### The defect

`MdocIssuer` (`services/pid-provider/.../MdocIssuer.kt:50`) takes its operating
time correctly: `issue(record, targetKey, status, now)` calls `validateSigner(now)`
with the caller's instant. But its constructor does not:

```kotlin
init {
    validateSigner(Instant.now())      // real wall time
}
```

`validateSigner` calls `iaca.checkValidity(now)` and `ds.checkValidity(now)`, so
construction-time certificate validity is judged against ambient wall time while
every other decision in the component is computed from an injected clock. The
tests drive that clock deliberately — `PidProviderTest.kt:2402` builds a prior-day
`23:59:30Z` boundary fixture and advances it explicitly — so the two time sources
disagree and the component fails when real time drifts outside the fixture's
certificate window.

**The construction-time check itself is correct and must be kept.** Three tests
depend on it (`PidProviderTest.kt:758`, `:1948`, `:2118` each expect
`SIGNER_UNAVAILABLE` from `MdocIssuer(...)`), and rejecting bad signer material at
construction is the right fail-closed behaviour. Only its *time source* is wrong.

### Same defect, second component

`services/attestation-provider/.../MdocIssuer.kt:98` is the identical construct:

```kotlin
init { validate(Instant.now()) }
```

with `issue(targetKey, status, now)` correctly taking its instant. It has not
manifested yet only because its fixtures' certificate windows happen to bracket
real time. Fixing one component and leaving the other keeps the class open, so
this task declares both components. That
component was accepted under BGOW-001.16 at `1efac2e6`; this task is recorded
there too.

### Also in scope: durable records stamped from ambient time

`services/pid-provider/.../StateStore.kt` binds `Instant.now()` directly into
persisted columns at `:396`, `:487`, `:496`, `:602` and `:609` (`at`, `updated`),
and at `:683` falls back to `Instant.now()` for `evaluatedAt` when premises are
absent. These write wall-clock values into durable state, and `evaluatedAt` feeds a
decision. Same class, worse consequence: the rows outlive the process.

Route each through the component's injected clock. If any of these genuinely must
be wall time, say which and why with a canon citation rather than changing it.

### Required fix

Take the time source as a dependency everywhere it is currently ambient. Do not
delete the construction-time validation, and do not change what it checks — only
where its instant comes from.

### Acceptance

1. **Controlled reproduction first.** Add a test that constructs the issuer with
   certificate material whose validity window brackets a fixture instant far from
   real wall time, and show it fails **before** the fix with
   `SIGNER_UNAVAILABLE` and passes after. Without this the fix is unproven.
2. The three existing construction-time rejections
   (`PidProviderTest.kt:758`, `:1948`, `:2118`) must still fail closed.
3. No `Instant.now()`, `LocalDate.now()`, `System.currentTimeMillis()` or argless
   `new Date()` remains in any `src/main` source of either component. Prove it
   with a grep in the evidence table.
4. The declared gate passes, and passes with the fixture clock pinned near a UTC
   day boundary — the condition that exposed this.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Reproduce first: add a test constructing the PID issuer with certificate material whose validity window brackets a fixture instant far from real wall time, and confirm it fails with SIGNER_UNAVAILABLE before any production change. Then take the time source as a constructor dependency in services/pid-provider MdocIssuer and services/attestation-provider MdocIssuer, so construction-time signer validation is judged against the same instant the caller supplies to issue, keeping the check itself and its fail-closed behaviour unchanged. Route the StateStore persisted timestamps and the evaluatedAt fallback through the injected clock, or justify each retained wall-clock use with a canon citation. Confirm the three existing construction-time rejections still fail closed, prove by grep that no ambient time call remains in either component's main sources, and run the declared gate including a run with the fixture clock pinned near a UTC day boundary.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-65-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: b8af3ccebaacb71712e4f5bce81477a6b4bf1c1e
Candidate commit: 63b02dc38f7bec47023b79bac4ba995dc3e160a8
Reviewed candidate: 63b02dc38f7bec47023b79bac4ba995dc3e160a8
Review verdict: PASS
Verification result: PASS
Integration commit: 63b02dc38f7bec47023b79bac4ba995dc3e160a8
<!-- SECTION:SUMMARY:END -->
