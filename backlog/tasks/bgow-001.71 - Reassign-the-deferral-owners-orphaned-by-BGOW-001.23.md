---
id: BGOW-001.71
title: Reassign the deferral owners orphaned by BGOW-001.23
status: Done
assignee: []
created_date: '2026-08-19 21:06'
updated_date: '2026-08-19 23:22'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.22
  - BGOW-001.23
references:
  - docs/components/ops-keys.md
  - docs/requirements/cross-cutting.md
modified_files:
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 71000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: restore the deferral-owner invariant that BGOW-001.23's completion broke, so the declared gate is green again and every deferred obligation names a task that can still settle it.
requirement_ids: SRV-030
component_ids: OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every row in infra/key-management/deferrals.tsv names an owner task whose status is neither Done nor Cancelled, and the OpsKeysTest deferral-owner assertion passes
- [x] #2 The four REQ-OPS rows name the task that actually owns their settling artefact, independently reviewable crypto-erasure object and restore evidence, rather than a task that completed without settling them
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists — and it is urgent

**The declared gate is red on the campaign branch**, so no other task can pass
verification until this lands. BGOW-001.66's candidate is already blocked on it.

`infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/OpsKeysTest.kt:274`
asserts that every row of `infra/key-management/deferrals.tsv` names an owner task
whose status is neither `Done` nor `Cancelled`:

```
java.lang.AssertionError: deferral owner is open: BGOW-001.23
```

Four rows — `REQ-OPS-01` through `REQ-OPS-04` at `deferrals.tsv:732-735` — are
owned by `BGOW-001.23`, which is now `Done`. Their settling artefact is
*"independently reviewable crypto-erasure object and restore evidence"*.

**The invariant is correct and caught a real manager error.** That artefact is
exactly the deliverable that moved from BGOW-001.23 to **BGOW-001.70** when the
task was narrowed: BGOW-001.70 AC #2 requires deletion plus crypto-erasure with
immutable receipts proving object, ciphertext and wrapped-DEK deletion, and its
plan covers restore and backup reconciliation. The BGOW-001.23 Done commit should
have carried the reassignment and did not.

BGOW-001.66's worker proved the failure is not its own by re-running `:ops-keys`
with its candidate removed — module directory masked, base `settings.gradle.kts`
mounted over — and obtaining the identical assertion and exit code.

## What to do, and what not to do

Reassign the four `REQ-OPS-01`–`REQ-OPS-04` rows to **BGOW-001.70**, whose status
is `To Do` and which genuinely owns their settling artefact. Change nothing else in
the file, and change no other file.

**Do not weaken the assertion.** It is doing its job. A change to
`OpsKeysTest.kt:274` that relaxes the owner-status rule, or that special-cases
these rows, would remove the only control that catches a task completing with
unsettled deferred obligations — and this repository has now demonstrated that
happens.

**Do not settle the deferrals.** Settling them means building the crypto-erasure
object and restore evidence, which is BGOW-001.70's work under its own review.
Reassignment is a pointer correction, not a discharge.

**Verify by execution, both directions.** Show `:ops-keys:opsKeysTest` failing at
the base with the quoted assertion, and passing after the change. Then confirm the
assertion is still load-bearing: point one row at a `Done` task in a scratch copy
and show the test fails again.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Reproduce the failure first by running the ops-keys component test at the assigned base and capturing the deferral owner assertion for BGOW-001.23. Then change only the owner cell of rows REQ-OPS-01 through REQ-OPS-04 in infra/key-management/deferrals.tsv from BGOW-001.23 to BGOW-001.70, which is open and owns their settling artefact, leaving the identifier and settling artefact columns untouched and every other row unchanged. Re-run the component test and show it passes. Prove the assertion remains load-bearing by pointing one row at a completed task in a scratch copy and showing the test fails again with the same message, then restore. Run the declared verification to completion and report its exit code, confirming the gate reaches the stages that previously never ran because the Gradle check aborted.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-71-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 090bbe71297d6f4bebef792bddedd7ff10e03ce4
Candidate commit: bfc4c72b0c880d72908cc2f1308a6432d6285111
Reviewed candidate: bfc4c72b0c880d72908cc2f1308a6432d6285111
Review verdict: PASS
Verification result: PASS
Integration commit: bfc4c72b0c880d72908cc2f1308a6432d6285111
<!-- SECTION:SUMMARY:END -->
