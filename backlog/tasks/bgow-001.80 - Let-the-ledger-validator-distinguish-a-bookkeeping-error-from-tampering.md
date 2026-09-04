---
id: BGOW-001.80
title: Let the ledger validator distinguish a bookkeeping error from tampering
status: In Progress
assignee:
  - '@claude-manager'
created_date: '2026-09-03 20:05'
updated_date: '2026-09-03 20:14'
labels:
  - controlled-change
  - automation
  - quality
milestone: m-0
dependencies:
  - BGOW-001.51
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
modified_files:
  - automation/validate.py
  - automation/verify_candidate.py
  - automation/backlog_state.py
  - automation/ledger-errata.tsv
  - automation/ledger_errata.py
  - automation/tests
  - automation/README.md
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 80000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: give the ledger validator a verified, append-only correction record so that a
recorded bookkeeping mistake is distinguishable from an attempt to forge evidence,
without weakening any substantive evidence check.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Suppressibility is opt-in at the raise site and an allowlist by construction: only a check that explicitly carries a bookkeeping reason code can ever be answered by a correction record, every other failure stays fatal, and a newly added check is non-suppressible unless its author opts in
- [ ] #2 A correction record is honoured only when the validator independently reproduces the exact coded defect at the exact commit the record names; a record naming a defect that is not present, a different commit, or a different code is rejected rather than ignored
- [ ] #3 Every substantive evidence check still runs and still fails closed with no correction record available: reviewed candidate not equal to the recorded candidate, integration commit not equal to the reviewed candidate, missing or duplicated evidence fields, a candidate that is not exactly one non-merge commit on its assigned base, a candidate with no changes, forbidden or out-of-scope candidate paths, and unsupported Git object modes
- [ ] #4 The record is append-only and exact: one record answers at most one failure, a duplicate or unused record is an error rather than a tolerated leftover, and each record names the task, the commit, the reason code and a human rationale
- [ ] #5 Applying the correction records for the thirteen known bookkeeping defects makes make verify-automation pass, and deleting any single record makes it fail again naming that exact task and code
- [ ] #6 A correction record cannot launder a substantive defect: for each protected check in criterion 3 a test writes a record naming it and proves the record is refused and the check still fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
The ledger validator replays every Done task from history and proves that what the ledger states actually happened. That strictness is the point and it stays. What it lacks is any way to say that a specific recorded commit carried a bookkeeping mistake, so a mistyped attempt number is indistinguishable from forged evidence and both are permanent. Eighteen such failures accumulated across thirteen roots, and the only repair the current design admits is reopening a twenty-six task dependency closure and manufacturing roughly twenty candidate changes whose sole purpose is to satisfy the replay. That would degrade the evidence chain in order to make it pass.

Outcome 1 - suppressibility is a property of the check, not of a list. A check becomes answerable by a correction record only by carrying an explicit bookkeeping reason code at its raise site. Everything without a code is fatal, so the boundary is an allowlist by construction and a check added later is protected by default rather than by remembering to exclude it.

Outcome 2 - a correction record is verified, not asserted. The validator re-derives the named defect at the named commit and requires the exact code to reproduce. A record for a defect that is not there, or that names the wrong commit or code, is itself an error. Fabricating a record therefore fails rather than succeeding quietly.

Outcome 3 - the substantive chain is untouched. Candidate identity, reviewer binding, integration binding, evidence completeness, commit shape, scope and object modes all keep failing closed with no record able to answer them, and each is proved by a test that writes a record against it and observes refusal.

Outcome 4 - records are exact and append-only. One record answers one failure; a duplicate, a stale record or one that matches nothing is an error, so records cannot accumulate as ambient permission.

Excluded: no change to baseline, canonical requirements or governance documents, backlog tasks or milestones; no relaxation of any existing check; no new external dependency coordinate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-80-attempt-2
Verification commands: make verify-automation && make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
