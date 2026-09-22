---
id: BGOW-001.160
title: Permit verified revalidation commits for unchanged accepted tasks
status: To Do
assignee: []
created_date: '2026-09-22 02:55'
updated_date: '2026-09-22 02:55'
labels:
  - implementation
  - controlled-change
milestone: m-0
dependencies:
  - BGOW-001.144
references:
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - automation/skills/manage-campaign/SKILL.md
modified_files:
  - automation/verify_candidate.py
  - automation/tests/test_candidate.py
  - automation/skills/manage-campaign/SKILL.md
  - automation/skills/implement-task/SKILL.md
  - automation/skills/review-task/SKILL.md
parent_task_id: BGOW-001
type: bug
ordinal: 160000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: a previously accepted ordinary task reopened only for dependency/input revalidation can reach a fresh exact-candidate acceptance without a fabricated product change. An explicit reviewed revalidation assignment admits a distinct empty candidate commit while preserving the existing checkpoint, review, verification and integration gates.
Ownership: manager-only controlled change of the existing campaign runtime. This closes planning-review F1 at 62e80b83b01043b0e3fdd1f33b3192ca10eaeada; it creates no product capability or new foundation gate.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 An explicit revalidation label in the committed reviewed task is required for an empty candidate. Eligibility is bound through the existing Git/Backlog history reader to that same task's most recent historical Done state, retaining its accepted candidate and checkpoint identity for traceability. Its Description, acceptance criteria and Definition of Done text, and declared source scope remain unchanged apart from checkbox state; a task with no prior Done state or a changed obligation/scope is refused. The new reviewed Plan and prerequisite dependencies may describe the revalidation. Historical acceptance is eligibility evidence only, never a current PASS.
- [ ] #2 The candidate remains a distinct single non-merge commit with sole parent the exact active checkpoint A, and the campaign HEAD remains A during validation/review. candidate == base stays invalid. Existing task-only checkpoint, monotonic attempt, immutable planning contract, file-mode and ancestry checks remain enforced; revalidation creates no bypass around them.
- [ ] #3 A revalidation candidate has an empty tracked diff against A. A nonempty revalidation candidate is refused; any required source repair returns to the manager for an ordinary revised plan. Ordinary tasks without the explicit revalidation label still reject empty candidates, and campaign/controlled-change tasks are not admitted through this ordinary-task mode. No permission, forbidden scope or source-write allowance is widened.
- [ ] #4 Successful verification reports the revalidation mode and the prior Done checkpoint/candidate used for eligibility, while reporting zero changed paths honestly. It does not claim code changes or reuse an earlier verdict. New manager verification of all declared checks, a fresh independent review of all current AC/DoD on exact C, fast-forward to exact C and the normal task-only Done commit remain required.
- [ ] #5 The existing manager, implementer and reviewer skills explain the bounded mode and its unchanged evidence obligations without a new service, ledger, schema family or alternate completion protocol. The task state still uses Backlog CLI and the existing A/C/Done sequence; no direct To Do-to-Done shortcut or equality of candidate and base is introduced.
- [ ] #6 Focused regression tests demonstrate a permitted historical-contract-preserving empty candidate and intended-site refusals for missing prior acceptance, changed obligations/scope, ordinary empty candidates, nonempty revalidation and candidate-equals-base. Existing checkpoint/ancestry/scope/attempt tests and every existing test name are retained; make verify-automation and git diff --check pass on the exact candidate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the smallest conditional extension in the existing candidate verifier and reuse the current history parser and contract representations. Keep ordinary candidate behavior unchanged. The explicit reviewed label authorizes a distinct empty commit only after the prior Done contract and unchanged obligations/scope have been checked; do not weaken the candidate-equals-base or checkpoint guards. Record the mode and historical eligibility identity in the existing result object rather than introducing another evidence store. Add causal regression cases to the existing candidate suite, preserving all old cases, and update the three skills only where the new mode changes instructions. The main manager implements this controlled-change task in an isolated worktree and a fresh reviewer evaluates the exact candidate. Execute after BGOW-001.144 restores canonical bindings and before BGOW-001.81 revalidation; no product or canonical source change belongs here.
<!-- SECTION:PLAN:END -->
