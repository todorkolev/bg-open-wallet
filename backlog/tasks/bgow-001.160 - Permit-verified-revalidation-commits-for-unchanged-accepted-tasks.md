---
id: BGOW-001.160
title: Permit verified revalidation commits for unchanged accepted tasks
status: Done
assignee:
  - codex-root-manager
created_date: '2026-09-22 02:55'
updated_date: '2026-09-22 12:01'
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
- [x] #1 An explicit revalidation label in the committed reviewed task is required for an empty candidate. Eligibility is bound through the existing Git/Backlog history reader to that same task's most recent historical Done state, retaining its accepted candidate and checkpoint identity for traceability. Its Description, acceptance criteria and Definition of Done text, and declared source scope remain unchanged apart from checkbox state; a task with no prior Done state or a changed obligation/scope is refused. The new reviewed Plan and prerequisite dependencies may describe the revalidation. Historical acceptance is eligibility evidence only, never a current PASS.
- [x] #2 The candidate remains a distinct single non-merge commit with sole parent the exact active checkpoint A, and the campaign HEAD remains A during validation/review. candidate == base stays invalid. Existing task-only checkpoint, monotonic attempt, immutable planning contract, file-mode and ancestry checks remain enforced; revalidation creates no bypass around them.
- [x] #3 A revalidation candidate has an empty tracked diff against A. A nonempty revalidation candidate is refused; any required source repair returns to the manager for an ordinary revised plan. Ordinary tasks without the explicit revalidation label still reject empty candidates, and campaign/controlled-change tasks are not admitted through this ordinary-task mode. No permission, forbidden scope or source-write allowance is widened.
- [x] #4 Successful verification reports the revalidation mode and the prior Done checkpoint/candidate used for eligibility, while reporting zero changed paths honestly. It does not claim code changes or reuse an earlier verdict. New manager verification of all declared checks, a fresh independent review of all current AC/DoD on exact C, fast-forward to exact C and the normal task-only Done commit remain required.
- [x] #5 The existing manager, implementer and reviewer skills explain the bounded mode and its unchanged evidence obligations without a new service, ledger, schema family or alternate completion protocol. The task state still uses Backlog CLI and the existing A/C/Done sequence; no direct To Do-to-Done shortcut or equality of candidate and base is introduced.
- [x] #6 Focused regression tests demonstrate a permitted historical-contract-preserving empty candidate and intended-site refusals for missing prior acceptance, changed obligations/scope, ordinary empty candidates, nonempty revalidation and candidate-equals-base. Existing checkpoint/ancestry/scope/attempt tests and every existing test name are retained; make verify-automation and git diff --check pass on the exact candidate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the smallest conditional extension in the existing candidate verifier and reuse the current history parser and contract representations. Keep ordinary candidate behavior unchanged. The explicit reviewed label authorizes a distinct empty commit only after the prior Done contract and unchanged obligations/scope have been checked; do not weaken the candidate-equals-base or checkpoint guards. Record the mode and historical eligibility identity in the existing result object rather than introducing another evidence store. Add causal regression cases to the existing candidate suite, preserving all old cases, and update the three skills only where the new mode changes instructions. The main manager implements this controlled-change task in an isolated worktree and a fresh reviewer evaluates the exact candidate. Execute after BGOW-001.144 restores canonical bindings and before BGOW-001.81 revalidation; no product or canonical source change belongs here.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-160-attempt-1
Verification commands: python3 -B -m unittest discover -s automation/tests -p test_candidate.py -v; make verify-automation; git diff --check

Manager-owned controlled-change execution in isolated worktree .worktrees/bgow-160-manager-a1; exact five-file scope and reviewed contract at 06734c79401aebea615e2229dd9994c7063bf8b9 remain unchanged. Dependency BGOW-001.144 is freshly accepted at 29b490327ab1dac03fe5f78cdfe06ff8eb55da37. Current verifier unconditionally rejects empty tracked diffs; existing Git history reader, Task representations and checkbox normalization will be reused. P7 reviewer F5 disposition: the admission label is exactly revalidation, matching BGOW-001.81. Prior acceptance establishes eligibility only; all current verification and exact-candidate independent review remain mandatory. No product/canonical/ledger edits in the candidate, no ordinary-scope widening, no direct Done shortcut. Review availability is pending the user's provider fallback preference after Claude's weekly limit; this does not authorize a substitute model.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 1
Assigned base: d7c88a448cace9e5a5c5a418c9b4146e6abe8456
Candidate commit: 39baf994b36b6c01a9fd86c3ec11f8c6155f3b44
Reviewed candidate: 39baf994b36b6c01a9fd86c3ec11f8c6155f3b44
Review verdict: PASS
Verification result: PASS
Integration commit: 39baf994b36b6c01a9fd86c3ec11f8c6155f3b44

Added the bounded ordinary-task revalidation mode using the exact reviewed revalidation label and existing Git/Backlog history. The most recent same-task Done record supplies eligibility and checkpoint/candidate traceability only; Description, AC/DoD text (checkbox marks excepted) and ordered source scope remain unchanged. A distinct single empty commit directly on the active checkpoint is required. Ordinary empty candidates, nonempty revalidation, candidate equality and campaign/controlled-change use remain refused. All prior checkpoint, ancestry, attempt, contract, object-mode and protected-scope guards are preserved. The three existing skills retain fresh current-candidate checks, independent review, fast-forward and the normal Done checkpoint. No product, canonical, dependency or ledger source changed in the candidate.

Fresh independent reviewer bgow-160-candidate-review-codex-a1 returned PASS with zero blocking, non-blocking, security or contract findings. Full report: /home/vscode/bgow-scratch/evidence/BGOW-001.160/1/bgow-160-candidate-review-codex-a1/FINAL_REPORT.md; SHA256 c9940af2341f3d5c7bba5e9b212da7b3013ace1020b2dad421036cd14d27b2e6. Root read it fully. AgentWorkers status independently reported actually-used gpt-5.6-sol with high effort, as the user authorized temporarily through 2026-09-23T08:00:00Z.

Manager exact-candidate make verify-automation and diff-check passed, with clean candidate and campaign at the assigned checkpoint: /home/vscode/bgow-scratch/evidence/BGOW-001.160/1/manager/official-gates.json. Aggregate log SHA256 87c26cf07b1e6ef13eeb5e3a60a0cc6416d28049c812f20fa7e9d2f013d2903d. All 29 prior test names are retained, with ten additions (39 total). Nine manager causal mutants were caught; the reviewer independently passed 21 focused controls, caught four causal mutants and confirmed the campaign-mode refusal. Two manager mutants specifically prove the intended refusal reason while other guards still reject the input; no stronger claim is made.

The initial missing ignored Backlog runtime failed before tests and remains archived; an identical-lock existing Backlog1.48.0 runtime was copied without download, then the gate passed. No failure was rewritten as success.

Handoff to BGOW-001.81: its actual unchanged contract matches latest historical Done bc2872b6724edc99170f74548c661a3e75f457e1 and candidate bb1586ac6af6cbabde8610ba38c8e06d6ff92ec4. That proves eligibility only. Attempt3 must create a distinct empty candidate, run every current AC/DoD check and obtain fresh independent review; no source edit, direct Done or old-PASS shortcut. If a repair is required, return to a reviewed ordinary plan without the revalidation label. This task's acceptance supplies no new qualification or production assurance.
<!-- SECTION:FINAL_SUMMARY:END -->
