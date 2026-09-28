---
id: BGOW-001.160
title: Permit verified revalidation commits for unchanged accepted tasks
status: Rework
assignee:
  - codex-root-manager
created_date: '2026-09-22 02:55'
updated_date: '2026-09-28 04:17'
labels:
  - implementation
  - controlled-change
milestone: m-0
dependencies:
  - BGOW-001.144
  - BGOW-001.163
references:
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - automation/skills/manage-campaign/SKILL.md
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/evidence/README.md
  - docs/architecture/release-profiles.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/acceptance-criteria.md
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
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035
Ownership: manager-only controlled change of the existing campaign runtime. This closes planning-review F1 at 62e80b83b01043b0e3fdd1f33b3192ca10eaeada; it creates no product capability or new foundation gate. These IDs describe only role-separated review and exact candidate verification support.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 An explicit revalidation label in the committed reviewed task is required for an empty candidate. Eligibility is bound through the existing Git/Backlog history reader to that same task's most recent historical Done state, retaining its accepted candidate and checkpoint identity for traceability. Its Description, acceptance criteria and Definition of Done text, and declared source scope remain unchanged apart from checkbox state; a task with no prior Done state or a changed obligation/scope is refused. The new reviewed Plan and prerequisite dependencies may describe the revalidation. Historical acceptance is eligibility evidence only, never a current PASS.
- [ ] #2 The candidate remains a distinct single non-merge commit with sole parent the exact active checkpoint A, and the campaign HEAD remains A during validation/review. candidate == base stays invalid. Existing task-only checkpoint, monotonic attempt, immutable planning contract, file-mode and ancestry checks remain enforced; revalidation creates no bypass around them.
- [ ] #3 A revalidation candidate has an empty tracked diff against A. A nonempty revalidation candidate is refused; any required source repair returns to the manager for an ordinary revised plan. Ordinary tasks without the explicit revalidation label still reject empty candidates, and campaign/controlled-change tasks are not admitted through this ordinary-task mode. No permission, forbidden scope or source-write allowance is widened.
- [ ] #4 Successful verification reports the revalidation mode and the prior Done checkpoint/candidate used for eligibility, while reporting zero changed paths honestly. It does not claim code changes or reuse an earlier verdict. New manager verification of all declared checks, a fresh independent review of all current AC/DoD on exact C, fast-forward to exact C and the normal task-only Done commit remain required.
- [ ] #5 The existing manager, implementer and reviewer skills explain the bounded mode and its unchanged evidence obligations without a new service, ledger, schema family or alternate completion protocol. The task state still uses Backlog CLI and the exact A/C lifecycle; when only named human-demo ACs remain it uses Demo Pending and permits Done only after exact final-demo evidence, with no direct To Do-to-Done shortcut or equality of candidate and base.
- [ ] #6 Focused regression tests demonstrate a permitted historical-contract-preserving empty candidate and intended-site refusals for missing prior acceptance, changed obligations/scope, ordinary empty candidates, nonempty revalidation and candidate-equals-base. Existing checkpoint/ancestry/scope/attempt tests and every existing test name are retained; make verify-automation and git diff --check pass on the exact candidate.
- [ ] #7 The declared manage-campaign skill applies the selected FULL final review contract consistently with DEC-030: fresh native procedural TECHNICAL, SECURITY and PRIVACY assessments bind the exact final candidate and request digest; FULL does not require external institutional keyholders, reviewer trust sets or signed FINAL_REVIEW_VERDICT_DSSE_V1 envelopes. Parent E2E ceremonies and authenticated verdicts remain required for that selected profile. No profile fallback, production claim or weaker exact-commit, task evidence, controller/observer ownership or completion gate is introduced; a human instruction walkthrough, independent repeat and one automated profile-branch smoke prove this distinction.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Revalidate all six retained bounded ordinary-task revalidation obligations against the current implementation without transferring historical acceptance. Repair the independently identified RP-01 instruction defect in the already-scoped manage-campaign skill: selected SYNTHETIC_FULL_V1 activation, FINAL and completion instructions follow the current DEC-030 procedural review contract, while the parent E2E profile retains its authenticated external ceremonies. Keep serial A/C/Done gates, manager ownership, every existing candidate/history/scope/attempt refusal and all prior test properties unchanged. This is a genuine nonempty manager-owned controlled documentation candidate, not empty controlled revalidation or a new admission mode. Execute focused retained regression checks and a minimal profile-branch smoke, then exact-candidate make verify-automation and fresh independent review. The README counterpart is separately owned by BGOW-001.161.

This task follows BGOW-001.163. Preserve its Demo Pending eligibility, staged technical handoffs and strict Done-only INDEX/FINAL/completion gates in the manager and worker instructions while closing the selected-profile final-review contract; do not replace the final-demo lifecycle with the earlier A/C/Done-only wording.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-160-attempt-3-manager
Verification commands: python3 -B -m unittest discover -s automation/tests -p test_candidate.py -v; automation/bin/swarm verify-candidate BGOW-001.160 --base A3 --candidate C3; make verify-automation; git diff --check; FULL marked-plan and missing-marker smoke

Rework from C2=e1ed60cb8fe0797d247fb96fed168cc524fb1416. Fresh exact-C2 review: REWORK, one blocking RP-01 finding. Report: /home/user/bgow-scratch/evidence/BGOW-001.160/2/bgow_160_c2_review/REVIEW.md (SHA-256 53621ea952ab919be2ac04076b8b1f887aa97b34a27bfe9b98843ca8c4522dd1).

Bounded causal triage: attempt 2 conflated the external E2E RC/INDEX/FINAL ceremonies with the required release-gate task graph. The current validator and FULL-specific RC/INDEX/FINAL tasks require the marker triad and task completion; omitting the markers fails plan validation. FULL exempts only the external institutional keyholder, trust-set and signed FINAL_REVIEW_VERDICT_DSSE_V1 ceremonies. Attempt 3 preserves the required markers, graph, current profile-specific task scopes and Done gates while limiting those external ceremonies to E2E. No validator/task-contract changes or gate relaxation. Recheck AC1-6 and exercise a marked FULL-plan control plus an exact marker-removal negative, then rerun the final-review branch smoke.
<!-- SECTION:NOTES:END -->
