---
id: BGOW-001.160
title: Permit verified revalidation commits for unchanged accepted tasks
status: Demo Pending
assignee:
  - '@codex-root-manager'
created_date: '2026-09-22 02:55'
updated_date: '2026-09-28 06:58'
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
- [x] #1 An explicit revalidation label in the committed reviewed task is required for an empty candidate. Eligibility is bound through the existing Git/Backlog history reader to that same task's most recent historical Done state, retaining its accepted candidate and checkpoint identity for traceability. Its Description, acceptance criteria and Definition of Done text, and declared source scope remain unchanged apart from checkbox state; a task with no prior Done state or a changed obligation/scope is refused. The new reviewed Plan and prerequisite dependencies may describe the revalidation. Historical acceptance is eligibility evidence only, never a current PASS.
- [x] #2 The candidate remains a distinct single non-merge commit with sole parent the exact active checkpoint A, and the campaign HEAD remains A during validation/review. candidate == base stays invalid. Existing task-only checkpoint, monotonic attempt, immutable planning contract, file-mode and ancestry checks remain enforced; revalidation creates no bypass around them.
- [x] #3 A revalidation candidate has an empty tracked diff against A. A nonempty revalidation candidate is refused; any required source repair returns to the manager for an ordinary revised plan. Ordinary tasks without the explicit revalidation label still reject empty candidates, and campaign/controlled-change tasks are not admitted through this ordinary-task mode. No permission, forbidden scope or source-write allowance is widened.
- [x] #4 Successful verification reports the revalidation mode and the prior Done checkpoint/candidate used for eligibility, while reporting zero changed paths honestly. It does not claim code changes or reuse an earlier verdict. New manager verification of all declared checks, a fresh independent review of all current AC/DoD on exact C, fast-forward to exact C and the normal task-only Done commit remain required.
- [x] #5 The existing manager, implementer and reviewer skills explain the bounded mode and its unchanged evidence obligations without a new service, ledger, schema family or alternate completion protocol. The task state still uses Backlog CLI and the exact A/C lifecycle; when only named human-demo ACs remain it uses Demo Pending and permits Done only after exact final-demo evidence, with no direct To Do-to-Done shortcut or equality of candidate and base.
- [x] #6 Focused regression tests demonstrate a permitted historical-contract-preserving empty candidate and intended-site refusals for missing prior acceptance, changed obligations/scope, ordinary empty candidates, nonempty revalidation and candidate-equals-base. Existing checkpoint/ancestry/scope/attempt tests and every existing test name are retained; make verify-automation and git diff --check pass on the exact candidate.
- [ ] #7 The declared manage-campaign skill applies the selected FULL final review contract consistently with DEC-030: fresh native procedural TECHNICAL, SECURITY and PRIVACY assessments bind the exact final candidate and request digest; FULL does not require external institutional keyholders, reviewer trust sets or signed FINAL_REVIEW_VERDICT_DSSE_V1 envelopes. Parent E2E ceremonies and authenticated verdict requirements remain required for that selected profile. No profile fallback, production claim or weaker exact-commit, task evidence, controller/observer ownership or completion gate is introduced. A human performs and records the instruction walkthrough of both selected profile branches during the single final owner-run campaign walkthrough; an independent reviewer repeat and one automated profile-branch smoke prove this distinction.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Replan only the deferred-evidence boundary exposed by the Demo Pending dependency gate. AC7 already requires a human instruction walkthrough, but its noun-only wording is not recognized as a deferrable human-demo action. Clarify that the owner performs and records both selected-profile instruction branches during the single final campaign walkthrough; this is the sole deferred human-demo criterion. Complete and verify all other AC7 engineering obligations first: selected-profile FULL and E2E contract, exact candidate/request binding, the fresh role assessments, independent review repeat and automated branch smoke. Update the declared manage-campaign skill so manager/reviewer reading and smoke do not replace that owner walkthrough. Preserve AC1-6, current profile-specific RC/INDEX/FINAL task graph and markers, exact A/C lifecycle, ownership, all technical and release gates, and Done-only INDEX/FINAL/completion. Then integrate the exact reviewed candidate and use the ordinary evidence-bearing Demo Pending checkpoint for AC7; do not mark it Done before the final human evidence. No canonical docs, baseline, validator or scope changes.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded attempt 2: base A2=45db604503305d037a29b627496106798f13d36c; candidate C2=e1ed60cb8fe0797d247fb96fed168cc524fb1416 received exact-candidate REWORK for RP-01 because the FULL instructions conflated external E2E ceremonies with the required RC/INDEX/FINAL marker graph. Review: /home/user/bgow-scratch/evidence/BGOW-001.160/2/bgow_160_c2_review/REVIEW.md (SHA-256 53621ea952ab919be2ac04076b8b1f887aa97b34a27bfe9b98843ca8c4522dd1). The causal triage preserved the marker graph and limited only external keyholder, trust-set and signed-verdict ceremonies to E2E.

Superseded attempt 3: base A3=b9095937891a007c0bc1db625e4589b81ebf2f37; candidate C3=828d81a0b278f1331db8e837af6f5cd9b0abfa15 was integrated and received exact-C PASS with zero findings. Review: /home/user/bgow-scratch/evidence/BGOW-001.160/3/bgow_160_c3_review/REVIEW.md (SHA-256 371346701c4d6e9e837e23645a2b45a57166debf8f864988174aaf7d09e3be4c). Manager exact-C checks: 44 focused tests; make verify-automation, 254 tests; git diff --check; FULL marker negative smoke; profile-branch smoke all passed. Manager evidence: /home/user/bgow-scratch/evidence/BGOW-001.160/3/manager/MANAGER-EVIDENCE.md (SHA-256 8b2552fb6e573a18245718da43bbf06e42f7116f174a09d06c4fc1950ae15f2a). The attempted Done checkpoint was refused by make verify-automation because dependencies .144 and .163 are Demo Pending.

Replan rationale: AC7 requires a human instruction walkthrough, but the task text did not express a human action that the existing Demo Pending classifier recognizes. The revised AC preserves the same walkthrough and explicitly assigns it to the owner during the single final campaign demo. Only that criterion will be deferred; no gate or dependency is relaxed.

Attempt: 4
Worker branch: codex/bgow-001-160-attempt-4-manager
Verification commands: automation/bin/swarm verify-candidate BGOW-001.160 --base A4 --candidate C4; make verify-automation; git diff --check; profile-branch and final-walkthrough-boundary smoke
Repeat review areas: preserve the required RC/INDEX/FINAL marker graph and profile-specific task scopes; prove only AC7 is deferred human evidence and do not transfer C3 review acceptance.
Exact plan: P=1642f1ed2b7a7c4686b36c071f032d9c614e247d; fresh planning PASS report /home/user/bgow-scratch/evidence/BGOW-001.160/P4-review/bgow_160_p4_review/REVIEW.md (SHA-256 dc7fd8413b71b5c14e5135ef349db55389dabdf3e6fc956e0fbf3b9e08cbfb48).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 4
Assigned base: a0bf8fc1d16fe4e9b5d33b2e2000e69bce26a9f8
Candidate commit: 20ec0010985ba95f2179ff9332ae052bb78fa955
Reviewed candidate: 20ec0010985ba95f2179ff9332ae052bb78fa955
Review verdict: PASS
Verification result: PASS
Integration commit: 20ec0010985ba95f2179ff9332ae052bb78fa955
Deferred human-demo ACs: #7

AC1–6 and DoD1–3 are checked. AC7 remains unchecked for the owner's final campaign walkthrough; this task is Demo Pending, not Done. Exact review: `/home/user/bgow-scratch/evidence/BGOW-001.160/4/bgow_160_c4_review/REVIEW.md` (SHA-256 80902a18d6526a385edb15635ba1f631a2a5067bcf92ad92b7821533e661e4d0).
<!-- SECTION:FINAL_SUMMARY:END -->
