---
id: BGOW-001.161
title: Align campaign automation with the FULL profile final review contract
status: Demo Pending
assignee: []
created_date: '2026-09-26 17:54'
updated_date: '2026-09-28 08:48'
labels:
  - controlled-change
  - automation
  - security
  - feature
milestone: m-0
dependencies:
  - BGOW-001.160
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/evidence/README.md
  - docs/architecture/release-profiles.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/acceptance-criteria.md
modified_files:
  - automation/README.md
parent_task_id: BGOW-001
type: chore
ordinal: 161000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-99
Blocking decisions: none

Outcome: make campaign instructions apply the current selected-profile final review contract consistently. SYNTHETIC_FULL_V1 follows DEC-030 fresh native procedural TECHNICAL, SECURITY and PRIVACY assessments; SYNTHETIC_E2E_V1 retains its external-keyholder ceremonies and authenticated verdict requirements. Resolve the accepted BGOW-001.130 manager-owned automation handoff before the release tail without changing canonical requirements, schemas or product source.
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035
Ownership refinement: BGOW-001.160 owns the already-scoped manager-skill repair; this task owns only the remaining automation/README.md counterpart. The prior BGOW-001.130 handoff establishes the defect, not a new runtime input required for this text repair. These IDs describe only role-separated review and exact candidate verification support; this task claims no product capability.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The scoped README instructions agree with the freshly accepted BGOW-001.160 manager skill, including BGOW-001.163 Demo Pending/final-walkthrough semantics, and distinguish the selected FULL and parent E2E profiles consistently with current canonical profile and evidence rules. FULL final acceptance uses fresh native procedural assessments bound to the exact final candidate, request digest and ordered TECHNICAL, SECURITY and PRIVACY scopes; it does not require external institutional keyholders, reviewer trust sets or signed FINAL_REVIEW_VERDICT_DSSE_V1 envelopes.
- [x] #2 The parent SYNTHETIC_E2E_V1 ceremonies, caller-pinned trust set, keyholder challenge and authenticated verdict requirements remain applicable to that selected profile. No implicit profile fallback, production claim, weaker exact-commit review or task evidence is introduced; Demo Pending is never Done/PASS, and INDEX, FINAL and campaign completion remain gated on full Done evidence.
- [ ] #3 As the pre-INDEX instructions/ownership segment of the one final campaign walkthrough, a human follows the profile-selected FULL final-review instructions and confirms the documented ownership split between controller-exported purge evidence and observer-produced terminal evidence; this does not claim that the post-cutover observation has run. BGOW-001.47 AC6 demonstrates the actual accepted roots and archive after cutover. An independent reviewer repeats the required demonstrations, and one automated smoke check verifies the profile branches and declared automation gates.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Read the current selected FULL profile, canonical evidence rules and the freshly accepted BGOW-001.160 manager-skill instructions directly. Close the remaining RP-01 README counterpart so its profile-selected activation, FINAL and completion instructions agree with the accepted skill. Preserve parent E2E ceremonies and all exact-commit, serial-candidate, ownership and retention constraints. The README candidate is limited to the declared automation/README.md scope; do not duplicate the skill repair or add a source-admission mode.

This README candidate follows the accepted BGOW-001.163 lifecycle through BGOW-001.160: explain that Demo Pending preserves unchecked human ACs and permits only provisional engineering dependencies, while INDEX, FINAL and campaign completion still require Done. Present the staged final campaign walkthrough in the exact release order and keep parent E2E ceremonies, ownership and retention unchanged.

Validate the exact candidate with make verify-automation, git diff --check and one automated smoke check within the declared README scope. The automated smoke itself must exercise both selected-profile branches and verify the declared automation gates. Before acceptance, a fresh independent reviewer must repeat the required profile-selected instructions/ownership demonstration against the exact candidate and independently assess the smoke and gates. This reviewer demonstration and automated smoke are engineering evidence for the task; they do not satisfy the owner-run human walkthrough.

After the candidate passes and is integrated, record Demo Pending with AC1–2, all engineering portions of AC3, and DoD1–3 evidenced; leave AC3 unchecked because its owner-run human instruction/ownership walkthrough remains the sole deferred human action. That walkthrough occurs in the one final pre-INDEX campaign demo. It confirms the documented split between controller-exported purge evidence and observer-produced terminal evidence, and does not claim that the post-cutover observation has run. BGOW-001.47 AC6 demonstrates the actual accepted roots and archive after cutover. INDEX, FINAL and campaign completion remain gated on full Done evidence.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-161-attempt-1
Verification commands: make verify-automation; git diff --check; exact-candidate automated smoke of both profile branches and declared automation gates
Repeat review areas: FULL versus E2E ceremonies; exact candidate/request/scope binding; Demo Pending versus Done and INDEX/FINAL gates; controller-exported purge versus observer-produced terminal evidence; AC3 owner demo deferral and .47 post-cutover root/archive boundary
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 883ee283e120acf36b45afc28898e87db8c3b637
Candidate commit: bbd03dd24e1c34db6e99c0fcd84da96e0141e0f6
Reviewed candidate: bbd03dd24e1c34db6e99c0fcd84da96e0141e0f6
Review verdict: PASS
Verification result: PASS
Integration commit: bbd03dd24e1c34db6e99c0fcd84da96e0141e0f6
Deferred human-demo ACs: #3
<!-- SECTION:FINAL_SUMMARY:END -->
