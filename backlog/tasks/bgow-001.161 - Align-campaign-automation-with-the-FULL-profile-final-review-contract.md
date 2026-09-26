---
id: BGOW-001.161
title: Align campaign automation with the FULL profile final review contract
status: To Do
assignee: []
created_date: '2026-09-26 17:54'
updated_date: '2026-09-26 18:02'
labels:
  - controlled-change
  - automation
  - security
  - feature
milestone: m-0
dependencies:
  - BGOW-001.130
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/evidence/README.md
  - docs/architecture/release-profiles.md
modified_files:
  - automation/skills/manage-campaign/SKILL.md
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
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Both declared automation documents distinguish the selected FULL and parent E2E profiles consistently with current canonical profile and evidence rules. FULL final acceptance uses fresh native procedural assessments bound to the exact final candidate, request digest and ordered TECHNICAL, SECURITY and PRIVACY scopes; it does not require external institutional keyholders, reviewer trust sets or signed FINAL_REVIEW_VERDICT_DSSE_V1 envelopes.
- [ ] #2 The parent SYNTHETIC_E2E_V1 ceremonies, caller-pinned trust set, keyholder challenge and authenticated verdict requirements remain applicable to that selected profile. No implicit profile fallback, production claim, weaker exact-commit review, task evidence or completion gate is introduced.
- [ ] #3 A human follows the profile-selected instructions against the declared FULL final-review demo flow and confirms that controller-exported purge evidence and observer-produced terminal evidence keep their canonical ownership; an independent reviewer repeats the walkthrough and one automated smoke check verifies the profile branches and the declared automation gates.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Read the selected FULL profile delta and current canonical evidence rules directly, plus BGOW-001.130 completion handoffs. Reconcile the two declared automation documents so every activation, FINAL and completion instruction uses the selected profile consistently. Preserve the parent E2E contract and all current exact-commit, serial-candidate, evidence-retention and source-before-RC constraints. Verify with make verify-automation and git diff --check plus the smallest runnable profile-branch smoke available within the declared scope. Return exactly one scoped candidate for fresh independent review.
<!-- SECTION:PLAN:END -->
