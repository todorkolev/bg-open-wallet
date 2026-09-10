---
id: BGOW-001.94
title: Deliver the Android verifier application for proximity presentations
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 23:44'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.83
  - BGOW-001.135
  - BGOW-001.27
  - BGOW-001.79
  - BGOW-001.35
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-verifier.md
modified_files:
  - apps/verifier
  - integration/verifier
  - services/verifier
  - integration/mobile/android-qualification
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 94000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the second Android application, the synthetic administrative verifier, lives as the Android child of APP-VERIFIER under apps/verifier, scans the wallet QR engagement, performs the ISO 18013-5 proximity-profile session and shows the age_over_18 result on an emulator with its own non-exportable ReaderAuth key.
requirement_ids: SRV-022; WAL-004; WAL-014; WAL-016; DAT-001; DAT-002
acceptance_ids: ACC-004; ACC-005; ACC-029; ACC-036; ACC-047; ACC-064
contract_ids: CTR-008; CTR-028; CTR-043
component_ids: APP-VERIFIER; SVC-VERIFIER; PKG-RP-SDK
journey_ids: J-04; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The verifier APK builds hermetically, installs on an emulator, and a human drives engagement, request and result screens for the age check with the SYNTHETIC TEST labels and no Trust Mark rendering
- [ ] #2 ReaderAuth uses a distinct non-exportable key bound to the registered RP certificate; a null, unset, foreign or expired ReaderAuth is refused, exactly as the Run 1 proximity tests require, and the existing narrowly frozen fork seam keeps its API
- [ ] #3 The Android qualification source inputs for apps/verifier are regenerated for the new application module, and the qualification lock still refuses an unknown source root
- [ ] #4 A smoke drive exercises engagement parsing, session establishment and result rendering against the recorded proximity fixtures and is part of the declared verification
- [ ] #5 A human executes scanning a wallet engagement and reading the age check result on the verifier emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - SRV-022-C02 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.94/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the verifier application module over the existing verifier and proximity code, reusing the reader-side session code proven in Run 1 and the registrations the build producer created. Regenerate the qualification source inputs and prove the flow with an emulator smoke drive. The two-emulator transport drive belongs to the proximity task.

Execute and retain the BGOW-001.144 FULL control evidence for SRV-022-C02 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
