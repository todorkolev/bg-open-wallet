---
id: BGOW-001.118
title: Deliver the browser and intermediary presentation display in the Android app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.117
  - BGOW-001.93
  - BGOW-001.116
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
modified_files:
  - apps/android-wallet
  - integration/presentation
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 118000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human completes a browser-initiated combined presentation from the wallet app that shows the final RP, the named intermediary, both purposes and both attribute scopes separately before one fresh authorization, and the verifier portal shows the bound minimal result.
requirement_ids: WAL-005; WAL-006; WAL-029; WAL-030; DAT-002
acceptance_ids: ACC-029; ACC-048; ACC-067
contract_ids: CTR-008; CTR-027
component_ids: APP-AND; SVC-VERIFIER
journey_ids: J-15
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human runs the browser-lane combined presentation via the intermediary from the emulator, sees the final RP and the intermediary with their separate purposes and the two attribute scopes before a single fresh authorization, and the portal shows the bound minimal result
- [ ] #2 A downgrade to the direct lane, a mismatch between the shown and the bound requester, an over-requesting actor and a partially failing multi-credential response are each refused with their typed reason
- [ ] #3 An integration drive covers the positive combined lane and each negative end to end and is part of the declared verification
- [ ] #4 A human executes one browser-mediated combined presentation through the named intermediary in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #5 The Android wallet writes the required minimised Presentation history record for both successful and failed intermediary flows, including the intermediary flag and the final RP and intermediary identifier, display name and contact fields, with the declared user controls. No disclosed value, raw presentation, reusable proof or hidden cross-actor correlator is retained. The record carries the common envelope transactionIdentifier, time, transactionType and transactionResult and the full canonical Presentation minimum, not only the intermediary fields: RP identifiers, type, name and contact/country; the intermediary flag and, when present, the intermediary identifier, name and contact; the registrar URL; intended purposes and privacy-policy references; the supervising DPA name, country and contact; credential types; separate requested and presented claim-identifier lists; and the non-completion reason.
- [ ] #6 For exactly these selected FULL controls - WAL-029-C02, WAL-029-C03, WAL-030-C02, WAL-030-C03, WAL-030-C04 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.118/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the separate-actor authorization screen over the browser lane, drive the positive combined PID and membership request, and prove the four refusal branches with an integration drive and the runbook.

Write and inspect the intermediary-aware local Presentation history records for positive and refused flows as part of the wallet integration drive.

Execute the accepted BGOW-001.144 FULL controls for WAL-029-C02, WAL-029-C03, WAL-030-C02, WAL-030-C03, WAL-030-C04 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
