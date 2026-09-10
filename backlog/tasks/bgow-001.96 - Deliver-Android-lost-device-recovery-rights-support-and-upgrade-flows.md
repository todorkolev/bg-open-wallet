---
id: BGOW-001.96
title: 'Deliver Android lost-device, recovery, rights, support and upgrade flows'
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 23:44'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.93
  - BGOW-001.88
  - BGOW-001.89
  - BGOW-001.136
  - BGOW-001.43
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/app-selfcare.md
  - docs/components/adp-support.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 96000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human loses a unit, revokes it from self-care, reads the notice in the mailbox, recovers into a fresh unit on the emulator, and exercises RP erasure hand-off, controller-scoped rights, support reporting and an in-place upgrade from the wallet app.
requirement_ids: WAL-010; WAL-020; WAL-024; WAL-028; WAL-036; SRV-005; SRV-017; SRV-029; SRV-033; DAT-001
acceptance_ids: ACC-008; ACC-023; ACC-042; ACC-043; ACC-044; ACC-045; ACC-055; ACC-066; ACC-068
contract_ids: CTR-001; CTR-015; CTR-016; CTR-023; CTR-024; CTR-042
component_ids: APP-AND; APP-SELFCARE; SVC-WP; ADP-SUPPORT; PKG-TESTKIT
journey_ids: J-07; J-08; J-10; J-13; J-21; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human runs the lost-device sequence end to end - self-care revoke, mailbox notice read through its one-time challenge, fresh activation on the emulator - and the old unit is terminally revoked with no key restore
- [ ] #2 RP erasure hand-off, controller-scoped rights requests with distinct disposition states, and the support and security-report route are operable from the app with payload minimisation intact; a hand-off, a partial action and a retention exception are never shown as completed deletion
- [ ] #3 An in-place upgrade on the emulator migrates local data transactionally and blocks downgrade, and a failed upgrade leaves no partially migrated state
- [ ] #4 An Espresso smoke drive covering revocation, recovery, one rights request and one upgrade is part of the declared verification
- [ ] #5 A human executes the lost-device, mailbox notice, recovery, rights and support sequence in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - WAL-024-C02, WAL-028-C01, WAL-028-C02, WAL-028-C03, WAL-028-C04, WAL-036-C01, WAL-036-C02, WAL-036-C03, WAL-036-C04, WAL-036-C05, WAL-013-C01, WAL-013-C02 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.96/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Expose the existing core lifecycle, rights and support flows through screens bound to self-care, the running mailbox and the support adapter, and prove them plus the truthful hand-off semantics with an emulator smoke drive and the runbook.

Execute and retain the BGOW-001.144 FULL control evidence for WAL-024-C02, WAL-028-C01, WAL-028-C02, WAL-028-C03, WAL-028-C04, WAL-036-C01, WAL-036-C02, WAL-036-C03, WAL-036-C04, WAL-036-C05, WAL-013-C01, WAL-013-C02 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
