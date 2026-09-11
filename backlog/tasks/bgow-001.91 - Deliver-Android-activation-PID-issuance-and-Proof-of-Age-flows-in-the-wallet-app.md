---
id: BGOW-001.91
title: >-
  Deliver Android activation, PID issuance and Proof-of-Age flows in the wallet
  app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 01:50'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.90
  - BGOW-001.133
  - BGOW-001.134
  - BGOW-001.136
  - BGOW-001.89
  - BGOW-001.17
  - BGOW-001.18
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 91000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human activates a Wallet Unit on the emulator against the running services, receives the synthetic PID in both formats and the Proof-of-Age batch, and sees issuer, attributes, validity and activation state exactly as the core reports them.
requirement_ids: WAL-001; WAL-002; WAL-003; WAL-017; SRV-001; SRV-020; SRV-021
acceptance_ids: ACC-001; ACC-002; ACC-003; ACC-016; ACC-029; ACC-039
contract_ids: CTR-001; CTR-002; CTR-026; CTR-043
component_ids: APP-AND; SVC-WP; SVC-PID; SVC-ATTEST
journey_ids: J-01; J-02
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human completes Wallet Unit activation with the WebAuthn recovery bootstrap enrolled through self-care, then PID issuance with atomic pair activation and the Proof-of-Age issuance, on the emulator against the running services, with every screen bilingual
- [ ] #2 The screens show issuer, credential type, attributes, validity and the ACTIVATION_PENDING gate exactly as the core reports them; no attribute or state is invented in the UI layer and a test proves the UI cannot display a claim the core did not produce
- [ ] #3 Failure paths are shown and not silently retried: an authenticated invalid_nonce restart, a denied authorization, an expired WIA or KA and a duplicate or cancelled bootstrap each surface their typed outcome
- [ ] #4 An Espresso smoke drive performs activation and both issuances end to end against the composition and is part of the declared verification
- [ ] #5 A human executes Wallet Unit activation, PID issuance and Proof-of-Age issuance on the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - WAL-006-C03 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.91/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. The worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, and the manager records them verbatim in this task's append-only Done Final Summary. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the onboarding screens over the existing core flows and the running services, keep the UI a faithful projection of core state, and prove the whole path plus the four failure branches with an emulator smoke drive and a runbook.

Execute the accepted BGOW-001.144 FULL controls for WAL-006-C03 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for the append-only Done record.
<!-- SECTION:PLAN:END -->
