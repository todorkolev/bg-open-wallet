---
id: BGOW-001.99
title: Render the iOS wallet screens over the iOS core as a web-hosted demo surface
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
  - BGOW-001.133
  - BGOW-001.135
  - BGOW-001.89
  - BGOW-001.31
  - BGOW-001.32
  - BGOW-001.33
  - BGOW-001.77
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-ios.md
  - docs/architecture/implementation-technology-stack.md
modified_files:
  - apps/ios-wallet
  - infra/platform
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 99000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: a human walks through the iOS wallet screens for activation, PID issuance, presentation, signing and recovery as a web rendering driven by the real IOSWalletCore logic at the demo domain, labelled as a rendering without any iOS platform claim, because no macOS simulator exists in this environment.
requirement_ids: WAL-001; WAL-003; WAL-004; WAL-012; WAL-014; WAL-017; WAL-036
acceptance_ids: ACC-001; ACC-002; ACC-029; ACC-038; ACC-043; ACC-055
contract_ids: CTR-001; CTR-002; CTR-008; CTR-011; CTR-043
component_ids: APP-IOS
journey_ids: J-01; J-02; J-03; J-06; J-07
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The web rendering serves the iOS screen set at the demo domain and drives the real Swift IOSWalletCore for activation, issuance, presentation, signing and recovery against the running demo services through one proven bridge - a server-side Swift core process in the composition, a WASM build or a generated projection - and a test proves the rendered state comes from the Swift core and not from a TypeScript imitation of it
- [ ] #2 Every page states that it is a rendering of the iOS wallet with no Secure Enclave, App Store, VoiceOver, native archive, device or platform-assurance claim, and the iOS qualification ledgers and deferrals are unchanged
- [ ] #3 A smoke drive over the rendered flows against the running services is part of the declared verification
- [ ] #4 The pinned axe accessibility gate runs over the iOS web rendering across its rendered flows in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes the iOS activation, issuance, presentation, signing and recovery screens in the browser in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - WAL-017-C02 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.99/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Host the iOS core behind a thin web rendering of its screens, choosing and proving one bridge so the rendering really exercises the Swift core, keep the honest labelling, and prove the flows with the axe gate and a smoke drive. This is the accepted iOS ceiling for this environment, not an app.

Execute and retain the BGOW-001.144 FULL control evidence for WAL-017-C02 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
