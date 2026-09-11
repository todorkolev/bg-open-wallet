---
id: BGOW-001.131
title: >-
  Implement the FULL synthetic .test peers for TS2, the catalogue and the
  membership issuer
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-11 00:24'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.129
  - BGOW-001.130
  - BGOW-001.86
  - BGOW-001.88
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/pkg-testkit.md
  - docs/integrations/ext-ts2.md
  - docs/integrations/ext-ts11.md
modified_files:
  - packages/testkit
  - packages/contracts
  - scripts/contracts
parent_task_id: BGOW-001
type: task
ordinal: 131000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the isolated PKG-TESTKIT .test peers the provider-registration and generic-attestation journeys need exist before their consumers build: the synthetic TS2 receiver, the catalogue fixture source and the generic demo-membership issuer source, each with its own identity and none routing to the Commission, a real provider or an authoritative national registry.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. It follows the mailbox task because both produce inside the PKG-TESTKIT shared root and the ledger orders every shared-root writer.
requirement_ids: GOV-003; GOV-004; SRV-015; SRV-024; SRV-025; SEC-001; DAT-002
acceptance_ids: ACC-032; ACC-041; ACC-042; ACC-052; ACC-053
contract_ids: CTR-020; CTR-030; CTR-031
component_ids: PKG-TESTKIT
integration_ids: EXT-TS2; EXT-TS11; EXT-ATTEST-ISSUER
journey_ids: J-14; J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each peer runs under its own isolated .test identity and endpoint on the allowlist: the TS2 receiver accepts only the four admitted category records with ETag concurrency and idempotency, the catalogue fixture source serves immutable exact-JCS snapshots by digest, and the generic demo-membership issuer source is an isolated fixture rather than a national authentic source
- [ ] #2 No peer routes to the Commission, a real provider or an authoritative national registry, egress stays deny-by-default to its own endpoint, and every response is labelled SYNTHETIC TEST / NOT CERTIFIED; an attempt to configure a non-.test endpoint is refused
- [ ] #3 The pinned TS2 schema wire values and the pinned catalogue snapshot bytes are served from the release-bound catalogue fixture rather than fetched from a live URL, and a schema or snapshot resolved by live fetch is refused
- [ ] #4 These peers confer no authority on the components that read them: a catalogue fixture entry cannot become registration, qualification or certification authority, and a test proves it
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the provider registration and generic attestation flows these peers serve in the Tier B demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - SEC-001-C01 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.131/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #7 The accepted BGOW-001.144 selected-FULL control plan, schema, predicate specifications, evaluator anchors, vectors and execution/result contract remain byte-identical in this candidate. Any in-scope generator or package change that would alter those bytes fails and is returned for plan re-allocation before implementation; this task neither regenerates the plan nor invalidates already accepted owner evidence.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the three isolated peers inside the PKG-TESTKIT shared root over their generated contracts, each with its own identity, endpoint allowlist and deny-by-default egress. Pin the TS2 wire values and the catalogue snapshot bytes into the release-bound fixture. Prove the no-authority property and the non-.test endpoint refusal with negatives. The payment and matching peers are produced by the following task.

Execute and retain the BGOW-001.144 FULL control evidence for SEC-001-C01 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.

Before freezing the candidate, compare every BGOW-001.144 selected-FULL control-plan and execution-contract byte with the assigned base and fail on drift. Keep task-owned implementation results outside the frozen plan and preserve their exact plan binding.
<!-- SECTION:PLAN:END -->
