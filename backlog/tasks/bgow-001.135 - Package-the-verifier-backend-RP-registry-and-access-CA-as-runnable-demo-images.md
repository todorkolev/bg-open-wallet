---
id: BGOW-001.135
title: >-
  Package the verifier backend, RP registry and access CA as runnable demo
  images
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-10 23:44'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.134
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-verifier.md
  - docs/components/svc-rpreg.md
  - docs/components/adp-rp-access-ca.md
modified_files:
  - services/verifier
  - services/rp-registry
  - adapters/rp-access-ca
  - packages/rp-sdk
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 135000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: SVC-VERIFIER, SVC-RPREG and ADP-RP-ACCESS-CA each run from a built image with an entry point, a health endpoint and a routed host, so the verifier portal and the wallets exchange real requests, responses and admission decisions instead of locally fabricated ones.
requirement_ids: SRV-007; SRV-008; SRV-015; SRV-022; SRV-030; DAT-001; DAT-002
acceptance_ids: ACC-003; ACC-005; ACC-020; ACC-032; ACC-047
contract_ids: CTR-005; CTR-006; CTR-027; CTR-028; CTR-021
component_ids: SVC-VERIFIER; SVC-RPREG; ADP-RP-ACCESS-CA; PKG-RP-SDK
integration_ids: EXT-RP; EXT-RP-ACCESS-CA
journey_ids: J-03; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The verifier backend exposes its request, response and result contracts as a running service with a health endpoint and a routed host; the RP registry and the access CA run the same way and serve their signed projection, admission and certificate lifecycle routes at their .test names
- [ ] #2 The active channel and result-state sets stay exactly the frozen ones and the routes that remain absent stay absent; the no-route oracle is narrowed to the routes that stay absent rather than being deleted, and that narrowing is proved by a negative for each still-absent route
- [ ] #3 A smoke drive creates one presentation request through the running backend, submits one recorded response and reads the typed result and one admission decision; it is part of the declared verification
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as the presentation request and typed result rendered at the verifier host in the verifier portal live task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #5 For exactly these selected FULL controls - SRV-022-C01, SRV-022-C03, SRV-022-C04, SRV-022-C05, SRV-022-C06, SRV-022-C07 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.135/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Give the verifier backend, RP registry and access CA runnable entry points, containers and routed hosts, keep the frozen channel and state sets intact, and narrow the no-route oracles only to the routes that remain absent. Prove the running boundaries with a request, response, result and admission smoke drive.

Execute and retain the BGOW-001.144 FULL control evidence for SRV-022-C01, SRV-022-C03, SRV-022-C04, SRV-022-C05, SRV-022-C06, SRV-022-C07 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
