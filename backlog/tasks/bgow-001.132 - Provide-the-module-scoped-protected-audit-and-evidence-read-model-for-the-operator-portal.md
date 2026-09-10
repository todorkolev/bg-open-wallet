---
id: BGOW-001.132
title: >-
  Provide the module-scoped protected audit and evidence read model for the
  operator portal
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-10 23:44'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.07
  - BGOW-001.23
  - BGOW-001.67
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-obs.md
  - docs/components/ops-evidence.md
  - docs/components/app-operator.md
modified_files:
  - infra/observability
  - infra/evidence
  - integration/control-plane
parent_task_id: BGOW-001
type: task
ordinal: 132000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: OPS-OBS and OPS-EVIDENCE expose the CTR-037 and CTR-038 protected module-scoped reads the AUDITOR module consumes: a queryable payload-free audit read model with hop-local identifiers, backend-enforced redaction and denial of every mutation and cross-domain query.
requirement_ids: SRV-012; SRV-013; SRV-030; DAT-001; DAT-003; GOV-002; GOV-003
acceptance_ids: ACC-013; ACC-033; ACC-042; ACC-058; ACC-065
contract_ids: CTR-037; CTR-038; CTR-035
component_ids: OPS-OBS; OPS-EVIDENCE; OPS-IAM
journey_ids: J-20; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A running read API answers module-scoped audit and evidence queries with the versioned field allowlist only, returns hop- or transaction-scoped identifiers and no business payload, and has no global-subject query; a query for a payload field, a stable subject identifier or a cross-domain join is refused with a typed reason
- [ ] #2 The backend, not the caller, enforces AUDITOR read-only access: every write, update and delete is denied for an AUDITOR token and that denial is proved for each mutating route
- [ ] #3 Retention, access and deletion policy is enforced for each allowed field, and teardown purges the read model; state surviving teardown fails the drive
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as the AUDITOR audit-viewer module reading this model in the operator portal shell task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #5 For exactly these selected FULL controls - DAT-003-C01, DAT-003-C02, DAT-003-C03, DAT-003-C04, DAT-003-C05, SRV-012-C01, SRV-012-C02, SRV-012-C03, SRV-012-C04 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.132/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Give the observability and evidence components the queryable protected read model their CTR-037 and CTR-038 rows describe, with backend-side field allowlisting, redaction, AUDITOR write denial and no cross-domain join. Prove each denial and the teardown purge; the viewer module belongs to the operator portal task.

Execute and retain the BGOW-001.144 FULL control evidence for DAT-003-C01, DAT-003-C02, DAT-003-C03, DAT-003-C04, DAT-003-C05, SRV-012-C01, SRV-012-C02, SRV-012-C03, SRV-012-C04 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
