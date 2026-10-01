---
id: BGOW-001.132
title: >-
  Provide the module-scoped protected audit and evidence read model for the
  operator portal
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.07
  - BGOW-001.23
  - BGOW-001.67
  - BGOW-001.153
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
  - docs/components/ops-iam.md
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
- [ ] #1 A running read API answers module-scoped audit and evidence queries with the versioned field allowlist only, returns hop- or transaction-scoped identifiers and no business payload, and has no global-subject query; a query for a payload field, a stable subject identifier or a cross-domain join is refused with a typed reason. The read API is served by the running BGOW-001.153 evidence-service (CTR-038) and the operations-service audit profile (CTR-037).
- [ ] #2 The backend, not the caller, enforces AUDITOR read-only access: every write, update and delete is denied for an AUDITOR token and that denial is proved for each mutating route
- [ ] #3 Retention, access and deletion policy is enforced for each allowed field, and teardown purges the read model; state surviving teardown fails the drive
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as the AUDITOR audit-viewer module reading this model in the operator portal shell task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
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

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
