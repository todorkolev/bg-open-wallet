---
id: BGOW-001.103
title: >-
  Implement the provider registry service with registrar workflow and status
  projection
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.25
  - BGOW-001.20
  - BGOW-001.22
  - BGOW-001.59
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/svc-preg.md
  - docs/architecture/interfaces.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/provider-registry
  - settings.gradle.kts
  - gradle
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - infra/platform
  - infra/iam
  - infra/observability
  - services/status-service
  - services/rp-registry
  - scripts/build
  - scripts/release
  - integration/qes
parent_task_id: BGOW-001
type: task
ordinal: 103000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: SVC-PREG runs as a real service: versioned provider records with roles, endpoints and authority, a four-eyes registrar workflow, a least-data discovery projection and typed provider status through the status service, all synthetic and never a trust-list or qualification verdict.
acceptance_ids: ACC-032; ACC-033; ACC-040; ACC-041; ACC-052
component_ids: SVC-PREG; SVC-STATUS; OPS-IAM
journey_ids: J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The code-side component registry, its cardinality oracles (registry script and tests, release lock index, disabled-capabilities topology oracle) and the composition gate move together with the activation so the sealed gate stays green
- [ ] #2 The service builds in the sealed gate, starts in the demo composition, and exposes the registrar workflow, record versioning, discovery projection and status update contracts with fail-closed authorization through OPS-IAM
- [ ] #3 A four-eyes lifecycle change produces an auditable version and a typed provider status; a single-role change, an unknown category or a QTSP/QEAA record is refused per the TS2 projection invariant
- [ ] #4 The generated CTR-040 contract profile is activated for the FULL overlay by regeneration (not by editing a flag), the no-route oracles that froze the registry as inactive are narrowed to the routes that stay absent, contract tests run on the running service, and a smoke drive registers one provider end to end as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the service over the generated contract suite and the registry patterns proven for the RP registry, wire it into the build and composition, and prove it with contract tests and a smoke drive. The portal module and TS2 notification follow in their own tasks.
<!-- SECTION:PLAN:END -->
