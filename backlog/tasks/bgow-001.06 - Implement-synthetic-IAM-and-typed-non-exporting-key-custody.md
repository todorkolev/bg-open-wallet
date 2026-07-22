---
id: BGOW-001.06
title: 'Implement synthetic IAM, workload identity and privileged governance'
status: To Do
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-07-22 09:07'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
references:
  - docs/components/ops-iam.md
  - docs/architecture/security-and-privacy.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/governance/decisions/DEC-009.md
  - docs/governance/decisions/DEC-029.md
  - docs/delivery/operations.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
modified_files:
  - infra/iam
parent_task_id: BGOW-001
type: task
ordinal: 7000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-IAM for synthetic human and workload identity, mutually exclusive roles, two-distinct-role privileged approval and run-scoped SPIFFE mTLS admission.
requirement_ids: SEC-001; OPS-001; SRV-029; SRV-030
control_ids: SEC-001-C02; OPS-001-C02; SRV-030-C01–C02
acceptance_ids: ACC-015; ACC-033; ACC-035; ACC-038; ACC-040; ACC-043; ACC-055; ACC-058; ACC-063; ACC-068
contract_ids: CTR-024; CTR-035
component_ids: OPS-IAM
journey_ids: J-21; J-22
risk_ids: R-08; R-09; R-16; R-18; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Four distinct human roles, three mutually exclusive witness roles, no superadmin and two distinct-role approval are enforced with immutable audit and expiry
- [ ] #2 SPIRE workload identities use scoped mTLS SVIDs of at most 24 hours and reject wrong workload, role, audience, profile or run
- [ ] #3 Pinned Keycloak, SPIRE and Guacamole services start healthy in the isolated Docker runtime with no production admission or external identity fallback
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the pinned Keycloak, SPIRE and Guacamole services, human/workload identity schemas and policy enforcement. Add mutual-exclusion, maker/checker, expiry, workload-audience and cross-profile/run negative suites plus Docker health and mTLS contract tests.
<!-- SECTION:PLAN:END -->
