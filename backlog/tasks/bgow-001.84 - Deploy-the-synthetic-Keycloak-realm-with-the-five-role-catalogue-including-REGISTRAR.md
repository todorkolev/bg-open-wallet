---
id: BGOW-001.84
title: >-
  Deploy the synthetic Keycloak realm with the five-role catalogue including
  REGISTRAR
status: To Do
assignee: []
created_date: '2026-09-08 15:03'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.06
  - BGOW-001.56
  - BGOW-001.09
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/ops-iam.md
  - baseline/versions.lock
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - infra/iam
  - infra/platform
  - scripts/build
  - packages/contracts
  - scripts/contracts
parent_task_id: BGOW-001
type: task
ordinal: 84000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: a pinned Keycloak 26.6.2 runs in the demo composition, loads the materialised realm fixture, and issues workforce identities for the five synthetic roles (including REGISTRAR mapped to MAKER/CHECKER) that the operator portal and privileged flows consume.
acceptance_ids: ACC-033; ACC-058
component_ids: OPS-IAM; OPS-PLATFORM
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Keycloak 26.6.2 is pinned by image digest, starts from the composition with the realm fixture loaded, and a human can log in as each of the five synthetic roles at the demo domain; the reviewer confirms this in the demo environment
- [ ] #2 The fixture contract, condition catalogue and IAM tests admit exactly five roles with REGISTRAR mapped to MAKER/CHECKER and no superadmin; an unknown role, one-person approval or role reuse still fails closed
- [ ] #3 A smoke drive obtains a token for each role through the deployed realm and is part of the declared verification; the previous refusal scaffold is replaced, not bypassed
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Turn the Keycloak Compose refusal scaffold into a pinned deployment that loads the existing realm fixture, extend the closed role catalogue to five with REGISTRAR, and prove it with a token smoke drive per role. Keep every negative IAM property the Run 1 tests assert.
<!-- SECTION:PLAN:END -->
