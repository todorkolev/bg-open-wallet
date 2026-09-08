---
id: BGOW-001.102
title: >-
  Add the RP registrar lifecycle module and reflect suspension in verifier
  admission
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.100
  - BGOW-001.25
  - BGOW-001.67
  - BGOW-001.26
  - BGOW-001.27
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-operator.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-verifier.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/operator-portal
  - services/rp-registry
  - services/verifier
  - apps/verifier
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 102000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: a MAKER proposes and a CHECKER approves RP registration, suspension and reinstatement as signed lifecycle actions through the portal; the registry projection reflects SUSPENDED and the verifier portal refuses a suspended RP with RP_REVOKED.
acceptance_ids: ACC-020; ACC-027; ACC-033
component_ids: APP-OPERATOR; SVC-RPREG; SVC-VERIFIER; APP-VERIFIER
journey_ids: J-16; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human registers a synthetic RP, suspends it and reinstates it through MAKER/CHECKER JWS actions in the portal; after suspension the verifier portal refuses a presentation for that RP with RP_REVOKED and after reinstatement admits it; the reviewer confirms it in the demo environment
- [ ] #2 The portal signs each MAKER and CHECKER approval JWS with a per-principal key bound to the authenticated Keycloak identity and role, two distinct principals are required, and the registry's signed projection and admission check derive the state from the registry, not from portal state; an unsigned, single-principal or same-role action is refused
- [ ] #3 A smoke drive covers register, suspend, refused presentation, reinstate and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the registrar module over the existing admin lifecycle and admission endpoints, close the suspension gap in the projection and verifier admission, and prove the whole lifecycle with a smoke drive.
<!-- SECTION:PLAN:END -->
