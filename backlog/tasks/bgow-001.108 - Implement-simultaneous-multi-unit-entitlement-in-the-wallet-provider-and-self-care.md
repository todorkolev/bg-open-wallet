---
id: BGOW-001.108
title: >-
  Implement simultaneous multi-unit entitlement in the wallet provider and
  self-care
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 18:24'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.89
  - BGOW-001.11
  - BGOW-001.10
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-013.md
  - docs/components/svc-wp.md
  - docs/components/app-selfcare.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/wallet-provider
  - apps/selfcare-portal
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 108000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: under DEC-013 an account may hold more than one simultaneously valid Wallet Unit, each with separate keys and attestations, listed, managed and revoked independently from self-care under the approved entitlement policy; the unit inventory stays in SVC-WP as DEC-013 keeps it (SVC-WUS remains inactive in the FULL closure).
acceptance_ids: ACC-008
component_ids: SVC-WP; APP-SELFCARE
journey_ids: J-09; J-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A second unit activates for an account that already has an operational unit; both appear in self-care with opaque references, and revoking one leaves the other operational; a human does this at the demo domain and the reviewer confirms it
- [ ] #2 The entitlement policy limits units per account, cross-unit key or attestation reuse is refused, and lost-unit replacement still invalidates only the replaced unit
- [ ] #3 The negative gate that previously proved multi-unit was disabled is replaced by tests of the enabled behaviour; a smoke drive activates two units and revokes one as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Lift the one-unit constraint in the provider and unit services under the entitlement policy DEC-013 fixes, expose the unit list and per-unit actions in self-care, and prove it with a smoke drive.
<!-- SECTION:PLAN:END -->
