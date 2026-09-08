---
id: BGOW-001.110
title: >-
  Implement verifier-wallet genuineness, status and rate limits for
  wallet-to-wallet
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.10
  - BGOW-001.19
  - BGOW-001.20
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-026.md
  - docs/components/svc-wp.md
  - baseline/versions.lock
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/wallet-provider
  - services/trust-publication
  - services/status-service
  - packages/contracts
parent_task_id: BGOW-001
type: task
ordinal: 110000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: under DEC-026 a holder wallet can authenticate a genuine, non-revoked verifier wallet of the recognised synthetic provider through the pinned TS9 mechanism, with trust anchors, status freshness and the sliding verifier limits enforced by the provider.
acceptance_ids: ACC-017
component_ids: SVC-WP; SVC-TRUST; SVC-STATUS
journey_ids: J-11
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A verifier-mode unit obtains the TS9 verifier attestation from the provider, a holder validates it against the published trust and status material, and a revoked or unknown verifier unit is refused
- [ ] #2 The sliding limits of five per hour, twenty per day and fifty per week are enforced per verifier unit with typed refusals; storage and reset behaviour are tested
- [ ] #3 The negative gate that proved wallet-to-wallet disabled is replaced by tests of the enabled contract; a smoke drive issues and validates one verifier attestation as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the TS9 verifier-authentication contract DEC-026 pins on the provider and trust side, with status freshness and rate limits, and prove it with contract tests and a smoke drive.
<!-- SECTION:PLAN:END -->
