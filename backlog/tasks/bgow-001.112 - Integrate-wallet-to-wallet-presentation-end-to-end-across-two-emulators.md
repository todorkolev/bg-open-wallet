---
id: BGOW-001.112
title: Integrate wallet-to-wallet presentation end to end across two emulators
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.111
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-026.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - integration/presentation
  - integration/mobile
parent_task_id: BGOW-001
type: task
ordinal: 112000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the wallet-to-wallet journey runs as an integration drive in the gate with trust, status, rate limits and history assertions, and the TS10 transaction-log mapping DEC-026 names is verified.
acceptance_ids: ACC-017
component_ids: APP-AND; SVC-WP; SVC-TRUST
journey_ids: J-11
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The integration drive establishes two emulators, performs the journey with the pinned profile, asserts trust and status validation, limit enforcement and both history entries, and is part of the declared verification
- [ ] #2 The drive fails when the verifier attestation is replaced by a foreign one, when the limit is exceeded, or when a history entry leaks WIA or KA material
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the two-emulator drive over the delivered modes and make the negative cases explicit.
<!-- SECTION:PLAN:END -->
