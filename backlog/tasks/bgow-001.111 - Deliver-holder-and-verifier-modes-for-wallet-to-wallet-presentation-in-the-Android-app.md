---
id: BGOW-001.111
title: >-
  Deliver holder and verifier modes for wallet-to-wallet presentation in the
  Android app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.110
  - BGOW-001.95
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-026.md
  - docs/components/app-and.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 111000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the wallet app offers a verifier mode that requests an age or attribute presentation from another wallet over the proximity profile, and a holder mode that authenticates the verifier wallet before disclosure and records a type-specific history entry without WIA or KA disclosure.
acceptance_ids: ACC-017
component_ids: APP-AND
journey_ids: J-11
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human runs a wallet-to-wallet presentation between two emulators: the verifier wallet shows the request, the holder wallet shows the authenticated verifier identity and asks for authorization, both record the result; the reviewer confirms it in the demo environment
- [ ] #2 A verifier wallet whose attestation is revoked, expired or over its limit is refused before disclosure, and no WIA or KA leaves either unit
- [ ] #3 A two-emulator smoke drive covers one successful and one refused session and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add verifier and holder modes over the proximity code and the TS9 contract, and prove them with a two-emulator drive and the runbook.
<!-- SECTION:PLAN:END -->
