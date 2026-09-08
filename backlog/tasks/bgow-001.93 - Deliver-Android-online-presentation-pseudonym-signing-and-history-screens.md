---
id: BGOW-001.93
title: 'Deliver Android online presentation, pseudonym, signing and history screens'
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.91
  - BGOW-001.92
  - BGOW-001.30
  - BGOW-001.34
  - BGOW-001.38
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/components/app-verifier.md
  - docs/components/svc-val.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 93000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human presents the synthetic PID to the verifier portal through the same-device online lane, manages RP pseudonyms, signs a generated PDF with the synthetic device-signing lane and reviews local history, all from the wallet app on the emulator.
acceptance_ids: ACC-018; ACC-023; ACC-028; ACC-067
component_ids: APP-AND; SVC-VERIFIER; APP-VERIFIER; SVC-VAL
journey_ids: J-03; J-05; J-06; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human starts an e-government login at the verifier portal, completes the same-device presentation from the wallet app with the disclosure authorization screen showing verified RP identity, purpose, exact attributes and the NOT_APPLICABLE_SYNTHETIC lawful-basis marker, and the portal shows the typed result; the reviewer confirms it in the demo environment
- [ ] #2 Pseudonym choice per RP, PDF signing with fresh OS authentication and the SYNTHETIC TEST result view, and local history with re-authenticated export are operable from the app and remain faithful to the core
- [ ] #3 An Espresso smoke drive completes one presentation and one signing end to end and is part of the declared verification; a request outside the registered purpose or attribute set is refused with the typed reason
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Expose the core presentation, pseudonym, signing and history flows through Compose screens bound to the running verifier and validation services, and prove them with an emulator smoke drive and a runbook.
<!-- SECTION:PLAN:END -->
