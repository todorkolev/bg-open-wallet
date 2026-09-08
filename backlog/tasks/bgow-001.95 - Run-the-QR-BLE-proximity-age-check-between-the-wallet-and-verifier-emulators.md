---
id: BGOW-001.95
title: Run the QR/BLE proximity age check between the wallet and verifier emulators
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
  - BGOW-001.93
  - BGOW-001.94
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/components/app-verifier.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - apps/verifier
  - integration/mobile
  - integration/presentation
parent_task_id: BGOW-001
type: task
ordinal: 95000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human performs the offline proximity age check from the wallet app to the verifier app across two emulators with zero network calls, and the transport used in the demo is recorded honestly (emulated BLE or the declared emulator-to-emulator bridge).
acceptance_ids: ACC-004; ACC-005; ACC-039
component_ids: APP-AND; APP-VERIFIER
journey_ids: J-04
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human presents age_over_18 from the wallet emulator to the verifier emulator; both apps show the single-use result and the wallet records the history entry; the reviewer confirms it in the demo environment
- [ ] #2 The drive proves zero wallet and verifier network calls during the session, the exact engagement and cipher profile, and refusal of an unlisted transport or downgrade
- [ ] #3 The transport used between emulators is declared in the runbook and the evidence; if native BLE is not available in the emulator, the bridge is declared as a demo substitute and never claimed as device BLE evidence
- [ ] #4 A two-emulator smoke drive is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Bind the wallet and verifier apps through the emulator lane, drive the proximity session end to end, and record the transport honestly. Keep the profile assertions of the Run 1 proximity integration as the oracle.
<!-- SECTION:PLAN:END -->
