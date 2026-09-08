---
id: BGOW-001.96
title: 'Deliver Android lost-device, recovery, rights, support and upgrade flows'
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.93
  - BGOW-001.88
  - BGOW-001.89
  - BGOW-001.43
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/components/app-selfcare.md
  - docs/components/adp-support.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 96000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human loses a unit, revokes it from self-care, sees the notice in the mailbox, recovers into a fresh unit on the emulator, and exercises RP erasure hand-off, controller-scoped rights, support reporting and an in-place upgrade from the wallet app.
acceptance_ids: ACC-008; ACC-042; ACC-043; ACC-044; ACC-045; ACC-068
component_ids: APP-AND; APP-SELFCARE; SVC-WP; ADP-SUPPORT; ADP-NOTIF
journey_ids: J-07; J-08; J-10; J-13; J-21; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human runs the lost-device sequence end to end (self-care revoke, mailbox notice, fresh activation on the emulator) and the old unit is terminally revoked with no key restore; the reviewer confirms it in the demo environment
- [ ] #2 RP erasure hand-off, controller-scoped rights requests with distinct disposition states, and the support/security report route are operable from the app with payload minimisation intact
- [ ] #3 An in-place upgrade of the app on the emulator migrates local data transactionally and blocks downgrade; an Espresso smoke drive covering revocation, recovery and one rights request is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Expose the existing core lifecycle, rights and support flows through screens bound to self-care, the mailbox and the support adapter, and prove them with an emulator smoke drive and the runbook.
<!-- SECTION:PLAN:END -->
