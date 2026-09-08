---
id: BGOW-001.109
title: Deliver the second-device flow in the Android wallet app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.108
  - BGOW-001.96
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-013.md
  - docs/components/app-and.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/mobile
parent_task_id: BGOW-001
type: task
ordinal: 109000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human activates a second wallet unit on a second emulator for the same account, sees both units in the app and in self-care, and revokes one without affecting the other.
acceptance_ids: ACC-008
component_ids: APP-AND; SVC-WP
journey_ids: J-09
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human activates a second unit on a second emulator, both units issue their own PID, and the unit list in the app shows both with their state; the reviewer confirms it in the demo environment
- [ ] #2 Revoking one unit from self-care terminally revokes only that unit and the other keeps presenting
- [ ] #3 A two-emulator smoke drive covers activation of the second unit and revocation of the first and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the second-unit screens over the multi-unit provider behaviour and prove them with a two-emulator drive and the runbook.
<!-- SECTION:PLAN:END -->
