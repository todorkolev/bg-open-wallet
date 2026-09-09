---
id: BGOW-001.109
title: Deliver the second-device flow in the Android wallet app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.108
  - BGOW-001.96
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-013.md
  - docs/components/app-and.md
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

Outcome: a human activates a second wallet unit on a second emulator for the same account, sees both units in the app and in self-care with their own state, and revokes one without affecting the other.
requirement_ids: WAL-001; WAL-002; WAL-010; WAL-014
acceptance_ids: ACC-001; ACC-008; ACC-029; ACC-038
contract_ids: CTR-001; CTR-024
component_ids: APP-AND; SVC-WP
journey_ids: J-09
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human activates a second unit on a second emulator, both units issue their own PID, and the unit list in the app shows both with their authoritative state; a third activation attempt shows the typed refusal
- [ ] #2 Revoking one unit from self-care terminally revokes only that unit and the other keeps presenting; no key or credential is transferred between units
- [ ] #3 A two-emulator smoke drive covers activation of the second unit, the third-unit refusal and revocation of the first, and is part of the declared verification
- [ ] #4 A human executes activating a second unit on a second emulator and revoking the first in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the second-unit screens over the multi-unit provider behaviour and prove them, including the third-unit refusal, with a two-emulator drive and the runbook.
<!-- SECTION:PLAN:END -->
