---
id: BGOW-001.122
title: >-
  Show blocked cross-border issuance in the Android app and integrate the
  journey
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.121
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/onboarding
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 122000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human attempts issuance for a persona whose foreign match is AMBIGUOUS and sees the blocked outcome with its reason in the wallet app, while a MATCH persona completes issuance; the journey runs as an integration drive.
acceptance_ids: ACC-006
component_ids: APP-AND; SVC-PID; ADP-MATCH
journey_ids: J-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human sees the blocked issuance with the typed reason for the AMBIGUOUS persona and a completed issuance for the MATCH persona on the emulator; the reviewer confirms it in the demo environment
- [ ] #2 No stable foreign identifier is shown or stored in the wallet, and the block offers no merge action
- [ ] #3 An integration drive covers both personas end to end and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the blocked-issuance display over the PID outcome and prove both personas with an integration drive and the runbook.
<!-- SECTION:PLAN:END -->
