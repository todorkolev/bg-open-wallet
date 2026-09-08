---
id: BGOW-001.114
title: >-
  Deliver export and migration screens in the Android app and the self-care
  route
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.113
  - BGOW-001.89
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-027.md
  - docs/components/app-and.md
  - docs/components/app-selfcare.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - apps/selfcare-portal
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 114000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human exports the wallet from one emulator, imports it into a fresh unit on another, and self-care shows the migration route and its receipt; the previously absent migration route appears only under DEC-027.
acceptance_ids: ACC-022; ACC-023
component_ids: APP-AND; APP-SELFCARE
journey_ids: J-12
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human performs export on one emulator and import on another, chooses between metadata fallback and full transfer where the object allows it, and sees the reissued credentials; the reviewer confirms it in the demo environment
- [ ] #2 Self-care shows the migration route and the resulting receipt, and hides it in any profile where DEC-027 does not apply
- [ ] #3 A two-emulator smoke drive covers export, import and receipt and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the migration screens and the self-care route over the core export/import and prove them with a two-emulator drive and the runbook.
<!-- SECTION:PLAN:END -->
