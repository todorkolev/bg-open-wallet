---
id: BGOW-001.97
title: Execute the Android accessibility lane deferred by BGOW-001.53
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
  - BGOW-001.96
  - BGOW-001.95
  - BGOW-001.53
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/requirements/wallet.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - integration/accessibility
  - apps/android-wallet/app
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 97000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the bilingual critical-flow accessibility suite runs its Android lane for real: Compose semantics checks and Espresso accessibility checks on the emulator plus a TalkBack pass, so the Run 1 deferral is discharged by execution rather than by a deferral row.
acceptance_ids: ACC-029
component_ids: APP-AND
journey_ids: J-01; J-02; J-03; J-04; J-07; J-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every critical flow of the accessibility suite completes on the emulator in Bulgarian and English with Espresso accessibility checks passing and no semantics-less control; the Android deferral rows recorded by BGOW-001.53 are removed because their producing lane now executes
- [ ] #2 A TalkBack pass over the activation and presentation flows is recorded with the emulator evidence and any finding is fixed in the app; the reviewer confirms the flows with TalkBack enabled in the demo environment
- [ ] #3 The suite fails when a control loses its content description or a flow cannot be completed by keyboard or switch access; that negative is demonstrated
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Run the existing suite's Android lane on the real app, add the Compose semantics and Espresso checks it declares, fix the app where it fails, and retire the deferral rows because the lane executes.
<!-- SECTION:PLAN:END -->
