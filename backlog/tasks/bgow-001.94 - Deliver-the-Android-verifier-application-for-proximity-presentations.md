---
id: BGOW-001.94
title: Deliver the Android verifier application for proximity presentations
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.83
  - BGOW-001.27
  - BGOW-001.79
  - BGOW-001.35
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-verifier.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/verifier
  - integration/verifier
  - services/verifier
  - settings.gradle.kts
  - gradle
  - integration/mobile/android-qualification
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 94000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the second Android application, the synthetic administrative verifier, lives as the Android child of APP-VERIFIER under apps/verifier, scans the wallet QR engagement, performs the proximity-profile session and shows the age_over_18 result on an emulator with its own non-exportable ReaderAuth key.
acceptance_ids: ACC-004; ACC-005; ACC-027; ACC-036
component_ids: APP-VERIFIER; SVC-VERIFIER; PKG-RP-SDK
journey_ids: J-04; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The verifier APK builds hermetically, installs on an emulator, and a human drives engagement, request and result screens for the age check with the SYNTHETIC TEST labels; the reviewer confirms it in the demo environment
- [ ] #2 ReaderAuth uses a distinct non-exportable key bound to the registered RP certificate; a null, unset or foreign ReaderAuth is refused, exactly as the Run 1 proximity tests require
- [ ] #3 A smoke drive exercises engagement parsing, session establishment and result rendering against the recorded proximity fixtures and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the verifier application module over the existing verifier and proximity code, reusing the reader-side session code proven in Run 1, and prove it with an emulator smoke drive. The two-emulator BLE drive belongs to the proximity task.
<!-- SECTION:PLAN:END -->
