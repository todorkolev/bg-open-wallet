---
id: BGOW-001.90
title: >-
  Create the Android Compose wallet application module and boot it on the
  emulator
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
  - BGOW-001.28
  - BGOW-001.29
  - BGOW-001.64
  - BGOW-001.53
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/architecture/implementation-technology-stack.md
  - docs/upstream/README.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - settings.gradle.kts
  - gradle
  - build-logic
  - scripts/build
  - integration/mobile/android-qualification
  - integration/accessibility
  - infra/platform
  - .github
parent_task_id: BGOW-001
type: task
ordinal: 90000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a real Android application module at apps/android-wallet/app (AGP 9.2.1, Kotlin 2.4.0, Jetpack Compose, SDK 37, minSdk 29), inside the fixed APP-AND root so the qualification lock schema and source-input roots stay unchanged, forked from the upstream EUDI wallet shell, consumes the existing wallet core library, builds a synthetic-signed APK in the sealed gate and boots on the emulator with the bilingual, accessible shell and the SYNTHETIC TEST labels.
acceptance_ids: ACC-001; ACC-013; ACC-021; ACC-029; ACC-043
component_ids: APP-AND
journey_ids: J-01
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The module builds a signed APK hermetically in the gate, installs on the emulator and boots to the wallet home screen in Bulgarian and English with the SYNTHETIC TEST / NOT CERTIFIED marker and no Trust Mark rendering; a human does this in the demo environment and the reviewer confirms it
- [ ] #2 The app consumes the existing wallet core as a library (no duplicated domain logic; the eight critical flows stay the single set frozen in the core, the iOS domain and the accessibility baseline), the upstream fork is recorded with its exact commit and only the shell code actually needed is adopted, the manifest declares only the permissions the flows need, and the qualification source-input digests are regenerated for the new module
- [ ] #3 Compose semantics are present on every navigable element so the accessibility lane can run; an Espresso smoke drive that launches the app and reaches the activation entry point is part of the declared verification
- [ ] #4 Clean install and in-place upgrade over adb succeed on the emulator and are exercised by the smoke drive
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Fork the upstream shell into a new application module that depends on the core library, wire it into the build and the emulator lane, and prove boot, labels, semantics and install/upgrade with an Espresso and adb smoke drive. Screens beyond the shell and activation entry point belong to the following tasks.
<!-- SECTION:PLAN:END -->
