---
id: BGOW-001.90
title: >-
  Create the Android Compose wallet application module and boot it on the
  emulator
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.83
  - BGOW-001.86
  - BGOW-001.28
  - BGOW-001.29
  - BGOW-001.64
  - BGOW-001.53
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/architecture/implementation-technology-stack.md
  - docs/upstream/README.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
  - integration/accessibility
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 90000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a real Android application module inside the APP-AND ownership root (AGP 9.2.1, Kotlin 2.4.0, Jetpack Compose, SDK 37, minSdk 29), forked from the upstream EUDI wallet shell, consumes the existing wallet core library, builds a synthetic-signed APK in the sealed gate and boots on the emulator with the bilingual, accessible shell and the SYNTHETIC TEST labels.
requirement_ids: WAL-001; WAL-013; WAL-014; WAL-017; WAL-022; WAL-036; SUP-001
acceptance_ids: ACC-001; ACC-013; ACC-021; ACC-029; ACC-043; ACC-066
contract_ids: CTR-001; CTR-043
component_ids: APP-AND
journey_ids: J-01; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The module builds a signed APK hermetically in the gate, installs on the emulator and boots to the wallet home screen in Bulgarian and English with the SYNTHETIC TEST / NOT CERTIFIED marker and no Trust Mark rendering
- [ ] #2 The app consumes the existing wallet core as a library with no duplicated domain logic, the eight critical flows stay the single set frozen in the core, the iOS domain and the accessibility baseline, the upstream fork is recorded with its exact commit and only the shell code actually needed is adopted, and the manifest declares only the permissions the flows need
- [ ] #3 The Android qualification source-input roots and digests are regenerated to include the new application module rather than leaving a domain-only digest labelled as an APK implementation, and the qualification lock schema still refuses an unknown source root
- [ ] #4 Compose semantics are present on every navigable element so the accessibility lane can run, and an Espresso plus adb smoke drive that installs, upgrades in place, launches the app and reaches the activation entry point is part of the declared verification; a downgrade install is blocked
- [ ] #5 A human executes installing the wallet APK on the emulator and reaching the activation entry point in both languages in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Fork the upstream shell into an application module that depends on the core library, using the registrations and coordinates the build producers created. Regenerate the qualification source inputs for the new root and prove boot, labels, semantics and install, upgrade and downgrade behaviour with an Espresso and adb smoke drive. Screens beyond the shell belong to the following tasks.
<!-- SECTION:PLAN:END -->
