---
id: BGOW-001.83
title: >-
  Provide the KVM-accelerated Android emulator lane for the sealed gate and the
  demo
status: To Do
assignee: []
created_date: '2026-09-08 15:03'
updated_date: '2026-09-08 15:08'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.82
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - baseline/versions.lock
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - scripts/build
  - scripts/platform
  - Makefile
  - integration/mobile/android-qualification
  - infra/platform
  - .github
parent_task_id: BGOW-001
type: task
ordinal: 83000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: a pinned x86_64 API 37 system image and the emulator package boot headless under /dev/kvm inside the gate container and interactively for the demo, with adb reachable, so emulator-executed evidence exists for every later Android task.
component_ids: PKG-BUILD; APP-AND
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The emulator package and one x86_64 API 37 system image are pinned by digest, provisioned offline, and boot to a ready state under /dev/kvm both in the gate container (device passthrough declared in run-target.sh) and on the host for the demo; without KVM the lane refuses with a typed reason instead of falling back to software emulation
- [ ] #2 A smoke drive installs a probe APK over adb, launches it and reads back its activity state; the drive is part of the declared verification and fails on a non-booted or non-reachable emulator
- [ ] #3 The qualification harness that previously refused for a missing emulator now recognises the emulator lane as an input class named by DEC-030, without altering how physical-device evidence is classified
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the emulator and system image to the toolchain closure, wire the KVM device into the gate invocation and a host-side demo target, and give the qualification harness an emulator input class. Prove the lane with an adb-driven smoke drive that is part of the gate.
<!-- SECTION:PLAN:END -->
