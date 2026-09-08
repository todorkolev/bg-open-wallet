---
id: BGOW-001.82
title: Provision the pinned Android SDK 37 toolchain into the sealed build
status: To Do
assignee: []
created_date: '2026-09-08 15:03'
updated_date: '2026-09-08 15:08'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.58
  - BGOW-001.60
  - BGOW-001.74
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/architecture/implementation-technology-stack.md
  - baseline/versions.lock
  - docs/components/app-and.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - scripts/build
  - scripts/contracts
  - packages/contracts
  - gradle
  - build-logic
  - Makefile
  - settings.gradle.kts
  - .dockerignore
parent_task_id: BGOW-001
type: task
ordinal: 82000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the sealed build image contains a pinned, offline-resolvable Android SDK platform 37, build-tools, platform-tools and command-line tools plus AGP 9.2.1, Kotlin 2.4.0 and Jetpack Compose coordinates in the verified dependency closure, so an Android application module can build hermetically.
component_ids: PKG-BUILD; APP-AND
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The sealed image build pins the Android SDK packages by exact version and digest in the toolchains lock, its closed schema, the lock verifier and licence verification (every site that froze the six-tool closure grows together), mirrors them into the offline dependency volume, and the workload builds an AGP 9.2.1 Compose module with the network disabled
- [ ] #2 gradle/verification-metadata.xml and the provisioning manifest contain every AGP, AndroidX and Compose coordinate the module needs; a coordinate missing from the closure fails the build rather than reaching the network
- [ ] #3 The evidence generator and image-licence check record the new toolchain rows, and reproducibility of the image is unchanged (two builds produce the same descriptor)
- [ ] #4 A minimal Android library module compiled inside the gate proves the SDK is usable; the module is removed or kept only as a build-foundation probe, never as product code
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Follow the Swift and PostgreSQL provisioning precedent: pin the SDK packages and Gradle plugin coordinates, mirror them into the offline volume, extend the licence and evidence descriptors, and prove hermetic use with a throwaway probe module. Reconcile the Kotlin compiler pins (the portable modules use 2.3.20 while the catalogue and canon say 2.4.0) into one tested matrix with AGP 9.2.1 and the JDK in the image. State the exact package versions in the toolchains lock; versions.lock is the canon they must match.
<!-- SECTION:PLAN:END -->
