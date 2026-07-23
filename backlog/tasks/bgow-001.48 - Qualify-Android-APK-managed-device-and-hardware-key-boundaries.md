---
id: BGOW-001.48
title: 'Qualify Android APK, managed-device and hardware-key boundaries'
status: To Do
assignee: []
created_date: '2026-07-22 09:26'
updated_date: '2026-07-23 13:23'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.30
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
  - .github/workflows/mobile-android-qualification.yml
parent_task_id: BGOW-001
type: task
ordinal: 43500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: execute the completed Android source on the exact toolchain and managed qualified device lane, repair platform-only defects within the app scope and bind the APK/install/hardware evidence required by the release.
requirement_ids: WAL-001; WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-028; WAL-036; OPS-001; SEC-001
contract_ids: CTR-021; CTR-043
acceptance_ids: ACC-013; ACC-014; ACC-018; ACC-028–ACC-030; ACC-038; ACC-042–ACC-043; ACC-066
component_ids: APP-AND
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-03–J-04; J-06; J-10
risk_ids: R-01; R-03; R-08; R-11; R-15; R-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Build the exact source with pinned Kotlin, AGP, Gradle and JDK inputs and produce the run-derived signed APK with verified application ID, version, digest and continuous synthetic signer identity
- [ ] #2 On a clean managed device, provision only the reversible run transport root and split DNS, verify app links, perform exact adb clean install, in-place upgrade and allowed rollback, and remove every provisioned state at teardown
- [ ] #3 Exercise the physical hardware-backed Keystore/StrongBox lane with fresh OS-mediated authorization, non-exportability, screen/backup/migration protections and zero fallback to the synthetic lane; unsupported hardware fails closed
- [ ] #4 Run the pinned MobSF assessment against the exact APK and bind its findings plus exact runner/device/toolchain/source/artifact/test evidence without Play/store/production assurance; unavailable qualified runner or device is recorded only as this task-local environment blocker
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the bounded Android qualification harness/workflow, run the exact APK and managed-device matrix, execute pinned MobSF against those exact bytes, and repair only Android platform defects within the declared app scope. Capture immutable build, static assessment, install, app-link, hardware-key, privacy and teardown evidence; make no store or production claim.
<!-- SECTION:PLAN:END -->
