---
id: BGOW-001.48
title: 'Qualify Android APKs, managed-device and hardware-key boundaries'
status: To Do
assignee: []
created_date: '2026-07-22 09:26'
updated_date: '2026-07-23 14:01'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.27
  - BGOW-001.30
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/app-verifier.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
modified_files:
  - apps/android-wallet
  - apps/verifier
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

Outcome: execute the completed Android wallet and verifier sources on the exact toolchain and managed qualified device lane, repair platform-only defects within their declared app scopes and bind both APK/install/hardware evidence rows required by the release.
requirement_ids: WAL-001; WAL-004–WAL-006; WAL-008–WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-026; WAL-028; WAL-036; SRV-022; OPS-001; SEC-001
contract_ids: CTR-008; CTR-021; CTR-043
acceptance_ids: ACC-003; ACC-006–ACC-007; ACC-013–ACC-014; ACC-018; ACC-028–ACC-030; ACC-036; ACC-038; ACC-042–ACC-043; ACC-047; ACC-063–ACC-064; ACC-066
component_ids: APP-AND; APP-VERIFIER
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-03–J-06; J-10
risk_ids: R-01; R-03–R-04; R-08; R-11; R-14–R-15; R-17–R-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Build both exact sources with pinned Kotlin, AGP, Gradle and JDK inputs and produce the run-derived android-wallet-apk and android-verifier-apk rows with verified application IDs, versions, digests and continuous synthetic signer identity
- [ ] #2 On a clean managed device, provision only the reversible run transport root and split DNS, verify applicable app links, perform exact adb clean install, in-place upgrade and allowed rollback for both APKs, execute their declared wallet/verifier journeys, and remove every provisioned state at teardown
- [ ] #3 Exercise physical hardware-backed Keystore/StrongBox boundaries for wallet keys and the verifier's distinct non-exportable ES256 ReaderAuth key; prove exact RP/certificate/request binding, OS-mediated authorization where required, non-exportability, screen/backup/migration protections, no null/unset ReaderAuth and zero fallback to the synthetic lane, while unsupported hardware fails closed
- [ ] #4 Run the pinned MobSF assessment separately against the exact bytes of both APK rows and bind findings plus exact runner/device/toolchain/source/artifact/signature/install/ReaderAuth/test evidence without Play/store/production assurance; unavailable qualified runner or device is recorded only as this task-local environment blocker
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the bounded Android qualification harness/workflow for both the wallet and verifier APK rows, run their exact managed-device install/upgrade/rollback and journey matrix, exercise the verifier ReaderAuth hardware-key contract, and execute pinned MobSF separately against both exact byte sets. Repair only Android platform defects within apps/android-wallet or apps/verifier. Capture immutable build, static-assessment, signature, install, app-link, hardware-key/ReaderAuth, privacy and teardown evidence; make no store or production claim.
<!-- SECTION:PLAN:END -->
