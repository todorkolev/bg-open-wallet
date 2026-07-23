---
id: BGOW-001.49
title: 'Qualify iOS builds, archives, signing and platform boundaries'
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
  - BGOW-001.33
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/components/app-ios.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
modified_files:
  - apps/ios-wallet
  - integration/mobile/ios-qualification
  - .github/workflows/mobile-ios-qualification.yml
parent_task_id: BGOW-001
type: task
ordinal: 43600
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: execute the completed iOS source on the exact qualified macOS/Xcode lanes, repair Apple-platform defects within the app scope and bind simulator plus physical IPA/device evidence required by the release.
requirement_ids: WAL-001; WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-028; WAL-036; OPS-001; SEC-001
contract_ids: CTR-021; CTR-043
acceptance_ids: ACC-013; ACC-014; ACC-018; ACC-028–ACC-030; ACC-038; ACC-042–ACC-043; ACC-066
component_ids: APP-IOS
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-03–J-04; J-06; J-10
risk_ids: R-01; R-03; R-08; R-11; R-15; R-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Build and test the exact source with Swift 6 language mode, Swift Package tools 6.2, Xcode 26.4 and iOS 17+; verify resolved packages, disabled extension, bundle identity, executable, versions and entitlements
- [ ] #2 Produce and safely verify the deterministic exact simulator app tar before simctl install, including normalized ustar order/modes/paths/symlinks and exact two-block termination
- [ ] #3 From the independently verified unsigned archive, produce and verify the exact development/ad-hoc physical IPA, nested codesign, certificate, provisioning, device scope and ephemeral keychain cleanup before managed-device install
- [ ] #4 Run the pinned MobSF assessment against the exact IPA; verify associated domains, reversible system trust/split DNS, Secure Enclave fresh authorization/non-exportability, privacy/migration/teardown and no fallback; unavailable qualified runner, signer or device is only this task-local environment blocker and no App Store/TestFlight/production claim is made
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the bounded qualified macOS/Xcode build, independent archive verifier, egress-denied signing and device/simulator harness workflows. Run exact source through simulator and managed physical lanes, execute pinned MobSF against the exact IPA, repair only iOS platform defects in scope, and capture immutable archive, signing, static assessment, install, Secure Enclave, privacy and teardown evidence.
<!-- SECTION:PLAN:END -->
