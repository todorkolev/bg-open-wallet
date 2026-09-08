---
id: BGOW-001.113
title: >-
  Implement the TS10 migration object export and import in the wallet core and
  provider
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.96
  - BGOW-001.11
  - BGOW-001.15
  - BGOW-001.30
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-027.md
  - docs/components/svc-wp.md
  - baseline/versions.lock
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - apps/ios-wallet
  - services/wallet-provider
  - services/wallet-unit-services
  - services/pid-provider
  - services/attestation-provider
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 113000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: under DEC-027 a wallet exports a TS10 migration object with device-bound credential metadata and non-device-bound credentials, the ARF Mig_03a metadata-only path is represented as DEC-027 decides, and import into a fresh unit triggers reissuance without private-key export or a proprietary default field.
acceptance_ids: ACC-022
component_ids: SVC-WP; SVC-PID; PKG-CONTRACTS
journey_ids: J-12
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Export produces a TS10-schema object from a fresh explicit authorization, encrypted with the declared mechanism, containing no private key; import into a fresh unit reissues device-bound credentials and restores the rest, and downgrade or tampered input is refused
- [ ] #2 The metadata-only fallback for non-device-bound attestations is encoded exactly as DEC-027 decides and never as a silent attribute disclosure
- [ ] #3 The negative gate that proved migration disabled is replaced by tests of the enabled contract; a smoke drive exports from one unit and imports into another as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement export and import over the TS10 pin and the representability decision, keeping the recovery and reissuance semantics Run 1 proved, and prove it with cross-unit tests.
<!-- SECTION:PLAN:END -->
