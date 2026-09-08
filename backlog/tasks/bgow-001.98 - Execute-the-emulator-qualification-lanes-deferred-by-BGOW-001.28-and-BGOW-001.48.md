---
id: BGOW-001.98
title: >-
  Execute the emulator qualification lanes deferred by BGOW-001.28 and
  BGOW-001.48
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
  - BGOW-001.95
  - BGOW-001.96
  - BGOW-001.48
  - BGOW-001.50
  - BGOW-001.54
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
  - integration/mobile/android-qualification
  - scripts/release
  - scripts/platform
  - scripts/build
  - infra/platform
  - infra/key-management
  - apps/android-wallet
  - apps/verifier
  - .github
parent_task_id: BGOW-001
type: task
ordinal: 98000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the Android qualification harness executes on the emulator: clean install, in-place upgrade and allowlisted rollback for both APKs, the declared wallet and verifier journeys, and run-scoped DNS and trust provisioning, producing an accepted Android qualification lock from emulator evidence as DEC-030 admits.
acceptance_ids: ACC-013; ACC-014; ACC-043; ACC-063; ACC-064
component_ids: APP-AND; APP-VERIFIER; OPS-PLATFORM
journey_ids: J-01; J-03; J-04; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The qualification harness runs both APKs through clean install, in-place upgrade, blocked/below-minimum rejection and allowlisted rollback on the emulator, executes the declared journeys, provisions and removes the run-scoped transport root and split DNS, and every unresolved-qualification row whose missing input was a device or emulator is retired by an executed result
- [ ] #2 The harness materialises the Android qualification lock from the emulator evidence under the input class DEC-030 names, a run-scoped receipt authority is configured for the client-qualification and finalization ledgers so executed rows carry signed receipts instead of hand-edited PASS values, and physical-hardware rows (StrongBox, hardware Keystore) stay recorded as unresolved rather than claimed
- [ ] #3 The not-executable-at-this-gate rows owned by BGOW-001.28, BGOW-001.48 and BGOW-001.53 that named the emulator as missing are removed, and their parser still fails on an unowned or empty row
- [ ] #4 The qualification run is a declared verification command and its evidence is content-addressed
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Point the existing harness at the emulator lane, execute every deferred step it already describes, and let the ledgers reflect executed results. Physical-hardware evidence stays unresolved and honestly labelled; nothing is inferred from the emulator that only hardware can show.
<!-- SECTION:PLAN:END -->
