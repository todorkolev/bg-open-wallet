---
id: BGOW-001.98
title: >-
  Execute the emulator qualification lanes deferred by BGOW-001.28 and
  BGOW-001.48
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 09:06'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.95
  - BGOW-001.96
  - BGOW-001.97
  - BGOW-001.48
  - BGOW-001.50
  - BGOW-001.54
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - baseline/versions.lock
modified_files:
  - integration/mobile/android-qualification
  - infra/platform
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 98000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the Android qualification harness executes on the emulator - clean install, in-place upgrade, blocked and below-minimum rejection and allowlisted rollback for both APKs, the declared wallet and verifier journeys, and run-scoped DNS and trust provisioning - producing an accepted Android qualification lock from emulator evidence under the input class DEC-030 admits, while physical-hardware rows stay unresolved.
requirement_ids: WAL-036; SUP-001; OPS-001; SEC-001; SRV-030
acceptance_ids: ACC-013; ACC-014; ACC-038; ACC-043; ACC-063; ACC-066
contract_ids: CTR-021; CTR-043
component_ids: APP-AND; APP-VERIFIER; OPS-PLATFORM
journey_ids: J-01; J-03; J-04; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 This task produces evidence and writes no application source: it reads the tracked apps/android-wallet and apps/verifier bytes to derive the source-input table and executes their built APKs. A finding that requires an application change reopens the owning Android task and this qualification is re-executed afterwards; a repair made inside this candidate is a scope defect
- [ ] #2 The harness runs both APKs through clean install, in-place upgrade, blocked and below-minimum rejection and allowlisted rollback on the emulator, executes the declared wallet and verifier journeys and provisions and removes the run-scoped transport root and split DNS; every unresolved row whose missing input was a device or emulator is retired by an executed result
- [ ] #3 The harness materialises the Android qualification lock from the emulator evidence under the DEC-030 input class with a run-scoped receipt authority configured for the client-qualification and finalization ledgers, so an executed row carries a signed receipt rather than a hand-edited PASS; physical-hardware rows such as StrongBox and hardware Keystore stay recorded as unresolved and an emulator result cannot be written against them
- [ ] #4 The not-executable-at-this-gate rows owned by BGOW-001.28, BGOW-001.48 and BGOW-001.53 that named the emulator as the missing input are removed, and the parser still fails on an unowned, empty or unsupported row
- [ ] #5 The qualification run is a declared verification command and its evidence is content-addressed; the run records the exact SDK, build-tools, platform-tools, emulator and system-image revisions and digests and the KVM acceleration state
- [ ] #6 A human executes one full install, upgrade, rollback and journey qualification pass on the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Point the existing harness at the emulator lane, execute every deferred step it already describes against the current APK source bytes, configure a run-scoped receipt authority and let the ledgers reflect executed results. Keep physical-hardware evidence unresolved and honestly labelled; the final refresh against the last Android change happens in the release-tail refresh task.
<!-- SECTION:PLAN:END -->
