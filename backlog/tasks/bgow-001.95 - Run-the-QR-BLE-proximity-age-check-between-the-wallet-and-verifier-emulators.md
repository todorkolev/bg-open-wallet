---
id: BGOW-001.95
title: Run the QR/BLE proximity age check between the wallet and verifier emulators
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.93
  - BGOW-001.94
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/app-verifier.md
  - docs/governance/decisions/DEC-026.md
modified_files:
  - apps/android-wallet
  - apps/verifier
  - integration/mobile
  - integration/presentation
parent_task_id: BGOW-001
type: task
ordinal: 95000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the offline proximity age check runs from the wallet app to the verifier app across two emulators through the admitted QR forward engagement and BLE device-retrieval mechanism with zero network calls, and an unavailable BLE mechanism is recorded as an honest unavailable result rather than replaced by a runbook-declared substitute transport.
requirement_ids: WAL-004; WAL-016; WAL-018; WAL-036; SRV-022; DAT-002
acceptance_ids: ACC-004; ACC-005; ACC-006; ACC-007; ACC-036; ACC-039; ACC-064
contract_ids: CTR-008; CTR-028; CTR-043
component_ids: APP-AND; APP-VERIFIER
journey_ids: J-04
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The session executes through the admitted mechanism only: QR forward engagement plus BLE device retrieval on the pinned ISO 18013-5 profile with the exact engagement, cipher suite and termination behaviour the Run 1 proximity oracle asserts; an unlisted transport, a downgrade or a substitute bridge is refused by the code and cannot be enabled by configuration or by a runbook declaration
- [ ] #2 If the pinned BLE mechanism cannot execute between the emulators, the result is recorded as an honest unresolved or unavailable row naming the exact missing input, the journey is not reported as completed, and no substitute transport is counted as journey completion or as device BLE evidence
- [ ] #3 The drive proves zero wallet and verifier network calls during the session, both apps show the single-use result and the wallet records the history entry with attribute identifiers only
- [ ] #4 A two-emulator smoke drive is part of the declared verification and fails when the transport, the profile or the zero-network property is not the admitted one
- [ ] #5 A human executes the proximity age check from the wallet emulator to the verifier emulator, or the recorded unavailable result and its exact missing input in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 A colluding-edge-observer regression spans multiple proximity presentations and compares verifier, engagement, BLE edge and any status-observer views that are applicable to the offline session. After subtracting disclosed values and the permitted RP-specific pseudonym, size, timing, certificate-chain, encryption/holder-binding and failure-behaviour metadata reveal no stable wallet, device, credential, key, attestation or session identifier across presentations; the test records any residual linkability risk explicitly and fails when a prohibited stable correlation appears.
- [ ] #7 The two-emulator drive asserts reader-side erasure after the single-use result is committed: no raw session or response byte remains in the reader process or its stores, logs or screenshots; a retained-bytes negative fails the drive after an unmutated control passes.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Bind the wallet and verifier apps through the emulator lane and drive the proximity session over the admitted QR and BLE mechanism, keeping the Run 1 profile assertions as the oracle. If BLE cannot execute between emulators, record an unresolved row with its exact missing input instead of declaring a substitute bridge; a different transport needs an accepted contract first.
<!-- SECTION:PLAN:END -->
