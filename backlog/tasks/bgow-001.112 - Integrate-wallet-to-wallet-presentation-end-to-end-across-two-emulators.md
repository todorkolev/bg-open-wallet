---
id: BGOW-001.112
title: Integrate wallet-to-wallet presentation end to end across two emulators
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 00:24'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.111
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-026.md
modified_files:
  - integration/presentation
  - integration/mobile
parent_task_id: BGOW-001
type: task
ordinal: 112000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the wallet-to-wallet journey runs as an integration drive with ReaderAuth, unit-status, quota, restart-persistence and history assertions, and the TS10 1.2 transaction-log mapping DEC-026 names is verified.
requirement_ids: WAL-018; WAL-019; DAT-002; SEC-001
acceptance_ids: ACC-017; ACC-035; ACC-063; ACC-064
contract_ids: CTR-008; CTR-009; CTR-010
component_ids: APP-AND; SVC-WP; SVC-TRUST; SVC-STATUS
journey_ids: J-11
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The drive establishes two emulators, performs the journey on the pinned TS9 profile through the admitted QR and BLE mechanism, and asserts ReaderAuth and unit-status validation, quota enforcement across a restart, the seven-day retention bound and both history entries
- [ ] #2 The drive fails when the peer ReaderAuth is replaced by a foreign one, when the unit status is stale or revoked, when the window is exceeded, when the ledger is rolled back, or when a history entry leaks a value, a peer stable identifier or WIA or KA material
- [ ] #3 If the pinned BLE mechanism cannot execute between emulators the drive records an honest unavailable result naming the exact missing input and does not report the journey as completed
- [ ] #4 A human executes the complete wallet-to-wallet journey across two emulators in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #5 The residual-linkability probe for the wallet-to-wallet channel compares both peers' stores, caches, logs and history and fails if a reusable subject, credential, holder-key, WIA, KA, status reference, proof or presentation/session correlator survives across transactions; only the minimum user-visible history fields declared by the local-history contract may remain.
- [ ] #6 The residual-linkability evidence includes the colluding public edge observer and compares wire metadata across independent transactions: request and response sizes and padding class, timing and retry/failure behaviour, TLS or access-certificate chain, response-encryption key binding and holder-proof binding. A reusable cross-transaction value or stable distinguishable wire pattern outside the canonical minimised history fails the channel; the probe retains no payload or secret.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the two-emulator drive over the delivered modes, make every negative explicit, and keep the unavailable-transport outcome honest rather than substituting a bridge.

Add the explicit residual-linkability probe to the two-emulator drive and enumerate the prohibited cross-transaction correlators rather than treating value minimisation alone as proof.

Extend the channel linkability drive to the public edge and the canonical size, timing, certificate-chain, response-encryption, holder-binding and failure dimensions, using payload-free captures and independent transactions.
<!-- SECTION:PLAN:END -->
