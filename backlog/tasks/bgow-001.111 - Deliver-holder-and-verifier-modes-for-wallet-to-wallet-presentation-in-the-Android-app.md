---
id: BGOW-001.111
title: >-
  Deliver holder and verifier modes for wallet-to-wallet presentation in the
  Android app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 06:37'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.110
  - BGOW-001.95
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-026.md
  - docs/components/app-and.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 111000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the wallet app offers an explicitly chosen verifier mode that requests an attribute presentation from another wallet over the pinned TS9 proximity profile and a holder mode that validates the peer's ReaderAuth and signed unit status before disclosure, with a wallet-local encrypted timestamp-only quota ledger enforcing the sliding 5-per-hour, 20-per-day and 50-per-week windows.
requirement_ids: WAL-005; WAL-009; WAL-018; WAL-019; WAL-036; DAT-002
acceptance_ids: ACC-017; ACC-018; ACC-028; ACC-063; ACC-064; ACC-067
contract_ids: CTR-008; CTR-009; CTR-010
component_ids: APP-AND
journey_ids: J-11
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Both users explicitly choose the W2W role; the holder sees the peer role, purpose and exact attributes and confirms before disclosure, and the request never exceeds the TS9 PresentationOffer subset rules
- [ ] #2 The quota ledger is wallet-local, encrypted and timestamp-only with no holder identity: the sliding 5-per-hour, 20-per-day and 50-per-week windows are enforced per verifier unit, quota is reserved atomically before the wire send, a failed or ambiguous delivery consumes the reservation rather than returning it, the ledger survives restart, and loss, rollback or corruption blocks verifier mode until a trustworthy window is restored instead of resetting the quota; each of these six behaviours has its own test
- [ ] #3 Retention is seven days or teardown, whichever comes first, and the ledger has no backup; a purge test proves both
- [ ] #4 Each unit records only a TS10 1.2 type-specific local result with attribute identifiers and never values, a peer stable identifier or WIA or KA material; a request above the offer, deny, cancel, an expired session, a replay and received data with intentToRetain=false each have explicit no-retention outcomes. The records are W2WPresentationRequest or W2WPresentation with the common envelope transactionIdentifier, time, transactionType and transactionResult and exactly the canonical minimum: the local role (Verifier or Holder), credential types, separate requested and presented claim-identifier lists and the non-completion reason; inspection proves the full set and every prohibited absence.
- [ ] #5 A human executes one wallet-to-wallet presentation between two emulators, including a refused over-quota attempt in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add verifier and holder modes over the proximity code and the preprovisioned ReaderAuth and status inputs, implement the wallet-local encrypted timestamp-only quota ledger with atomic pre-send reservation, and prove the six quota behaviours, the retention rule, the offer-subset rules and the type-specific no-retention history.
<!-- SECTION:PLAN:END -->
