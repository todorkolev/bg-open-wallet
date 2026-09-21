---
id: BGOW-001.96
title: 'Deliver Android lost-device, recovery, rights, support and upgrade flows'
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-21 19:13'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.93
  - BGOW-001.88
  - BGOW-001.89
  - BGOW-001.136
  - BGOW-001.43
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/app-selfcare.md
  - docs/components/adp-support.md
  - docs/architecture/security-and-privacy.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 96000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human loses a unit, revokes it from self-care, reads the notice in the mailbox, recovers into a fresh unit on the emulator, and exercises RP erasure hand-off, controller-scoped rights, support reporting and an in-place upgrade from the wallet app.
requirement_ids: WAL-010; WAL-020; WAL-024; WAL-028; WAL-036; SRV-005; SRV-017; SRV-029; SRV-033; DAT-001
acceptance_ids: ACC-008; ACC-023; ACC-042; ACC-043; ACC-044; ACC-045; ACC-055; ACC-066; ACC-068
contract_ids: CTR-001; CTR-015; CTR-016; CTR-023; CTR-024; CTR-042
component_ids: APP-AND; APP-SELFCARE; SVC-WP; ADP-SUPPORT; PKG-TESTKIT
journey_ids: J-07; J-08; J-10; J-13; J-21; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human runs the lost-device sequence end to end - self-care revoke, mailbox notice read through its one-time challenge, fresh activation on the emulator - and the old unit is terminally revoked with no key restore
- [ ] #2 RP erasure hand-off, controller-scoped rights requests with distinct disposition states, and the support and security-report route are operable from the app with payload minimisation intact; a hand-off, a partial action and a retention exception are never shown as completed deletion
- [ ] #3 An in-place upgrade on the emulator migrates local data transactionally and blocks downgrade, and a failed upgrade leaves no partially migrated state
- [ ] #4 An Espresso smoke drive covering revocation, recovery, one rights request and one upgrade is part of the declared verification
- [ ] #5 A human executes the lost-device, mailbox notice, recovery, rights and support sequence in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 From a history entry, including a presentation blocked before disclosure, the app executes the TS8 DPA-report flow against the selected profile's .test hand-off fixtures. Recipient/contact resolution follows registration certificate, access certificate and RP Registry in that order; it permits the approved-directory user choice and only the exact profile-pinned Wallet Provider regional fallback, refusing an unresolved authority or destination instead of guessing from domain or language. It previews the pinned subject/body and claim-value-free machine-readable substantiation before hand-off and writes truthful local DPAReport initiation/result/evidence, cancellation and failure records with their causes. Hand-off means only local HANDOFF_INITIATED, and delivery/action is shown only with the canonically bound recipient evidence. The app smoke covers a successful local hand-off, blocked-before-disclosure reporting and unresolved-recipient refusal.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Expose the existing core lifecycle, rights and support flows through screens bound to self-care, the running mailbox and the support adapter, and prove them plus the truthful hand-off semantics with an emulator smoke drive and the runbook.

Implement the remaining WAL-020/ACC-023 recipient-resolution, preview and DPA hand-off behavior over the BGOW-001.159 record contract and BGOW-001.93 history/report context, including its failure/cancellation paths. Keep ordinary support, vulnerability reporting, controller rights and DPA reporting distinguishable; no guessed fallback, central rights/history service or delivery claim is introduced. Repeat the DPA path and refusals in the existing human trace and automated smoke.
<!-- SECTION:PLAN:END -->
