---
id: BGOW-001.159
title: >-
  Write the canonical local-history records and deletion controls in the wallet
  cores
status: To Do
assignee: []
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 12:37'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.38
references:
  - docs/architecture/security-and-privacy.md
  - docs/requirements/wallet.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/architecture/journeys.md
modified_files:
  - apps/android-wallet/src/main/kotlin/bg/openwallet/androidwallet
  - apps/android-wallet/src/test
  - apps/ios-wallet/Sources/IOSWalletCore
  - apps/ios-wallet/Tests
parent_task_id: BGOW-001
type: task
ordinal: 159000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none
Create the shared Android+iOS local-history record contract and user deletion controls while preserving current confidentiality/integrity, local-only storage, successful/failed history behavior, and the existing synthetic-history-export format. Future FULL record extensions remain with their current owners.
requirement_ids: WAL-009; WAL-019; WAL-020; WAL-028; DAT-001; DAT-002
acceptance_ids: ACC-018; ACC-023; ACC-028; ACC-045
component_ids: APP-AND; APP-IOS
Ownership: Producer for the WP-20 and WP-21 wallet-core roots, executed under WP-90 because one task carries exactly one work package and the record contract spans both cores; no transparency, IAM, key or infrastructure surface is added.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Both cores write local-history records for completed and non-completed baseline online/proximity Presentation, SigningSealing, DataDeletionRequest, DPAReport, CredentialIssuance, CredentialReissuance and CredentialDeletion flows. Each has transactionIdentifier, time, transactionType and transactionResult, exactly one canonical type-specific payload and all of its mandatory fields; project-only events use the permitted OtherTransaction mapping. Completed means the local operation finished, never recipient delivery/action or completed erasure; NotCompleted carries the cause. Synthetic signing remains SYNTHETIC TEST without an AdES/QES/qseal/timestamp/legal-effect claim.
- [ ] #2 Presentation records separate requested and presented claim identifiers, store no attribute values, and every non-completed record carries its causal failure reason; local-only confidentiality/integrity properties remain enforced.
- [ ] #3 An independent required-field oracle causally rejects missing mandatory fields, forbidden attribute values, invalid type widening/OtherTransaction bypass, and producer/oracle coupling; no speculative generic prose parser is required.
- [ ] #4 The user can delete an entry before minimum retention only after a consequence warning; non-user deletion remains refused except the pinned capacity case, which requires advance notice and export guidance. Tests exercise missing-warning and missing-guidance refusals.
- [ ] #5 Existing successful/failed histories and synthetic-history-export-v1 remain behaviorally and byte-format compatible; deleted records disappear from later exports and future FULL extensions remain with their existing owners.
- [ ] #6 Android and iOS core tests cover the actual completed/non-completed flow writers and deletion enforcement without introducing a backend history store, sync path, or central index.
- [ ] #7 This task has no application screen. A human follows a readable core-level demonstration trace for completed and non-completed supported record flows and the deletion consequence-warning path, and the reviewer repeats that trace. One automated smoke drive over both cores' own outputs writes every supported record type, exercises missing-warning and non-user-deletion refusals and confirms compatible export/deletion behavior as part of declared verification. User-facing Android screens remain with BGOW-001.93 and BGOW-001.96; this core demonstration makes no device or Apple-lane qualification claim.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Introduce the common envelope and per-type payloads at the existing completion/failure points in both cores, deriving required fields in an independent oracle. Enforce deletion warnings and the capacity exception at the local store boundary, retain local-only storage and current export bytes, and leave FULL extensions to their declared owners.

Expose the task-local human trace and automated smoke through the already scoped core test/driver surfaces; do not add an application shell or require future Android screens before this core contract can be accepted. BGOW-001.93 already directly depends on this task and BGOW-001.96 depends on BGOW-001.93, so no redundant ordering edge is needed.
<!-- SECTION:PLAN:END -->
