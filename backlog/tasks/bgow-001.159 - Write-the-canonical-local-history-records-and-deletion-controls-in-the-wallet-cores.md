---
id: BGOW-001.159
title: >-
  Write the canonical local-history records and deletion controls in the wallet
  cores
status: In Progress
assignee:
  - claude-opus-5-high
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 16:43'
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

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-159-attempt-1
Verification commands: make verify; git diff --check
Provider: Claude Opus 5, high effort; normal host authentication. Luna coordinates; root owns campaign state and acceptance. Follow the exact reviewed seven-AC task and verify the preparation assessment against source before relying on it.
Remaining delta: both wallet cores currently have the compatible identifier-only export envelope but lack the typed local-history store and flow writers. Implement the canonical baseline envelope, per-type mandatory payloads, truthful completed/non-completed writers, local confidentiality/integrity and deletion controls, independent required-field oracle, and core-level human-readable trace plus own-output smoke. Keep stable positional HistoryExportMetadata and exportBytes/importBytes APIs and export wire bytes. Seven existing Android consumers remain outside this task's scope; focused compatibility checks must cover actual couplings.
Scope decision: conditional TS12 SCA-specific Presentation history remains with the existing payment-channel and wallet SCA owners, including BGOW-001.119's adapter/channel work and its wallet-side consumers. This task owns the baseline types explicitly listed in AC1; it does not claim TS12, W2W, pseudonym, certificate or other future FULL-extension completion. Canonical requirements and existing disabled-capability behavior are authoritative; do not weaken an out-of-scope name/behavior gate or implement a forbidden capability under a different label.
Own Android and Swift trace/smoke must run through their existing test entry points reached by make verify. The pinned build image already includes Gradle 9.5.0, Temurin 25.0.3+9 and Swift 6.2.4, so absence of tools on the devcontainer PATH is not an environment blocker. Use offline focused tests in that image; Swift scratch copies may be writable outside the repository. No new build file, dependency, service, backend history, sync path, central index, UI shell or device/Apple qualification is part of this task. Human-readable trace delivery and reviewer repetition must not be misreported as an unobserved human execution.
Worker may run focused core and actual-consumer tests and representative causal mutation proofs, each with a passing unmutated control, successful compilation and the intended refusal. Verify every mandatory field and producer/oracle independence proportionately; no speculative generic prose parser. Preserve all prior behavior and give property-to-test mapping for removed/consolidated tests. Root alone runs the complete official make verify on frozen C; do not repeat it on A or during iteration. The pending .82 canonical correction has not been approved or applied.
Use the existing clean isolated physical worktree on this task's new branch; preserve prior branches and retained evidence. All Git/build via container paths, normal host Claude auth, no credential transfer, no Git registration repair and no main checkout edits. Only the four committed scope directories may change; no docs/baseline/automation/backlog/build configuration/upstream/.gitmodules edits.
One non-merge candidate with this checkpoint as sole parent; main stays here through verification and fresh independent technical/security review. Prior .159 candidate findings: none. Planning F02 is closed by explicit core trace/smoke; F09 was withdrawn because .93 already directly depends on .159 and .96 transitively does. No redundant consumer edge or future-screen prerequisite is needed.
Progress-check: Luna handles five minutes without meaningful progress; a quiet interval alone is not failure. Attempt wall deadline: 2026-09-21T22:00:00Z. Same manager claim must be actually renewed and checked before expiry minus fifteen minutes; root is woken only for a complete candidate/proof packet, real blocker or deadline decision. No next task is started by the worker.
<!-- SECTION:NOTES:END -->
