---
id: BGOW-001.159
title: >-
  Write the canonical local-history records and deletion controls in the wallet
  cores
status: Rework
assignee:
  - claude-opus-5-high
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 19:27'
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
  - integration/mobile/android-qualification/source-inputs.tsv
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

Exercise the existing producer state machines in both cores and in the task-local smoke: online and proximity presentation, PID submit outcomes and any completed or non-completed issuance from the already approved hidden proof-of-age pool, synthetic signing finalization and purpose-bound handoff. Persist their actual outputs through the local history store. Distinguish the operation from its history type: an invalid-nonce retry does not itself establish credential reissuance. DPAReport, CredentialDeletion, CredentialReissuance and OtherTransaction currently have no upstream producer in these libraries; exercise their explicit caller-composed writers without claiming a nonexistent flow, backend or application shell. Actual FULL CredentialReissuance producers belong to BGOW-001.116 and BGOW-001.113/BGOW-001.138. The approved hidden single-use proof-of-age pool is not a generic issuance or reissuance route; observing its existing issuance outcomes for canonical history must not expose an offer, management or generic credential capability. Keep synthetic-signing assurance semantics closed and typed, with appropriate opaque references; ordinary file metadata is not an assurance claim.

Refresh only the exhaustive Android source projection at integration/mobile/android-qualification/source-inputs.tsv for the final tracked Android core/test paths, modes and content digests. This task is the producer of those changed source bytes; BGOW-001.48 retains device qualification and runner/receipt ownership. Leave unresolved qualification rows, historical evidence, baseline pins and canonical documents unchanged. Updating this projection makes no device or Apple-lane qualification claim.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-159-attempt-2
Verification commands: make verify; git diff --check
Provider: Claude Opus 5, high effort with normal host authentication; Luna coordinates, root alone owns campaign state/acceptance/official full gates. Before reusing the finished implementation worker, send /compact and wait for completion. Follow exact current task and Plan; verify the remaining-delta assessment against source. Preserve rejected attempt-1 branch and evidence. Candidate 1 dcb443531ce3641f82f973b5c25301c035491123 (base 2271389ff6f8fd274811d0306d3daa51a5b2d76a) is reusable implementation material, not an accepted result; produce one non-merge candidate whose sole parent is this new active checkpoint.
Reviewed plan: 7808119b2abb3df18eb688c68a0f23a8d3809014. Fresh full P2 current-doc/outstanding-graph review followed by the same independent planning context's exact P2-to-P3 affected-closure PASS. Immutable host P3 report /tmp/bgow-159-plan-review-p2-archive-20260921/p3-pass.md, SHA256 b122953354cc1bc79031b997dada43e47f7d49072c28d71b2d38bf6384553084. Exact-P make verify-automation PASS, log SHA256 2490094ac97c6c51ad8e89efefd32c3f57eec55389a294c21f80e010f1fa3cab. Remaining P3 N2 closes here with new attempt/branch; PoA history should represent the actual issuance operation with requested/issued counts, not fabricate reissuance or expose per-credential pool mechanics; DPA regional fallback remains refuse-by-default until pinned in its .96 owner; stale generic skill prose never replaces the canonical FULL final-review contract.
Remaining delta from rejected C1: F01 refresh the sole newly scoped integration/mobile/android-qualification/source-inputs.tsv from final tracked Android paths/modes/bytes; F02 duplicate refusal must preserve the different original Kotlin record; F03 remove unsound free-prose assurance scanning in favor of closed typed synthetic status/outcome and appropriate opaque references; F04 add genuine proximity output recording; F05 execute existing online/proximity, PID, approved hidden PoA issuance, signing-finalize and handoff producers and persist their actual outputs in both cores and smoke, covering causal noncompletion. DPAReport/CredentialDeletion/CredentialReissuance/OtherTransaction caller-composed writers remain explicit as stated in Plan; they do not activate absent generic or future FULL routes. No new production orchestrator/UI/backend is required.
Prior review: five blocking F01-F05 and eight non-blocking F06-F13. The original C1 review is journal-backed at host /home/user/.agent-workers/workers/bgow-159-candidate-review-a1/journal.ndjson record 667; its old final.md is mutable and not current evidence. Container bounded diagnosis /home/vscode/bgow-scratch/evidence/BGOW-001.159/1/bgow-159-candidate-review-a1/pre-rework-diagnosis.md SHA256 ed1f7accf5334e330c91232bca513d03e3af71d4928cd209cde4fe6196fab0b7 confirms F02 with passing compiled control and the one-file source-inventory closure. Do not copy historical C1 hashes into the next projection. Root scope verification passed for C1; no full official make verify was run on it.
Disposition all non-blocking areas: F06 OtherTransaction prose heuristic (description only, no speculative generic parser); F07 innocent signing filenames/PAdES false refusals; F08 weak oracle-independence assertion; F09 requested versus chosen claim source; F10 differing-claim coverage; F11 measured Swift newline parity hygiene, not a privacy defect; F12 duplicate byte comparator; F13 unnecessary encoding for prose scans. Correct real defects minimally and justify retained limitations with evidence. Closed typed assurance semantics must not reject ordinary file metadata or assert UEP/AdES/QES/QC/qseal/timestamp/legal effect. No invented retention duration, threshold or capacity-profile authorization: unapproved non-user capacity deletion must refuse.
Compatibility: stable four-field positional HistoryExportMetadata and exportBytes/importBytes signatures and existing export wire bytes; preserve existing successful/failed histories and every original AndroidWalletTest (1..21) property plus its component-negative-gates.tsv path/selector binding. Seven existing Android consumers are outside product scope; focused checks cover real couplings and root full gate covers the remaining consumers. No weakening of disabled-capability gates or forbidden functionality under renamed symbols. Future FULL TS12/W2W/pseudonym/certificate/migration extension and real DPA UI remain at their existing owners. Human-readable core trace and both-core own-output smoke must be reached by the declared test entrypoints; never claim an unobserved human/device/Apple qualification run.
Execution environment: host worker uses normal host auth and the already isolated physical tree /home/user/work/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3. ALL Git/image/build/test commands run through docker exec -u vscode -w /workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3 fa2385b377cb. Pinned image bgow-build-foundation:363c4e5376c9f36df10fe5f8, ID sha256:7dd2812990278b4fa0c503ac8b008e70a9dffc226f30ce90d410f9616e42d3dd contains Gradle 9.5.0, Temurin 25.0.3+9, Swift 6.2.4 and Node24.18.0; use existing offline caches/Maven volume bgow-b10-maven-1baaec7b74bae4b5742e2bd1. Host Docker image inventory or missing devcontainer PATH tools is not a blocker. No auth transfer/provisioning/Git registration repair; no source from main checkout. Writable Swift test copies and logs belong outside source under /home/vscode/bgow-scratch, never large RAM/tmp copies.
Run focused unmutated controls, actual consumer and qualification-source checks, and proportionate compiling causal mutations in both languages. Report every AC/property, commands/environment/log paths+digests, any removed/consolidated test property mapping, and full findings. Freeze C once clean. Root alone runs official full make verify on exact C; worker/reviewer do not rerun it, and independent reviewer may use explicitly authorized external scratch copies while preserving C. Only the four core/test directories and exact Android source projection may change; no build configuration/docs/baseline/automation/backlog/upstream/.gitmodules or unresolved-qualification/historical-evidence edits. The pending .82 canonical correction is not approved/applied.
Progress-check: Luna handles five minutes without meaningful progress; quiet alone is not failure. Attempt wall deadline: 2026-09-21T23:00:00Z. Renew/check the same manager claim actually every thirty minutes and before expiry minus fifteen minutes. Remain in one authorized lifecycle until a complete candidate/proof packet, real blocker or explicit deadline decision; no status-only root wakeups. No next task or main-branch change by the worker.
<!-- SECTION:NOTES:END -->
