---
id: BGOW-001.159
title: >-
  Write the canonical local-history records and deletion controls in the wallet
  cores
status: Rework
assignee:
  - claude-opus-5-high
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 21:35'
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
Attempt: 3
Worker branch: codex/bgow-001-159-attempt-3
Verification commands: make verify; git diff --check
Claude Opus 5 high implementation; compact the finished worker and wait before reusing it. Luna coordinates only. Root owns main, Backlog, official gates and acceptance. The seven AC, Plan and five declared scope paths remain unchanged from reviewed P3=7808119b2abb3df18eb688c68a0f23a8d3809014. Main stays at this checkpoint while C is implemented and independently reviewed. Produce exactly one non-merge C with this checkpoint as sole parent; preserve rejected C1/C2 branches and all evidence.
Rejected C2=c2afea22efac3c78ca17c89237ef9f027d67c975, parent A2=934e7bb9432c2108e3fa7bdd8d189da91890fcfc. Independent C2 review: devcontainer /home/vscode/bgow-scratch/evidence/BGOW-001.159/2/bgow-159-candidate-review-a2/final-review.md, SHA256 b9b21c44d518d8d670313a21e3801684108bc1b1cb0810a094c1603df2605caf, REWORK with two blocking and seven non-blocking findings. Root additionally treats queued-to-Completed and a blank consequence warning as substantive AC1/AC4 defects. C2 manager scope check PASS log SHA5950a9a29eaee4d1ee990ccd682504e0ebcc4a98ac81e2b930e67b4cb4c3e4f1; no official full make verify was run on either rejected candidate.
Required triage after second consecutive REWORK is complete: /home/vscode/bgow-scratch/evidence/BGOW-001.159/2/bgow-159-candidate-review-a2/triage/c2-rework-triage.md, SHA256 e8085ad08ab14f41346ec127b4af3d5433430f5db3b4bae4b6ba8e016bd6b019. It measured reference fixes only in external scratch, not an accepted candidate. Causes: inherited C1 behavior was checked only against five numbered deltas and not the rest of the contract; producer tests supplied their own expected values; early assertions masked the intended causal check; mutation logs discarded the stack frames. No scope or Plan change is needed. Read actual source/current contract, not only the remaining-delta list, before adopting scratch proposals.
Required repairs: (1) remove every invented runtime retention duration/default/public constant. Explicit unknown retention conservatively requires a consequence warning; only explicit injected policy can establish a duration. Test durations are labelled test-only, never an approved active profile. (2) Capacity deletion must have an explicit caller-injected authorization decision with an unconfigured/refuse default, separate from actor naming and required advance notice/export guidance. No real capacity profile is currently pinned; positive policy tests use an explicitly authorised test fixture and claim no active profile. The trusted in-process caller remains the policy boundary: no signature, lookup service, trusted clock/authentication framework or extra capability is introduced. The triage left CAPACITY_POLICY unchanged; root requires this small additional unknown-policy refusal within existing AC4. (3) Remove redundant caller requestedKeyCount and derive both PoA counts from epoch.targetKeyCount, with issued count gated on the actual committed state. (4) Both dataDeletionRequest and caller-composed dpaReport treat queued/INITIATED as NotCompleted with cause; only actual handed-off/received transport may claim completed local hand-off. (5) Reject whitespace-only consequence warnings consistently in both cores and enforce full Swift identifier/reference matches, including trailing-newline refusals.
Other required dispositions: correct RV-N01 comments to claim closure only of the typed assurance surface; ordinary file metadata stays free, no prose scanner or gratuitous identifier pin. Keep canonical RP country mandatory while provider country is optional where the canonical provider minimum omits it. Put the Kotlin canonical-bytes privacy assertion before any earlier equality assertion that masks it, and describe the observed failure point truthfully. Demonstrate the independent-oracle coupling assertion causally with the measured projection-mirroring mutation. Preserve full compile/test/mutant logs outside disposable copies; a compile error or an earlier unrelated invariant is not a causal kill. The PoA binding mutation should use targetKeyCount+1 so issued<=requested does not mask the intended assertion. Every RV-B01/B02 and RV-N01..N07 gets an explicit evidence-bound disposition.
Already true at C2: real online/proximity/PID/hidden-PoA/signing/handoff state machines drive records; caller-composed reissuance/deletion/DPA/Other writers activate no absent route; duplicate refusal preserves the original; typed synthetic assurance, export compatibility and original Android (1..21) properties remain. Verify and preserve these, the component-negative-gates path/selector, no-values/minimal IDs, all noncompletion causes, no generic capability or backend/history sync/index, and the exact current Plan's future-owner boundaries. Keep the four-field positional HistoryExportMetadata and exportBytes/importBytes API and wire bytes. Do not change another task, build configuration, docs/baseline/automation/backlog/upstream/.gitmodules, unresolved qualification or historical evidence.
Focused verification on final bytes: both core test/smoke entrypoints and readable trace; meaningful compiled causal probes for changed counts, unknown-policy deletion, queued hand-off, warning/identifier parity, intended privacy assertion and oracle coupling; disabled-capabilities and recovery consumers; Android qualification tests after regenerating source-inputs.tsv from final tracked paths/modes/content. Retain all full logs and assertion locations. Prior same-SHA evidence informs unchanged properties but never claims execution at new C; root alone runs official full make verify on frozen C after readiness for independent review. No arbitrary fixed test count, removed/consolidated property loss, human/device/simulator/Apple qualification claim.
Use the existing isolated physical worktree on the new branch. Every Git/image/build/test operation goes through docker exec -u vscode -w /workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3 fa2385b377cb; normal HOST Claude auth, explicit existing-isolation worktree:false exception, no credential transfer/provisioning/Git metadata repair. Pinned image bgow-build-foundation:363c4e5376c9f36df10fe5f8 IDsha256:7dd2812990278b4fa0c503ac8b008e70a9dffc226f30ce90d410f9616e42d3dd, existing Maven volume bgow-b10-maven-1baaec7b74bae4b5742e2bd1, offline. Logs/copies under /home/vscode/bgow-scratch; never bulk RAM/tmp. Treat scratch proposals as references to verify, not guaranteed fixes.
Progress-check: Luna handles five minutes without meaningful progress; silence alone is not failure. Attempt wall deadline: 2026-09-22T00:00:00Z. Actually renew/check the same private run4 manager claim every thirty minutes and before expiry minus fifteen minutes. One lifecycle to complete candidate/proofs, real blocker or explicit deadline decision, no status-only root wakeups. No next task by worker; .82 canonical correction remains pending and unapplied.
<!-- SECTION:NOTES:END -->
