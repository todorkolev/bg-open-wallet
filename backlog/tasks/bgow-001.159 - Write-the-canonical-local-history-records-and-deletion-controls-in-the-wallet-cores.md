---
id: BGOW-001.159
title: >-
  Write the canonical local-history records and deletion controls in the wallet
  cores
status: Done
assignee:
  - claude-opus-5-high
created_date: '2026-09-20 20:17'
updated_date: '2026-09-22 01:37'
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
- [x] #1 Both cores write local-history records for completed and non-completed baseline online/proximity Presentation, SigningSealing, DataDeletionRequest, DPAReport, CredentialIssuance, CredentialReissuance and CredentialDeletion flows. Each has transactionIdentifier, time, transactionType and transactionResult, exactly one canonical type-specific payload and all of its mandatory fields; project-only events use the permitted OtherTransaction mapping. Completed means the local operation finished, never recipient delivery/action or completed erasure; NotCompleted carries the cause. Synthetic signing remains SYNTHETIC TEST without an AdES/QES/qseal/timestamp/legal-effect claim.
- [x] #2 Presentation records separate requested and presented claim identifiers, store no attribute values, and every non-completed record carries its causal failure reason; local-only confidentiality/integrity properties remain enforced.
- [x] #3 An independent required-field oracle causally rejects missing mandatory fields, forbidden attribute values, invalid type widening/OtherTransaction bypass, and producer/oracle coupling; no speculative generic prose parser is required.
- [x] #4 The user can delete an entry before minimum retention only after a consequence warning; non-user deletion remains refused except the pinned capacity case, which requires advance notice and export guidance. Tests exercise missing-warning and missing-guidance refusals.
- [x] #5 Existing successful/failed histories and synthetic-history-export-v1 remain behaviorally and byte-format compatible; deleted records disappear from later exports and future FULL extensions remain with their existing owners.
- [x] #6 Android and iOS core tests cover the actual completed/non-completed flow writers and deletion enforcement without introducing a backend history store, sync path, or central index.
- [x] #7 This task has no application screen. A human follows a readable core-level demonstration trace for completed and non-completed supported record flows and the deletion consequence-warning path, and the reviewer repeats that trace. One automated smoke drive over both cores' own outputs writes every supported record type, exercises missing-warning and non-user-deletion refusals and confirms compatible export/deletion behavior as part of declared verification. User-facing Android screens remain with BGOW-001.93 and BGOW-001.96; this core demonstration makes no device or Apple-lane qualification claim.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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
Attempt: 4
Worker branch: codex/bgow-001-159-attempt-4
Verification commands: make verify; git diff --check
Fresh Claude Opus 5 high implementation context. Root owns main/Backlog/gates/acceptance; Luna coordinates only. Exact seven AC, Plan and five scope paths remain those of independently reviewed P3=7808119b2abb3df18eb688c68a0f23a8d3809014; no new planning contract or canonical change. Create one non-merge C with this checkpoint as sole parent, keep main here, preserve rejected C1/C2/C3 branches and evidence. Read current contract and source before treating any repair proposal as authoritative.
C3=4239efb4cf2f15c4a6d1e1cb5b9fa2c52d33601d (parent A3=cd133cf9a64326b7874f34a9a7416cce7690c256) is rejected. Its fresh review was BLOCKED for execution by the reviewer workspace-trust permission layer, not PASS, but found source-level blocking F-A3-01. Immutable host archive /tmp/bgow-159-c3-review-archive-20260921/final-review-a3.md SHA256 f5dbeaab7af7d065d983593755ca4932d89e94ebd8e73ce94624e3f44ff065dd; source finding was then confirmed against exact C3 by the known-working independent Opus triage context, including a passing unmodified test that asserts the false 0/0 record. Manager rejects that actual defect; no official full make verify was run on C3. Manager scope PASS log SHA45a5e5da503dbd2ba29d23a1e741407b3204575c9d5e4818687049359b4a6883.
Mandatory bounded triage before the fourth attempt is complete: host /tmp/bgow-159-c3-count-triage.md SHA256 835bb013413dc9cc61677caad776953426b04abdaed62ec92e8ba82fac6bb4f4. The prior C2 triage and manager A3 repair instruction incorrectly treated targetKeyCount as the issuance-operation count; it is mutable LIVE inventory that retireTargetKeys/terminate correctly erase. C3 moved one fixture before the credential leg, but its sibling sent a real 30-key request, then asserted requested=0 after retirement. This literal compliance with the wrong field instruction does not satisfy the unchanged truthful-history contract. The old instruction to use targetKeyCount is superseded here.
Required outcome: preserve the original issuance operation's requested credential count as producer-owned numeric metadata independent of secret-key cleanup. Root selects the operation-request interpretation: capture the validated operation input at construction/replacement (not merely bytes later sent on the wire). No hardcoded30 and no separate caller-supplied history count. Keep targetKeyCount's existing live-inventory/cleanup semantics and destroy keys exactly as before; an integer count retains no keys or per-credential mechanics. The triage's private latch plus read-only snapshot requestedCredentialCount is a measured scope proposal, not permission to change a wire schema or route. Trace reachable retirement, termination, cancellation and nonce-restart paths so the original requested count survives; do not blindly derive issued/completed facts from a later lifecycle state if a reachable cleanup would erase an already completed operation. Preserve actual completed and non-completed outcomes with their causes.
Proof must retain committed, precredential noncompletion, and retired-after-real-request-failure paths. Show real request construction/exchange keys before failure and key destruction afterward, while truthful requested/issued counts remain. Anchor expectations in observed producer operations and cross-state facts, not solely in the same field the writer reads. Causal probes in BOTH languages reset retained count during retirement, project live keys as requested count, and revert the writer to live inventory; each must compile and fail at the intended historical-count assertion, not an earlier issued<=requested invariant or vacuous0/0. Cover other reachable cleanup paths proportionately; no general lifecycle redesign or every-line mutation campaign.
Scope closure checked by triage: ProofOfAge.kt, History.kt, LocalHistoryTest.kt, ActivationPidPoaTest.kt; ProofOfAge.swift, History.swift, LocalHistoryTests.swift; existing exact source-inputs.tsv. All are within current directories/exact path. Snapshot is an in-process type with no serializer/wire route. Update the existing positional snapshot equality in ActivationPidPoaTest.kt to include the new fact without weakening its original privacy/cleanup checks. Four Android digest cells are expected to change relative to C3; regenerate final exhaustive projection from tracked paths/modes/bytes, never hand-copy old hashes. Return any genuinely unforeseen scope/contract issue before editing it.
Preserve every C3 repair and prove no regression: no invented retention default, explicit unknown-retention warning, unconfigured capacity-authorization refusal separate from actor/notice/guidance with positive TEST-ONLY fixtures, queued hand-off/DPA NotCompleted, whitespace/newline parity, provider-v-RP country minimum, typed assurance surface and truthful comments/no prose parser, actual baseline producer writers, duplicate integrity, independent oracle, canonical-bytes privacy assertion, stable four-field positional HistoryExportMetadata/exportBytes/importBytes/wire bytes, original Android (1..21) properties and component-negative-gates selector. No generic issuance/reissuance route, new capability, backend history/sync/index/orchestrator/UI, invented active profile or duration. Future FULL and UI owners stay as Plan states.
Focused checks on final bytes: both core controls/smoke/readable trace, changed historical-count causal probes with FULL retained compile/test logs and exact assertion locations, disabled-capabilities and recovery consumers, Android qualification after final TSV regeneration, diff-check. Reuse prior evidence only to understand unchanged properties; never label another SHA's execution as new-C execution. Keep logs as one writer per path and unique scratch work roots; retain full probe logs outside disposable-copy cleanup; contaminated/orphaned/compile-failed results are not proof. Report all previous finding dispositions and changed/removed test-property mapping. Root alone runs full make verify on frozen C after independent review readiness. No observed human/device/emulator/simulator/Apple qualification claim.
Environment: use already isolated physical tree, new branch from this checkpoint; normal HOST Claude auth and explicit existing-isolation worktree:false exception. All Git/image/build/test operations through docker exec -u vscode -w /workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3 fa2385b377cb. Pinned image bgow-build-foundation:363c4e5376c9f36df10fe5f8 and existing Maven volume bgow-b10-maven-1baaec7b74bae4b5742e2bd1, offline. External evidence/copies under /home/vscode/bgow-scratch. Use the normal workspace-trust/permission flow for authorized operations, never bypass an actual denial, transfer credentials, provision or repair Git metadata. No main/Backlog/docs/baseline/automation/build configuration/upstream/.gitmodules/unresolved-qualification/historical-evidence edits. User's broad authorization remains; .82 canonical correction is still pending and unapplied.
Progress-check: Luna handles five minutes without meaningful progress; quiet alone is not failure. Attempt wall deadline: 2026-09-22T02:00:00Z. Renew/check the same private run4 manager claim actually every thirty minutes and before expiry minus fifteen minutes. One lifecycle to complete candidate/proofs, real blocker or explicit deadline decision; no status-only root wakeups and no next task by the worker.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 4
Assigned base: 15414f9400e46fbaa2df1e07a98f0d882abe1291
Candidate commit: f379326cd0570d3ff2860b7190d13f632ad2622f
Reviewed candidate: f379326cd0570d3ff2860b7190d13f632ad2622f
Review verdict: PASS
Verification result: PASS
Integration commit: f379326cd0570d3ff2860b7190d13f632ad2622f

Implemented the canonical type-specific local-history records, independent mandatory-field oracle, producer-output adapters, local store, and warning/authorization-based deletion controls in both wallet cores. Actual operation requested/issued counts survive secret-key cleanup; real failure retains 30/0 and completed-then-cancelled issuance retains 30/30 Completed with zero live key inventory. Legacy HistoryExportMetadata/export/import wire compatibility is preserved. Android source projection is exact (37 total rows, 27 Android-wallet rows).

Root acceptance is bound to the exact candidate, unchanged source tree 8f9702fedc2d8b786a6ed66b000c7e92899ae4f9, container fa2385b377cb and pinned build-image ID sha256:7dd2812990278b4fa0c503ac8b008e70a9dffc226f30ce90d410f9616e42d3dd. Scope PASS log SHA256 18d541aeca66573f78df27417e151e6a8c5f79d81286269ffd6bbba7f8d7d396. Root make verify completed 2026-09-22T01:28:40Z, exit 0, log SHA256 118ad6032cdb2f6029a4b57cfc7a17e1404b0d692f4fa3648e17e6886d8d98ab; git diff --check A..C exit 0. Full command/configuration/input/environment evidence is in /home/vscode/bgow-scratch/evidence/BGOW-001.159/4/manager/official-gates.json. Root's full gate covers all seven Android consumers and both wallet cores.

Fresh independent Claude Opus 5 high review PASS, 0 blocking and 2 nonblocking findings: /home/vscode/bgow-scratch/evidence/BGOW-001.159/4/manager/independent-review-accepted.md SHA256 e11fb98d030c2bde0fd7fbdd883fd85683d9797a287c150e735d1b93ac7e772d. Reviewer independently ran Android 83 and Swift 75 controls, four compiling historical-count mutants at the intended assertions, two coupled consumers, TSV projection and scope/ancestry checks. Worker focused evidence has ten compiling count/lifecycle probes; it is supplementary, not a substitute for independent review. Canonical AC1-7 and all C1/C2 repair obligations were assessed; F-A3-01 is fixed. Unknown retention keeps warning mandatory; unknown capacity refuses independently of notice/guidance; positive capacity inputs are TEST-ONLY. Queued handoffs remain NotCompleted. Ordinary metadata is not an assurance assertion.

N1 disposition: accepted as nonblocking test discrimination. The post-cleanup AC1 payload invariant may fail before its own numeric assertions under a bad writer, while AC6 independently and causally detects the wrong live-inventory count in both languages. Existing coverage meets this task; no new task or repeated test matrix is needed.

N2 disposition: root accepts the operation-level interpretation after reading the source-grounded addendum /home/vscode/bgow-scratch/evidence/BGOW-001.159/4/bgow-159-candidate-review-a4/n2-addendum-20260922.md SHA256 80022ad1e1431cb38789aba0fef00e682c3134ee1ecf131e2bbf534872ed7497. A DAILY epoch awaiting its retirement barrier has not committed the local issuance operation; issuer-committed/unclaimed response material is not this local completion milestone. Counts are historical after local commit, independently of later cleanup; this does not redefine issued to mean merely surviving inventory. Canon names requested/issued counts and separately defines local Completed, but does not require history events at every intermediate producer state. The public writer can accept such a snapshot; absence of an automatic caller alone is not the basis of acceptance. The addendum withdrew its contract-change question; no canonical change or new requirement is introduced.

Access evidence: the C4 reviewer used the already trusted host project with the approved container route and a successful initial source/toolchain/external-evidence probe. No credentials, permission configuration or bypass flags were changed. The earlier C3 untrusted-worktree launch refusal is not claimed to have been globally resolved.

Limitations and retained ownership: in-memory/core automated evidence only; no durable-storage, device, Apple-lane, human-observation, real-profile, certification or production approval claim. BGOW-001.93/.96 retain durable confidentiality/corruption handling and the visible Android journeys, actual DPA resolution and approved regional fallback; no unknown policy pin is invented. Caller-composed CredentialReissuance is exercised here; actual FULL producer work remains with BGOW-001.116 and BGOW-001.113/.138. Reviewer PASS is a procedural, unauthenticated assessment.
<!-- SECTION:FINAL_SUMMARY:END -->
