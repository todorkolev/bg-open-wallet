---
id: BGOW-001.159
title: >-
  Write the canonical local-history records and deletion controls in the wallet
  cores
status: To Do
assignee:
  - claude-opus-5-high
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 19:13'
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
Attempt: 1
Worker branch: codex/bgow-001-159-attempt-1
Verification commands: make verify; git diff --check
Attempt 1 rejected without integration. Assigned base: 2271389ff6f8fd274811d0306d3daa51a5b2d76a. Candidate: dcb443531ce3641f82f973b5c25301c035491123. Main remains the assigned base until this replan commit; preserve the rejected candidate branch and evidence.
Independent verdict: REWORK. Full host report: /home/user/.agent-workers/workers/bgow-159-candidate-review-a1/final.md, SHA256 2c64c90bef9e879cc1327a3eafbf1837767bd8bf7ada1b02e9d770c14910fdf1. Correct finding count is five blocking F01-F05 and eight non-blocking F06-F13. Blockers: stale exhaustive Android source projection; destructive duplicate refusal in Kotlin; unsound free-text synthetic assurance checks; missing proximity writer; fabricated terminal outcomes instead of executing existing producers. F02 was subsequently reproduced with passing control in the correct pinned image.
Bounded pre-rework diagnosis: devcontainer /home/vscode/bgow-scratch/evidence/BGOW-001.159/1/bgow-159-candidate-review-a1/pre-rework-diagnosis.md, SHA256 ed1f7accf5334e330c91232bca513d03e3af71d4928cd209cde4fe6196fab0b7. Only the exact Android source-inputs.tsv is added to scope; its tree digest is derived from that inventory, and no additional pinned consumer, canonical change or device qualification is required. Hashes in that rejected-candidate diagnosis are historical and must be recomputed from the next candidate. PID nonce retry is not a business reissuance flow; do not adopt that diagnosis shorthand as a new requirement or proof.
Environment correction: first reviewer inspected host Docker/paths. The pinned image exists in devcontainer fa2385b377cb; all Git/build/image/test operations must run there with the candidate container worktree as working directory. No provisioning or credential transfer is needed. Source read-only review still permits explicitly authorized external scratch compilation/tests. No official full make verify was run on rejected C1.
Non-blocking areas to disposition in rework/review: F06 OtherTransaction prose heuristic, F07 innocent filename false refusals, F08 weak oracle-independence assertion, F09 requested versus chosen claim source, F10 differing-claim coverage, F11 measured Swift newline parity hygiene, F12 byte-comparator duplication, F13 needless encoding for prose scans. Fix causally where warranted without growing a speculative parser or new capability.
This is a scope/Plan correction with unchanged seven acceptance criteria and Definition of Done. Require fresh semantic outstanding-graph review and clean validation of exact new P before attempt 2. Normal host Claude Opus 5 high workers, Luna coordination and root-only ledger/main/official gates remain in force. The separate .82 canonical correction is still pending owner approval.

P2 semantic planning review and bounded adjudication corrected concrete ownership gaps without changing canonical documents. The immutable full P2 report is host /tmp/bgow-159-plan-review-p2-archive-20260921/final-p2-archive.md, SHA256 5313a0d004f92690039e407af71cf9a40006ff4c957570d5ed01f9f4409c860b; repair proposal is host /tmp/bgow-159-plan-review-p2-archive-20260921/repair-closure-proposal.md, SHA256 889651f3b31661600d7ff121d0c87f122ad7b20df542571e533c4954d5f67a5d. The earlier worker final.md is mutable and its historical digest is not a current artifact binding; the original C1 report is recoverable from that worker's append-only journal.ndjson record 667. Container pre-rework-diagnosis.md and its recorded ed1f7acc hash remain valid.
Root decisions: CredentialReissuance has a caller-composed baseline writer and future FULL producers; a hidden approved PoA issuance is not exempted from the all-transaction history rule merely because no journey names its log. Exercising that existing producer grants no generic issuance/reissuance capability. BGOW-001.93 owns durable-history corruption and retention mismatch/report context; BGOW-001.96 owns TS8 DPA hand-off; BGOW-001.110 owns source quarantine/alert/evidence; BGOW-001.137 owns the ACC-062 FULL processing/field manifest before final readiness; BGOW-001.147 owns redacted replay in its existing conformance root; BGOW-001.148 owns final source projection, dossier runbooks including integrated SEV-1 instructions in infra/platform/VERIFICATION.md, and the synthetic tee_required declaration. No new controlled-change task, replay framework or docs/ path is needed for these product artifacts. Canonical FULL task/review requirements take precedence over stale generic automation-skill prose; N16 is retained as non-blocking maintenance, not grounds to use the E2E external-keyholder chain.
Next .159 dispatch constraints: no invented retention duration or capacity authorization; absence of an approved capacity profile must refuse non-user deletion. Keep OtherTransaction limited to its approved description-only payload. Preserve AndroidWalletTest.kt's component-negative-gates selector and all original (1..21) coverage properties, stable export APIs/wire bytes and the seven coupled Android consumers. Measured Swift identifier-newline parity is hygiene, not permission to store values. Original C1 findings F01-F05 still require real fixes and F06-F13 must receive explicit dispositions. The .82 canonical correction remains pending and no new canonical blocker was inferred from the withdrawn RP-authority or artifact-home findings.
<!-- SECTION:NOTES:END -->
