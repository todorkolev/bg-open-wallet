---
id: BGOW-001.164
title: Fail fast on campaign ledger and closure evidence before generation
status: Demo Pending
assignee:
  - bgow-164-implementation-opus55-host-a2
created_date: '2026-09-28 09:16'
updated_date: '2026-09-28 15:28'
labels:
  - controlled-change
  - automation
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - .devcontainer/README.md
modified_files:
  - automation/preflight.py
  - automation/tests/test_preflight.py
  - automation/skills/manage-campaign/SKILL.md
  - automation/skills/implement-task/SKILL.md
parent_task_id: BGOW-001
priority: high
type: chore
ordinal: 164000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none
Outcome: extend the existing campaign preflight so lifecycle, dependency, workdir and environment errors are rejected before expensive generation/build work, and known findings/affected-consumer omissions are consolidated before candidate creation.
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035
These references describe indirect workflow support and negative-test evidence only; this task makes no product, certification or compliance claim.
Ownership: per the owner’s explicit delegation, a worker prepares evidence, code and tests; the coordinator alone owns task Notes, ledger, campaign branch and acceptance, and a fresh reviewer assesses exact C.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every attempt uses the existing swarm preflight in a task-bound pre-work mode before generation/build. Only after checkpoint A is committed does the caller supply its exact SHA; the worker checkout must be at A, while A itself records the attempt, worker branch and commands without self-referencing its own SHA. The mode verifies task state, next attempt sequence, dependency eligibility under current Demo Pending rules, repository/worktree identity and clean status, readable evidence mount, and the supported devcontainer/toolchain probe from the intended workdir. A mismatch fails closed before a sentinel expensive operation; generic plan/dispatch behavior stays compatible.
- [x] #2 CRCP is triggered by REWORK, a contract/canonical input change, a failed aggregate, or known open/recurrent findings. A clean ordinary first attempt records `CRCP Phase A: NONE` in A Notes, explicitly states there are no known open/recurrent findings, and the reviewer compares that claim with available prior findings; it needs no full packet or added plan review. For a triggered task, the worker prepares Phase A read-only against exact P/task/next-attempt before A; it records history/contract delta, finding roots and dispositions, changed-input-to-consumer/user coverage, required relations and causal-proof plan, and worktree/dependency/Demo Pending/immutable-section/tool-runtime receipts. It does not claim a future A identity.
- [x] #3 Before candidate creation on a triggered task, the worker freezes Phase B in the existing external scratch evidence directory under `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/`. The packet and independently recorded SHA-256 bind task/A/attempt and Phase A; list actual consumers and affected actor classes/journeys, never personal identifiers, credential material or payloads; identify transferred evidence by bytes; record commands/arguments, input and environment/toolchain identities, exit results and log digests, focused positive controls, digest-recomputed causal negative controls, staged-source digest and exact-C gate plan. The exact-C reviewer receives the same locator/digest, compares source bytes to C and reevaluates semantic closure; recovery rechecks the packet and hashes.
- [x] #4 The existing pre-candidate preflight validates packet locator/digest, task/A/attempt identity, required structure and declared control outcomes, then recomputes the staged source digest immediately before C. Pre-work mode requires a clean worktree; pre-candidate mode permits only the intended fully staged diff and rejects unstaged or untracked changes. Missing, stale, altered or structurally incomplete evidence fails closed before candidate commit.
- [x] #5 Coordinator and worker instructions use committed task Notes for the Phase A locator/digest and the explicit no-finding marker; external scratch evidence carries Phase B. Automation proves identity, lineage, environment and declared coverage fields, not semantic completeness. The normal fresh exact-C review remains the sole semantic assessment. Do not add a service, monitor, universal rework plan review or extra full-suite gate; preserve all current required gates.
- [x] #6 Focused tests cover accepted no-finding and triggered receipts; stale/under-counted attempts; dependency, branch, workdir, clean-tree and environment failures; missing/changed Phase A and Phase B packets; missing finding-to-consumer links; changed staged bytes; and absent or non-causal negative-control evidence. Each cheap failure is shown to stop before the sentinel expensive command.
- [x] #7 One automated CLI smoke on exact C exercises valid and invalid task-bound pre-work and pre-candidate flows and the declared automation gates, with exact inputs, command and result recorded; `git diff --check A C` (or `git show --check C`) is recorded against exact C.
- [ ] #8 In the single final pre-INDEX campaign walkthrough, a human exercises the pre-work and pre-candidate flows against valid and deliberately invalid synthetic receipts in the declared run environment and records exact C, inputs, command and observations. An independent reviewer repeats the bounded procedure. This is the only deferred human AC; it makes no claim that later release stages ran.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
- [x] #4 Worker and reviewer evidence for any triggered Phase A/Phase B packet is stored outside the checkout with exact locator and independently recorded SHA-256; the .144 A3–A6, C9/C11 and C10 findings are mapped to focused controls.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
This is a WP-10 automation/runtime task, so depend on the B10 foundation (.02); the existing WP-99 RC task .45 directly depends on .164 so automation source work completes before RC. Keep the declared scope limited to preflight.py, its focused tests and the manager/implement-task instructions.

The existing campaign preflight remains the single entry point. Add one task-bound pre-work path used on every attempt before generation/build: parse the committed ledger at exact A, enforce monotonic attempt and eligible task/dependency state under current Demo Pending policy, compare the recorded branch and worktree identity, require a clean worker tree and visible evidence mount, and run the existing devcontainer/toolchain doctor from that same workdir. A is supplied only after it is committed; do not put A's own SHA in A Notes. The command records the exact runtime result and fails cheaply; it does not start generation/build or infer provider credentials. Generic plan/dispatch callers keep current behavior. For this task, until the new path exists, bootstrap with the current generic dispatch preflight plus make dev-doctor before focused work, and record that limitation honestly.

A CRCP is required only after REWORK, contract/canonical input changes, failed aggregate, or a known open/recurrent finding. For an ordinary first attempt, write `CRCP Phase A: NONE` in A Notes, state that no open/recurrent finding is known, and have the exact-C reviewer compare this with available prior findings; do not impose an additional plan review. Under the owner's explicit delegation, the implementation worker prepares triggered Phase A as read-only evidence after P and before A, keyed to P/task/next attempt, with no code/tests/generation. The coordinator checks it and records its locator and independent SHA-256 in A Notes; for no-trigger attempts, the coordinator writes the explicit marker there. After A, the worker's pre-work command validates actual sequence and state against the record.

For a triggered candidate, the worker writes Phase B and logs in its existing external evidence directory `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/`, never in the checkout. Store packet and digest sidecar separately. Include the report's four .144 consumers (reproducibility digest, transport fixture, Kotlin overlay literal, release edge count), the C9/C11 readiness-relationship family, C10 attempt under-count, actual consumers and affected actor classes/journeys (no personal identifiers, credentials or payloads), dispositions, input/evidence provenance, positive controls and digest-recomputed causal negatives. Each control records exact argv, input digests, pinned environment/toolchain identity, exit/result and log SHA-256. Bind staged source bytes/diff to the packet by digest. Pre-candidate mode requires all intended source changes staged, no unstaged/untracked checkout changes, and recomputes that digest immediately before C; pre-work mode requires a clean tree.

The regular exact-C reviewer gets the Phase B locator and independently recorded digest, verifies exact C tree bytes against the packet, and decides semantic completeness; there is no second review stage. Recovery rechecks packet bytes, controls and source/C identity. Add standard-library tests and one CLI smoke for valid/invalid pre-work and pre-candidate cases, including a sentinel proving cheap failures precede expensive work. The worker runs focused tests, make verify-automation and `git diff --check A C` (or `git show --check C`) once on exact C. Keep all current repository gates, exact-C review, final human AC and Demo Pending lifecycle intact; add no service, monitor, extra full suite or review gate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-164-attempt-2
Verification commands: python3 -m unittest automation/tests/test_preflight.py; make verify-automation; git diff --check A2 C2; automation/bin/swarm verify-candidate BGOW-001.164 --base A2 --candidate C2; focused changed-control CLI smoke
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.164/2/bgow-164-implementation-opus55-host-a1/CRCP-PHASE-A.md
CRCP Phase A SHA-256: cf6f3d8950190ba8eedd1cdf19b2388729caf488154012077643dc0b5114a3bc
Previous attempt: 1; candidate C1=68137a78ba0531920567186f910209f58eae4698; fresh exact-C review REWORK, report /home/user/bgow-scratch/evidence/BGOW-001.164/1/bgow-164-candidate-review-g6sol-max-a1/REVIEW.md
Review finding B-01 (BLOCKING): pre-work accepted stale campaign HEAD and independent clone at A; bind campaign HEAD and registered worker worktree before the doctor.
Review finding B-02 (BLOCKING): pre-candidate accepted an unrelated actual blocker when the declared rule appeared only in log text; validate the actual JSON blocker set.
Repeated review areas: F3 lifecycle/identity (C10); F2 causal evidence relation (C9/C11). F1 consumer coverage did not repeat.
Pre-work bootstrap: use the existing task-scoped pinned devcontainer from the registered attempt-2 worktree; run the plan's generic dispatch preflight and make dev-doctor once before focused work.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 2
Assigned base: d178d63fbff5561735c3d680c14b9dd3f86b65e5
Candidate commit: 585205ab8e6bf55d0f70a4f5a2e4e7a8d80a8783
Reviewed candidate: 585205ab8e6bf55d0f70a4f5a2e4e7a8d80a8783
Review verdict: PASS
Verification result: PASS
Integration commit: 585205ab8e6bf55d0f70a4f5a2e4e7a8d80a8783

Preflight now rejects stale campaign refs and unregistered clones before doctor/sentinel, and Phase B requires the actual JSON blocker set to equal the declared refusal. The attempt-1 exact-C review rejected C1 for B-01/B-02; attempt 2 fixed both without a repeated finding. The first C2 review response was BLOCKED only because the coordinator supplied C1's gate-manifest hash; the corrected addendum verifies the C2 manifest and records PASS. The original report remains preserved.

C2 evidence: make verify-automation PASS (259 tests; includes the declared focused preflight test module), git diff --check A2 C2 PASS, verify-candidate valid=true, and the exact-C CLI smoke PASS. The four new guard mutation proofs and all focused causal controls passed.

CRCP Phase A: /home/user/bgow-scratch/evidence/BGOW-001.164/2/bgow-164-implementation-opus55-host-a1/CRCP-PHASE-A.md — SHA-256 cf6f3d8950190ba8eedd1cdf19b2388729caf488154012077643dc0b5114a3bc
CRCP Phase B: /home/user/bgow-scratch/evidence/BGOW-001.164/2/bgow-164-implementation-opus55-host-a2/CRCP-PHASE-B.json — SHA-256 06cda193c5850b8978e6d1750912a1ee1dd472fd9ff3fc226878dda24feb13a8
Exact-C gates: /home/user/bgow-scratch/evidence/BGOW-001.164/2/bgow-164-implementation-opus55-host-a2/EXACT-C-GATES.json — SHA-256 c02663d973fb3a5cc003ef4d056d119cfb568ff6abcd48507ec601f89debf60a
Independent review: /home/user/bgow-scratch/evidence/BGOW-001.164/2/bgow-164-candidate-review-g6sol-max-a2/REVIEW-ADDENDUM.md — SHA-256 82b9cddfd07c85b6cb2358b9d1f2553ee15a5d69347a089e446693f5058fa7ae. The report, sample and mutation evidence are neighboring files with verified sidecars.

Deferred human-demo ACs: #8
<!-- SECTION:FINAL_SUMMARY:END -->
