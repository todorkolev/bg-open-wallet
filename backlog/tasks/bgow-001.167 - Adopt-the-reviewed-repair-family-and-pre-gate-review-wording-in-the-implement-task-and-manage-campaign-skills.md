---
id: BGOW-001.167
title: >-
  Adopt the reviewed repair-family and pre-gate review wording in the
  implement-task and manage-campaign skills
status: Demo Pending
assignee:
  - '@bgow-167-implementation-opus55-a1'
created_date: '2026-10-01 15:10'
updated_date: '2026-10-01 18:42'
labels:
  - controlled-change
  - automation
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.165
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
modified_files:
  - automation/skills/implement-task/SKILL.md
  - automation/skills/manage-campaign/SKILL.md
parent_task_id: BGOW-001
type: chore
ordinal: 166000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none
Outcome: the implement-task and manage-campaign skills carry, byte for byte, the independently reviewed v4 repair-family and pre-gate review wording: a per-family repair row with isolation, sibling-fixture and out-of-fence rules; the engineering-iteration definition; the two-failure consequence with the existing bounded triage as the whole-task diagnosis; a changed mechanism and falsifier for a repeated finding key before another dispatch; a pre-gate review that returns only the existing PASS, REWORK or BLOCKED verdicts; and a fresh reviewer for the final re-review of the unchanged candidate. No other path, role, verdict token, schema, runtime, model or permission rule changes.
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035

Basis: the external proposal patch b9e200f6b9faa305b9da7943e752580349a9f8231cefa9d09c3b72dd1f886adc, independently reviewed PASS (report sha256 970c12cb0b72074441622d29d00b68529269512a4db684d71fb4d867780923d7). That proposal PASS authorizes nothing; this task is the adoption route.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Byte-exact adoption. The pre-images recorded at A are the implement-task blob 86d66a9e20d27b44295737cc0f4dc00cf1a06a36 (last touched 56b05d5f) and the manage-campaign blob 7c135f3008cfc9bbc95b629c4caa38eb8da5d9e8 (last touched 559c9ba0); both were identical at A12 1c1a9862 and at main 92b194a6 when this contract was prepared. If either differs at A, re-run the patch check and send the real delta to review before dispatch. The candidate's two post-image blobs equal 50c0cd300aefc9e59e7963ac20a426c1a71e8e6a (implement-task) and 0d11fee1cd6dd06cddad2a95526a714b5055d5fc (manage-campaign), i.e. the reviewed patch b9e200f6b9faa305b9da7943e752580349a9f8231cefa9d09c3b72dd1f886adc applied to those pre-images (patch -p1, 31 added lines: 13 added/1 removed and 18 added/0 removed); a different pre-image gives different expected blobs, recomputed and re-reviewed.
- [x] #2 Scope. `git diff --name-only A C` is exactly automation/skills/implement-task/SKILL.md and automation/skills/manage-campaign/SKILL.md; no role, review-task, security-reviewer, generated adapter, test, schema, config, ledger, docs, baseline or .gitmodules/upstream change; no new verdict token, role, schema, framework, daemon, timer, resume semantics, or model/permission/routing change. C is one non-merge commit on A.
- [x] #3 The reviewed wording holds in the final text (read-checks, not runtime proof): a pre-gate review with only NON-BLOCKING findings returns BLOCKED naming each pending gate, never REWORK; any substantiated BLOCKING finding returns REWORK listing all blockers; a pre-gate review is never PASS or acceptance; PASS comes only from the later review of the same unchanged C by a fresh reviewer covering every AC, DoD item and required gate; a repeated finding key, product or not, needs a changed mechanism and falsifier before another dispatch; the bounded triage is the whole-task diagnosis when it covers the whole task, and the plan check follows; the wording reads "C committed and campaign HEAD still A"; receipts are reused only under the existing receipt rule, never across SHAs; counters are derived from canonical history, never capped or reset; each repair row carries invariant/AC citation, frozen AC IDs and old status, callers and siblings, mechanism, executed counterexample, positive control, trust-boundary negative or mutation red, fence disposition, owner and remaining validation, with the Phase A record or a linked annex by locator and SHA-256, isolated authorized observation only, a sibling fixture check before a shared-invariant edit, and an out-of-fence path routed to the reviewed plan route.
- [x] #4 Checks run once each on the candidate, in this order. First the truly cheap checks, recorded: the patch check on the A pre-images (or the blob equality of AC 1) and `python3 automation/generators/render_agent_definitions.py --check` (adapters unchanged, none regenerated). Then ONE mandatory `make verify-automation` with native exit 0, and `git diff --check` exit 0. The repository's `verify-automation` target is the Backlog CLI 1.48.0 version check plus `./automation/bin/swarm validate`; the worker records the target definition at A, and its single run is the swarm validation of the candidate, so `swarm validate` is not run separately on the same candidate. If the target at A no longer runs `swarm validate`, the worker runs it once separately and records why. No result is reused across SHAs. The strict To Do Plan-only unit-retention route does not apply to this instruction-text candidate. The task-bound `swarm preflight --phase pre-work` runs at activation (exact A, worker checkout), not at P. P is validated by one worker `make verify-automation` of the committed clean P, which runs the `swarm validate` that Start step 6 requires, followed by the fresh exact-P semantic review and the dispatch preflight.
- [x] #5 A fresh independent exact-C review (new context; not the worker, not the BGOW-001.151 C14 reviewers, not a continuation of any proposal reviewer) compares `git diff A C` to the patch hash and the blob IDs, re-checks AC 3 against AGENTS.md, automation/roles/reviewer.md lines 74-76 and the manage-campaign pre-image lines 397-398 (a NON-BLOCKING finding does not by itself return a candidate), and returns PASS, REWORK or BLOCKED only, bound to C.
- [ ] #6 Human demo and automated drive (FULL every-task rule, no waiver). The automated smoke drive is the native check sequence of AC 4 on the exact candidate: the patch/blob and `render_agent_definitions.py --check` checks, ONE `make verify-automation` with native exit 0 and `git diff --check`, recorded with exact C, inputs, command and result. The human AC is deferred to the single final campaign walkthrough: a human, in the declared run environment, reads the adopted wording in the two skills against the reviewed patch blobs of AC 1 and walks the pre-gate review decision rule of AC 3 (only NON-BLOCKING findings return BLOCKED naming each pending gate, a substantiated BLOCKING finding returns REWORK, never PASS or acceptance), and an independent reviewer repeats it; this is the only deferred human AC. After the exact-C PASS and fast-forward the task is Demo Pending until that one final owner walkthrough; an accepted Demo Pending predecessor neither blocks it nor adds a human checkpoint. No fake Done or fabricated demo.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
- [x] #4 Expected and actual blobs, the patch hash, the review comparison and the check logs are recorded with the candidate evidence.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Adopt the already independently reviewed wording byte-exactly and add nothing. At A the worker records the two pre-image blobs and computes the expected post-image blobs; applies the reviewed patch with `patch -p1` or `git apply` in the isolated worktree; commits one Conventional Commit, for example `chore(automation): adopt reviewed repair-family and pre-gate review wording`; runs the cheap patch/blob and adapter checks of AC 4 first, then one `make verify-automation` (the version check plus `swarm validate`; no separate `swarm validate` on the same candidate) and `git diff --check`; and freezes logs and hashes under `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/`. Any wording change is a real delta: it needs a new proposal review and, when it changes this contract, a new plan commit, never an in-task edit. Capacity: one worker worktree of about 200 MB plus evidence under 64 MiB, charged by ROOT at activation against the free space then current; no build, image or full repository gate.

After the exact-C PASS and fast-forward the task is Demo Pending until the single final owner walkthrough of AC 6; the strict To Do Plan-only route stays unavailable for this instruction-text candidate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker identity: bgow-167-implementation-opus55-a1 (Claude Opus 5.5 xhigh; native registered worktree; host-authenticated local profile)
Worker branch: codex/bgow-001-167-attempt-1
Expected worker worktree: REUSED carrier /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-12 (container Git cwd; host alias /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-12); the directory name is historical (BGOW-001.151 attempt 12, C14 bfadd839 preserved on its own branch); the checked-out branch is codex/bgow-001-167-attempt-1 created from A1
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.167 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.167/1/bgow-167-implementation-opus55-a1; patch -p1 --dry-run of PROPOSED-WORKFLOW-v4.patch (sha256 b9e200f6b9faa305b9da7943e752580349a9f8231cefa9d09c3b72dd1f886adc) on the A1 pre-images and blob equality 86d66a9e/7c135f30 -> 50c0cd30/0d11fee1; python3 automation/generators/render_agent_definitions.py --check; make verify-automation; git diff --check; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.167 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.167/1/bgow-167-implementation-opus55-a1; automation/bin/swarm verify-candidate BGOW-001.167 --base A1 --candidate C1
Reviewed Plan verification list (verbatim intent): the cheap patch/blob and adapter checks of AC 4 first, then ONE make verify-automation, git diff --check, then the pre-candidate preflight and verify-candidate; no separate swarm validate on the same candidate.
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.167/1/dispatch-preparation/reuse/CRCP-PHASE-A.md
CRCP Phase A SHA-256: e2b62f97c29b99e42ddf0fb2fe91c4b88efa6d16d85069e028aa6f48489961f5
Plan provenance (committed at P2 12db2060c4724d8ed1c679bdf6e6bf463fd81a0e, preserved verbatim; not dispatch fields):
Process lineage (external evidence; this is plan provenance, not an attempt and not a review of this task): patch (devcontainer fa2385b377cb as user vscode; the host copy under /home/user/bgow-scratch/ has the equal sha256) /home/vscode/bgow-scratch/evidence/BGOW-001.151/12/owner-consolidated-review/v4-local-proposal/PROPOSED-WORKFLOW-v4.patch sha256 b9e200f6b9faa305b9da7943e752580349a9f8231cefa9d09c3b72dd1f886adc; finding disposition 39f1a55cd388c447a3901b1605fc268a91db2bd604c5a5dc70ca1339c8419bef; independent proposal review PASS .../independent-local-proposal-review/v4/REPORT-V4.md sha256 970c12cb0b72074441622d29d00b68529269512a4db684d71fb4d867780923d7 (after REWORK reviews of v2 and v3, both closed in v4).
Pre-images at main 92b194a6a72fb4d00a30eb0196fb4cf02ce57bea: implement-task blob 86d66a9e20d27b44295737cc0f4dc00cf1a06a36, manage-campaign blob 7c135f3008cfc9bbc95b629c4caa38eb8da5d9e8, identical at A12 1c1a9862dc1c844b05ea8681b6b316c88e8af999; the worker revalidates both at A.
Scheduling: this plan commit exists only because BGOW-001.151 left the active slot; the adoption cycle runs before the next eligible dispatch. The BGOW-001.45 dependency list was extended with this task in the same plan commit.
Activation items for the manager (review round 1, report sha256 5120b3578eb0b01489f16544b23f77f6321214706c3026b5a3b56754cab205e6, N1-N5): the worker worktree needs the checkout-local Backlog CLI (git-ignored automation/node_modules is provisioned by the manager at activation); the reviewed wording's BLOCKED verdict means no BLOCKING finding with gates pending and is mapped that way in the dispatch, not as a task blocker; review-task step 4 stays unchanged by design; adoption before the next dispatch is a manager scheduling statement (this task is a dependency of BGOW-001.45 only); the repair of AC 6 follows review finding B3.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 677e9b01a8f12f998d06904d2e2e071d09b8dff7
Candidate commit: 15b98693bfb2bb291343421e6715244cff8cdf57
Reviewed candidate: 15b98693bfb2bb291343421e6715244cff8cdf57
Review verdict: PASS
Verification result: PASS
Integration commit: 15b98693bfb2bb291343421e6715244cff8cdf57
Deferred human-demo ACs: #6

C1 is one non-merge Conventional Commit (chore(automation): adopt reviewed repair-family and pre-gate review wording) directly on A, branch codex/bgow-001-167-attempt-1, in the reused carrier directory .worktrees/bgow-001.151-attempt-12 (historical name; the BGOW-001.151 C14 branch is untouched). It changes exactly automation/skills/implement-task/SKILL.md (blob 86d66a9e20d27b44295737cc0f4dc00cf1a06a36 to 50c0cd300aefc9e59e7963ac20a426c1a71e8e6a) and automation/skills/manage-campaign/SKILL.md (blob 7c135f3008cfc9bbc95b629c4caa38eb8da5d9e8 to 0d11fee1cd6dd06cddad2a95526a714b5055d5fc): the reviewed patch b9e200f6b9faa305b9da7943e752580349a9f8231cefa9d09c3b72dd1f886adc applied with patch -p1 (13 added/1 removed and 18 added/0 removed). git diff-tree digest 3997add5a4682625bc775f3a132ae3dc7b7cff2284a1537c3cd1b640e19032ec; the task file is byte-identical at A and C.
Engineering evidence on the exact candidate (author bgow-167-implementation-opus55-a1; tree /home/user/bgow-scratch/evidence/BGOW-001.167/1/bgow-167-implementation-opus55-a1, FINAL-RECEIPT.md sha256 4eb0054da44f8ffe016df2112fd7577597c9c49f66cbe49ab9d556afe7742ede, SHA256SUMS sha256 44ad115df79bd51eb8e7567c262989608659f33a869acc388f8f87b00f3c8bd3). Native results in order: pre-work preflight exit 0 (two earlier environment-only runs retained: no remoteEnv; unpinned Claude 2.1.284); patch pre-image dry run and blob equality PASS; causal temporary-copy control 0, n1 1, n2 1 (copy removed); render_agent_definitions.py --check 0; AC 3 read-check 0; CRCP Phase A TRIGGERED (sha256 e2b62f97c29b99e42ddf0fb2fe91c4b88efa6d16d85069e028aa6f48489961f5); CRCP Phase B sha256 344b93249abbc4851f0c79f2520acdcb996ff37003803e6918957b731975dadf; pre-candidate preflight 0; ONE make verify-automation native exit 0 on the clean exact C (266 tests; 2026-10-01T17:33:41Z to 17:40:15Z; stdout sha256 1d6dc0eb4569c49fd1357c15aca55d09f5ad475d25ebe280ec6f7ee7e790b952); git diff --check A C exit 0; automation/bin/swarm verify-candidate on the campaign root valid, exit 0 (stdout sha256 d8bfebe94fbfb34eeb36eec857081fdbdc0364e340af458b4ee34fbb72aa9c79; an earlier run with --repo set to the worker worktree refused because HEAD was C, a wrong invocation retained, not a source defect).
Independent review of the exact candidate: a fresh Claude Sonnet 5.5 context (bgow-167-c1-final-review-sonnet55-r1) returned PASS bound to C with BLOCKING 0 and NON-BLOCKING 2; report /home/user/bgow-scratch/evidence/BGOW-001.167/1/bgow-167-c1-final-review-sonnet55-r1/REPORT.md sha256 5af193fcd5368b7bc1965aff00c7a84fb3ff2b636fa7cab579bf907f06a8cb41. It re-derived ancestry, blobs, patch, diff-tree, Phase A/B and the evidence seal itself and ran an independent patch control and mutant. Reviewer limits: the PASS is a procedural, unauthenticated assessment; reviewer freshness is self-attested; it relied on the author's exact-C receipts for make verify-automation, render --check, pre-work, pre-candidate and the Phase B negatives; no runtime or behavioural claim; it is not certification, production approval or a human demo.
Deferred human-demo criterion: AC #6 (a human reads the adopted wording in the two skills against the reviewed blobs and walks the pre-gate review decision rule, and an independent reviewer repeats it) stays unchecked until that human supplies exact demo evidence in the single final campaign walkthrough. The automated drive (the native sequence of AC 4 on the exact C) and the reviewer's reading are engineering evidence, not a substitute. No human demo, certification or Done is claimed.
NB-1 disposition (wording): the adopted manage-campaign text uses "the repeat disposition" and "the plan check" as definite terms the skills do not define. The meaning is recoverable from the same sentence (CRCP "finding roots and dispositions"; the independently checked repair plan). The wording is accepted as is: AC 1 makes it byte-exact and the Plan forbids an in-task edit. Future owner: a later reviewed wording proposal adopted through a new controlled-change task that declares the same two skill paths; no such task exists at this checkpoint, and it may be created only through the reviewed plan route.
NB-2 disposition (mapping): a pre-gate review verdict BLOCKED means no BLOCKING finding with the named gates pending; it is not a Task Blocked state, and manage-campaign step 6 (a blocked task is recorded and other work continues) does not apply to it. The mapping is already present in this task's committed Notes (plan-review item N3: mapped that way in the dispatch, not as a task blocker). ROOT applies it as the dispatch classification from the next dispatch on: a pre-gate review with only NON-BLOCKING findings is recorded as gates pending, a substantiated BLOCKING finding is REWORK, and neither is PASS or acceptance.
Constraints this task imposes on later tasks: none on a declared path or scope (only the two skill files changed). Only ordinary engineering and the provisional release candidate (BGOW-001.45, which depends on this task) may proceed past this Demo Pending predecessor; INDEX and FINAL remain gated on Done after the single final walkthrough.
UNPROVEN or not executed by the reviewer: make verify-automation (author receipt only), render_agent_definitions.py --check, the pre-work and pre-candidate preflights and the Phase B negative refusals (receipts only), and any runtime behaviour of the adopted wording (read-check evidence only).
Closure-route note (STOP-1): when this checkpoint was written the validator did not classify AC #6 as a human-demo criterion (the interposed clause in "a human, in the declared run environment, reads"); the old failure is recorded in the frozen recovery-prep packet (SHA256SUMS sha256 1eb38406194a883b61408614962e77460245cf6632a80465e318bee689532ba8). The checkpoint sits directly on C on a side branch and reaches the campaign branch only together with the separately reviewed classifier repair R on top of it, in one fast-forward; the campaign branch never held it alone. AC #6 and the human walkthrough are unchanged and still pending.
<!-- SECTION:FINAL_SUMMARY:END -->
