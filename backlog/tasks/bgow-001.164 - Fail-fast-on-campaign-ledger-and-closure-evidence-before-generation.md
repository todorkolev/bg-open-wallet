---
id: BGOW-001.164
title: Fail fast on campaign ledger and closure evidence before generation
status: To Do
assignee: []
created_date: '2026-09-28 09:16'
updated_date: '2026-09-28 09:26'
labels:
  - controlled-change
  - automation
  - feature
milestone: m-0
dependencies:
  - BGOW-001.03
references:
  - docs/governance/decisions/DEC-030.md
  - docs/evidence/README.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/acceptance-criteria.md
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
Work package: WP-99
Blocking decisions: none
Outcome: extend the existing campaign preflight so lifecycle, dependency, workdir and environment errors are rejected before expensive generation/build work, and known findings/affected-consumer omissions are consolidated before candidate creation.
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035
These IDs describe coordinator/worker/reviewer separation and reproducible negative-test evidence only; this task adds no product capability.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A task-bound pre-work mode in the existing preflight validates the committed task/A/attempt sequence, current dependency eligibility, expected branch and clean worker worktree, and the supported environment probe from the intended workdir before any generation/build starts. Invalid inputs fail closed before a sentinel expensive command can run; generic plan/dispatch behavior remains compatible.
- [ ] #2 Before candidate creation, the worker freezes a content-addressed Phase B CRCP packet with exact task/A/attempt identity; dispositions for all known open or recurrent finding roots; changed-input to actual consumer and affected-user mapping; transferred-evidence identity; focused passing positive controls; digest-recomputed causal negative controls that fail through supported paths; and the exact-C gate plan. Existing preflight checks packet reference, digest, identity, required structure and recorded control outcomes, and rejects missing, mismatched or changed bytes.
- [ ] #3 Coordinator and worker instructions use committed task Notes for Phase A and the existing evidence directory for Phase B. Automation verifies identity, sequence, environment receipt and declared coverage fields but makes no claim that semantic completeness is mechanical; the normal fresh exact-C reviewer checks that. Required repository gates and independent review remain intact, with no service, monitor, universal rework plan review or additional full-suite gate.
- [ ] #4 Focused tests prove valid pre-work and CRCP acceptance plus cheap rejection for stale/under-counted attempts, ineligible dependencies, wrong/dirty worktree, failed environment probe, absent or changed packet, missing finding-to-consumer links, and absent or non-causal negative-control evidence.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
- [ ] #4 The worker-indexed Phase A and Phase B CRCP evidence binds exact task/base/attempt and packet bytes, and explicitly maps the reported .144 A3–A6 consumers, C9/C11 relation family and C10 attempt-count rejection to focused controls.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Read the current repository preflight, task-ledger parser, environment doctor, manager and implementation-worker instructions, and the current canonical evidence/governance references. Treat the owner-provided retrospective as process evidence; current docs/ and baseline/ remain product truth.

Keep the existing preflight command and its generic plan/dispatch behavior. Add the smallest task-bound pre-work option that reads the committed task checkpoint and rejects an invalid attempt sequence, task state or dependency eligibility, mismatched branch/base, wrong or dirty worktree, and failed supported environment probe from the intended workdir before any expensive generation/build command can run. Preserve current dependency/Demo Pending rules.

Before activation, have the implementation worker prepare a Phase A CRCP receipt from the exact reviewed plan and prior findings: history/contract delta, open or recurrent roots, changed-input-to-consumer/user map, validation relationships and causal-proof plan, clean-tree/attempt/dependency/Demo Pending and immutable-section checks, and tool-runtime receipt. The coordinator remains the only writer of task Notes and commits the receipt reference and digest in checkpoint A.

Before C, the worker freezes a Phase B CRCP packet in the existing evidence directory. Bind it to task, A and attempt; list the actual affected consumers/users and dispositions for known findings; identify any transferred evidence by byte identity; record focused passing positive controls, digest-recomputed causal negative controls through supported paths, and the exact-C gate plan. Add a cheap candidate-preflight mode in the existing command to verify packet digest, identity, required fields and declared outcomes, rejecting absent, stale, altered or incomplete structural evidence before candidate creation. The automation checks identity, lineage and declared references; the normal fresh exact-C reviewer decides semantic completeness.

Update only the manager and implement-task instructions needed to make Phase A/Phase B responsibilities explicit. Add focused tests for accepted receipts and each cheap rejection, including a sentinel proving expensive work is not invoked. Keep required repository gates and independent exact-C review unchanged; add no service, monitor, universal rework plan review or extra full-suite gate. Run the declared focused tests, make verify-automation and git diff --check on exact C.
<!-- SECTION:PLAN:END -->
