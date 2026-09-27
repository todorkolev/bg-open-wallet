---
id: BGOW-001.163
title: Defer human demos to one final campaign walkthrough
status: Demo Pending
assignee:
  - '@codex-manager'
created_date: '2026-09-27 09:45'
updated_date: '2026-09-27 16:22'
labels:
  - controlled-change
  - automation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.129
references:
  - docs/delivery/quality-gates.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/work-packages.md
  - baseline/test-profiles/synthetic-full-v1.yaml
modified_files:
  - backlog.config.yml
  - backlog/README.md
  - automation/backlog_state.py
  - automation/decisions.py
  - automation/status.py
  - automation/validate.py
  - automation/completion.py
  - automation/ledger_errata.py
  - automation/skills/manage-campaign/SKILL.md
  - automation/skills/implement-task/SKILL.md
  - automation/skills/review-task/SKILL.md
  - automation/roles/manager.md
  - automation/roles/reviewer.md
  - automation/tests
  - .codex/agents
  - .claude/agents
  - automation/roles/worker.md
parent_task_id: BGOW-001
type: chore
ordinal: 163000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: allow implementation to continue after a task's exact candidate has passed engineering verification and independent review when only its explicitly recorded human-demo acceptance criteria remain. Such a task is visibly Demo Pending, never Done; after the single final owner-run campaign demo, its pending criteria can be closed with exact demo evidence. Canonical demo requirements remain unchanged.
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A distinct Demo Pending state is recorded only after the exact candidate has passed all engineering acceptance criteria, verification and independent review and is integrated; the Final Summary records the exact still-unchecked human-demo AC identifiers.
- [x] #2 Every listed demo AC remains unchecked, every unlisted AC and every DoD item is checked, and ledger validation replays the exact candidate plus the Demo Pending state checkpoint and rejects missing, extra, duplicate or already-checked deferred AC identifiers.
- [x] #3 Demo Pending satisfies dependency readiness for ordinary downstream engineering and provisional BGOW-001.45 RC materialization. Evidence-index BGOW-001.46 and final-review BGOW-001.47 remain strict Done gates, preserving the accepted-result, signing and immutable-horizon order; every completion path counts Demo Pending as unfinished and cannot report campaign completion until all pending demo criteria are closed.
- [x] #4 As each task's pending demo ACs are executed within the one final owner-run campaign walkthrough, that task can become Done only through a task-only evidence checkpoint that checks those ACs and records the exact demo result and evidence locator; replay validates both state transitions against the same exact candidate.
- [x] #5 Canonical docs/ and baseline/ demo requirements are unchanged. Positive and negative automation tests cover eligibility, provisional dependency readiness, strict INDEX/FINAL readiness, incomplete final-demo closure and successful exact-evidence closure; make verify-automation and git diff --check pass.
- [ ] #6 The bounded human demonstration for this task takes place in the pre-INDEX segment of the single final campaign walkthrough. A human confirms the real campaign's Demo Pending task list and exact pending AC identifiers against the ordered evidence matrix, demonstrates an actual Demo Pending eligibility/checkpoint and its task-only evidence closure against the same candidate, and confirms the matrix assigns RC/INDEX before the immutable horizon and the .47 actual-root observation after cutover. This step makes no claim that later stages have run; an independent reviewer repeats this bounded procedure, and one automated smoke check validates the matrix format and exact pending AC identities.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add a fail-closed Demo Pending state for tasks whose exact candidate, every non-demo acceptance criterion, Definition of Done, declared verification, independent review and integration have passed while named human-demo ACs remain unchecked. Record the exact deferred AC identifiers in the task Final Summary; replay both the A→C→Demo Pending checkpoint and the later Demo Pending→Done checkpoint against the same candidate, allowing no unlisted unchecked criteria or unchecked DoD item. Permit Demo Pending dependencies only for ordinary engineering and provisional RC materialization; keep BGOW-001.46, BGOW-001.47 and campaign completion gated on full Done so the final human evidence, index signing, immutable cutover and post-teardown review retain their required order. Stage exact technical carrier results in append-only Demo Pending summaries for explicitly revised consumers without turning them into PASS, settled owner rows or effective READY. The one final owner-run campaign walkthrough uses a complete ordered matrix, covers all pending flows and repeats, demonstrates RC before INDEX, demonstrates the generated INDEX before the horizon, and ends with the actual post-teardown observation; as each task-specific demonstration is completed in that same walkthrough, the manager records its task-only Demo Pending→Done evidence checkpoint before advancing to the next release stage. Update the ledger state machine, dependency/status/replay/completion checks, focused tests, manager/worker/reviewer instructions and generated role adapters. Leave canonical docs and baseline unchanged. Run focused state-transition tests, make verify-automation and git diff --check.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-163-attempt-3
Verification commands: automation/bin/swarm verify-candidate BGOW-001.163 --base A --candidate C; focused Demo Pending and final-demo transition tests; make verify-automation; git diff --check
Repeat review areas: delayed Demo Pending-to-Done closure after unrelated commits; exact human-demo eligibility including .150 AC6 while excluding engineering ACs; incomplete final closure; checked deferred-ID refusal in isolation; append-only IAM deferral settlement compatibility
Rework cause triage after attempts 1-2:
- Eligibility relied on literal demo-context words after detecting a human action. This missed the explicitly human-visible final-release observation in .150 AC6. Expand only for the existing human-visible observation marker and lock the actual .150/.144/.46/.163 eligibility boundary in tests.
- The checked-deferred test also left a non-deferred engineering AC unchecked, so its refusal did not prove the checked deferred ID was rejected. Isolate the deferred ID with all other criteria checked and assert the exact refusal.
- The final-demo transition allowed only Demo evidence rows, despite current .150 and owner contracts requiring preserved STAGED rows plus appended SETTLED carriers. Allow only exact deferred-demo evidence and well-formed settlement rows, and test both accepted owner closure and refusal of malformed or incomplete additions.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 3
Assigned base: cd638ed97b9dac0bfdedc1f44172f1ea13c65a5f
Candidate commit: 299130c803d7ab196240fcad0a682ac40485fedb
Reviewed candidate: 299130c803d7ab196240fcad0a682ac40485fedb
Review verdict: PASS
Verification result: PASS
Integration commit: 299130c803d7ab196240fcad0a682ac40485fedb
Deferred human-demo ACs: #6
<!-- SECTION:FINAL_SUMMARY:END -->
