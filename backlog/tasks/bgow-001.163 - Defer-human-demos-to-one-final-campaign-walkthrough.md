---
id: BGOW-001.163
title: Defer human demos to one final campaign walkthrough
status: To Do
assignee: []
created_date: '2026-09-27 09:45'
updated_date: '2026-09-27 09:46'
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
- [ ] #1 A distinct Demo Pending state is recorded only after the exact candidate has passed all engineering acceptance criteria, verification and independent review and is integrated; the Final Summary records the exact still-unchecked human-demo AC identifiers.
- [ ] #2 Every listed demo AC remains unchecked, every unlisted AC and every DoD item is checked, and ledger validation replays the exact candidate plus the Demo Pending state checkpoint and rejects missing, extra, duplicate or already-checked deferred AC identifiers.
- [ ] #3 Demo Pending satisfies task dependency readiness so downstream engineering can proceed, while status and completion checks count it as unfinished and cannot report campaign completion until all pending demo criteria are closed.
- [ ] #4 After the final owner-run demo, a Demo Pending task can become Done only through a task-only evidence checkpoint that checks its pending ACs and records the final demo result and evidence locator; replay validates both state transitions against the same exact candidate.
- [ ] #5 Canonical docs/ and baseline/ demo requirements are unchanged. Positive and negative automation tests cover eligibility, dependency readiness, incomplete final-demo closure and successful exact-evidence closure; make verify-automation and git diff --check pass.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the smallest fail-closed Demo Pending lifecycle in the ledger. Keep human-demo ACs unchecked and explicitly named after exact-C engineering review and integration; permit downstream task readiness from this state while every completion path continues to require Done. Validate the exact candidate evidence and the Demo Pending state checkpoint. At the final owner demo, require one task-only Demo Pending-to-Done checkpoint with all deferred ACs checked and a human-readable evidence locator, and replay both state transitions against the same candidate. Update the workflow docs, skills and generated role adapters to explain this exact distinction without changing canonical docs or baseline. Add focused positive and negative ledger, readiness, status, history and completion tests. Run the smallest relevant tests first, then make verify-automation and git diff --check.
<!-- SECTION:PLAN:END -->
