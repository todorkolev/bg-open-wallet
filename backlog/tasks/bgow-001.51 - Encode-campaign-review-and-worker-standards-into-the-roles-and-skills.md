---
id: BGOW-001.51
title: Encode campaign review and worker standards into the roles and skills
status: To Do
assignee:
  - '@codex-manager'
created_date: '2026-07-25 22:41'
updated_date: '2026-07-27 16:02'
labels:
  - controlled-change
  - automation
  - quality
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
modified_files:
  - automation/roles/manager.md
  - automation/roles/reviewer.md
  - automation/roles/security-reviewer.md
  - automation/roles/worker.md
  - automation/skills/review-task/SKILL.md
  - automation/skills/implement-task/SKILL.md
  - automation/skills/manage-campaign/SKILL.md
  - AGENTS.md
  - .codex/agents
  - .claude/agents
parent_task_id: BGOW-001
ordinal: 48000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: fold the standards that four consecutive BGOW-001.01 rejections established into automation/roles/ and automation/skills/, so every future worker and reviewer inherits them instead of depending on the manager restating them in each dispatch prompt.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 automation/roles/reviewer.md and automation/skills/review-task/SKILL.md require a reviewer to verify a guard by executing the escape it claims to block rather than by reading it, to confirm each negative case fails for its stated reason rather than merely failing, and to confirm a test's name and comment match what it actually exercises.
- [ ] #2 automation/roles/worker.md forbids weakening, narrowing, deleting or relaxing any assertion, pin, schema constraint or verification command in order to make a check pass, requires reporting the exact failure instead, and requires using the repository's own canonical serializer as the byte oracle when writing canonical files.
- [ ] #3 automation/roles/manager.md requires asking whether the need for a guard can be removed before hardening it, and requires iterating the plan under fresh independent review before implementing again after a candidate is rejected.
- [ ] #4 automation/roles/security-reviewer.md and automation/skills/review-task/SKILL.md state that a review request is verification of this project's own controls and must be framed as such, and that a reviewer reports UNPROVEN rather than accepting what it cannot verify in its environment.
- [ ] #5 The generated .codex/agents/ and .claude/agents/ adapters are regenerated from the changed roles and the repository drift check passes; no generated adapter is edited directly.
- [ ] #6 make verify-automation passes and no path outside automation/roles/, automation/skills/, AGENTS.md, .codex/agents/ and .claude/agents/ is modified.
- [ ] #7 automation/skills/manage-campaign/SKILL.md requires every task plan to state outcomes and constraints rather than prescribe an implementation mechanism, and requires any clause that does prescribe a mechanism to state why that mechanism is itself the requirement.
- [ ] #8 automation/roles/reviewer.md and automation/skills/review-task/SKILL.md require every finding to be classified BLOCKING or NON-BLOCKING against stated criteria, and state that NON-BLOCKING findings are recorded for the next candidate on that task and do not by themselves return a candidate.
- [ ] #9 automation/skills/manage-campaign/SKILL.md requires a bounded triage after the second consecutive REWORK on one task, forbids beginning a fourth attempt before that triage produces a route, and forbids running generation, cascade or review during the triage itself.
- [ ] #10 automation/roles/manager.md states the autonomy boundary: the manager proceeds without owner approval when a change alters only internal implementation and leaves the observable contract unchanged or stronger, and escalates when an acceptance criterion weakens in substance, a canonical document must change, or a declared capability is dropped.
- [ ] #11 automation/skills/review-task/SKILL.md requires the dispatching manager to supply the areas in which the previous review of the same task raised findings, and requires the reviewer to state explicitly whether any of its own findings fall in one of those areas.
- [ ] #12 automation/roles/worker.md requires, for any task whose candidate changes regressions, a machine-checked mapping from each stated obligation to the test that discharges it plus a check that fails when a test absorbs the failure it is named for, and forbids a regression that mutates the live working tree instead of a temporary copy.
- [ ] #13 automation/roles/worker.md and automation/roles/reviewer.md require that every regression a candidate adds or changes is proven able to fail: break the exact property the test names in a copy outside the repository, run that single test, and record that it failed. An unmutated control must be run first and must pass, because without a passing control neither a green nor a red result proves anything. When the mutated string occurs more than once the mutation must be shown to have hit the intended site. A test that still passes when its property is broken does not count as coverage.
- [ ] #14 automation/roles/worker.md requires that, for any requirement of the form prove that X cannot happen, the worker first establishes whether X can be made impossible by construction, and prefers that over adding a guard, stating in the candidate which hazard was removed rather than detected.
- [ ] #15 automation/skills/manage-campaign/SKILL.md requires the manager to establish the repository's actual state against a task's acceptance criteria before dispatch, and to give the worker the remaining delta and what is already true, rather than the whole task. Anything the assessment asserts must be verified by the worker before it is relied upon.
- [ ] #16 automation/skills/manage-campaign/SKILL.md requires the manager to record, in the ledger, any constraint a completed task imposes on a later task, naming the later task and the declared path or scope it will need, so a successor meets it in its own plan commit rather than as a failing gate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Change only automation/roles/*.md and the affected automation/skills/*/SKILL.md, then regenerate .codex/agents/ and .claude/agents/ from the roles with the repository's own generator and confirm the drift check passes. Never edit the generated adapters directly. Touch no other path: this is a controlled change to the automation surface only and must not alter docs/, baseline/, backlog/tasks/, backlog/milestones/ or any product code. Each addition below exists because a specific defect reached a candidate and was caught only by an independent review, so keep the wording behavioural and testable rather than exhortative. In automation/roles/reviewer.md and automation/skills/review-task/SKILL.md require the reviewer to execute the escape a guard claims to block instead of reading the guard, because a containment helper that rejected the empty, dot and dot-dot components but not the POSIX root passed inspection twice and was then defeated by a one-line probe; require confirming that each negative case fails for its stated reason rather than merely failing, because a case can trip an earlier check and prove nothing about the rule under test; and require confirming that a test's name and comment match what it exercises, because a vector named for a three-row rewrite mutated two rows and a pair of interruption cases both interrupted in the same root. In automation/roles/worker.md forbid weakening, narrowing, deleting or relaxing any assertion, pin, schema constraint or verification command in order to make a check pass, require reporting the exact failure instead, and state plainly that an honestly reported failing gate is worth more than a green one obtained by loosening a check; also require using the repository's own canonical serializer as the byte oracle when writing canonical files rather than hand-editing them, because hand-editing reintroduced a trailing newline and broke exact JCS bytes twice. In automation/roles/manager.md require asking whether the need for a guard can be removed before hardening it, because three consecutive rejections came from hardening a preservation mechanism that existed only because the generator deleted directories whose top level it did not own; and require iterating the plan under fresh independent review before implementing again after a candidate is rejected, because a plan round costs minutes while an implementation round costs hours. In automation/roles/security-reviewer.md and the review-task skill state that a review request is verification of this project's own controls and must be framed as such, and that a reviewer must report UNPROVEN rather than accept anything it cannot verify in its own environment. Do not add environment-specific or tooling-specific guidance to the roles; that belongs in the manager's own notes.
<!-- SECTION:PLAN:END -->
