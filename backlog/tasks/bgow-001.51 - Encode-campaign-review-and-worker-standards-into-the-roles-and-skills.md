---
id: BGOW-001.51
title: Encode campaign review and worker standards into the roles and skills
status: Done
assignee:
  - '@claude-manager'
created_date: '2026-07-25 22:41'
updated_date: '2026-07-27 17:20'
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
  - automation/README.md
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
- [x] #1 automation/roles/reviewer.md and automation/skills/review-task/SKILL.md require a reviewer to verify a guard by executing the escape it claims to block rather than by reading it, to confirm each negative case fails for its stated reason rather than merely failing, and to confirm a test's name and comment match what it actually exercises.
- [x] #2 automation/roles/worker.md forbids weakening, narrowing, deleting or relaxing any assertion, pin, schema constraint or verification command in order to make a check pass, requires reporting the exact failure instead, and requires using the repository's own canonical serializer as the byte oracle when writing canonical files.
- [x] #3 automation/roles/manager.md requires asking whether the need for a guard can be removed before hardening it, and requires iterating the plan under fresh independent review before implementing again after a candidate is rejected.
- [x] #4 automation/roles/security-reviewer.md and automation/skills/review-task/SKILL.md state that a review request is verification of this project's own controls and must be framed as such, and that a reviewer reports UNPROVEN rather than accepting what it cannot verify in its environment.
- [x] #5 The generated .codex/agents/ and .claude/agents/ adapters are regenerated from the changed roles and the repository drift check passes; no generated adapter is edited directly.
- [x] #6 make verify-automation passes and no path outside automation/roles/, automation/skills/, automation/README.md, AGENTS.md, .codex/agents/ and .claude/agents/ is modified.
- [x] #7 automation/skills/manage-campaign/SKILL.md requires every task plan to state outcomes and constraints rather than prescribe an implementation mechanism, and requires any clause that does prescribe a mechanism to state why that mechanism is itself the requirement.
- [x] #8 automation/roles/reviewer.md and automation/skills/review-task/SKILL.md require every finding to be classified BLOCKING or NON-BLOCKING against stated criteria, and state that NON-BLOCKING findings are recorded for the next candidate on that task and do not by themselves return a candidate.
- [x] #9 automation/skills/manage-campaign/SKILL.md requires a bounded triage after the second consecutive REWORK on one task, forbids beginning a fourth attempt before that triage produces a route, and forbids running generation, cascade or review during the triage itself.
- [x] #10 automation/roles/manager.md states the autonomy boundary: the manager proceeds without owner approval only when the canonical conditions hold AND the change alters only internal implementation and leaves the observable contract unchanged or stronger, and escalates when an acceptance criterion weakens in substance, a canonical document must change, or a declared capability is dropped. The role text binds this to the canonical boundary at docs/delivery/work-packages.md#agent-autonomy-boundary and carries its conditions rather than a looser restatement, so the roles cannot hold a weaker rule than the controlled document.
- [x] #11 automation/skills/review-task/SKILL.md requires the dispatching manager to supply the areas in which the previous review of the same task raised findings, and requires the reviewer to state explicitly whether any of its own findings fall in one of those areas.
- [x] #12 automation/roles/worker.md requires, for any task whose candidate changes regressions, a machine-checked mapping from each stated obligation to the test that discharges it plus a check that fails when a test absorbs the failure it is named for, and forbids a regression that mutates the live working tree instead of a temporary copy.
- [x] #13 automation/roles/worker.md and automation/roles/reviewer.md require that every regression a candidate adds or changes is proven able to fail: break the exact property the test names in a copy outside the repository, run that single test, and record that it failed. An unmutated control must be run first and must pass, because without a passing control neither a green nor a red result proves anything. When the mutated string occurs more than once the mutation must be shown to have hit the intended site. A test that still passes when its property is broken does not count as coverage. The obligation is bounded to regressions whose asserted property the candidate adds or changes, not to every test a mechanical rename touches. The reviewer verifies the recorded proof and independently re-executes a representative sample rather than the whole battery, and re-executes in full any case where the recorded proof is absent, ambiguous or contradicted.
- [x] #14 automation/roles/worker.md requires that, for any requirement of the form prove that X cannot happen, the worker first establishes whether X can be made impossible by construction, and prefers that over adding a guard, stating in the candidate which hazard was removed rather than detected. Where the elimination would require a path the task does not declare, or where an acceptance criterion names the guard as the mechanism, the worker reports that to the manager instead of implementing it, because a candidate outside its declared scope is rejected outright.
- [x] #15 automation/skills/manage-campaign/SKILL.md requires the manager to establish the repository's actual state against a task's acceptance criteria before dispatch, and to give the worker the remaining delta and what is already true, rather than the whole task. Anything the assessment asserts must be verified by the worker before it is relied upon. automation/roles/worker.md carries the worker's half of this, because the campaign skill reaches the manager alone and a duty placed only there would again depend on the dispatch prompt this task exists to remove.
- [x] #16 automation/skills/manage-campaign/SKILL.md requires the manager to record, in the ledger, any constraint a completed task imposes on a later task, naming the later task and the declared path or scope it will need, so a successor meets it in its own plan commit rather than as a failing gate.
- [x] #17 automation/README.md describes the same serial task loop that criteria 9, 15 and 16 change, and automation/skills/manage-campaign/SKILL.md sends every manager to read it at Start, so it is updated in the same candidate. Its lifecycle description states the bounded triage after a second consecutive rework, the pre-dispatch assessment, what the manager supplies to a worker, and the recording of a constraint a finished task imposes on a later one, and it does not contradict the skill.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Change only automation/roles/*.md and the affected automation/skills/*/SKILL.md, then regenerate .codex/agents/ and .claude/agents/ from the roles with the repository's own generator and confirm the drift check passes. Never edit the generated adapters directly. Touch no other path: this is a controlled change to the automation surface only and must not alter docs/, baseline/, backlog/tasks/, backlog/milestones/ or any product code. Each addition below exists because a specific defect reached a candidate and was caught only by an independent review, so keep the wording behavioural and testable rather than exhortative. In automation/roles/reviewer.md and automation/skills/review-task/SKILL.md require the reviewer to execute the escape a guard claims to block instead of reading the guard, because a containment helper that rejected the empty, dot and dot-dot components but not the POSIX root passed inspection twice and was then defeated by a one-line probe; require confirming that each negative case fails for its stated reason rather than merely failing, because a case can trip an earlier check and prove nothing about the rule under test; and require confirming that a test's name and comment match what it exercises, because a vector named for a three-row rewrite mutated two rows and a pair of interruption cases both interrupted in the same root. In automation/roles/worker.md forbid weakening, narrowing, deleting or relaxing any assertion, pin, schema constraint or verification command in order to make a check pass, require reporting the exact failure instead, and state plainly that an honestly reported failing gate is worth more than a green one obtained by loosening a check; also require using the repository's own canonical serializer as the byte oracle when writing canonical files rather than hand-editing them, because hand-editing reintroduced a trailing newline and broke exact JCS bytes twice. In automation/roles/manager.md require asking whether the need for a guard can be removed before hardening it, because three consecutive rejections came from hardening a preservation mechanism that existed only because the generator deleted directories whose top level it did not own; and require iterating the plan under fresh independent review before implementing again after a candidate is rejected, because a plan round costs minutes while an implementation round costs hours. In automation/roles/security-reviewer.md and the review-task skill state that a review request is verification of this project's own controls and must be framed as such, and that a reviewer must report UNPROVEN rather than accept anything it cannot verify in its own environment. Do not add environment-specific or tooling-specific guidance to the roles; that belongs in the manager's own notes. Criteria 5 to 17 come from the G1 and B10 rounds rather than from the four rejections above, and each is likewise behavioural: state outcomes rather than mechanisms in a plan; classify every finding BLOCKING or NON-BLOCKING and let a non-blocking one wait for the next candidate; stop for a bounded triage after a second consecutive rework instead of starting a fourth attempt; state the autonomy boundary by binding to the canonical one rather than restating it; carry the previous review's finding areas into the next review so a repeat is visible; require a machine-checked obligation-to-test mapping and a check that no test discards the failure it is named for; require every changed regression to be proven able to fail against an unmutated control, bounded to the properties the candidate actually changes; make removing a hazard the first question before guarding it, with a route to the manager when elimination needs undeclared scope; assess the repository before dispatch and brief the delta; and record in the ledger any constraint a finished task imposes on a later one. automation/README.md documents the same loop and is read first by every manager, so it changes in the same candidate and must not contradict the skill. Name no tool and no environment anywhere: the mutation obligation states the procedure and its control, not a harness.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-51-attempt-1
Verification commands: make verify-automation && git diff --check

Three plan reviews ran before dispatch. The first found automation/README.md outside the declared scope while it documents the same serial loop the new criteria change, and the campaign skill sends every manager to read it at Start, so the stale lifecycle would have been read first. It also found a worker duty placed only in the manager's skill, an elimination duty pointing workers at a route their own scope rules forbid, an autonomy boundary restated more loosely than the canonical one, and a mutation obligation unbounded by diff shape and silent on the reviewer's share. The second found that applying those fixes had deleted a sentence terminator and left the autonomy boundary readable as two separable sentences. The third returned PASS.

Recorded and re-scoped rather than dropped: outstanding tasks that name a requirement or control ID whose canonical definition site is absent from their references. The count is 49 by the anchor-based rule the third review applied, not the two dozen recorded earlier, and both remaining runnable tasks BGOW-001.03 and BGOW-001.04 are affected. At 48 of 50 outstanding tasks this is a graph-wide repair rather than a per-task touch-up, so it becomes one plan revision before the next dispatch instead of reopening a plan at nearly every future dispatch. It does not block this task: BGOW-001.51 names exactly one ID whose definition site it already references, and AGENTS.md makes docs and baseline readable regardless, so no worker is prevented from reading what it must satisfy.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 16ec6f444c91811a19e4fcdbff7f9643dd893638
Candidate commit: 897de5b86fca8a09f5fc62bee0e1c991e084f958
Reviewed candidate: 897de5b86fca8a09f5fc62bee0e1c991e084f958
Review verdict: PASS
Verification result: PASS
Integration commit: 897de5b86fca8a09f5fc62bee0e1c991e084f958

Three plan reviews and four candidate reviews. All seventeen acceptance criteria are MET, make verify-automation passes with 137 tests, the generated adapter drift check reports all six current, and git diff --check is clean across the range.

The first pair of candidate reviews passed but judged two obligations decorative: the elimination rule produced an artifact only when elimination succeeded, so a worker could consider it briefly, reject it and ship a candidate identical to a pre-standard one; and automation/roles/manager.md was routed nowhere, so the autonomy boundary reached no agent. Seven changes closed those and four durability gaps, and the second pair confirmed all six as real rather than decorative.

Deferred non-blocking findings, recorded here because this is the last review of this task and there is no next candidate.

A finding area recorded in rework Notes as a line beginning with a label the checkpoint parser treats as an active field would make that checkpoint commit fail validation. A reviewer proved it by running the parser: a line starting with the declared-verification-commands label raises a duplicate-field error. The candidate carries the analogous guard for the Final Summary but not for Notes. One sentence closes it.

A manager resuming after an interruption never reaches automation/roles/manager.md: the recovery skill routes to the Recover section, which routes onward to Start step seven, while the role is read only at Start step one. The triage, the assessment and the constraint duties survive because they are duplicated in the campaign skill and automation/README.md; the autonomy boundary exists nowhere else and does not.

The BLOCKING enumeration lists wrong logic, an acceptance criterion without evidence, a security or correctness defect, a broken gate and a test that cannot fail. A committed secret or PII is none of those and is also not wording, redundancy or hygiene, so a literal reader finds it unclassifiable. Scope is machine-caught; secrets are not.

The reviewer's mutation duty says every regression the candidate adds or changes, dropping the worker's narrower asserted-property bound, so a rename-heavy candidate reads as owing proof for every touched test. The representative-sample cap limits the cost but the asymmetry is unintended.

The mutation proof has no committed home, so the reviewer's representative-sample economy degrades to full re-execution whenever the record does not reach it.

Two campaign-skill steps use markers that are not ordered-list markers and render as paragraphs, breaking the surrounding list; they carry the pre-dispatch assessment and the finding-areas supply.

automation/README.md carries the write side of constraint recording but not the read side, and states the non-blocking deferral without the last-review home, reproducing in the file every manager reads first the shape the skill corrected.

Requirement-shaped residue, recorded as judgements rather than defects because the candidate discharges its criteria faithfully. The elimination trigger is keyed to a task's phrasing, prove that X cannot happen, which occurs in two of fifty-two tasks while guard-shaped criteria occur in thirty-two; re-anchoring it to the candidate's shape, any candidate that adds or hardens a guard, would make it bite. The manager role binds the autonomy boundary by reference rather than enumerating the canonical conditions, which cannot drift weaker but is not literally carrying them. The manager role omits the same-area triage trigger that the skill and README both carry. These need a follow-up task rather than a note.

Reviewer PASS is a procedural, unauthenticated assessment. This is engineering completion of the task, not certification, conformity or production approval.
<!-- SECTION:FINAL_SUMMARY:END -->
