---
id: BGOW-001.55
title: >-
  Encode the container scratch-space constraint into the worker and reviewer
  standards
status: Done
assignee:
  - '@claude-manager'
created_date: '2026-08-06 19:36'
labels:
  - controlled-change
  - automation
  - quality
milestone: m-0
dependencies:
  - BGOW-001.51
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
modified_files:
  - automation/roles/worker.md
  - automation/roles/reviewer.md
  - automation/skills/implement-task/SKILL.md
  - automation/skills/review-task/SKILL.md
  - .codex/agents
  - .claude/agents
parent_task_id: BGOW-001
type: task
ordinal: 55000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: encode the container scratch-space constraint into automation/roles/ and automation/skills/ so that a worker or reviewer proving a regression cannot exhaust container memory and kill its own run.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 automation/roles/worker.md and automation/roles/reviewer.md state that every regression-proof copy of the tree goes under $HOME/bgow-scratch and never under /tmp, give the reason that /tmp is a RAM-backed tmpfs in this container so a tree copy is resident memory rather than disk, and require each copy to be removed once its result is recorded and the scratch root to be removed on exit even when the run fails
- [x] #2 automation/skills/implement-task/SKILL.md and automation/skills/review-task/SKILL.md carry the same constraint at the step that creates the copy, so a worker or reviewer following only the skill cannot place a copy in /tmp
- [x] #3 .codex/agents and .claude/agents are regenerated from automation/roles/ rather than edited, and carry the new text; make verify-automation and git diff --check pass, and no canonical document, baseline file, backlog task or milestone is changed
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
The constraint is already established by evidence rather than theory: /tmp in this container is a RAM-backed tmpfs with an 8 GiB cap, one repository tree is roughly 2 GiB, and an unmutated control plus a handful of mutation copies has exhausted container memory and killed a run mid-proof more than once. The standards currently require the copy to live outside the live working tree but say nothing about where, so a worker following them exactly can still kill its own run. BGOW-001.51 owns these four files and is Done, so this is a narrow successor rather than a reopening.

Apply the text held in the working stash, which was written against these exact files: a paragraph in each role after the existing rule about not mutating the live working tree, and a clause at the copy-creating step of each skill. State the reason, not only the prohibition, so a reader who meets a different container can tell whether the rule still applies. Then regenerate .codex/agents and .claude/agents from automation/roles/ using the declared generator rather than editing them, since AGENTS.md forbids editing the generated adapters directly.

Touch nothing else. This task changes no canonical document, no baseline file, no backlog task and no milestone, and it adds no new obligation to any implementation task.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-55-attempt-1
Verification commands: make verify-automation; make verify-docs; git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 97a34d5c9e8dac630deab45cc13c398e34b6f40d
Candidate commit: 081a04a8a07a244506c7443980c0be75b3bfab85
Reviewed candidate: 081a04a8a07a244506c7443980c0be75b3bfab85
Review verdict: PASS
Verification result: PASS
Integration commit: 081a04a8a07a244506c7443980c0be75b3bfab85
<!-- SECTION:SUMMARY:END -->
