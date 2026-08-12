---
id: BGOW-001.62
title: Reconcile the committed contract artefacts with their generator
status: In Progress
assignee: []
updated_date: '2026-08-12 12:25'
created_date: '2026-08-12 00:59'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.61
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/delivery/quality-gates.md
modified_files:
  - packages/contracts
  - scripts/contracts
  - packages/testkit/onboarding
parent_task_id: BGOW-001
type: task
ordinal: 62000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make a fresh generation reproduce the committed contract tree exactly, so the repository is a clean generated closure and no later task discovers the divergence mid-attempt.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-CONTRACTS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A fresh run of the contract generator over the committed authored sources reproduces every committed generated artefact byte-for-byte, with no file left differing
- [ ] #2 For each of the nineteen files that currently differ, the cause is established and stated: whether the committed artefact was hand-edited away from its source, or the authored source changed without regeneration, because the remedy differs
- [ ] #3 Where a committed artefact carries a value canon requires and the generator does not produce, the authored source is corrected rather than the artefact, so the value survives the next regeneration
- [ ] #4 Every pin covering a changed artefact is recomputed in dependency order to a fixed point, and a second full recomputation proposes no further change
- [ ] #5 A drift check fails by name when any committed generated artefact differs from what the generator produces, and passes when they agree
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Establish, for each committed generated artefact that a fresh generation rewrites, whether the artefact was hand-edited away from its source or the source changed without regeneration, and record the answer per file because the remedy differs. Correct the authored source wherever canon requires a value the generator does not produce, so the value survives regeneration rather than being reapplied by hand. Then regenerate, recompute every covering pin in dependency order to a fixed point, and add a drift check that fails by name whenever a committed artefact differs from what the generator produces.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-62-attempt-1
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
