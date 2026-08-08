---
id: BGOW-001.57
title: >-
  Enable per-module writable project directories for first-party Gradle
  components
status: In Progress
assignee: []
created_date: '2026-08-08 13:43'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.12
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
modified_files:
  - scripts/build
  - settings.gradle.kts
  - adapters/authentic-sources
parent_task_id: BGOW-001
type: task
ordinal: 57000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: let every first-party Gradle component build inside the read-only foundation image, so component tasks register with a plain include instead of each inventing a workaround.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-BUILD
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The build entrypoint provides each registered first-party Gradle module its own writable project directory inside the container, so two or more components build in the same run; a second component must not fail on duplicate project directories
- [ ] #2 settings.gradle.kts registers a component with a plain include and projectDir, carrying no absolute container path, no conditional and no source copy at settings-evaluation time
- [ ] #3 BGOW-001.12's single-module fallback and the README limitation it records are removed once the entrypoint support lands, and the adapter still builds and passes its declared verification
- [ ] #4 A second module registered alongside BGOW-001.12's proves the arrangement scales: both compile and run their tests in one build-image invocation, and removing the entrypoint support makes exactly that proof fail
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Give the container entrypoint a writable per-module project root derived from each registered module path, keeping repository sources read-only at /workspace and Gradle state under /cache and /work. Then reduce settings.gradle.kts to plain include and projectDir declarations, delete BGOW-001.12's fallback block and its README limitation, and prove the arrangement with two modules building together in one invocation.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-57-attempt-1
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->
