---
id: BGOW-001.60
title: Pin the manager runtime closure so a rebuild reproduces it
status: In Progress
assignee: []
updated_date: '2026-08-11 04:00'
created_date: '2026-08-11 04:02'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
modified_files:
  - .devcontainer
  - scripts/build
parent_task_id: BGOW-001
type: task
ordinal: 60000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make the manager runtime closure a repository-owned pin that a devcontainer rebuild reproduces, so the gate stops depending on whatever happened to be installed on one machine.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-BUILD
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Buildx, Compose, containerd and runc are pinned where the devcontainer installs them, so a rebuild reproduces the exact closure the repository requires; the Docker engine version stays exactly as canon states it
- [ ] #2 check-manager-runtime.sh takes its expectation from a repository-tracked pin rather than literals copied from an installed machine, and records which part of the closure canon fixes and which part the project fixes for itself
- [ ] #3 A drifted component is refused by its own name, one component at a time, reporting what was expected and what was observed rather than one combined message
- [ ] #4 Changing exactly one pinned value makes exactly the matching check fail, and restoring it makes it pass
- [ ] #5 make verify-devcontainer and .devcontainer/scripts/check-config.py still pass, and no existing devcontainer capability is removed or degraded
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Record the runtime closure as a repository-tracked pin and install exactly that closure from the devcontainer, so a rebuild reproduces it instead of rolling the unpinned components forward. Canon fixes only the Docker engine version; Buildx, Compose, containerd and runc are project choices and must be recorded as such rather than copied from an installed machine. Then make the runtime check read that pin, refuse each drifted component by its own name with expected and observed values, and prove each check load-bearing by changing exactly one pinned value and requiring exactly its own case to fail. Leave every existing devcontainer capability intact.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-60-attempt-1
Verification commands: ./scripts/build/verify-foundation.sh && make verify-devcontainer && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
