---
id: BGOW-001.02
title: Establish B10 reproducible polyglot build and CI foundation
status: In Progress
assignee:
  - '@codex-b10-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-23 10:38'
labels:
  - foundation
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.01
references:
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/adr/ADR-001.md
  - docs/architecture/adr/ADR-002.md
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/drafts/development-environment-and-agent-isolation.md
  - baseline/versions.lock
modified_files:
  - Makefile
  - settings.gradle.kts
  - build.gradle.kts
  - gradle.properties
  - gradlew
  - gradlew.bat
  - gradle
  - build-logic
  - package.json
  - package-lock.json
  - go.work
  - go.work.sum
  - .devcontainer
  - .github/workflows/implementation.yml
  - scripts/build
parent_task_id: BGOW-001
type: task
ordinal: 3000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Foundation gate: B10
Blocking decisions: none

Outcome: provide pinned Gradle, npm and Go workspaces, deterministic root verification targets, the canonical Docker-in-Docker development entry point and minimal CI over an empty implementation skeleton.
requirement_ids: GOV-001; GOV-003; GOV-004; SEC-001; SUP-001
acceptance_ids: ACC-026; ACC-035; ACC-036; ACC-041
delivery_gate_ids: DOR-009; DOR-011; DOD-001; DOD-002; DOD-004–DOD-006
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Pinned JDK/Gradle/npm/Node/Go toolchains build and test from a clean checkout through repository-owned Docker entry points
- [ ] #2 Root make targets cover bootstrap, format, lint, unit, contract, integration, security, SBOM, provenance and verify and fail closed when a required component target is absent
- [ ] #3 GitHub Actions uses the same locked commands and the existing Backlog, automation and generated-agent drift checks remain green
- [ ] #4 Candidate workloads receive no Docker socket and the build foundation records exact dependency/image checksums and licences
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the minimal polyglot workspaces and shared build logic, consume resolved locks from G1, wire deterministic Make targets and component discovery, pin the devcontainer and CI images by digest, and prove clean bootstrap/build/cache/rebuild behavior without changing automation or canonical documentation.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-02-attempt-1
Verification commands: make verify && git diff --check
<!-- SECTION:NOTES:END -->
