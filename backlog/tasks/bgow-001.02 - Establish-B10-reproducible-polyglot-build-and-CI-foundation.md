---
id: BGOW-001.02
title: Establish B10 reproducible polyglot build and CI foundation
status: To Do
assignee:
  - '@codex-b10-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-23 13:22'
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
- [ ] #2 Root make targets cover bootstrap, format, lint, unit, contract, integration, security, SBOM, provenance and verify; pinned Opengrep, Gitleaks and zizmor runners are included, the exact-digest offline FOUNDATION_DIAGNOSTIC and full foundation OCI/dependency evidence are included, and a missing required component target fails closed
- [ ] #3 GitHub Actions verifies or provisions its locked manager runtime, executes the same locked root commands, and keeps the existing Backlog, automation and generated-agent drift checks green
- [ ] #4 Candidate workloads receive no Docker socket; exact direct/transitive dependency and image checksums, licences, SBOM and provenance are recorded; every unresolved Critical/High finding fails the foundation gate without a release-trust claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the minimal polyglot workspaces and shared build logic, consume regenerated G1 locks, wire deterministic Make targets and fail-closed component discovery, and pin the devcontainer, CI, build inputs, Opengrep rules/runner, Gitleaks and zizmor. Add the bounded exact Trivy v0.69.3 FOUNDATION_DIAGNOSTIC with manager-fetched digest-bound feed and an offline no-secret/no-network/no-capability/no-socket scan; produce complete foundation-image/dependency SBOM, licence and provenance evidence; prove clean bootstrap/build/cache/rebuild and CI replay. This task makes no release-grade supply-chain claim: BGOW-001.04 builds and tests the PENDING_PROJECT_SIGNATURE trust-lock/rebuild/verifier path with non-release fixtures, BGOW-001.22 supplies the dedicated signer, and BGOW-001.44 alone activates the reviewed project-signed internal image before RC.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded attempt: 1
Superseded base: 8f26355d6bfaa62c2deaafa755cb139e968631f4
Superseded branch: codex/bgow-001-02-attempt-1
Superseded review verdict: STALE_TASK_NO_CANDIDATE
Supersession reason: canonical Trivy trust staging clarified by 7d76fc7560fc601c418ff8fba22b0cea2588f7a3; current G1 snapshot must be regenerated before B10 dispatch.
Preserved worktree: /home/user/work/bg-open-wallet-worktrees/bgow-001-02-attempt-1
Verification commands after reactivation: make verify && git diff --check
<!-- SECTION:NOTES:END -->
