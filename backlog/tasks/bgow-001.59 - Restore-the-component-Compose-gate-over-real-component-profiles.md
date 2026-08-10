---
id: BGOW-001.59
title: Restore the component Compose gate over real component profiles
status: In Progress
assignee: []
created_date: '2026-08-10 11:39'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.06
  - BGOW-001.12
  - BGOW-001.13
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
modified_files:
  - scripts/build
  - infra/iam
  - adapters/authentic-sources
  - adapters/identity-proofing
parent_task_id: BGOW-001
type: task
ordinal: 59000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make the repository-owned component Compose check express what a real component profile needs, so make verify reaches its end instead of stopping on the first component that outgrew the scaffold schema.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-BUILD
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A component profile may declare either a build binding or an image reference, and may carry the environment, tmpfs and secrets a real component needs; a field the checker does not know still refuses by name
- [ ] #2 Every property that keeps a component profile non-egressing and unprivileged still refuses by name: ports, any network_mode other than none, privileged, a host bind mount, cap_add, a pull_policy other than never, a missing read_only, a missing cap_drop ALL, a missing no-new-privileges, or a root user
- [ ] #3 An image reference is pinned by digest, or is declared unresolved with its reason inside a scaffold profile; an untagged or floating reference outside a scaffold profile refuses by name
- [ ] #4 ./scripts/build/verify-foundation.sh passes over all 29 registered components and make verify reaches its end, with the three profiles that currently fail accepted on their merits rather than by weakening the check
- [ ] #5 For each refusal class, disabling only that one check admits the profile it should have refused, and restoring the check refuses it again
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Widen the component Compose schema from the bounded scaffold shape to one that expresses a real component: either a build binding or an image reference, plus the environment, tmpfs and secrets a component needs, while keeping every non-egress and non-privilege property refused by name. Decide the unresolved-pin question once, so a scaffold profile can declare a pin it does not yet know with its reason instead of an untagged name passing silently. Then bring the three failing profiles to the widened schema on their merits and prove each refusal class is load-bearing by disabling only that check.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-59-attempt-1
Verification commands: ./scripts/build/verify-foundation.sh && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
