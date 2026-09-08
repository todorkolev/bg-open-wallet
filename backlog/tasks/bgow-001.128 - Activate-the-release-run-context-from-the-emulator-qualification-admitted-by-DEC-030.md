---
id: BGOW-001.128
title: >-
  Activate the release run context from the emulator qualification admitted by
  DEC-030
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.98
  - BGOW-001.127
  - BGOW-001.50
  - BGOW-001.44
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/ops-platform.md
  - docs/components/ops-keys.md
  - docs/delivery/quality-gates.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - infra/platform
  - infra/key-management
  - scripts/release
  - scripts/platform
  - integration/control-plane
parent_task_id: BGOW-001
type: task
ordinal: 128000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the run-context lock that BGOW-001.50 left unwritable for want of an observed real qualification is written from the accepted emulator qualification and the produced transport and key-provider locks, under the input class DEC-030 admits, so the release-tail signers become CURRENT for the SYNTHETIC_FULL_V1 release candidate.
acceptance_ids: ACC-013; ACC-014
component_ids: OPS-PLATFORM; OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The owner lock writer accepts the emulator qualification input class named by DEC-030 and writes a schema-valid run-context lock bound to the accepted Android qualification, transport and key-provider locks; a physical-only claim is still refused and the physical rows stay unresolved
- [ ] #2 With the context written, the evidence-dsse-signer and release-provenance-signer versions resolve as CURRENT and the release-candidate assessment no longer reports the RUN_CONTEXT block; the remaining unresolved blocks are listed with their honest missing inputs
- [ ] #3 The tests that asserted the run-context lock absent are inverted to assert it valid, and a negative check proves a tampered or foreign-input lock is refused
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the closed lock writer with the emulator input class, produce the lock from real accepted inputs, and let the release assessment recompute its blocks. No unresolved row is zero-filled; whatever remains unresolved is listed as such.
<!-- SECTION:PLAN:END -->
