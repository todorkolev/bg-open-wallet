---
id: BGOW-001.128
title: >-
  Seal the FULL topology inventory and activate the emulator-derived release run
  context
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 09:07'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.142
  - BGOW-001.87
  - BGOW-001.85
  - BGOW-001.50
  - BGOW-001.44
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/components/ops-keys.md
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

Outcome: the FULL runtime topology is sealed as a teardown inventory and controller closure that matches the completed 39-component composition, and the run-context lock that BGOW-001.50 left unwritable is written from the accepted emulator qualification and the produced transport and key-provider locks under the input class DEC-030 admits, so the release-tail signers resolve as CURRENT for the SYNTHETIC_FULL_V1 candidate.
requirement_ids: OPS-001; SUP-001; SEC-001; SRV-030; GOV-003
acceptance_ids: ACC-013; ACC-014; ACC-041; ACC-043; ACC-058
contract_ids: CTR-021; CTR-036
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The teardown inventory and controller closure are re-sealed over the completed FULL topology - every deployed service, adapter, portal, mailbox and emulator artefact of the 39-component composition - with the same run, context, controller and source binding rules the earlier seal used; an inventory that omits a deployed FULL element is refused, and the immutable seal receipt reads back
- [ ] #2 The owner lock writer accepts the DEC-030 emulator qualification input class and writes a schema-valid run-context lock bound to the accepted Android qualification, transport and key-provider locks; a physical-only claim is still refused, the physical rows stay unresolved, and a tampered or foreign-input lock is rejected
- [ ] #3 With the context written, the evidence-dsse-signer and release-provenance-signer versions resolve as CURRENT and the release-candidate assessment no longer reports the RUN_CONTEXT block; every remaining unresolved block is listed with its honest missing input and none is zero-filled
- [ ] #4 The FULL release/index input set the assessment resolves is the applicable one the topology task defined - the six owner locks FULL can accept with their schemas, the component-manifest schema, the 39 component manifests and the recognized tracked native locks - and the Apple development-signing qualification stays an explicitly not-applicable-under-FULL input naming its missing input. It is never written, zero-filled, fabricated or reported as accepted, and its absence does not block this context or the release tail; a test proves the FULL branch resolves without it and the E2E branch still requires the inherited seven
- [ ] #5 The tests that asserted the run-context lock absent are inverted to assert it valid, and the finalization ledger row counts are re-derived to the FULL topology rather than retyped
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the release-candidate assessment reporting no RUN_CONTEXT block for the demo composition in the release-candidate task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Seal the FULL runtime topology inventory and controller closure over the completed composition, extend the closed lock writer with the emulator input class, produce the run-context lock from the real accepted inputs, and let the release assessment recompute its blocks. No unresolved row is zero-filled; whatever remains unresolved is listed as such.
<!-- SECTION:PLAN:END -->
