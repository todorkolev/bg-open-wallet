---
id: BGOW-001.141
title: Allocate the applicable iOS core and web states for the admitted FULL flows
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.99
  - BGOW-001.108
  - BGOW-001.138
  - BGOW-001.115
  - BGOW-001.117
  - BGOW-001.119
  - BGOW-001.121
  - BGOW-001.124
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-ios.md
modified_files:
  - apps/ios-wallet
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 141000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: the iOS core and its web rendering carry the states the admitted FULL flows add - multi-unit inventory, migration export and import choices, generic membership, browser and intermediary presentation, payment SCA, blocked cross-border issuance and the predicate-proof request - plus recovery, rights and support, and every unavailable native capability renders as a typed UNSUPPORTED_IN_CURRENT_CONTEXT instead of a fabricated success.
requirement_ids: WAL-005; WAL-010; WAL-014; WAL-023; WAL-024; WAL-028; WAL-029; WAL-030; WAL-031; WAL-032; WAL-034; WAL-036
acceptance_ids: ACC-008; ACC-022; ACC-023; ACC-029; ACC-045; ACC-046; ACC-048; ACC-049; ACC-050; ACC-054; ACC-068
contract_ids: CTR-001; CTR-002; CTR-008; CTR-011; CTR-024; CTR-026; CTR-027
component_ids: APP-IOS
journey_ids: J-09; J-12; J-13; J-14; J-15; J-17; J-19; J-24; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The iOS core carries and tests the applicable states of every admitted FULL flow, and the web rendering exercises them: multi-unit inventory, migration export and import with the per-item choice, generic membership issuance and presentation, browser and intermediary presentation, payment SCA, blocked cross-border issuance and the predicate-proof request, plus recovery, controller-scoped rights and support
- [ ] #2 Every capability that needs an unavailable native platform feature renders a typed UNSUPPORTED_IN_CURRENT_CONTEXT outcome, including native proof generation; no fake cryptographic or platform success is produced anywhere and each typed outcome has its own test
- [ ] #3 The native platform ceiling is retained: no Secure Enclave, VoiceOver, native archive, simulator, device or platform-assurance claim is made and the iOS qualification ledgers and deferrals are unchanged
- [ ] #4 The pinned axe accessibility gate runs over the iOS web rendering across the newly added FULL states in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes the FULL flows and their typed unsupported outcomes in the iOS web rendering in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the iOS core state model and its web rendering to cover the applicable states of every admitted FULL flow, add the typed unsupported outcome wherever a native capability is unavailable, and prove each state and each typed outcome with core tests, the axe gate and a browser smoke drive. This adds no native iOS cryptography and no device qualification.
<!-- SECTION:PLAN:END -->
