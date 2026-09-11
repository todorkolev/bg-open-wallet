---
id: BGOW-001.140
title: Deliver the synthetic PSP demo page for the four TS12 transaction types
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-11 08:22'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.119
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/adp-sca.md
  - docs/components/app-verifier.md
modified_files:
  - apps/verifier
  - integration/payment-sca
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 140000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the synthetic payment RP hosts a bilingual accessible demo page that starts each of the four pinned TS12 transaction types with dynamic-linking data and displays the wallet authentication result separately from the simulated PSP acceptance and settlement outcome.
requirement_ids: WAL-014; WAL-032; SRV-022; SRV-031; DAT-001
acceptance_ids: ACC-029; ACC-042; ACC-050
contract_ids: CTR-033; CTR-027
component_ids: APP-VERIFIER; ADP-SCA; PKG-RP-SDK; PKG-TESTKIT
integration_ids: EXT-PAYMENT
journey_ids: J-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The page starts each of the four pinned transaction types with its amount or scope, payee and transaction identifier and shows the exact authorized payload it will bind; a request without dynamic-linking data or outside the TS12 profile is refused before creation
- [ ] #2 The page shows the wallet authentication result, the PSP acknowledgement and the payment acceptance or settlement as three separate states, and a successful authentication never advances the payment state on its own
- [ ] #3 Every page is labelled SYNTHETIC TEST / NOT CERTIFIED, no real PSP, ASPSP or payment rail is contacted, and a cancellation and a PSP outage are shown as distinct non-success outcomes. The page is part of the APP-VERIFIER SPA served by the verifier-service execution unit that the BGOW-001.86 bring-up already starts; this task adds no execution unit and writes no infra/platform path.
- [ ] #4 The pinned axe accessibility gate runs over the synthetic PSP demo page across its four transaction types and its refusal states in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes starting a synthetic payment and reading the three separate outcome states in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the synthetic payment RP demo page over the connector and the pinned request machinery, expose all four transaction types, keep the three outcome states visibly separate, and prove the refusals and the axe gate.
<!-- SECTION:PLAN:END -->
