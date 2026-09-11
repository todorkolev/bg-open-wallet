---
id: BGOW-001.102
title: >-
  Add the RP registrar lifecycle module and reflect suspension in verifier
  admission
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 09:55'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.100
  - BGOW-001.92
  - BGOW-001.25
  - BGOW-001.67
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-operator.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-verifier.md
modified_files:
  - apps/operator-portal
  - services/rp-registry
  - services/verifier
  - apps/verifier
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 102000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: a MAKER proposes and a CHECKER approves RP registration, suspension and reinstatement as signed lifecycle actions through the portal; the signed registry projection reflects SUSPENDED and the verifier service-side admission returns RP_REVOKED without any holder or presentation lookup.
requirement_ids: SRV-007; SRV-008; SRV-022; GOV-002; WAL-014; WAL-008
acceptance_ids: ACC-005; ACC-020; ACC-029; ACC-033
contract_ids: CTR-005; CTR-027; CTR-028; CTR-035
component_ids: APP-OPERATOR; SVC-RPREG; SVC-VERIFIER; APP-VERIFIER
journey_ids: J-16; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human registers a synthetic RP, suspends it and reinstates it through distinct MAKER and CHECKER JWS actions; after the committed suspension the verifier portal refuses a presentation for that RP with RP_REVOKED and after reinstatement admits it
- [ ] #2 Each approval JWS is signed with a per-principal key bound to the authenticated Keycloak identity and role, two distinct named principals with different keys are required, and the BFF cannot create a signature on their behalf; unsigned, single-principal, same-role, replayed, stale-version and wrong-scope actions are each refused with their own test
- [ ] #3 Admission derives the decision from the current service-side projection rather than from portal state, refresh and invalidation stay use-independent, and no holder, session or presentation-triggered registry fetch or joined audit exists
- [ ] #4 The pinned axe accessibility gate runs over the RP registrar module in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes registering, suspending and reinstating a synthetic RP and observing the refused and admitted presentation in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 Authority ownership: this task is the sole owner of rp-registrar.operator.bg-open-wallet.test on the SYNTHETIC_FULL_V1 exact HTTPS DNS authority list. The operator-portal unit, serving the RP registrar module, declares it in its own bounded Compose profile, BGOW-001.86 routes it from that declaration, and this task's smoke drive resolves each by name, completes TLS 1.3 at the edge and receives a live response from that unit. No other task serves it; a later task adds behaviour only inside that unit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the registrar module over the existing admin lifecycle and admission endpoints, close the suspension gap in the signed projection and in service-side admission, and prove the whole lifecycle plus every approval negative with a smoke drive.
<!-- SECTION:PLAN:END -->
