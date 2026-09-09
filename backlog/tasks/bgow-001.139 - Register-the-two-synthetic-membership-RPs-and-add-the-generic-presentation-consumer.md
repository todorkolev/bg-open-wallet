---
id: BGOW-001.139
title: >-
  Register the two synthetic membership RPs and add the generic presentation
  consumer
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.115
  - BGOW-001.102
  - BGOW-001.92
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-verifier.md
modified_files:
  - services/rp-registry
  - services/verifier
  - packages/rp-sdk
  - apps/verifier
  - services/validation-service
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 139000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: RP-SYN-DEMO-MEMBERSHIP-A and RP-SYN-DEMO-MEMBERSHIP-B exist as separate registry identities with their own purposes and allowed attributes, and the verifier backend, RP SDK and portal accept a demo-membership presentation with per-item issuer, status and holder validation and no cross-RP store.
requirement_ids: SRV-007; SRV-008; SRV-011; SRV-022; WAL-006; WAL-025; DAT-002
acceptance_ids: ACC-024; ACC-032; ACC-046; ACC-047; ACC-063; ACC-064
contract_ids: CTR-005; CTR-008; CTR-011; CTR-027; CTR-028; CTR-031
component_ids: SVC-RPREG; SVC-VERIFIER; PKG-RP-SDK; APP-VERIFIER; SVC-VAL
journey_ids: J-14; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The two membership RPs are separate registry records with distinct identities, purposes, endpoints and allowed attributes; the exact-two-record rule inherited from E2E continues to apply only to an E2E-selected profile
- [ ] #2 The verifier stack accepts a demo-membership presentation from each RP with per-item issuer, status and holder-proof validation, and no store, cache or log correlates a holder across the two RPs; a cross-RP correlation probe finds no shared value
- [ ] #3 A withdrawn or suspended issuer entry, a stale status and a credential outside the RP's allowed attribute set are refused with their typed reasons
- [ ] #4 A smoke drive presents one membership credential to each RP and is part of the declared verification
- [ ] #5 The pinned axe accessibility gate runs over the verifier portal screens the two membership RPs add in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as presenting the demo-membership credential to a registered RP in the generic attestation UI task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the two synthetic membership RP records and the generic presentation consumer to the verifier backend, SDK and portal with per-item validation and no cross-RP store, and prove the two-RP isolation with a correlation probe and the three refusal branches.
<!-- SECTION:PLAN:END -->
