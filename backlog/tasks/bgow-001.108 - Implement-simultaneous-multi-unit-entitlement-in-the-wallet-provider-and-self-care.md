---
id: BGOW-001.108
title: >-
  Implement simultaneous multi-unit entitlement in the wallet provider and
  self-care
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 05:03'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.89
  - BGOW-001.136
  - BGOW-001.11
  - BGOW-001.10
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-013.md
  - docs/components/svc-wp.md
  - docs/components/app-selfcare.md
  - docs/governance/risks.md
modified_files:
  - services/wallet-provider
  - apps/selfcare-portal
  - services/status-service
parent_task_id: BGOW-001
type: task
ordinal: 108000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: under DEC-013 an opaque account may hold at most two simultaneously OPERATIONAL or VALID Wallet Units with their own non-exportable keys and attestations, listed, held and revoked independently from self-care, with no primary unit, no cloning and no SVC-WUS route; the unit inventory stays in SVC-WP.
requirement_ids: WAL-001; WAL-010; SRV-004; SRV-005; SRV-020; SRV-029; DAT-001
acceptance_ids: ACC-001; ACC-008; ACC-038; ACC-039; ACC-055
contract_ids: CTR-001; CTR-010; CTR-024
component_ids: SVC-WP; APP-SELFCARE; SVC-STATUS
journey_ids: J-09; J-21
risk_ids: R-15
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A second unit activates for an account that already has an operational unit and both appear in the complete self-care inventory with opaque references and authoritative per-unit state; a third simultaneous activation is refused with its typed reason, and the exact maximum of two is asserted by a test that fails if the limit is raised
- [ ] #2 Enrollment of the second unit requires an independent WebAuthn assertion against the existing account with a fresh challenge and a new CTR-001 activation; each unit generates its own non-exportable keys and its WIA and KA are reissued per nonce-bound issuance, and a test proves no clone, shared private key, key backup or pre-issued WIA or KA exists and that no account or PID graph is created
- [ ] #3 Concurrent and retried enrollment uses atomic quota reservation with an idempotent result; a failed or cancelled bootstrap leaves no phantom operational unit and releases nothing until the authoritative commit, and terminal REVOKED releases the quota only after that commit
- [ ] #4 Holding or revoking one unit leaves the other operational, replacement is a fresh unit and issuer reissuance rather than an undelete, and lost-unit replacement still invalidates only the replaced unit
- [ ] #5 The negative gate that proved multi-unit disabled is replaced by tests of the enabled behaviour and the previously absent self-care routes are enabled only under the FULL profile; the E2E single-unit rule stays asserted for an E2E-selected profile
- [ ] #6 The pinned axe accessibility gate runs over the self-care multi-unit inventory and per-unit action screens in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes activating a second unit, listing both and revoking one from self-care in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Lift the one-unit constraint in the provider under the DEC-013 entitlement policy with an exact maximum of two, atomic quota reservation and authoritative release, expose the unit list and per-unit actions in self-care, and prove the third-unit refusal, the independent second-unit WebAuthn proof, the concurrent reservation, the failed-bootstrap cleanup and the E2E rule's continued validity.
<!-- SECTION:PLAN:END -->
