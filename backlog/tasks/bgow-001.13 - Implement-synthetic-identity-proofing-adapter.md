---
id: BGOW-001.13
title: Implement synthetic identity-proofing adapter
status: To Do
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.12
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.57
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/adp-idproof.md
  - docs/components/adp-match.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/decisions/DEC-014.md
  - docs/governance/risks.md
  - docs/integrations/ext-idproof.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - adapters/identity-proofing
parent_task_id: BGOW-001
type: task
ordinal: 14000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement ADP-IDPROOF synthetic-only proofing result normalization and full cancellation, replay, downgrade, ambiguity and mismatch matrix; real LoA High and matching remain promotion-only.
requirement_ids: SRV-021; SRV-026–SRV-027
control_ids: SRV-026-C01–C04; SRV-027-C01
acceptance_ids: ACC-041–ACC-042; ACC-054; ACC-059
contract_ids: CTR-004; CTR-029; CTR-032
capability_ids: CAP-006–CAP-007
component_ids: ADP-IDPROOF; ADP-MATCH
integration_ids: EXT-IDPROOF
journey_ids: J-02; J-19
risk_ids: R-17; R-20–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Normalized positive output is visibly SYNTHETIC_ONLY and binds exact route, profile, purpose, freshness, opaque transaction and source/key provenance
- [ ] #2 Cancellation, expiry, replay, liveness/device/evidence failure, wrong audience/state/nonce/transaction/source/key, incomplete, ambiguous and downgrade inputs never become issuance success
- [ ] #3 Remediation is separately authenticated and rate limited and raw ceremony or reusable subject identifiers do not cross the boundary
- [ ] #4 Real LoA High and ADP-MATCH invocation reject before external call, egress, queue, state, remediation or PID mutation
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the proofing simulator adapter and normalized signed result with bounded transaction state. Drive all negative branches through G2 fixtures, prove privacy/minimization and rate limits, and include component dossier, contract tests and Docker profile without real-provider code.
<!-- SECTION:PLAN:END -->
