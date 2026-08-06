---
id: BGOW-001.16
title: Implement narrow single-use Proof-of-Age attestation issuer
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
  - BGOW-001.10
  - BGOW-001.15
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/adp-match.md
  - docs/components/svc-attest.md
  - docs/components/svc-catalog.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-003.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/risks.md
  - docs/integrations/ext-attest-issuer.md
  - docs/integrations/ext-ts11.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/attestation-provider
parent_task_id: BGOW-001
type: task
ordinal: 17000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement SVC-ATTEST exact 30-credential age_over_18 mdoc batch, WIA/KA/status association, fixed transport/padding/timing, crash recovery, retirement and generic-route absence.
requirement_ids: WAL-033–WAL-034; SRV-020–SRV-021; SRV-025–SRV-027
control_ids: SRV-021-C01–C08; SRV-025-C01–C03; SRV-026-C01–C04; SRV-027-C01–C03
acceptance_ids: ACC-003; ACC-030; ACC-032; ACC-039; ACC-041; ACC-043; ACC-046; ACC-049; ACC-051; ACC-053–ACC-054; ACC-059; ACC-063–ACC-064; ACC-068
contract_ids: CTR-010; CTR-026; CTR-031–CTR-032; CTR-039
capability_ids: CAP-018
component_ids: SVC-ATTEST; SVC-CATALOG; ADP-MATCH
integration_ids: EXT-ATTEST-ISSUER; EXT-TS11
journey_ids: J-14; J-19; J-23–J-24
risk_ids: R-04; R-17; R-19; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Fresh nonce, one process WIA, one 30-key nonce-bound KA and one exact proof produce exactly 30 ordered single-use eu.europa.ec.av.1 mdocs containing only boolean age_over_18
- [ ] #2 Identity-free WIA plus KA to ordered 30 status references is durable before release and every credential has fresh key/random/status binding with no subject or source lookup, and the stored association contains no person identifier, PID credential reference or derivation reference; presence of any of the three fails
- [ ] #3 Exact 5/6 connection, padding, HPACK/framing, 5000–5100ms release, UTC retry slots, invalid_nonce restart, crash ambiguity and all-30 retirement invariants pass
- [ ] #4 Generic EAA/PuB-EAA/QEAA, ZKP, representation, catalogue, matching and external issuer routes reject before call, queue, state or qualification claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the attestation provider credential/grant/batch/retirement state machines, ISO project-profile mdoc issuer-auth encoding, status association and exact bounded transport. Add deterministic pure vectors, OS-random runtime tests, all crash/retry/retirement branches and disabled-route probes.
<!-- SECTION:PLAN:END -->
