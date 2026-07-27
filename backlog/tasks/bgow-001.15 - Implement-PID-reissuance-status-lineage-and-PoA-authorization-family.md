---
id: BGOW-001.15
title: 'Implement PID reissuance, status lineage and PoA authorization family'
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
  - BGOW-001.14
  - BGOW-001.11
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/svc-pid.md
  - docs/components/svc-status.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-003.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - services/pid-provider
parent_task_id: BGOW-001
type: task
ordinal: 16000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement ordinary and lost-unit PID reissuance cutovers, pair snapshot/status lineage, dedicated PoA refresh-family rotation, privacy-safe predicate grants and false/unknown cleanup.
requirement_ids: SRV-003; SRV-016; SRV-020–SRV-021
control_ids: SRV-021-C02–C03; SRV-021-C06
acceptance_ids: ACC-003; ACC-008; ACC-030; ACC-032–ACC-033; ACC-039; ACC-041; ACC-046
contract_ids: CTR-002; CTR-010; CTR-026
capability_ids: CAP-009; CAP-018
journey_ids: J-02; J-07; J-14
risk_ids: R-04; R-17; R-19; R-22; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Ordinary successor remains pending with predecessor unchanged until atomic pair, status and lineage cutover; lost-unit replacement admits no credential overlap
- [ ] #2 Dedicated PoA DPoP refresh family is distinct from ordinary PID, bound through consent/PAR/code/token and atomically rotates to one-time privacy-safe true grants
- [ ] #3 False or unknown predicate atomically stores a fixed padded no-grant result, revokes the family, commands complete WIA/KA cleanup and replays byte-identically only for the same binding
- [ ] #4 Expiry, conflict, key substitution, ambiguous commit and teardown fail closed without identity-bearing grant/token/status data or credential resurrection
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the PID state model with durable reissuance lineage, pair snapshot publication inputs and narrow PoA family/grant states. Implement atomic rotation/cleanup/idempotency, false/unknown padding and crash recovery, then test every cutover and binding failure.
<!-- SECTION:PLAN:END -->
