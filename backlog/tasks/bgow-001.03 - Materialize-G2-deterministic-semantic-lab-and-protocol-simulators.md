---
id: BGOW-001.03
title: Materialize G2 deterministic semantic lab and protocol simulators
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-07-22 08:57'
labels:
  - foundation
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
references:
  - docs/components/pkg-testkit.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-policy.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/work-packages.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/requirements/acceptance-criteria.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/conformance-profile.md
modified_files:
  - packages/testkit
parent_task_id: BGOW-001
type: task
ordinal: 4000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-00
Foundation gate: G2
Blocking decisions: none

Outcome: turn G1 contracts into a headless executable semantic oracle, isolated protocol simulators, portable positive/negative/privacy/failure fixtures and digest-bound result evidence for every active and disabled route.
requirement_ids: GOV-003–GOV-004; SEC-001; SUP-001; DAT-002–DAT-003; SRV-015; SRV-033; WAL-009; WAL-036
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
capability_ids: CAP-055
journey_ids: J-01–J-27
delivery_gate_ids: DOR-001–DOR-012; DOD-001–DOD-006; DOD-009–DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every READY G1 contract has portable success, malformed, replay, authorization, privacy, outage and crash-boundary oracles using only generated reserved synthetic data
- [ ] #2 Every DISABLED_GATE route rejects before external call, egress, queue, durable state or capability claim and cannot be enabled through runtime fallback
- [ ] #3 Non-security fixtures are reproducible while runtime keys, nonces and challenges use OS CSPRNG; no deployable deterministic cryptographic provider exists
- [ ] #4 The lab emits immutable digest-bound typed results and runs headlessly in Docker through the B10 verification interface
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement a versioned testkit package over G1 schemas, separate pure deterministic oracles from isolated stateful simulators, cover the full active machine-profile state space and every disabled branch, add bounded parsers/fault injection/virtual clocks, and publish reproducible images and result schemas without production endpoints or credentials.
<!-- SECTION:PLAN:END -->
