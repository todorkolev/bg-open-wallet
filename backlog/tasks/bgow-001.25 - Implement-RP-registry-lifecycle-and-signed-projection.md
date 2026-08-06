---
id: BGOW-001.25
title: Implement RP registry lifecycle and signed projection
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.22
  - BGOW-001.24
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-rpreg.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/rp-registry
parent_task_id: BGOW-001
type: task
ordinal: 25000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement SVC-RPREG for the exact two synthetic relying parties, lifecycle transitions, purpose/attribute policy and chained signed projections without a usage graph.
requirement_ids: WAL-005; WAL-006; WAL-008; WAL-020; WAL-026; WAL-028; SRV-007; SRV-008; SRV-022; SRV-025; DAT-001; DAT-002
contract_ids: CTR-005–CTR-007; CTR-017; CTR-023; CTR-042
acceptance_ids: ACC-003; ACC-004; ACC-005; ACC-020; ACC-023; ACC-025; ACC-040; ACC-045; ACC-047; ACC-052; ACC-053; ACC-062; ACC-064
component_ids: SVC-RPREG
journey_ids: J-06; J-08; J-27
risk_ids: R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Materialize exactly RP-SYN-EGOV-LOGIN and RP-SYN-AGE-CHECK with channel-discriminated schemas, purpose, allowed attributes and REGISTERED/SUSPENDED/CANCELLED lifecycle
- [ ] #2 Publish immediate content successors and unchanged heartbeats within 15 minutes, each valid at most 24 hours and strictly chained by digest with fail-closed recovery
- [ ] #3 Bind access-leaf SPKI, RP, purpose and attribute policy; provide explicitly authorized TS7/TS8 lookups without a per-use lookup, activity graph or stable cross-RP join key
- [ ] #4 Registration-certificate CA, provider registry, catalogue runtime/source worker and provider notifications have no process, image, endpoint, credential, cache, queue or state and are proven no-route
- [ ] #5 Each RP projection carries identity_required, its registered attributes and predicates, and a separately sourced synthetic lawful-basis marker, and admission enforces requested-intersect-registered with raw-versus-derived rules; an identity, pseudonym or excess-attribute request outside the exact approved or alternative path is rejected, and a lawful-basis marker sourced from the request itself fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the registry state machine, exact two fixtures, signed projection/history, heartbeat/outbox recovery and controller-scoped lookup boundaries. Add transition, chain, authorization, privacy, no-per-use-call and disabled-component absence tests in Docker.
<!-- SECTION:PLAN:END -->
