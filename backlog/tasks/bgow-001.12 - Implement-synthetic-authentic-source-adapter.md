---
id: BGOW-001.12
title: Implement synthetic authentic-source adapter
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
  - BGOW-001.03
  - BGOW-001.05
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/adp-reg.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-005.md
  - docs/governance/decisions/DEC-014.md
  - docs/governance/risks.md
  - docs/integrations/ext-auth-source.md
  - docs/integrations/ext-ts11.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - adapters/authentic-sources
parent_task_id: BGOW-001
type: task
ordinal: 13000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement ADP-REG generated canonical PID snapshots with exact source, purpose, transaction, audience, provenance and freshness bindings and no real-data route.
requirement_ids: SRV-001; SRV-021; SRV-025
control_ids: SRV-001-C01; SRV-025-C01
acceptance_ids: ACC-002; ACC-016; ACC-041–ACC-042; ACC-046; ACC-053
contract_ids: CTR-003; CTR-031
capability_ids: CAP-008
component_ids: ADP-REG
integration_ids: EXT-AUTH-SOURCE; EXT-TS11
journey_ids: J-02; J-18
risk_ids: R-05; R-17; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Only generated reserved SYN-* records are accepted and every normalized result binds exact version, authority, purpose, audience, issuance transaction, source time and provenance
- [ ] #2 Partial, ambiguous, stale, wrong-authority, wrong-schema or wrong-binding source results fail closed without operator free-text override
- [ ] #3 No real endpoint, credential, PII-derived fixture, external egress or production source fallback exists
- [ ] #4 TS11/catalogue invocation rejects before fetch or state and the adapter produces reproducible contract evidence and deletion behavior
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the Kotlin adapter with a signed/versioned deterministic synthetic registry, strict normalized result schema and bounded persistence. Add positive, mismatch, ambiguity, freshness, purpose, deletion and no-egress/no-TS11 tests plus component dossier and Compose profile.
<!-- SECTION:PLAN:END -->
