---
id: BGOW-001.11
title: Implement Wallet Provider terminal lifecycle and replacement gate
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
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-selfcare.md
  - docs/components/svc-wp.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - services/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 12000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: implement project hold, authenticated terminal revocation, complete WIA/KA/PoA invalidation outbox and one-for-one replacement without key restoration.
requirement_ids: SRV-005; SRV-017; SRV-020; SRV-029; SRV-033
control_ids: SRV-029-C04; SRV-033-C05
acceptance_ids: ACC-008; ACC-033; ACC-039; ACC-041; ACC-044; ACC-055; ACC-068–ACC-069
contract_ids: CTR-010; CTR-015; CTR-024
journey_ids: J-07; J-21; J-27
risk_ids: R-19; R-22; R-24–R-26; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Independent authentication distinguishes reversible project hold from terminal unit revocation and rejects unauthenticated, replayed or conflicting action
- [ ] #2 Terminal commit atomically records unit state and an outbox for every unexpired WIA, KA and associated PoA status; any omitted or failed row remains retryable and blocks successor admission
- [ ] #3 Same-binding retry is idempotent, partial/duplicate/conflicting association fails closed and successor uses all-fresh account-approved keys/attestations only after complete predecessor terminalization
- [ ] #4 No private key, credential, history, subject mapping or application-domain backup is restored and lifecycle notifications terminate only at the isolated synthetic sink
- [ ] #5 The lifecycle distinguishes an independently authenticated user-requested hold or revocation from an evidence-based security or risk hold, preserves their separate provenance through every transition, and never reports the latter as an accepted user request; a merged provenance, or a risk hold surfaced as user-requested, fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the SVC-WP durable lifecycle with hold/revoke/replacement states, complete association/outbox accounting and idempotent cleanup commands. Exercise crash cut points, one omitted historical row, status acknowledgement delay, replay/conflict and clean-replacement tests.
<!-- SECTION:PLAN:END -->
