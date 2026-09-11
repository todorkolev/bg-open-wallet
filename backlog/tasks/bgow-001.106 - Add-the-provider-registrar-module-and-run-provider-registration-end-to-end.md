---
id: BGOW-001.106
title: Add the provider registrar module and run provider registration end to end
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 09:55'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.100
  - BGOW-001.103
  - BGOW-001.104
  - BGOW-001.105
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-operator.md
  - docs/components/svc-preg.md
modified_files:
  - apps/operator-portal
  - services/provider-registry
parent_task_id: BGOW-001
type: task
ordinal: 106000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: a REGISTRAR drives provider onboarding through the operator portal - application, four-eyes approval, TS2 notification and receipt, catalogue projection and provider status - so journey J-18 runs end to end in the demo with registration, receipt and simulated publication visibly separate.
requirement_ids: SRV-024; SRV-025; GOV-002; WAL-014
acceptance_ids: ACC-029; ACC-033; ACC-052; ACC-053
contract_ids: CTR-040; CTR-030; CTR-031; CTR-035
component_ids: APP-OPERATOR; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF
integration_ids: EXT-TS2; EXT-TS11
journey_ids: J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human completes provider registration with distinct MAKER and CHECKER principals under REGISTRAR scope, sees the TS2 receipt and the catalogue projection update, and sees registration state, transport receipt and simulated publication as three separate results rather than one success
- [ ] #2 An application for a category outside the four TS2-eligible ones is refused in the portal with the typed reason from the registry, and the selected non-qualified demo issuer is registered for local discovery without being dispatched; both outcomes are visible to the operator
- [ ] #3 A stale version, a role conflict, a rejected package and an ambiguous receiver outcome never become a provider approval in the portal view
- [ ] #4 SVC-PREG admits the catalogue as a verified, use-independent policy input and nothing more: it reads only the exact provider-role and profile entries of a release-bound snapshot whose signature and embedded digest it verified before parsing, a missing, stale, unknown or rolled-back snapshot blocks the affected decision fail-closed with its typed reason, and a test proves a catalogue entry can never become registration, qualification or certification authority. The registry never fetches the catalogue at registration time on a holder's behalf, and no dependency from the catalogue back onto the registrar workflow is introduced
- [ ] #5 The module keeps the shell's per-module origin, cookie, audience, store and 15-minute session isolation and shares no business object with the other modules
- [ ] #6 The pinned axe accessibility gate runs over the provider registrar module in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes the complete J-18 provider registration, approval, notification, receipt and catalogue projection sequence in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 The provider registrar module obtains separate key-signed approvals from the named MAKER and CHECKER over the exact command and digest and submits both unchanged to SVC-PREG. The BFF cannot sign, substitute a principal, reuse a key or replay an approval; each refusal is visible with its typed reason and no provider state advances.
- [ ] #9 Authority ownership: this task is the sole owner of provider-registrar.operator.bg-open-wallet.test on the SYNTHETIC_FULL_V1 exact HTTPS DNS authority list. The operator-portal unit, serving the provider registrar module, declares it in its own bounded Compose profile, BGOW-001.86 routes it from that declaration, and this task's smoke drive resolves each by name, completes TLS 1.3 at the edge and receives a live response from that unit. No other task serves it; a later task adds behaviour only inside that unit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the last portal module over the running registry, catalogue and adapter, keep the three result states visibly separate, and prove journey J-18 plus the ineligible-category and local-discovery-only outcomes with a smoke drive and the runbook.

Drive the two-principal provider approval ceremony end to end with separate keys and immutable command bindings, keeping all signing outside the BFF and exposing every service-side refusal without converting it into approval.
<!-- SECTION:PLAN:END -->
