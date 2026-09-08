---
id: BGOW-001.115
title: Implement the catalogue-driven synthetic generic attestation issuer
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.104
  - BGOW-001.16
  - BGOW-001.15
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/svc-attest.md
  - docs/components/svc-catalog.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/attestation-provider
  - services/catalogue
  - adapters/authentic-sources
  - packages/contracts
  - scripts/contracts
  - packages/testkit
parent_task_id: BGOW-001
type: task
ordinal: 115000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-ATTEST issues a catalogue-described synthetic generic attestation (immediate, deferred and reissuance) through OpenID4VCI with the proofing and qualification provenance the rulebook snapshot requires, separately from the narrow Proof-of-Age path.
acceptance_ids: ACC-046; ACC-053
component_ids: SVC-ATTEST; SVC-CATALOG; ADP-REG
journey_ids: J-14
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 An approved catalogue snapshot drives which generic attestation can be issued; issuance, deferred completion and reissuance produce credentials with separate status and provenance, and an issuer or rulebook absent from the snapshot is refused
- [ ] #2 The Proof-of-Age path is untouched and its tests still pass unchanged; the negative no-route gate for generic issuance is replaced by contract tests of the enabled path
- [ ] #3 A smoke drive issues one generic attestation end to end as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the generic issuer path over the running catalogue and the existing issuance machinery without touching the narrow Proof-of-Age lane, and prove it with contract tests and a smoke drive.
<!-- SECTION:PLAN:END -->
