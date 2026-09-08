---
id: BGOW-001.123
title: Issue the age-only mdoc and the ProofProfileRegistry for AgeAtLeast18V1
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
  - BGOW-001.18
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/drafts/zkp-presentation-architecture.md
  - docs/components/svc-attest.md
  - baseline/versions.lock
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/attestation-provider
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - services/catalogue
parent_task_id: BGOW-001
type: task
ordinal: 123000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-ATTEST issues the age-only mdoc the ZKP profile needs, the immutable ProofProfileRegistry with the AgeAtLeast18V1 definition (Longfellow v0.9, circuits v7, libzk draft-02) is published under the signed envelope canon describes, and the circuit distribution invariant holds.
acceptance_ids: ACC-049
component_ids: SVC-ATTEST; PKG-CONTRACTS; SVC-CATALOG
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The age-only mdoc is issued with the exact profile fields the draft defines, separately from the Proof-of-Age batch, and the registry envelope binds the immutable profile definition digest
- [ ] #2 A profile whose circuit digest, version or parameter set differs from the registry is refused; the registry state history is immutable
- [ ] #3 The negative no-route gate for ZKP is replaced by contract tests; a smoke drive issues one age-only mdoc and reads the registry as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the issuance and registry pieces of the ZKP draft as canon now admits them, keep them separate from the existing Proof-of-Age lane, and prove them with contract tests and a smoke drive.
<!-- SECTION:PLAN:END -->
