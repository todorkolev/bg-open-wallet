---
id: BGOW-001.126
title: >-
  Integrate the ZKP age presentation end to end with negative and privacy
  assertions
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 23:43'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.125
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
modified_files:
  - integration/presentation
  - integration/attestation
parent_task_id: BGOW-001
type: task
ordinal: 126000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the AgeAtLeast18V1 journey runs as an integration drive over the accepted execution contract, covering the functional, negative, privacy, resource and lifecycle rows that apply to the synthetic profile.
requirement_ids: WAL-031; DAT-001; DAT-002; SEC-001; SUP-001
acceptance_ids: ACC-035; ACC-042; ACC-049; ACC-063; ACC-064
contract_ids: CTR-008; CTR-011; CTR-027; CTR-028; CTR-031
component_ids: APP-AND; SVC-VAL; SVC-ATTEST; SVC-VERIFIER
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The drive proves the positive path with the four separate findings and an outer INDETERMINATE, and fails on a wrong circuit, a wrong parameter or version, a stale state, a replayed nonce, an origin, audience or session mix-up, a malformed proof, a revoked or stale input, a resource-limit breach and a cancellation
- [ ] #2 The drive proves that no birth date, raw attribute, credential identifier, stable issuer signature or MSO, holder public key, status-list index or reusable proof digest appears in any transcript, log, queue, database or browser storage after success, failure or teardown
- [ ] #3 The drive verifies the deployed circuits and native payload against the adoption package the Tier B contract producer accepted before the first dependent build: digest equality for every circuit and native artefact and the exact upstream commit that package names, plus the proof that a changed circuit fails startup. The audit itself is not performed here - a deployment that does not equal the accepted package fails the drive
- [ ] #4 The drive is part of the declared verification and fails when any row's expected outcome is missing
- [ ] #5 A human executes the complete over-18 journey from the wallet to the portal result in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 The integration drive verifies the Android wallet's minimised predicate Presentation history after both a successful proof and every failed terminal branch, including the required outcome and user controls and the absence of witness, raw attribute, credential, holder-key, status and proof correlators.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the drive from the acceptance-evidence rows of the accepted execution contract rather than from the draft as a whole, and make every negative, privacy, resource and provenance row explicit.

Include the local-history record and prohibited-field inspection in the positive and negative predicate matrix rather than treating transcript cleanup as the history proof.
<!-- SECTION:PLAN:END -->
