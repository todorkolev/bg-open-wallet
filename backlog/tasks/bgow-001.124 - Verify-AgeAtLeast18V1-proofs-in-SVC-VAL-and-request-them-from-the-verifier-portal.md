---
id: BGOW-001.124
title: >-
  Verify AgeAtLeast18V1 proofs in SVC-VAL and request them from the verifier
  portal
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.123
  - BGOW-001.37
  - BGOW-001.26
  - BGOW-001.27
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/drafts/zkp-presentation-architecture.md
  - docs/components/svc-val.md
  - docs/upstream/README.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/validation-service
  - services/verifier
  - apps/verifier
  - packages/rp-sdk
  - gradle
  - scripts/build
  - integration/qes
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 124000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: SVC-VAL verifies Longfellow proofs through the pinned Multipaz multipaz-longfellow JVM library provisioned offline, and the verifier portal offers an 'over 18' request that accepts a predicate proof without a birth date.
acceptance_ids: ACC-049
component_ids: SVC-VAL; SVC-VERIFIER; APP-VERIFIER
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The Multipaz library is pinned and provisioned into the offline closure; the validation service returns VALID for a conforming proof and INVALID or UNSUPPORTED for a wrong circuit, a replayed nonce or a downgraded request
- [ ] #2 The verifier portal offers the over-18 predicate request, shows the typed result, and never requests or displays a birth date
- [ ] #3 A smoke drive verifies one recorded proof and runs one portal request as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the JVM verifier over the pinned library and the portal request type, following the draft's verification matrix, and prove them with recorded proofs and a smoke drive.
<!-- SECTION:PLAN:END -->
