---
id: BGOW-001.126
title: >-
  Integrate the ZKP age presentation end to end with negative and privacy
  assertions
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.125
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/drafts/zkp-presentation-architecture.md
  - docs/architecture/synthetic-full-v1.md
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

Outcome: the ZKP journey runs as an integration drive covering the functional, negative and privacy evidence rows of the draft that apply to the synthetic profile.
acceptance_ids: ACC-049
component_ids: APP-AND; SVC-VAL; SVC-ATTEST
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The drive proves a valid proof verifies, a wrong-circuit, replayed or attribute-leaking presentation fails, and no birth date or raw attribute appears in any transcript
- [ ] #2 The drive is part of the declared verification and fails when any row's expected outcome is missing
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the drive from the draft's verification matrix and make every negative explicit.
<!-- SECTION:PLAN:END -->
