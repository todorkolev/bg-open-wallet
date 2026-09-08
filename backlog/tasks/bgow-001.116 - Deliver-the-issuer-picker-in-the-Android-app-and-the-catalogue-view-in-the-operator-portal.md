---
id: BGOW-001.116
title: >-
  Deliver the issuer picker in the Android app and the catalogue view in the
  operator portal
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
  - BGOW-001.115
  - BGOW-001.93
  - BGOW-001.100
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/app-and.md
  - docs/components/app-operator.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - apps/operator-portal
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 116000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human picks an approved issuer and attestation from the catalogue in the wallet app, obtains and presents it, and an operator browses the catalogue versions in the portal.
acceptance_ids: ACC-046; ACC-053
component_ids: APP-AND; APP-OPERATOR; SVC-CATALOG
journey_ids: J-14
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human obtains a generic attestation through the issuer picker on the emulator, presents it to the verifier portal, and browses the catalogue in the operator portal; the reviewer confirms it in the demo environment
- [ ] #2 The picker offers only snapshot-approved issuers and shows provenance and qualification status separately; a withdrawn entry disappears after the next snapshot
- [ ] #3 A smoke drive covers pick, issue, present and catalogue browse as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the picker and the catalogue view over the running issuer and catalogue, and prove them with a smoke drive and the runbook.
<!-- SECTION:PLAN:END -->
