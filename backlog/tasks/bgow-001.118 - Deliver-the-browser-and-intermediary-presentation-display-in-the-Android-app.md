---
id: BGOW-001.118
title: Deliver the browser and intermediary presentation display in the Android app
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
  - BGOW-001.117
  - BGOW-001.93
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/presentation
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 118000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human completes a browser-initiated presentation from the wallet app that shows the requester, the intermediary, purpose and attribute set separately before authorization, and the verifier portal shows the bound result.
acceptance_ids: ACC-048
component_ids: APP-AND; SVC-VERIFIER
journey_ids: J-15
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human runs the browser-lane presentation via the intermediary from the emulator, sees requester and intermediary separately with their purposes, authorizes, and the portal shows the result; the reviewer confirms it in the demo environment
- [ ] #2 A downgrade to the direct lane or a mismatch between shown and bound requester is refused
- [ ] #3 An integration drive covers the browser lane end to end and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the separate-actor authorization screen over the browser lane and prove the journey with an integration drive and the runbook.
<!-- SECTION:PLAN:END -->
