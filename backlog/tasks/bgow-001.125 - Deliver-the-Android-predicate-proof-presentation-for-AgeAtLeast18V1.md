---
id: BGOW-001.125
title: Deliver the Android predicate-proof presentation for AgeAtLeast18V1
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.124
  - BGOW-001.93
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/drafts/zkp-presentation-architecture.md
  - docs/components/app-and.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - gradle
  - scripts/build
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 125000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human answers the verifier portal's over-18 request from the wallet app with a Longfellow proof generated on the emulator by the Multipaz prover, seeing the predicate and no raw attribute, with the anti-fingerprinting and downgrade rules of the draft applied.
acceptance_ids: ACC-049
component_ids: APP-AND; SVC-VAL
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human completes the over-18 presentation on the emulator: the app shows only the predicate, generates the proof within the draft's time budget, and the portal shows VALID; the reviewer confirms it in the demo environment
- [ ] #2 A request that would downgrade to attribute disclosure needs a new authorization, and the installed-circuit list is never disclosed
- [ ] #3 An Espresso smoke drive generates and presents one proof as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Integrate the Multipaz prover into the app over the age-only mdoc and prove the presentation with a smoke drive and the runbook.
<!-- SECTION:PLAN:END -->
