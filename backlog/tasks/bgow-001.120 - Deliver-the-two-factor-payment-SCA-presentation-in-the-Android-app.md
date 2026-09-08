---
id: BGOW-001.120
title: Deliver the two-factor payment SCA presentation in the Android app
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
  - BGOW-001.119
  - BGOW-001.93
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/components/adp-sca.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/presentation
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 120000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human authorizes a synthetic payment from the wallet app: the app renders the TS12 request with amount and payee, applies two independent factor categories, and returns a holder-, request- and transaction-bound response separate from the PSP outcome.
acceptance_ids: ACC-050
component_ids: APP-AND; ADP-SCA
journey_ids: J-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human starts a payment on the PSP page, authorizes it in the wallet app with two factors, and the PSP page shows the bound response separately from the payment outcome; the reviewer confirms it in the demo environment
- [ ] #2 A changed amount or payee after rendering, a single factor, or a replayed response is refused
- [ ] #3 An integration drive covers the SCA journey end to end and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the SCA screens over the TS12 request rendering and the two-factor policy and prove the journey with an integration drive and the runbook.
<!-- SECTION:PLAN:END -->
