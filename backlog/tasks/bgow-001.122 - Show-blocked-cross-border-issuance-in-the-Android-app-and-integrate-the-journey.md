---
id: BGOW-001.122
title: >-
  Show blocked cross-border issuance in the Android app and integrate the
  journey
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 09:07'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.121
  - BGOW-001.91
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/adp-match.md
modified_files:
  - apps/android-wallet
  - integration/onboarding
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 122000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human attempts issuance for personas whose foreign match is AMBIGUOUS, NO_MATCH and INSUFFICIENT and sees each blocked outcome with its typed reason and its new-proofing option, while a MATCH persona completes issuance; the journey runs as an integration drive.
requirement_ids: WAL-014; WAL-017; SRV-001; SRV-027; DAT-002
acceptance_ids: ACC-002; ACC-006; ACC-029; ACC-054
contract_ids: CTR-002; CTR-032
component_ids: APP-AND; SVC-PID; ADP-MATCH
journey_ids: J-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human sees the blocked issuance with its typed reason for the AMBIGUOUS, NO_MATCH and INSUFFICIENT personas and a completed issuance for the MATCH persona on the emulator
- [ ] #2 No stable foreign identifier is shown or stored in the wallet and the block offers no merge action - only starting a new independently authenticated proofing after a separate user action
- [ ] #3 An integration drive covers all four personas end to end and is part of the declared verification
- [ ] #4 A human executes the blocked and the completed cross-border issuance outcomes on the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the blocked-issuance display over the four PID continuation outcomes and prove all four personas with an integration drive and the runbook.
<!-- SECTION:PLAN:END -->
