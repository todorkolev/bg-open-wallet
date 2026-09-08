---
id: BGOW-001.107
title: Assemble and execute the Tier A end-to-end demo scenario
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.91
  - BGOW-001.95
  - BGOW-001.96
  - BGOW-001.97
  - BGOW-001.98
  - BGOW-001.99
  - BGOW-001.101
  - BGOW-001.102
  - BGOW-001.106
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/README.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - integration/demo
  - infra/platform
  - Makefile
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 107000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: one demo composition brings up every Tier A surface at bg-open-wallet.test with two emulators, and the eleven-step scenario of the charter (activation, PID, online presentation, proximity, signing, lost device with mailbox and recovery, rights and support, incident four-eyes, Keycloak MAKER/CHECKER with audit, provider registration, RP suspension refused with RP_REVOKED) is executed by a human from a written runbook and by one automated smoke drive.
acceptance_ids: ACC-013; ACC-029
component_ids: APP-AND; APP-VERIFIER; APP-SELFCARE; APP-OPERATOR; APP-IOS; OPS-PLATFORM
journey_ids: J-01; J-02; J-03; J-04; J-06; J-07; J-08; J-13; J-16; J-18; J-20; J-21; J-22; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A single documented command brings up the whole Tier A composition, both emulators and the demo domain; the runbook lists the eleven scenario steps with the exact screens and expected observations
- [ ] #2 A human executes all eleven steps from the runbook and the reviewer executes them independently in the demo environment; every observation matches the runbook
- [ ] #3 The automated smoke drive performs the eleven steps end to end against the running composition and is part of the declared verification; it fails when any step's expected outcome is missing
- [ ] #4 Every visible surface carries SYNTHETIC TEST / NOT CERTIFIED and no production, certification or interoperability claim is made
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Compose the surfaces delivered by the Tier A tasks into one bring-up, write the runbook, automate it as a smoke drive, and execute it as a human and as the reviewer. Defects found here are fixed in this task only when they are composition defects; component defects reopen their owning task through a new leaf.
<!-- SECTION:PLAN:END -->
