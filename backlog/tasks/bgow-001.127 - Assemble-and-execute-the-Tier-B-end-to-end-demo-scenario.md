---
id: BGOW-001.127
title: Assemble and execute the Tier B end-to-end demo scenario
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
  - BGOW-001.107
  - BGOW-001.109
  - BGOW-001.112
  - BGOW-001.114
  - BGOW-001.116
  - BGOW-001.118
  - BGOW-001.120
  - BGOW-001.122
  - BGOW-001.126
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - integration/demo
  - infra/platform
  - Makefile
parent_task_id: BGOW-001
type: task
ordinal: 127000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the eight Tier B steps admitted by DEC-030 (second device, wallet-to-wallet, migration, generic attestation, browser presentation, payment SCA, cross-border block, ZKP over-18; qualified seal and preservation are deferred to a later run) run in the same demo composition from the runbook by a human and by one automated smoke drive.
acceptance_ids: ACC-013; ACC-029
component_ids: APP-AND; APP-VERIFIER; APP-SELFCARE; APP-OPERATOR; OPS-PLATFORM
journey_ids: J-09; J-11; J-12; J-14; J-15; J-17; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The runbook extends the Tier A scenario with the eight Tier B steps and their expected observations, and the same bring-up command serves both
- [ ] #2 A human executes all eight steps and the reviewer executes them independently in the demo environment; every observation matches the runbook
- [ ] #3 The automated smoke drive performs the eight steps end to end and is part of the declared verification; it fails when any expected outcome is missing
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the demo composition and runbook with the eight admitted Tier B journeys, automate them, and execute them as a human and as the reviewer.
<!-- SECTION:PLAN:END -->
