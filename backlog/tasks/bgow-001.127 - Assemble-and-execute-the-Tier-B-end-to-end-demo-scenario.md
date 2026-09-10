---
id: BGOW-001.127
title: Assemble and execute the Tier B end-to-end demo scenario
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 05:03'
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
  - BGOW-001.141
  - BGOW-001.146
  - BGOW-001.147
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
modified_files:
  - integration/demo
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 127000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the eight Tier B steps DEC-030 admits - second device, wallet-to-wallet, migration, generic attestation, browser and intermediary presentation, payment SCA, blocked cross-border issuance and the ZKP over-18 predicate - run in the same demo composition from the runbook by a human and by one automated smoke drive; J-25 and J-26 stay deferred with no route.
requirement_ids: WAL-014; WAL-036; OPS-001; SRV-030; DAT-001
acceptance_ids: ACC-013; ACC-029; ACC-042; ACC-043
contract_ids: CTR-021
component_ids: APP-AND; APP-VERIFIER; APP-SELFCARE; APP-OPERATOR; APP-IOS; OPS-PLATFORM; PKG-TESTKIT
journey_ids: J-09; J-11; J-12; J-14; J-15; J-17; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The runbook extends the Tier A scenario with the eight Tier B steps and their expected observations, and the same documented bring-up command serves both scenarios
- [ ] #2 A human executes all eight steps and the reviewer executes them independently in the demo environment; every observation matches the runbook
- [ ] #3 The automated smoke drive performs the eight steps end to end and is part of the declared verification; it fails when any expected outcome is missing
- [ ] #4 The deferred and disabled set still has no entry point: a no-entry-point negative runs for the qualified seal, qualified timestamp, qualified preservation, representation and pseudonym-selection capabilities, and for every other capability the FULL delta leaves disabled
- [ ] #5 A human executes all eight Tier B scenario steps from the runbook in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 The Tier B runbook includes execution of the accepted BGOW-001.147 FULL portable producer/consumer suite and its exact suite/profile/implementation evidence. The human and reviewer execute it in the demo environment; a missing, unexecuted, mismatched or unsuccessful applicable suite result blocks aggregate acceptance and cannot be replaced by the integration smoke drive.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the demo composition and runbook with the eight admitted Tier B journeys, automate them, execute them as a human and as the reviewer, and run the no-entry-point negatives for the exact inactive set alongside the positive steps. Before aggregate Tier B acceptance, consume the exact accepted FULL portable-suite evidence from BGOW-001.147, keep it distinct from the demo smoke evidence and include the runbook command and truthful project-only verdict in the human/reviewer execution. No unexecuted, incomplete or wrong-profile suite result is reported as accepted.
<!-- SECTION:PLAN:END -->
