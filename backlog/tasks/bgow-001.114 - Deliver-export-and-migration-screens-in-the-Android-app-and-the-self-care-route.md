---
id: BGOW-001.114
title: >-
  Deliver export and migration screens in the Android app and the self-care
  route
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 22:26'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.138
  - BGOW-001.89
  - BGOW-001.109
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-027.md
  - docs/components/app-and.md
  - docs/components/app-selfcare.md
modified_files:
  - apps/android-wallet
  - apps/selfcare-portal
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 114000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human exports the wallet from one emulator, imports it into a fresh unit on another, chooses metadata or full transfer per non-device-bound item, sees the per-item disposition, and finds the migration route and its receipt in self-care only under the FULL profile.
requirement_ids: WAL-005; WAL-014; WAL-023; WAL-036; SRV-029
acceptance_ids: ACC-022; ACC-029; ACC-055; ACC-066
contract_ids: CTR-024
component_ids: APP-AND; APP-SELFCARE
journey_ids: J-12
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human performs export on one emulator and import on another, exercises both non-device-bound choices in the same demo, and sees the per-item pending, success and failure dispositions and the reissued credentials
- [ ] #2 The screens show the wrong-password, tampered-object, oversized-object and unsupported-profile refusals with their typed reasons and leave no plaintext residue
- [ ] #3 Self-care shows the migration route and the resulting receipt under the FULL profile and hides it in any profile where DEC-027 does not apply; the previously absent route stays absent for an E2E-selected profile
- [ ] #4 A two-emulator smoke drive covers export, both item choices, import and receipt and is part of the declared verification
- [ ] #5 The pinned axe accessibility gate runs over the self-care migration route and receipt screens in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #6 A human executes export on one emulator and import into a fresh unit on another, exercising both per-item choices in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 The Android and self-care migration surfaces render the core-owned local-history records for export, import and reissuance with their pending, success and failure outcomes and the declared user controls, without reconstructing outcomes or exposing credential values; the encrypted-export boundary remains explicit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the migration screens and the self-care route over the core export and import and the destination reissuance, prove both per-item choices and the four refusal branches in the UI, and keep the route hidden outside the FULL profile.

Render and exercise the core-owned migration history records and controls alongside the per-item dispositions, including pending and failure, without recomputing or enriching their data.
<!-- SECTION:PLAN:END -->
