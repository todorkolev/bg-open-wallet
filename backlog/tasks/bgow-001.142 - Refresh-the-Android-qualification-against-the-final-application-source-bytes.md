---
id: BGOW-001.142
title: Refresh the Android qualification against the final application source bytes
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-09 09:07'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.127
  - BGOW-001.98
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
modified_files:
  - integration/mobile/android-qualification
  - integration/accessibility
parent_task_id: BGOW-001
type: task
ordinal: 142000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the Android qualification source inputs, digests and executed results are regenerated against the final apps/android-wallet and apps/verifier bytes after the last Tier B change, so the accepted qualification lock and the accessibility evidence describe the artefacts the release candidate actually contains.
requirement_ids: WAL-036; SUP-001; OPS-001; SEC-001
acceptance_ids: ACC-013; ACC-014; ACC-029; ACC-043; ACC-066
contract_ids: CTR-021; CTR-043
component_ids: APP-AND; APP-VERIFIER; OPS-PLATFORM
journey_ids: J-01; J-03; J-04; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 This task produces evidence and writes no application source: it reads the final tracked apps/android-wallet and apps/verifier bytes and re-executes their built APKs. A finding that requires an application change reopens the owning Android task and this refresh is repeated afterwards; a repair made inside this candidate is a scope defect
- [ ] #2 The source-input table and digests for apps/android-wallet and apps/verifier equal the final tracked bytes at the candidate, and a stale digest fails the harness rather than being accepted
- [ ] #3 The install, upgrade, blocked and below-minimum rejection, allowlisted rollback and declared-journey results are re-executed on the emulator against the final APKs and their receipts replace the earlier ones; physical-hardware rows stay unresolved
- [ ] #4 The Android accessibility lane is re-executed against the final application so its retired deferral rows still reflect an executed lane
- [ ] #5 No later task may change apps/android-wallet or apps/verifier without reopening this refresh, and that ordering constraint is stated in the harness and asserted by a check that compares the indexed bytes with the working tree
- [ ] #6 A human executes one final install, upgrade, rollback and journey qualification pass on the final APKs in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Re-run the qualification harness and the Android accessibility lane against the final application bytes after the last Tier B change, replace the executed receipts and digests, and add the check that makes a later change to the indexed roots fail until this refresh is repeated.
<!-- SECTION:PLAN:END -->
