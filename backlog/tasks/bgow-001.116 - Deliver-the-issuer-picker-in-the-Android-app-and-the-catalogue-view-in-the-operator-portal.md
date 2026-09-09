---
id: BGOW-001.116
title: >-
  Deliver the issuer picker in the Android app and the catalogue view in the
  operator portal
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.139
  - BGOW-001.93
  - BGOW-001.100
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/app-and.md
  - docs/components/app-operator.md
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

Outcome: a human picks an allowlisted synthetic demo-membership issuer from the catalogue in the wallet app, obtains the credential, presents it to both registered RPs and deletes it locally, and an operator browses the catalogue versions in the portal.
requirement_ids: WAL-005; WAL-014; WAL-025; WAL-034; SRV-025; DAT-001
acceptance_ids: ACC-024; ACC-029; ACC-046; ACC-053
contract_ids: CTR-026; CTR-031; CTR-008
component_ids: APP-AND; APP-OPERATOR; SVC-CATALOG
journey_ids: J-14
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human obtains a demo-membership credential through the issuer picker on the emulator, presents it to both registered RPs and browses the catalogue in the operator portal; a real QEAA, PID or Proof-of-Age substitution attempt is refused
- [ ] #2 The picker offers only allowlisted snapshot-approved issuers and shows provenance and qualification status separately with three distinct issuer states; a withdrawn entry disappears after the next snapshot
- [ ] #3 Local deletion in the wallet removes the credential but does not revoke issuer status, and the app shows that difference explicitly
- [ ] #4 A smoke drive covers pick, issue, present to both RPs, delete and catalogue browse and is part of the declared verification
- [ ] #5 The pinned axe accessibility gate runs over the operator catalogue view in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #6 A human executes picking an issuer, obtaining a demo-membership credential, presenting it to both RPs and deleting it in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the picker and the catalogue view over the running issuer, catalogue and RP consumers, show provenance, status and the local-delete semantics honestly, and prove the flow plus the substitution refusal with a smoke drive and the runbook.
<!-- SECTION:PLAN:END -->
