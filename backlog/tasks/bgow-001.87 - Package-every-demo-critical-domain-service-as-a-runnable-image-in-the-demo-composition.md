---
id: BGOW-001.87
title: >-
  Bring up the complete Tier A composition behind the edge with an all-host
  smoke drive
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 01:00'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.88
  - BGOW-001.100
  - BGOW-001.103
  - BGOW-001.104
  - BGOW-001.105
  - BGOW-001.92
  - BGOW-001.99
  - BGOW-001.136
  - BGOW-001.132
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/architecture/deployment.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
modified_files:
  - infra/platform
  - scripts/platform
parent_task_id: BGOW-001
type: task
ordinal: 87000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: one documented command brings the whole demo composition up together - edge, DNS, identity, mailbox, every packaged domain service and every web surface - and an all-host smoke drive proves that every declared host resolves, terminates TLS and answers from its own service rather than from a typed not-deployed response.
requirement_ids: OPS-001; SRV-030; SUP-001; GOV-003; DAT-002
acceptance_ids: ACC-013; ACC-014; ACC-043; ACC-058
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-IAM; PKG-TESTKIT; SVC-WP; SVC-PID; SVC-ATTEST; SVC-RPREG; SVC-TRUST; SVC-STATUS; SVC-VAL; SVC-TLOG; SVC-WIT; SVC-INCIDENT; SVC-PREG; SVC-CATALOG; ADP-SUPPORT; ADP-PROVIDER-NOTIF; APP-OPERATOR; APP-SELFCARE; APP-VERIFIER; APP-IOS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 One documented command starts the whole composition with the edge, DNS, identity and every packaged service and surface, and one documented command stops it and removes every run-scoped artefact; state surviving teardown fails the drive
- [ ] #2 The all-host smoke drive resolves every host on the exact allowlist, completes a TLS 1.3 handshake and fetches one live response from the owning service; a typed not-deployed response now fails the drive, and so does an unresolved name or a handshake failure
- [ ] #3 Service configuration comes from the composition with synthetic roots, run identifiers and provisioned databases only, egress stays deny-by-default, and the component profile and composition gates stay green
- [ ] #4 A human executes bringing up the whole composition and reaching every declared host by name from a browser and from the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the composition profiles the component tasks contributed into one bring-up and one teardown, and turn the earlier per-host reachability check into an all-host live-response smoke drive in which a typed not-deployed response is a failure. Journey execution belongs to the demo scenario task.
<!-- SECTION:PLAN:END -->
