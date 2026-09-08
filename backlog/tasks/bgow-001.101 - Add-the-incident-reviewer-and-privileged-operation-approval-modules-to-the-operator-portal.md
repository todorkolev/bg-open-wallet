---
id: BGOW-001.101
title: >-
  Add the incident reviewer and privileged-operation approval modules to the
  operator portal
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.100
  - BGOW-001.42
  - BGOW-001.22
  - BGOW-001.09
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-operator.md
  - docs/components/svc-incident.md
  - docs/components/ops-keys.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/operator-portal
  - services/incident-orchestration
  - infra/iam
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 101000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: operators run the incident timeline with four-eyes decisions and the MAKER/CHECKER privileged-operation approval through the portal, each action landing in the immutable audit and the key or service action executing only after the second distinct role approves.
acceptance_ids: ACC-033; ACC-058
component_ids: APP-OPERATOR; SVC-INCIDENT; OPS-IAM; OPS-KEYS
journey_ids: J-20; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human records a finding, assessment and containment decision with a second reviewer's approval in the incident module, and approves a privileged key action as MAKER then CHECKER; both leave immutable audit entries and the reviewer confirms the flows in the demo environment
- [ ] #2 One-person approval, same-role approval and an expired break-glass session are refused with the typed reason; delivery status is never shown as an authority decision
- [ ] #3 A smoke drive performs one four-eyes incident decision and one MAKER/CHECKER approval through the running portal and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add two isolated modules over the existing incident orchestration and privileged-governance services, keep the negative properties Run 1 proved, and prove the flows with a smoke drive and the runbook.
<!-- SECTION:PLAN:END -->
