---
id: BGOW-001.106
title: Add the provider registrar module and run provider registration end to end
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
  - BGOW-001.100
  - BGOW-001.103
  - BGOW-001.104
  - BGOW-001.105
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-operator.md
  - docs/components/svc-preg.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/operator-portal
  - services/provider-registry
parent_task_id: BGOW-001
type: task
ordinal: 106000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: a REGISTRAR drives provider onboarding through the operator portal: application, four-eyes approval, TS2 notification and receipt, catalogue projection and status, so journey J-18 runs end to end in the demo.
acceptance_ids: ACC-033; ACC-052; ACC-053
component_ids: APP-OPERATOR; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF
journey_ids: J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human completes provider registration through the portal with MAKER and CHECKER roles, sees the TS2 receipt and the catalogue projection update; the reviewer confirms it in the demo environment
- [ ] #2 Registration of a category outside the TS2 projection invariant is refused in the portal with the typed reason from the registry
- [ ] #3 A smoke drive covers application, approval, notification, receipt and projection and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the last portal module over the running registry, catalogue and adapter, and prove journey J-18 with a smoke drive and the runbook.
<!-- SECTION:PLAN:END -->
