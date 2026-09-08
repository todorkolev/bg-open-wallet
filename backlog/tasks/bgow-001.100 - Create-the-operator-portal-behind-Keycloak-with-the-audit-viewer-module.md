---
id: BGOW-001.100
title: Create the operator portal behind Keycloak with the audit viewer module
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.07
  - BGOW-001.56
  - BGOW-001.77
  - BGOW-001.53
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-operator.md
  - docs/components/ops-obs.md
  - docs/components/ops-iam.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/operator-portal
  - package.json
  - package-lock.json
  - infra/observability
  - infra/platform
  - scripts/build
  - scripts/release
  - integration/qes
parent_task_id: BGOW-001
type: task
ordinal: 100000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: the new APP-OPERATOR component exists as a bilingual, accessible web application at the demo domain that authenticates operators through Keycloak, scopes every module to a role, and ships its first module: the AUDITOR audit viewer over the payload-free audit read model.
acceptance_ids: ACC-029; ACC-033; ACC-058
component_ids: APP-OPERATOR; OPS-IAM; OPS-OBS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The code-side component registry, its cardinality oracles (registry script and tests, release lock index, disabled-capabilities topology oracle) and the composition gate move together with the activation so the sealed gate stays green
- [ ] #2 A human logs in at the operator host with each synthetic role and sees only the modules that role owns; an AUDITOR browses the audit read model with hop-local identifiers only and no payloads; the reviewer confirms it in the demo environment
- [ ] #3 The five modules are isolated: no shared data store, no cross-module navigation state, and the portal never aggregates identity or activity across them
- [ ] #4 The web axe gate and a smoke drive (login per role, one audit query) are part of the declared verification; the component registry and its oracles mark APP-OPERATOR active with its COMPONENT.yaml and Compose service, and the observability component gains the queryable audit read model the viewer needs
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the portal shell with role-scoped module loading over Keycloak, implement the audit viewer as the first module against the existing observability read model, and register the component. Later tasks add the remaining four modules without sharing state.
<!-- SECTION:PLAN:END -->
