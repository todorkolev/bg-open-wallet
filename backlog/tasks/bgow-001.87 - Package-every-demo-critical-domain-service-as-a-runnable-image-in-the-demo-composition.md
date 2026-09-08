---
id: BGOW-001.87
title: >-
  Package every demo-critical domain service as a runnable image in the demo
  composition
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.86
  - BGOW-001.68
  - BGOW-001.69
  - BGOW-001.59
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/architecture/deployment.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services
  - adapters
  - infra/platform
  - scripts/build
  - scripts/platform
  - Makefile
parent_task_id: BGOW-001
type: task
ordinal: 87000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the wallet provider, PID provider, attestation provider, RP registry, trust, status, validation, transparency, witness, incident and support services each run from a built image with an entry point, health check and routed host in the demo composition, so the UI surfaces talk to real services instead of in-process test drives.
acceptance_ids: ACC-013; ACC-014
component_ids: OPS-PLATFORM; SVC-WP; SVC-PID; SVC-ATTEST; SVC-RPREG; SVC-TRUST; SVC-STATUS; SVC-VAL; SVC-TLOG; SVC-WIT; SVC-INCIDENT; ADP-SUPPORT
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every listed service has a component-local image definition built from the sealed toolchain, a start command, a health endpoint and a routed host in the demo composition; a compose declaration without a buildable image is no longer counted as deployable
- [ ] #2 One documented command brings the services up together with the edge and DNS, and a smoke drive calls each service's health endpoint by its .test name through the edge; it is part of the declared verification
- [ ] #3 Service configuration comes from the composition (synthetic roots, run identifiers, database provisioning) with no production endpoint, real root or secret; the composition gate that checks component profiles stays green
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the missing Dockerfiles and entry points following the three services that already have them, route each through the edge, and prove reachability with a smoke drive. Services that lack an HTTP server today (verifier backend, incident orchestration, audit read model) receive theirs in the tasks that need them.
<!-- SECTION:PLAN:END -->
