---
id: BGOW-001.117
title: >-
  Implement the intermediary actor and the browser presentation lane in the
  verifier stack
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.102
  - BGOW-001.26
  - BGOW-001.27
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-verifier.md
  - docs/components/pkg-rp-sdk.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/rp-registry
  - services/verifier
  - packages/rp-sdk
  - apps/verifier
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - integration/qes
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 117000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the RP registry distinguishes a registered intermediary from the requesting RP, the verifier backend and SDK run a browser-mediated presentation with end-to-end transaction binding and proven zero persistence at the intermediary, and partial failure never reports success.
acceptance_ids: ACC-048
component_ids: SVC-RPREG; SVC-VERIFIER; PKG-RP-SDK; APP-VERIFIER
journey_ids: J-15
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A registered intermediary forwards a request from a registered RP through the browser lane; the request shows requester and intermediary separately, the response binds the transaction end to end, and the intermediary retains nothing after forward, retry, crash or terminal failure
- [ ] #2 An unregistered intermediary, a mismatched requester or a partially failed multi-credential response is refused with the typed reason
- [ ] #3 The negative no-route gate is replaced by contract tests; a smoke drive runs one browser-lane presentation through the intermediary as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the intermediary actor to the registry and the browser lane to the verifier stack under the zero-persistence and binding properties canon names, and prove them with contract tests and a smoke drive.
<!-- SECTION:PLAN:END -->
