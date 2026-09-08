---
id: BGOW-001.99
title: Render the iOS wallet screens over the iOS core as a web-hosted demo surface
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.87
  - BGOW-001.31
  - BGOW-001.32
  - BGOW-001.33
  - BGOW-001.77
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-ios.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/ios-wallet
  - package.json
  - package-lock.json
  - infra/platform
  - scripts/build
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 99000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: a human walks through the iOS wallet screens for activation, PID issuance, presentation, signing and recovery as a web rendering driven by the real iOS core logic, labelled as a rendering without any iOS platform claim, because no macOS simulator exists in the environment.
acceptance_ids: ACC-029; ACC-038
component_ids: APP-IOS
journey_ids: J-01; J-02; J-03; J-06; J-07
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The web rendering serves the iOS screen set at the demo domain, drives the real iOS core for activation, issuance, presentation and signing flows against the demo services, and a human completes them; the reviewer confirms it in the demo environment
- [ ] #2 Every page states that it is a rendering of the iOS wallet without Secure Enclave, App Store or platform-assurance claims; the iOS qualification ledgers and deferrals are unchanged
- [ ] #3 The web axe gate and a smoke drive over the rendered flows are part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Host the iOS core behind a thin web rendering of its screens, choosing and proving one bridge (a server-side Swift core process in the composition, a WASM build or a generated projection) so the rendering really exercises the Swift core and never a TypeScript imitation of it; keep the honest labelling and prove the flows with the axe gate and a smoke drive. This is the accepted iOS ceiling for this environment, not an app.
<!-- SECTION:PLAN:END -->
