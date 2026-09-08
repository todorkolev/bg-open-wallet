---
id: BGOW-001.91
title: >-
  Deliver Android activation, PID issuance and Proof-of-Age flows in the wallet
  app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.90
  - BGOW-001.17
  - BGOW-001.18
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-and.md
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 91000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human activates a Wallet Unit on the emulator, receives the synthetic PID in both formats and the Proof-of-Age batch, and sees issuer, attributes, validity and activation state, all against the running demo services.
acceptance_ids: ACC-001; ACC-002; ACC-003; ACC-006; ACC-007
component_ids: APP-AND; SVC-WP; SVC-PID; SVC-ATTEST
journey_ids: J-01; J-02
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human completes Wallet Unit activation with the WebAuthn recovery bootstrap, then PID issuance with atomic pair activation and the Proof-of-Age issuance, on the emulator against the demo services; every screen is bilingual and the reviewer confirms the flow in the demo environment
- [ ] #2 The screens show issuer, credential type, attributes, validity and the ACTIVATION_PENDING gate exactly as the core reports them; no attribute or state is invented in the UI layer
- [ ] #3 An Espresso smoke drive performs activation and both issuances end to end against the composition and is part of the declared verification; failure paths (invalid nonce restart, denied authorization) are shown and not silently retried
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the onboarding screens over the existing core flows and the running services, keep the UI a faithful projection of core state, and prove the whole path with an emulator smoke drive plus a human-executable runbook.
<!-- SECTION:PLAN:END -->
