---
id: BGOW-001.92
title: Wire the verifier portal to the live verifier backend at the demo domain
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
  - BGOW-001.26
  - BGOW-001.27
  - BGOW-001.77
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-verifier.md
  - docs/components/svc-verifier.md
  - docs/components/pkg-rp-sdk.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/verifier
  - services/verifier
  - packages/rp-sdk
  - package.json
  - package-lock.json
  - infra/platform
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 92000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the verifier portal runs in the demo composition and creates real presentation requests through the verifier backend, hands them to a wallet, receives, decrypts and validates the response and displays the backend's typed result, replacing the client-side fabricated VALID result.
acceptance_ids: ACC-023; ACC-027; ACC-029
component_ids: APP-VERIFIER; SVC-VERIFIER; PKG-RP-SDK
journey_ids: J-03; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The verifier backend exposes its request, response and result contracts as a running service in the composition, and the portal at the verifier host creates a request, shows the QR or same-device link, and renders the typed result the backend returns (VALID, INVALID, INDETERMINATE, UNSUPPORTED) with no locally manufactured claims; a human drives it with a recorded wallet response and the reviewer confirms it in the demo environment
- [ ] #2 The active channel and result-state sets stay exactly the frozen ones (their oracles in the app profile, service facade, SDK and QES disabled-capability tests are unchanged), and an RP outside the registry projection is refused with RP_REVOKED or the typed reason
- [ ] #3 The web axe gate and a smoke drive that runs one request to a rendered negative and one to a rendered positive result are part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Give the verifier backend a runnable entry point and container, replace the portal's fabricated result path with live backend and SDK calls and durable run-scoped state, and prove it with a smoke drive. The wallet side of the same journey is delivered by the Android presentation task.
<!-- SECTION:PLAN:END -->
