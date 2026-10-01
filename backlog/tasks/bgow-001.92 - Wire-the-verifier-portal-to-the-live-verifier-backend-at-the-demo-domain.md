---
id: BGOW-001.92
title: Wire the verifier portal to the live verifier backend at the demo domain
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.135
  - BGOW-001.27
  - BGOW-001.77
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-verifier.md
  - docs/components/svc-verifier.md
  - docs/components/pkg-rp-sdk.md
modified_files:
  - apps/verifier
  - services/verifier
  - packages/rp-sdk
  - infra/platform
  - integration/mobile/android-qualification
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 92000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the verifier portal runs in the demo composition and creates real presentation requests through the verifier backend, hands them to a wallet, receives, decrypts and validates the response and displays the backend's typed result, replacing the client-side fabricated VALID result.
requirement_ids: SRV-007; SRV-022; WAL-004; WAL-005; WAL-006; WAL-008; WAL-026; DAT-001; DAT-002
acceptance_ids: ACC-003; ACC-004; ACC-025; ACC-029; ACC-047; ACC-064
contract_ids: CTR-008; CTR-027; CTR-028; CTR-005
component_ids: APP-VERIFIER; SVC-VERIFIER; PKG-RP-SDK
integration_ids: EXT-RP
journey_ids: J-03; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The portal at the verifier host creates a request through the backend, shows the QR or same-device link, and renders exactly the typed result the backend returns (VALID, INVALID, INDETERMINATE, UNSUPPORTED) with no locally manufactured claim; the fabricated client-side result path is removed and a test proves the portal cannot produce a result without a backend response
- [ ] #2 The active channel and result-state sets stay exactly the frozen ones in the app profile, service facade, SDK and cross-component oracle, and an RP outside the registry projection is refused with RP_REVOKED or its typed reason
- [ ] #3 Portal state is durable and run-scoped within the inherited five-minute session and one-time result limits, and a replayed or expired result submission is refused
- [ ] #4 The pinned axe accessibility gate runs over the verifier portal request, waiting, result and refusal screens in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes creating a presentation request at the verifier host and reading the backend's typed result for one positive and one refused case in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Replace the portal's fabricated result path with live backend and SDK calls over the running verifier service and durable run-scoped state, keep the frozen channel and state sets, and prove the negative result, the RP_REVOKED refusal and the axe gate. The wallet side of the journey is delivered by the Android presentation task.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
