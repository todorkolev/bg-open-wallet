---
id: BGOW-001.99
title: Render the iOS wallet screens over the iOS core as a web-hosted demo surface
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.133
  - BGOW-001.135
  - BGOW-001.89
  - BGOW-001.31
  - BGOW-001.32
  - BGOW-001.33
  - BGOW-001.77
  - BGOW-001.159
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-ios.md
  - docs/architecture/implementation-technology-stack.md
modified_files:
  - apps/ios-wallet
  - infra/platform
  - integration/mobile/ios-qualification
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 99000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: a human walks through the iOS wallet screens for activation, PID issuance, presentation, signing and recovery as a web rendering driven by the real IOSWalletCore logic at the demo domain, labelled as a rendering without any iOS platform claim, because no macOS simulator exists in this environment.
requirement_ids: WAL-001; WAL-003; WAL-004; WAL-012; WAL-014; WAL-017; WAL-036
acceptance_ids: ACC-001; ACC-002; ACC-029; ACC-038; ACC-043; ACC-055
contract_ids: CTR-001; CTR-002; CTR-008; CTR-011; CTR-043
component_ids: APP-IOS
journey_ids: J-01; J-02; J-03; J-06; J-07
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The web rendering serves the iOS screen set at the demo domain and drives the real Swift IOSWalletCore for activation, issuance, presentation, signing and recovery against the running demo services through one proven bridge - a server-side Swift core process in the composition, a WASM build or a generated projection - and a test proves the rendered state comes from the Swift core and not from a TypeScript imitation of it
- [ ] #2 Every page states that it is a rendering of the iOS wallet with no Secure Enclave, App Store, VoiceOver, native archive, device or platform-assurance claim, and the iOS qualification ledgers and deferrals are unchanged
- [ ] #3 A smoke drive over the rendered flows against the running services is part of the declared verification
- [ ] #4 The pinned axe accessibility gate runs over the iOS web rendering across its rendered flows in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes the iOS activation, issuance, presentation, signing and recovery screens in the browser in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Host the iOS core behind a thin web rendering of its screens, choosing and proving one bridge so the rendering really exercises the Swift core, keep the honest labelling, and prove the flows with the axe gate and a smoke drive. This is the accepted iOS ceiling for this environment, not an app.

Live transport must enforce the inherited CTR-026 single first-next UTC-minute committed-credential replay while access token, KA, c_nonce and original proof remain valid, with terminal invalidation and cleanup on a missed slot or divergence. The current Swift recoverAmbiguousBatch helper only accepts cached response bytes; it is not permission for another network exchange. Preserve local exact-byte idempotency while proving the live admission boundary in this task's Swift bridge and tests.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
