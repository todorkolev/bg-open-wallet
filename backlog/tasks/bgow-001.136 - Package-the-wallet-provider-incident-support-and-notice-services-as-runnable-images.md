---
id: BGOW-001.136
title: >-
  Package the wallet provider, incident, support and notice services as runnable
  images
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-10-01 16:43'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.88
  - BGOW-001.133
  - BGOW-001.134
  - BGOW-001.11
  - BGOW-001.41
  - BGOW-001.42
  - BGOW-001.43
  - BGOW-001.153
  - BGOW-001.155
  - BGOW-001.157
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-wp.md
  - docs/components/svc-incident.md
  - docs/components/adp-support.md
  - docs/architecture/data-and-events.md
  - docs/components/adp-incident-notif.md
  - docs/components/pkg-testkit.md
modified_files:
  - services/wallet-provider
  - services/incident-orchestration
  - adapters/support-reporting
  - adapters/incident-notifications
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 136000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: SVC-WP, SVC-INCIDENT, ADP-SUPPORT and ADP-INCIDENT-NOTIF each run from a built image with an entry point, a health endpoint and a routed host, and every CTR-015 producer delivers to the running mailbox with the 256-bit one-time challenge instead of a deterministic truncated digest.
requirement_ids: SRV-005; SRV-017; SRV-028; SRV-029; SRV-030; WAL-024; INC-001; INC-003; DAT-001
acceptance_ids: ACC-013; ACC-019; ACC-023; ACC-044; ACC-055; ACC-057
contract_ids: CTR-001; CTR-015; CTR-016; CTR-022; CTR-024; CTR-034; CTR-021
component_ids: SVC-WP; SVC-INCIDENT; ADP-SUPPORT; ADP-INCIDENT-NOTIF; PKG-TESTKIT
integration_ids: EXT-SUPPORT; EXT-NOTIFY; EXT-CIRAS-SPOC
journey_ids: J-07; J-13; J-20; J-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each of the four components keeps its own Dockerfile and bounded Compose profile, runs from its canonical deduplicated execution-unit image (SVC-WP in the wallet-provider image, SVC-INCIDENT as a profile in the BGOW-001.153 operations-service image, and ADP-SUPPORT and ADP-INCIDENT-NOTIF as adapter-worker profiles, each with its own process profile, identity, credentials and egress), has an entry point, a health endpoint and a routed host, and serves its declared CTR-001, CTR-015, CTR-016, CTR-022, CTR-024 and CTR-034 routes at its .test name. Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. A routed host or .test name here means an authority, or an authority/path mapping, on the selected profile's exact HTTPS DNS authority list that BGOW-001.86 serves; a component with no public surface on that list is reached only over SPIFFE mTLS inside the composition and is never given an invented authority.
- [ ] #2 The wallet-provider CTR-015 sender delivers the complete generated envelope - run identifier, destination, one-time reference, expiry, binding digest, attempt number and message identifier - to the running mailbox with a one-time OS-CSPRNG 256-bit challenge; the deterministic truncated-digest reference is removed and a test proves the sender is refused when the challenge is not fresh, not 256-bit or not run-bound
- [ ] #3 The user notice, provider notice and incident namespaces stay distinct with their own receipts, and a delivery receipt never changes business authority; a test proves a viewer read is not delivery authority and not user comprehension
- [ ] #4 A smoke drive produces one revocation notice end to end into the mailbox against the already packaged trust and status runtimes - the unit status transitions in the running status service and the signed projection refreshes before the notice counts as terminal - and one incident notice into its own sink; it is part of the declared verification and fails when the status cascade did not complete, rather than reporting the delivered notice alone as the terminal result
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the lost-unit revocation notice arriving in the mailbox in the Android lifecycle task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification Its support portion also demonstrates the accepted BGOW-001.157 intake rate-limit refusal, continued deliberate-preview/selected-attachment authorization and accessible retry after the short window expires, through the existing contract-compatible support path. This explicitly owns the residual end-to-end support smoke handoff from BGOW-001.157.
- [ ] #6 For exactly these selected FULL controls - WAL-024-C01 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.136/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the missing images, entry points and health endpoints, route each host through the edge, and replace the truncated-digest delivery reference with the full generated CTR-015 envelope and a 256-bit one-time challenge against the running mailbox. Prove the distinct namespaces and the delivery-is-not-authority property with negatives.

Execute the accepted BGOW-001.144 FULL controls for WAL-024-C01 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Consume BGOW-001.157's accepted limiter behavior and limitations in the support demo smoke: the budget is purpose-local and unprofiled, RATE_LIMITED refusals do not consume or extend it, and later pipeline refusals may consume budget. Correct the overbroad source-comment wording identified as R-1 when editing adapters/support-reporting; do not change behavior merely to make that old comment true. Keep logical expiry/lazy overwrite and the absence of reporter-specific fairness or DoS claims explicit.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
