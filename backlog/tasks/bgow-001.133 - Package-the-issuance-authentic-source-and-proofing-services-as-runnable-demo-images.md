---
id: BGOW-001.133
title: >-
  Package the issuance, authentic-source and proofing services as runnable demo
  images
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.86
  - BGOW-001.130
  - BGOW-001.14
  - BGOW-001.16
  - BGOW-001.13
  - BGOW-001.12
  - BGOW-001.152
  - BGOW-001.154
  - BGOW-001.134
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/architecture/deployment.md
  - docs/delivery/operations.md
  - docs/components/adp-reg.md
  - docs/components/adp-idproof.md
modified_files:
  - services/pid-provider
  - services/attestation-provider
  - adapters/authentic-sources
  - adapters/identity-proofing
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 133000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-PID, SVC-ATTEST, ADP-REG and ADP-IDPROOF each run from a built image with an entry point, a health endpoint, database provisioning and a routed host in the demo composition, so wallet and portal surfaces call real issuance and proofing boundaries instead of in-process drives. This task packages, proves reachability and repairs/verifies the inherited committed Proof-of-Age terminal-cleanup contract; the complete live cross-service issuance drive runs once every required runtime exists, in the composition task.
requirement_ids: SRV-001; SRV-002; SRV-015; SRV-021; SRV-026; SRV-030; OPS-001
acceptance_ids: ACC-002; ACC-013; ACC-016; ACC-032; ACC-046; ACC-059
contract_ids: CTR-002; CTR-003; CTR-004; CTR-026; CTR-029; CTR-021
component_ids: SVC-PID; SVC-ATTEST; ADP-REG; ADP-IDPROOF
integration_ids: EXT-AUTH-SOURCE; EXT-IDPROOF
journey_ids: J-02
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each of the four components keeps its own Dockerfile and bounded Compose profile, runs from its canonical deduplicated execution-unit image built from the sealed toolchain (SVC-PID and SVC-ATTEST as profiles of the one issuer-service image, ADP-REG and ADP-IDPROOF as adapter-worker profiles, each with its own process profile, identity, credentials and egress), has a start command, a health endpoint and a routed host, and serves its declared CTR-002, CTR-003, CTR-004, CTR-026 and CTR-029 routes over HTTPS at its .test name; a compose declaration without a buildable image no longer counts as deployable. Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. A routed host or .test name here means an authority, or an authority/path mapping, on the selected profile's exact HTTPS DNS authority list that BGOW-001.86 serves; a component with no public surface on that list is reached only over SPIFFE mTLS inside the composition and is never given an invented authority.
- [ ] #2 A smoke drive calls each service's health endpoint through the edge and exercises, per service, one route this task owns end to end against the running boundary - the authorization and nonce steps of the PID and attestation issuance branches, one authentic-source read and one proofing callback - and is part of the declared verification, failing on an unroutable host, an unhealthy service or an unowned route. It performs no cross-service issuance whose predecessors are not yet packaged: a complete live PID issuance and Proof-of-Age epoch need the trust, status and wallet-provider runtimes and are accepted in the composition task, which lists every required runtime as a dependency
- [ ] #3 Configuration comes from the composition with synthetic roots, run identifiers and provisioned databases only; no production endpoint, real root or secret is present, and the component profile gate stays green
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as PID issuance and Proof-of-Age issuance against these running services in the Android activation and issuance task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #5 For exactly these selected FULL controls - SRV-021-C02, SRV-021-C03, SRV-021-C04, SRV-021-C08 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.133/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #6 For each exact committed credential request that expires, diverges or misses the first-next UTC-minute recovery slot, the running SVC-ATTEST boundary yields the canonical fixed terminal outcome, fails the synthetic run, deletes raw response bytes and commands immediate INVALID for all committed-unclaimed PoA credentials through the authenticated existing SVC-STATUS association lifecycle operation, awaiting and verifying its durable invalidation/status-publication outbox commit. A bounded real-service negative drive proves each trigger and all four effects, including idempotent crash/retry recovery and no new credential, grant or status allocation. Preserve the single-slot access-token/KA/c_nonce/original-proof gates, byte-identical same-binding success, nonce-digest rule and exact protocol padding; do not use the public cutover+120s retirement route as an immediate-cleanup shortcut. Prepare already-committed synthetic fixture state for these negatives without running a complete live issuance whose predecessors are not yet packaged. Capture immutable exact-candidate service observations/commit receipts for the later BGOW-001.142 C06 verification; this task remains typed-result owner only for the four controls in AC5.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the missing Dockerfiles, entry points and health endpoints following the three components that already have them, route each through the edge, provision their databases from the composition, and prove reachability plus one owned route per service with a smoke drive. Do not drive a credential issuance whose trust, status or wallet-provider predecessor is not yet packaged; that drive belongs to the composition task.

Execute the accepted BGOW-001.144 FULL controls for SRV-021-C02, SRV-021-C03, SRV-021-C04, SRV-021-C08 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

After BGOW-001.134's authenticated private CTR-010 lifecycle boundary is available, repair the inherited committed-credential terminal paths in services/attestation-provider and drive AC6 against the running service and real status boundary. Expiry/divergence must not bypass cleanup when committed state exists, and late-slot response deletion alone is insufficient: verify run failure, raw deletion and exact committed-unclaimed INVALID/outbox commit. Use the existing immediate association INVALID/cascade operation, preserving fixed terminal/padding/non-revival semantics and normal scheduled retirement. Hand exact-candidate immutable service observations and commit receipts to BGOW-001.142; retain the complete live issuance drive with the composition owner and the existing four AC5 typed-control ownerships.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
