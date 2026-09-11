---
id: BGOW-001.117
title: >-
  Implement the intermediary actor and the browser presentation lane in the
  verifier stack
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 08:21'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.137
  - BGOW-001.139
  - BGOW-001.102
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-verifier.md
modified_files:
  - services/rp-registry
  - services/verifier
  - packages/rp-sdk
  - apps/verifier
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 117000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the RP registry carries a separately registered intermediary actor with its own access key, audience and allowed downstream RP, and the verifier backend and SDK run a browser-mediated combined presentation over the versioned Digital Credentials API adapter with end-to-end transaction binding and provably zero persistence at the intermediary.
requirement_ids: SRV-007; SRV-008; SRV-022; WAL-006; WAL-029; WAL-030; DAT-001; DAT-002; SEC-001
acceptance_ids: ACC-032; ACC-035; ACC-047; ACC-048; ACC-063; ACC-064
contract_ids: CTR-005; CTR-008; CTR-027; CTR-028
component_ids: SVC-RPREG; SVC-VERIFIER; PKG-RP-SDK; APP-VERIFIER
journey_ids: J-15
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The intermediary is a separate SVC-RPREG actor with its own access key, registration, audience and allowed downstream RP and inherits no downstream permission; the signed request binds the final RP, the intermediary identity and role, purpose, exact claims, callback and origin, nonce, expiry and the ordered credential queries
- [ ] #2 A positive combined request for a minimal allowlisted PID claim and urn:bg-open-wallet:synthetic:demo-membership:1 member=true succeeds with a separate issuer, status and holder-proof check per item; one failed item yields a terminal non-success and never a partial combined result
- [ ] #3 The browser response is origin-bound, encrypted to the exact verifier session and never exposed as a raw verifiable presentation in JavaScript; the UI receives only the minimal validated result, proved by inspecting the page context
- [ ] #4 The intermediary forwards one transaction-bound encrypted response without decrypting it and retains nothing: no raw, disclosed, result, consent or handle persistence, queue, dead-letter, browser storage, debug copy or backup; a crash or uncertain forward makes the flow terminal and a retry is a new consented request, and each of those states is asserted by inspecting every layer. Every runtime this task adds runs inside the verifier-service and registry-service execution units that the BGOW-001.86 bring-up already starts; it adds no execution unit and writes no infra/platform path.
- [ ] #5 Colluding RP and intermediary, origin and audience mix-up, replay, crash, retry and partial failure are each refused or terminated with their typed reason, and replay protection and the final result stay at SVC-VERIFIER within the inherited five-minute session and no-backup boundaries with no issuer or registry phone-home
- [ ] #6 The pinned axe accessibility gate runs over the browser-lane and intermediary screens the verifier portal adds in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes starting a browser-lane combined presentation at the verifier portal through the named intermediary and reading the bound minimal result and one terminal partial-failure outcome on the screens this task adds in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 A residual-linkability probe compares RP, intermediary and verifier stores, caches, logs, browser state and retained history across transactions and fails if any reusable subject, credential, holder-key, status, proof, presentation, session, device or installation correlator crosses actors; the final RP and intermediary identity fields explicitly required in the wallet's minimised local-history record are the only retained actor metadata allowed.
- [ ] #9 The intermediary request object is signed by the intermediary's own accepted BGOW-001.81 FULL access/JAR leaf. The verifier refuses the E2E verifier-request-signer, either membership-RP leaf, the payment-RP leaf and any wrong-purpose or unpublished chain for that intermediary request.
- [ ] #10 The residual-linkability evidence includes the colluding public edge observer and compares wire metadata across independent transactions: request and response sizes and padding class, timing and retry/failure behaviour, TLS or access-certificate chain, response-encryption key binding and holder-proof binding. A reusable cross-transaction value or stable distinguishable wire pattern outside the canonical minimised history fails the channel; the probe retains no payload or secret.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the intermediary actor to the registry and the browser lane to the verifier stack over the pinned Digital Credentials API adapter, implement the combined ordered query with per-item validation, and prove zero persistence at every layer plus the collusion, mix-up, replay, crash and partial-failure negatives. Demonstrate the portal screens this task itself adds as its own human acceptance; the complete wallet-side journey remains additional integration acceptance in the intermediary wallet task.

Add an explicit cross-actor residual-linkability probe with an enumerated prohibited set and distinguish it from the narrowly allowed wallet-history actor metadata.

Consume the actor-specific FULL access/JAR leaf and published chain from BGOW-001.81 for each request, and exercise E2E-signer, cross-actor, wrong-purpose and unpublished-chain refusals before any wallet or verifier state advances.

Extend the channel linkability drive to the public edge and the canonical size, timing, certificate-chain, response-encryption, holder-binding and failure dimensions, using payload-free captures and independent transactions.
<!-- SECTION:PLAN:END -->
