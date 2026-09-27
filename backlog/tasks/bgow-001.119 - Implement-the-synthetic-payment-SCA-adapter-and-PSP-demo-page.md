---
id: BGOW-001.119
title: >-
  Implement the synthetic payment SCA connector and verifier-side transaction
  validation
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.137
  - BGOW-001.145
  - BGOW-001.104
  - BGOW-001.102
  - BGOW-001.92
  - BGOW-001.39
  - BGOW-001.37
  - BGOW-001.139
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/adp-sca.md
  - baseline/versions.lock
modified_files:
  - adapters/payment-sca
  - services/rp-registry
  - services/verifier
  - services/validation-service
  - packages/rp-sdk
  - integration/payment-sca
  - services/status-service
  - services/trust-publication
parent_task_id: BGOW-001
type: task
ordinal: 119000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: ADP-SCA validates the separate allowlisted synthetic PSP actor, type and status against its own SVC-RPREG registry record, carries a JAR-capable signed and encrypted OpenID4VP request through the four pinned TS12 transaction schemas intact without replacing wallet-side verification, and SVC-VERIFIER and SVC-VAL validate the holder-bound response and its KB-JWT bindings, while the issuer role stays with the separate PKG-TESTKIT ASPSP peer.
requirement_ids: WAL-032; SRV-011; SRV-022; SRV-031; DAT-001; DAT-002; SEC-001
acceptance_ids: ACC-032; ACC-035; ACC-042; ACC-047; ACC-050
contract_ids: CTR-033; CTR-039; CTR-011; CTR-027; CTR-028
component_ids: ADP-SCA; SVC-VERIFIER; SVC-VAL; PKG-RP-SDK
integration_ids: EXT-PAYMENT
journey_ids: J-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The SCA attestation is issued only by the separate synthetic ASPSP Attestation Provider through CTR-039; a test proves SVC-ATTEST and ADP-SCA cannot issue one and acquire no PSP issuer authority, and the attestation's type-separated signed status is refreshed use-independently with unknown or stale status refusing
- [ ] #2 The TS12 PSP holds its own SVC-RPREG record, separate from the two membership RPs and from the intermediary, with its own identity, purpose, endpoints, allowed attributes and trust bindings, admitted through the same registrar lifecycle and reflected in the signed projection. A payment request from an actor without that record, or one that reaches for a permission held by another record, is refused with its typed reason; no permission is inherited between records, and the inherited E2E exact-two-record rule continues to apply only to an E2E-selected profile
- [ ] #3 All four pinned TS12 transaction schemas - payment, login-risk transaction, account access and e-mandate - are exercised positively and resolved from the release-bound catalogue rather than a live URL, and the connector carries the JAR signature, encryption, SCA category, allowed transaction type, localisation and embedded disclosure policy through to the wallet intact and unaltered. A test proves the connector can neither substitute, strip nor relax any of them and does not replace wallet-side verification; the render-time checks, the outright invalid-signature refusal that never degrades into an unsigned request, and the separate unsigned warning-and-confirmation branch are accepted in the Android payment task and its iOS successor
- [ ] #4 The verifier-side result accepts only a holder-bound SD-JWT VC presentation whose KB-JWT carries at least two distinct amr categories, a unique jti, the exact response_mode, aud and nonce and the hash of the transaction data; replay, a duplicate category, an altered amount, payee or payload, an expired consent, a missing factor, a cancellation and a PSP outage are each non-success with their own test
- [ ] #5 Adapter session metadata is bounded at 5 minutes, transient payload and result at 15 minutes and the replay digest at 24 hours, all with no backup; no account or payment history and no factor secret is stored, and a purge inspection after a run proves it
- [ ] #6 SCA authentication, PSP acknowledgement and payment acceptance or settlement remain three separate idempotent states and none is derived from a successful wallet authentication; no PSD2, financial or platform assurance is claimed
- [ ] #7 This task delivers no surface of its own; its result becomes human-visible as authorising a synthetic payment from the wallet in the payment SCA wallet task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #8 The verifier and validation-service consume the accepted catalogue and provider projection admission from BGOW-001.139 before payment policy evaluation. SVC-STATUS accepts and distributes the PSP lifecycle only as the original signed internal PSP status input in its separate type, owner, namespace and key; it never re-signs that input as project issuer authority, and missing, stale, unknown, wrong-owner, wrong-type or rollback input blocks use with its typed reason.
- [ ] #9 A DAT-002-C05 colluding-observer probe covers the enabled TS12 SD-JWT VC/OpenID4VP channel across the ASPSP issuer, payment RP, PSP, verifier, validation service, status service, adapter, stores, caches and logs. It fails if the synthetic payer reference or any reusable subject, credential, issuer-signature, holder-key, status-index, proof, presentation, transaction, session, device or installation correlator survives across independently authorised payments; only the exact per-transaction TS12 history fields may remain.
- [ ] #10 The TS12 payment request is signed only by the accepted OPS-KEYS JAR leaf registered for the payment RP; the payment-RP .test identity key authenticates that fixture peer and never signs the request object. The ASPSP credential issuer and provider-status keys remain test-only, separately owned and purpose-bound. Trust publication exposes their accepted access/status chains without adding a root, and wrong-key, wrong-purpose, unpublished-chain and fixture-key substitution cases are refused.
- [ ] #11 The residual-linkability evidence includes the colluding public edge observer and compares wire metadata across independent transactions: request and response sizes and padding class, timing and retry/failure behaviour, TLS or access-certificate chain, response-encryption key binding and holder-proof binding. A reusable cross-transaction value or stable distinguishable wire pattern outside the canonical minimised history fails the channel; the probe retains no payload or secret.
- [ ] #12 For exactly these selected FULL controls - SRV-031-C02, SRV-031-C03, SRV-031-C04, SRV-031-C05 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.119/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #13 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Execution unit: ADP-SCA runs as a profile of the canonical deduplicated adapter-worker execution-unit image under the BGOW-001.81 AC11 execution-unit rule, keeping its own Dockerfile and bounded Compose profile with its own process profile, identity, credentials and egress; a second image for the same unit or a per-component image row is refused. It joins the demo composition only through its bounded Compose profile in adapters/payment-sca, which the BGOW-001.86 bring-up starts; this task writes no infra/platform path.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the actor and rulebook verifier, the request connector and the result verifier bridge over the pinned TS12 contracts and the separate ASPSP peer, keep the outcome separator between authentication, acknowledgement and settlement, and prove all four schemas, the signature branches, the KB-JWT bindings, the eight non-success cases and the retention bounds.

Build on the verifier and validation admission accepted in BGOW-001.139 and add the status-service distribution of the original-signed PSP lifecycle input, preserving its owner signature and rejecting every freshness, owner, type and rollback mismatch without project re-signing.

Add the payment-channel residual-linkability probe to the end-to-end adapter drive and enumerate the payer reference and every prohibited cross-payment correlator across all colluding service and storage boundaries.

Consume the accepted actor-specific payment-RP JAR leaf and published access chain for request signing, while keeping peer identity, ASPSP issuance and provider-status signing in their separate fixture-only purposes. Exercise the wrong-key and unpublished-chain refusals end to end.

Extend the channel linkability drive to the public edge and the canonical size, timing, certificate-chain, response-encryption, holder-binding and failure dimensions, using payload-free captures and independent transactions.

Execute the accepted BGOW-001.144 FULL controls for SRV-031-C02, SRV-031-C03, SRV-031-C04, SRV-031-C05 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
