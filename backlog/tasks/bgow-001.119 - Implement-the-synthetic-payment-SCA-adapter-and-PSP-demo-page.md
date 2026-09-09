---
id: BGOW-001.119
title: >-
  Implement the synthetic payment SCA connector and verifier-side transaction
  validation
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.137
  - BGOW-001.131
  - BGOW-001.104
  - BGOW-001.92
  - BGOW-001.39
  - BGOW-001.37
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
  - services/verifier
  - services/validation-service
  - packages/rp-sdk
  - integration/payment-sca
parent_task_id: BGOW-001
type: task
ordinal: 119000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: ADP-SCA validates the separate allowlisted synthetic PSP actor, type and status, carries a JAR-capable signed and encrypted OpenID4VP request through the four pinned TS12 transaction schemas without replacing wallet-side verification, and SVC-VERIFIER and SVC-VAL validate the holder-bound response and its KB-JWT bindings, while the issuer role stays with the separate PKG-TESTKIT ASPSP peer.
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
- [ ] #2 All four pinned TS12 transaction schemas - payment, login-risk transaction, account access and e-mandate - are exercised positively, resolved from the release-bound catalogue rather than a live URL, and the JAR signature, encryption, category, allowed transaction type, localisation and embedded policy are verified before render; an invalid signature is refused outright and never becomes an unsigned request, and the separate unsigned branch requires an explicit warning and separate confirmation
- [ ] #3 The verifier-side result accepts only a holder-bound SD-JWT VC presentation whose KB-JWT carries at least two distinct amr categories, a unique jti, the exact response_mode, aud and nonce and the hash of the transaction data; replay, a duplicate category, an altered amount, payee or payload, an expired consent, a missing factor, a cancellation and a PSP outage are each non-success with their own test
- [ ] #4 Adapter session metadata is bounded at 5 minutes, transient payload and result at 15 minutes and the replay digest at 24 hours, all with no backup; no account or payment history and no factor secret is stored, and a purge inspection after a run proves it
- [ ] #5 SCA authentication, PSP acknowledgement and payment acceptance or settlement remain three separate idempotent states and none is derived from a successful wallet authentication; no PSD2, financial or platform assurance is claimed
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as authorising a synthetic payment from the wallet in the payment SCA wallet task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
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
<!-- SECTION:PLAN:END -->
