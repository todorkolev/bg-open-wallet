---
id: BGOW-001.139
title: >-
  Register the two synthetic membership RPs and add the generic presentation
  consumer
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-11 09:55'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.115
  - BGOW-001.102
  - BGOW-001.92
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-verifier.md
modified_files:
  - services/rp-registry
  - services/verifier
  - packages/rp-sdk
  - apps/verifier
  - services/validation-service
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 139000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: RP-SYN-DEMO-MEMBERSHIP-A and RP-SYN-DEMO-MEMBERSHIP-B exist as separate registry identities with their own purposes and allowed attributes, and the verifier backend, RP SDK and portal accept a demo-membership presentation with per-item issuer, status and holder validation and no cross-RP store.
requirement_ids: SRV-007; SRV-008; SRV-011; SRV-022; WAL-006; WAL-025; DAT-002
acceptance_ids: ACC-024; ACC-032; ACC-046; ACC-047; ACC-063; ACC-064
contract_ids: CTR-005; CTR-008; CTR-011; CTR-027; CTR-028; CTR-031
component_ids: SVC-RPREG; SVC-VERIFIER; PKG-RP-SDK; APP-VERIFIER; SVC-VAL
journey_ids: J-14; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The two membership RPs are separate registry records with distinct identities, purposes, endpoints and allowed attributes; the exact-two-record rule inherited from E2E continues to apply only to an E2E-selected profile
- [ ] #2 The verifier stack accepts a demo-membership presentation from each RP with per-item issuer, status and holder-proof validation, and neither RP retains a value that could correlate the holder with the other. The correlation probe checks an enumerated prohibited set - stable holder or subject identifier, credential identifier, issuer signature or MSO bytes, holder public key, status-list index, reusable proof or presentation digest, session, device or installation identifier - across both RPs' stores, caches and logs and fails if any of them appears in both; shared credential type, issuer identity and Boolean attribute metadata are expected in both and are not treated as correlating values
- [ ] #3 SVC-RPREG admits the catalogue as a verified, use-independent input on the FULL branch: the exact synthetic snapshot and the current provider projection are read only after their release signature and embedded digest verify, refresh is use-independent with no holder-, session- or presentation-triggered fetch, and a missing, expired, unknown, conflicting or rolled-back snapshot blocks the affected admission fail-closed with its typed reason. A catalogue entry can neither register an RP nor restore a withdrawn one, and each outcome has its own test
- [ ] #4 A withdrawn or suspended issuer entry, a stale status and a credential outside the RP's allowed attribute set are refused with their typed reasons
- [ ] #5 A smoke drive presents one membership credential to each RP and is part of the declared verification
- [ ] #6 The pinned axe accessibility gate runs over the verifier portal screens the two membership RPs add in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes presenting a demo-membership credential to each of the two registered RPs at the verifier portal and reading each result, including one refused out-of-scope attribute request in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 APP-VERIFIER, SVC-VERIFIER and SVC-VAL each admit the catalogue independently: they verify the existing release signature and exact embedded digest before parsing, refresh independently of holder, session or presentation use, and atomically commit only a complete matching version. Missing, expired, unknown, conflicting or rolled-back input blocks the affected decision with its typed reason, with no presentation-triggered fetch, expired fallback, new signer or authority inferred from a catalogue row.
- [ ] #9 SVC-VAL validates the current authenticated SVC-PREG provider-status projection as a separate owner-, type-, namespace- and key-bound input before accepting a provider-backed result. Missing, stale, withdrawn, conflicting, wrong-owner, wrong-type or rolled-back status blocks validation and never implies qualification or TS2 delivery.
- [ ] #10 Each membership RP signs its request object with its own distinct accepted BGOW-001.81 FULL access/JAR leaf. Cross-RP leaf reuse, the E2E verifier-request-signer, the intermediary or payment leaf, wrong purpose and an unpublished chain are refused before presentation processing.
- [ ] #11 The residual-linkability evidence includes the colluding public edge observer and compares wire metadata across independent transactions: request and response sizes and padding class, timing and retry/failure behaviour, TLS or access-certificate chain, response-encryption key binding and holder-proof binding. A reusable cross-transaction value or stable distinguishable wire pattern outside the canonical minimised history fails the channel; the probe retains no payload or secret.
- [ ] #12 Authority ownership: this task is the sole owner of membership.rp.bg-open-wallet.test on the SYNTHETIC_FULL_V1 exact HTTPS DNS authority list. The verifier-service unit, serving RP-SYN-DEMO-MEMBERSHIP-A and RP-SYN-DEMO-MEMBERSHIP-B, declares it in its own bounded Compose profile, BGOW-001.86 routes it from that declaration, and this task's smoke drive resolves each by name, completes TLS 1.3 at the edge and receives a live response from that unit. No other task serves it; a later task adds behaviour only inside that unit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the two synthetic membership RP records and the generic presentation consumer to the verifier backend, SDK and portal with per-item validation, verified use-independent catalogue admission and no cross-RP retained correlator. Demonstrate the portal screens this task itself adds as its own human acceptance; the complete wallet journey through the issuer picker remains additional integration acceptance in the generic attestation UI task. Prove the two-RP isolation with the enumerated correlation probe and the three refusal branches.

Make catalogue admission explicit and independently tested in APP-VERIFIER, SVC-VERIFIER and SVC-VAL, then add SVC-VAL's separate provider-status projection check with typed fail-closed outcomes. Reuse neither another consumer's cache nor a presentation-triggered refresh.

Consume the actor-specific FULL access/JAR leaf and published chain from BGOW-001.81 for each request, and exercise E2E-signer, cross-actor, wrong-purpose and unpublished-chain refusals before any wallet or verifier state advances.

Extend the channel linkability drive to the public edge and the canonical size, timing, certificate-chain, response-encryption, holder-binding and failure dimensions, using payload-free captures and independent transactions.
<!-- SECTION:PLAN:END -->
