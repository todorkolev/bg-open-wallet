---
id: BGOW-001.116
title: >-
  Deliver the issuer picker in the Android app and the catalogue view in the
  operator portal
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.139
  - BGOW-001.93
  - BGOW-001.100
  - BGOW-001.113
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/app-and.md
  - docs/components/app-operator.md
modified_files:
  - apps/android-wallet
  - apps/operator-portal
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 116000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human picks an allowlisted synthetic demo-membership issuer from the catalogue in the wallet app, obtains the credential, presents it to both registered RPs and deletes it locally, and an operator browses the catalogue versions in the portal.
requirement_ids: WAL-005; WAL-014; WAL-025; WAL-034; SRV-025; DAT-001
acceptance_ids: ACC-024; ACC-029; ACC-046; ACC-053
contract_ids: CTR-026; CTR-031; CTR-008
component_ids: APP-AND; APP-OPERATOR; SVC-CATALOG
journey_ids: J-14
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human obtains a demo-membership credential through the issuer picker on the emulator, presents it to both registered RPs and browses the catalogue in the operator portal; a real QEAA, PID or Proof-of-Age substitution attempt is refused
- [ ] #2 The picker offers only allowlisted snapshot-approved issuers and shows provenance and qualification status separately with three distinct issuer states; a withdrawn entry disappears after the next snapshot
- [ ] #3 Local deletion in the wallet removes the credential but does not revoke issuer status, and the app shows that difference explicitly
- [ ] #4 A smoke drive covers pick, issue, present to both RPs, delete and catalogue browse and is part of the declared verification
- [ ] #5 The pinned axe accessibility gate runs over the operator catalogue view in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #6 A human executes picking an issuer, obtaining a demo-membership credential, presenting it to both RPs and deleting it in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 Before a membership presentation, the Android wallet retrieves and stores the embedded disclosure policy, evaluates both authorised-RP and specific-root restrictions against the exact RP request and access certificate, shows the result and obtains an explicit allow or deny action. A policy mismatch or denied consent releases no attestation, and each refusal is tested.
- [ ] #8 Membership issuance, explicit or issuer-triggered reissuance and local deletion each create the required minimised local-history record with the correct outcome and user controls. Local deletion remains distinct from issuer revocation, and no credential value, stable subject or status index enters history. Issuance and reissuance are CredentialIssuance and CredentialReissuance with the full canonical minimum (provider identifiers, type, name and contact, requested and issued counts and credential types, the user-triggered flag, the registrar URL and the non-completion reason), and deletion is CredentialDeletion with the credential type and the issuer identifier and name. Each record carries the common envelope transactionIdentifier, time, transactionType and transactionResult, and inspection proves the full set.
- [ ] #9 The Android wallet executes the complete membership Credential Offer lifecycle as distinct branches: immediate issuance, deferred completion within 15 minutes, a batch of two credentials over two fresh holder keys with one credential used per membership RP, explicit user-triggered reissuance and issuer-triggered reissuance. Deferred state is encrypted, has no backup, binds the response-key lifecycle, decrypts only after authenticated completion and zeroizes keys and plaintext at terminal success, refusal, expiry or cancellation; it never downgrades to plaintext or immediate issuance. Cross-platform fixtures and the human runbook plus smoke drive exercise every branch.
- [ ] #10 For exactly these selected FULL controls - WAL-034-C02, WAL-034-C03, WAL-034-C04 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.116/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the picker and the catalogue view over the running issuer, catalogue and RP consumers, show provenance, status and the local-delete semantics honestly, and prove the flow plus the substitution refusal with a smoke drive and the runbook.

Consume the wallet-core catalogue admission from BGOW-001.113, add wallet-side embedded-policy evaluation and explicit allow/deny before release, and write and render the membership issuance, reissuance and deletion history records while preserving the local-delete/status distinction.

Extend the picker from the immediate path to every WAL-034 membership mode, including deferred response-key handling, batch-backed two-RP unlinkability and both reissuance triggers, with terminal zeroization and no plaintext downgrade.

Execute the accepted BGOW-001.144 FULL controls for WAL-034-C02, WAL-034-C03, WAL-034-C04 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
