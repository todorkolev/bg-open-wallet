---
id: BGOW-001.141
title: >-
  Allocate the applicable iOS states for the FULL account and credential
  lifecycle
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-11 06:37'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.99
  - BGOW-001.108
  - BGOW-001.138
  - BGOW-001.115
  - BGOW-001.139
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-ios.md
  - docs/governance/decisions/DEC-027.md
modified_files:
  - apps/ios-wallet
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 141000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: the iOS core and its web rendering carry the account and credential lifecycle states the admitted FULL flows add - multi-unit inventory, migration export and import with the per-item choice, the destination validation outcome and the per-item disposition, generic membership issuance and presentation - plus recovery, controller-scoped rights and support, and every unavailable native capability renders as a typed UNSUPPORTED_IN_CURRENT_CONTEXT instead of a fabricated success.
requirement_ids: WAL-005; WAL-010; WAL-014; WAL-023; WAL-024; WAL-028; WAL-034; WAL-036
acceptance_ids: ACC-008; ACC-022; ACC-023; ACC-029; ACC-045; ACC-046; ACC-068
contract_ids: CTR-001; CTR-002; CTR-024; CTR-026
component_ids: APP-IOS
journey_ids: J-09; J-12; J-13; J-14; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The iOS core carries and tests the applicable lifecycle states and the web rendering exercises them: the multi-unit inventory with per-unit authoritative state and the third-unit refusal, migration export and import with the per-item metadata-or-full-transfer choice, the destination-side issuer, schema, signature, expiry and status validation before local storage, and the per-item pending, success and failure disposition, generic membership issuance and presentation, plus recovery, controller-scoped rights and support
- [ ] #2 Every capability that needs an unavailable native platform feature renders a typed UNSUPPORTED_IN_CURRENT_CONTEXT outcome; no fake cryptographic or platform success is produced anywhere and each typed outcome has its own test
- [ ] #3 The native platform ceiling is retained: no Secure Enclave, VoiceOver, native archive, simulator, device or platform-assurance claim is made and the iOS qualification ledgers and deferrals are unchanged
- [ ] #4 The pinned axe accessibility gate runs over the iOS web rendering across the newly added lifecycle states in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes the multi-unit, migration, generic membership, recovery, rights and support states and their typed unsupported outcomes in the iOS web rendering in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 Before a membership presentation, the iOS core retrieves and stores the embedded disclosure policy, evaluates both authorised-RP and specific-root restrictions against the exact RP request and access certificate, exposes the result for an explicit allow or deny action, and releases no attestation on policy mismatch or denied consent.
- [ ] #7 The iOS core records the required minimised local-history entries for migration export, import and reissuance and for membership issuance, reissuance and deletion, including explicit pending and failure outcomes and the declared user controls. The web rendering exercises those records without adding credential values, stable subjects or platform-assurance claims. Each record carries the common envelope transactionIdentifier, time, transactionType and transactionResult. Issuance and reissuance are CredentialIssuance and CredentialReissuance with the full canonical minimum (provider identifiers, type, name and contact, requested and issued counts and credential types, the user-triggered flag, the registrar URL and the non-completion reason), deletion is CredentialDeletion with the credential type and the issuer identifier and name, and migration export and import use the pinned synthetic-ts10-migration-v1 types, otherwise OtherTransaction with only approved fields; inspection proves the full set.
- [ ] #8 The iOS core and web rendering execute the complete membership Credential Offer lifecycle as separate states: immediate issuance, deferred completion within 15 minutes, a batch of two credentials over two fresh holder keys with one credential used per membership RP, explicit user-triggered reissuance and issuer-triggered reissuance. Deferred state is encrypted with no backup, binds the response-key lifecycle, decrypts only after authenticated completion and zeroizes keys and plaintext at every terminal outcome; no native-platform success or plaintext/immediate downgrade is fabricated. Cross-platform fixtures and the human runbook plus smoke drive exercise every branch.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the iOS core state model and its web rendering to cover the applicable account and credential lifecycle states, including the destination validation outcome and the per-item disposition the wallet cores own, add the typed unsupported outcome wherever a native capability is unavailable, and prove each state and each typed outcome with core tests, the axe gate and a browser smoke drive. The presentation-lane states are delivered by the following task. This adds no native iOS cryptography and no device qualification.

Consume the shared wallet-core catalogue admission, add the iOS embedded-policy allow/deny state and the migration and membership local-history records, and exercise their success, pending, failure and refusal states in the web rendering within the existing native-platform ceiling.

Run every WAL-034 membership mode in the iOS core/web state model after the .139 RP producer, including deferred response-key handling, batch-backed two-RP unlinkability and both reissuance triggers within the existing native-platform ceiling.
<!-- SECTION:PLAN:END -->
