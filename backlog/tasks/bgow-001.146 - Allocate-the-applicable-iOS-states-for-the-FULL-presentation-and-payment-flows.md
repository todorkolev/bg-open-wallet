---
id: BGOW-001.146
title: Allocate the applicable iOS states for the FULL presentation and payment flows
status: To Do
assignee: []
created_date: '2026-09-09 09:04'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.141
  - BGOW-001.117
  - BGOW-001.119
  - BGOW-001.121
  - BGOW-001.124
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-ios.md
  - docs/components/adp-sca.md
modified_files:
  - apps/ios-wallet
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 146000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: the iOS core and its web rendering carry the presentation states the admitted FULL flows add - browser and intermediary presentation, payment SCA with its own wallet-side request verification and its TS12-required local records, blocked cross-border issuance and the predicate-proof request - and every unavailable native capability, including native proof generation, renders as a typed UNSUPPORTED_IN_CURRENT_CONTEXT instead of a fabricated success.
requirement_ids: WAL-005; WAL-014; WAL-029; WAL-030; WAL-031; WAL-032; WAL-036
acceptance_ids: ACC-029; ACC-048; ACC-049; ACC-050; ACC-054
contract_ids: CTR-008; CTR-011; CTR-027; CTR-033; CTR-039
component_ids: APP-IOS
journey_ids: J-15; J-17; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The iOS core carries and tests the applicable presentation states and the web rendering exercises them: the browser-lane combined presentation showing the final RP and the named intermediary with their separate purposes and attribute scopes before one fresh authorization, the blocked cross-border issuance outcomes with their typed reasons and no merge action, and the predicate-proof request
- [ ] #2 Payment SCA is verified wallet-side in the iOS core exactly as it is in the Android wallet: the JAR signature, the encryption, the SCA category, the allowed transaction type, the localisation and the embedded disclosure policy are each checked before render, an invalid signature is refused outright and never degrades into an unsigned request, the separate unsigned branch renders an explicit warning and requires a separate confirmation, and the connector's assurance is never accepted as a substitute
- [ ] #3 For both a successful and failed payment authorization, the iOS core records one Presentation history record with the common envelope transactionIdentifier, time, transactionType and transactionResult and the complete canonical minimum: RP identifiers/type/name/contact/country; intermediary flag and optional identifier/name/contact; registrar URL; intended purposes/privacy-policy references; supervising DPA name/country/contact; credential types; separate requested/presented claim identifiers; and failed-attempt non-completion reason. TS12 adds exactly transaction_data.payload.transaction_id, transaction-type name and the applicable payee.name/optional pisp.legal_name, optional service, optional aisp.legal_name or nested e-mandate payment fields. No attribute value, amount, scope, other transaction value, account history, payment telemetry, factor secret or PSP settlement is stored. Inspection proves the full set for each type/outcome and every prohibited absence.
- [ ] #4 Every capability that needs an unavailable native platform feature renders a typed UNSUPPORTED_IN_CURRENT_CONTEXT outcome, explicitly including native predicate-proof generation; no fake cryptographic or platform success is produced anywhere and each typed outcome has its own test
- [ ] #5 The native platform ceiling is retained: no Secure Enclave, VoiceOver, native archive, simulator, device or platform-assurance claim is made and the iOS qualification ledgers and deferrals are unchanged
- [ ] #6 The pinned axe accessibility gate runs over the iOS web rendering across the newly added presentation and payment states in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes the browser, intermediary, payment SCA, blocked cross-border and predicate-proof states and their typed unsupported outcomes in the iOS web rendering in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 The iOS core writes and the web rendering exercises the required minimised Presentation history record for successful and failed intermediary flows, including the intermediary flag and the final RP and intermediary identifier, display name and contact fields. No disclosed value, raw presentation, reusable proof or hidden cross-actor correlator is retained. The record carries the common envelope transactionIdentifier, time, transactionType and transactionResult and the full canonical Presentation minimum, not only the intermediary fields: RP identifiers, type, name and contact/country; the intermediary flag and, when present, the intermediary identifier, name and contact; the registrar URL; intended purposes and privacy-policy references; the supervising DPA name, country and contact; credential types; separate requested and presented claim-identifier lists; and the non-completion reason.
- [ ] #9 Every successful, refused, failed, cancelled or unsupported AgeAtLeast18V1 presentation state creates the required minimised local Presentation history record with its outcome and user controls. The iOS core/web rendering retains no birth value, witness, credential identifier, holder key, status index, proof bytes or reusable digest and makes no native-proof success claim. The record carries the common envelope transactionIdentifier, time, transactionType and transactionResult and the full canonical Presentation minimum: RP identifiers, type, name and contact/country; the intermediary flag and, when present, the intermediary identifier, name and contact; the registrar URL; intended purposes and privacy-policy references; the supervising DPA name, country and contact; credential types; separate requested and presented claim-identifier lists; and the non-completion reason, where the presented claim identifiers include the predicate identifier.
- [ ] #10 For exactly these selected FULL controls - WAL-017-C02 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.146/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the iOS core state model and its web rendering to cover the presentation lane: browser and intermediary presentation, the wallet-side TS12 request verification with both signature branches and the required local records, blocked cross-border issuance and the predicate-proof request whose native generation is unavailable. Prove each state, both signature branches and each typed unsupported outcome with core tests, the axe gate and a browser smoke drive. This adds no native iOS cryptography and no device qualification.

Add and inspect the intermediary-aware local Presentation history records for positive and refused iOS states while preserving the existing TS12 history and native-platform ceiling.

Add and inspect the predicate Presentation history records for all iOS web outcomes while preserving the typed unsupported result and the native-platform ceiling.

Execute the accepted BGOW-001.144 FULL controls for WAL-017-C02 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
