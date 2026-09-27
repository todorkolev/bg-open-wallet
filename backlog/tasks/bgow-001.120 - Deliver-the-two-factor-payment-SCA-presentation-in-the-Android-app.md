---
id: BGOW-001.120
title: Deliver the two-factor payment SCA presentation in the Android app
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
  - BGOW-001.140
  - BGOW-001.93
  - BGOW-001.113
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/adp-sca.md
modified_files:
  - apps/android-wallet
  - integration/presentation
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 120000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human authorizes a synthetic payment from the wallet app: the app renders the exact authorized TS12 payload, applies two independent factor categories - a dedicated opaque non-exportable-through-contract test key for possession and a separate local synthetic PIN verifier for knowledge - and returns a holder-, request- and transaction-bound response separate from the PSP outcome.
requirement_ids: WAL-005; WAL-012; WAL-014; WAL-032; DAT-002; SEC-001
acceptance_ids: ACC-029; ACC-050; ACC-067
contract_ids: CTR-033; CTR-039; CTR-043
component_ids: APP-AND; ADP-SCA
journey_ids: J-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The wallet performs its own request verification before anything is rendered: the JAR signature, the encryption, the SCA category, the allowed transaction type, the localisation and the embedded disclosure policy are each checked in the app, and the connector's assurance is never accepted as a substitute. An invalid signature is refused outright and never degrades into an unsigned request; the separate unsigned branch renders an explicit warning and requires a separate confirmation before any authorization, and each of those checks and both signature branches have their own test
- [ ] #2 The app renders the exact authorized payload for each of the four transaction types, requires a fresh user action per transaction, and produces a KB-JWT with two distinct amr categories, a unique jti and the exact response_mode, aud, nonce and transaction-data hash
- [ ] #3 For both a successful and failed authorization, the wallet records one Presentation history record with the common envelope transactionIdentifier, time, transactionType and transactionResult, plus the complete canonical minimum: RP identifiers/type/name/contact/country; intermediary flag and, when present, identifier/name/contact; registrar URL; intended purposes and privacy-policy references; supervising DPA name/country/contact; credential types; separate requested and presented claim-identifier lists; and failed-presentation non-completion reason. TS12 adds exactly transaction_data.payload.transaction_id and transaction-type name, with payment payee.name/optional pisp.legal_name, login/risk optional service, account-access optional aisp.legal_name, or e-mandate optional nested payment payee.name/pisp.legal_name. No attribute value, amount, scope, other transaction value, account/payment history, telemetry, factor secret, PIN or PSP settlement is stored. Inspection proves the full envelope, base payload and TS12 additions for all four types and both outcomes plus every prohibited absence.
- [ ] #4 Possession uses a dedicated opaque non-exportable-through-contract test key and knowledge uses a separate local synthetic PIN verifier limited to five failed attempts per ten-minute window; the secret or PIN never enters an API call, a log or the proof result, and the limit and the lockout are each tested. This is a synthetic factor-isolation test and no hardware or PSD2 assurance is claimed
- [ ] #5 A changed amount, payee or payload after rendering, a single factor, a duplicate category, a replayed response, an expired consent and a cancellation are each refused with their typed reason
- [ ] #6 An integration drive covers all four transaction types end to end, both signature branches and the local-history outcomes, and is part of the declared verification
- [ ] #7 A human executes authorising one synthetic payment with both factor categories, one refused altered-amount attempt, one refused invalid-signature request and one unsigned request that requires the separate warning and confirmation in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 For exactly these selected FULL controls - WAL-032-C02, WAL-032-C03, WAL-032-C04, WAL-032-C05, WAL-032-C06 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.120/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the wallet-side request verification, the SCA screens over the pinned TS12 rendering and the two independent factor categories with the separate PIN verifier and its five-attempt ten-minute limit, plus the TS12-required local success and failure records. Prove all four transaction types, both signature branches and the six refusal branches with an integration drive and the runbook.

Consume the wallet-core catalogue admission accepted in BGOW-001.113; payment rendering and authorization never trigger a catalogue refresh or bypass a missing, stale or invalid admitted snapshot.

Execute the accepted BGOW-001.144 FULL controls for WAL-032-C02, WAL-032-C03, WAL-032-C04, WAL-032-C05, WAL-032-C06 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
