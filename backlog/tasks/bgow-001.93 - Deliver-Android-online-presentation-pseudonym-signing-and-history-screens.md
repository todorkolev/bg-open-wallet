---
id: BGOW-001.93
title: 'Deliver Android online presentation, signing and history screens'
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-04 16:28'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.91
  - BGOW-001.92
  - BGOW-001.30
  - BGOW-001.34
  - BGOW-001.38
  - BGOW-001.78
  - BGOW-001.159
  - BGOW-001.170
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/app-verifier.md
  - docs/components/svc-val.md
  - docs/architecture/security-and-privacy.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 93000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human presents the synthetic PID to the verifier portal through the same-device online lane, signs a generated PDF with the synthetic device-signing lane and reviews local history from the wallet app on the emulator, with no pseudonym selection entry point because CAP-024 stays conditional and unselected in FULL.
requirement_ids: WAL-004; WAL-005; WAL-006; WAL-008; WAL-009; WAL-012; WAL-016; WAL-019; WAL-027; DAT-002
acceptance_ids: ACC-003; ACC-018; ACC-023; ACC-028; ACC-037; ACC-047; ACC-067
contract_ids: CTR-008; CTR-011; CTR-027; CTR-028; CTR-044
component_ids: APP-AND; SVC-VERIFIER; APP-VERIFIER; SVC-VAL
journey_ids: J-03; J-06; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human starts an e-government login at the verifier portal and completes the same-device presentation from the wallet app with the disclosure authorization screen showing verified RP identity, purpose, exact attributes, controller, recipients, retention and the NOT_APPLICABLE_SYNTHETIC lawful-basis marker; claim choices are not preselected and deny is as reachable as allow
- [ ] #2 PDF signing with fresh OS authentication and the SYNTHETIC TEST result view, and local history with re-authenticated export, are operable from the app and remain a faithful projection of the core
- [ ] #3 There is no RP pseudonym selection entry point, route, stored mapping or UI control anywhere in the app, and the existing no-entry-point test for CAP-024 still fails when such a control is added
- [ ] #4 A request outside the registered purpose or attribute set, a downgraded request object and an unencrypted response are each refused with their typed reason
- [ ] #5 An Espresso smoke drive completes one presentation and one signing end to end and is part of the declared verification
- [ ] #6 A human executes one same-device online presentation to the verifier portal and one PDF signing in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 A colluding-edge-observer regression spans multiple online presentations and compares RP/verifier, intermediary, edge and status-observer views. After subtracting disclosed values and the permitted RP-specific pseudonym, size, timing, certificate-chain, encryption/holder-binding and failure-behaviour metadata reveal no stable wallet, device, credential, key, attestation or session identifier across presentations; the test records any residual linkability risk explicitly and fails when a prohibited stable correlation appears.
- [ ] #8 For exactly these selected FULL controls - WAL-035-C04 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.93/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #9 A corrupt durable local-history store is quarantined without deleting credentials or silently rebuilding the damaged history, and the app offers recovery/export evidence. A causal corruption test preserves the credentials and exercises the recovery affordance.
- [ ] #10 A signed presentation request whose retention exceeds the registered allowance, or whose purpose, attributes, recipients or endpoint conflict with registration, is blocked before disclosure with the mismatch shown to the user. The app provides the local report affordance and minimised blocked-attempt context for the DPA route delivered by BGOW-001.96; this task does not depend on that later route.
- [ ] #11 **Wallet-side CTR-044 requester and bootstrap root pin.** The synthetic device-signing lane of the app obtains its certificate itself, by the canonical CTR-044 exchange over HTTPS to https://trust.bg-open-wallet.test/device-signing/{run_id}/ (the authority is already in the generated network security config, reached only through the exact transport root with no cleartext and no user bypass; the route and the hosted authority are BGOW-001.170): the wallet creates the CSR and the challenge proof with the target key through its existing signing flow and verifies the returned SPKI. SyntheticDeviceSigningClient.acceptCertificate no longer trusts a root by its name: it pins the presented root DER by SHA-256 to the SYNTHETIC_DEVICE_SIGNING root_der_sha256 of the run's verified bootstrap, which the generated synthetic build supplies as a verified input (the embedded bootstrap JWS verified against the independent signer-SPKI pin, profile and run, with generated_at before run_start before expires_at, as canon first_use requires; carried in the already declared apps/android-wallet and integration/mobile/android-qualification paths) and refuses any other root, including one with the right name, a root supplied by the request or an in-app or in-process authority, as SIGNING_CA_TEST_ROOT_ESCAPE before signing; no in-app authority is present in the demo build (it stays in test source sets). The final typed validation is requested from the running SVC-VAL (BGOW-001.134) with the pinned root DER and the CRL fetched from the canonical path as caller inputs, so this pin, not an SVC-VAL change, is what refuses a foreign root. The emulator uses the manifest-selected synthetic-adapter lane (opaque key non-exportable through the contract, deterministic fresh test authorization, assurance NONE), so AC 5 and AC 6 sign a real PDF whose certificate came from the hosted authority under the bootstrap root; each of a foreign root with the right name, a root supplied by the request, a missing CRL and a revoked certificate has its own refusal after an unmutated control.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Expose the core presentation, signing and history flows through Compose screens bound to the running verifier and validation services, keep the pseudonym capability without any entry point, and prove the flows plus the three refusal branches with an emulator smoke drive and a runbook.

Execute the accepted BGOW-001.144 FULL controls for WAL-035-C04 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

At the durable app/history boundary, handle corrupted history by quarantine and recovery/export evidence without touching credentials. Compare request retention and the other registered constraints before disclosure, show the mismatch and retain only the report context needed by the later BGOW-001.96 route. Include the corruption and retention-mismatch refusals in the app's declared smoke; the memory-only core writer remains BGOW-001.159's responsibility.

CTR-044 route and root pin (BGOW-001.169, BGOW-001.170): the wallet is the canonical requester of the device-signing certificate. It requests it through the authority/path mapping https://trust.bg-open-wallet.test/device-signing/{run_id}/ that BGOW-001.170 hosts under the bootstrap device-signing root and that the BGOW-001.86 edge serves, and the app pins the presented root by SHA-256 to the verified bootstrap row as AC 11 states; this task adds no authority, host or service and does not reintroduce an in-app authority in the demo build. BGOW-001.134's SVC-VAL takes root and CRL from its caller, so the foreign-root refusal is this app's pin and the BGOW-001.170 authority.
<!-- SECTION:PLAN:END -->
