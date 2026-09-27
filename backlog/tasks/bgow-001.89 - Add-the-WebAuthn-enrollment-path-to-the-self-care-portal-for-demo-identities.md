---
id: BGOW-001.89
title: Add the WebAuthn enrollment path to the self-care portal for demo identities
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.136
  - BGOW-001.40
  - BGOW-001.77
  - BGOW-001.10
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-selfcare.md
  - docs/components/svc-wp.md
modified_files:
  - apps/selfcare-portal
  - services/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 89000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: a demo identity enrols its independent WebAuthn recovery credential and self-care account through an explicitly synthetic FULL-only enrollment path bound to the account and activation, so the self-care journeys run end to end at the demo domain without a pre-seeded fixture and without any authentication bypass.
requirement_ids: WAL-001; WAL-010; WAL-014; SRV-005; SRV-029; DAT-001
acceptance_ids: ACC-001; ACC-008; ACC-029; ACC-038; ACC-055
contract_ids: CTR-001; CTR-015; CTR-024
component_ids: APP-SELFCARE; SVC-WP
journey_ids: J-07; J-21; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Either the activation seeds a verified enrollment receipt and public credential reference, or a dev-only enrollment endpoint exists on the explicit isolated FULL deployment with account and activation binding, a fresh one-time challenge, required user verification and CSRF, origin and RP-ID checks; the path never seeds an authenticator private key and never registers an arbitrary account
- [ ] #2 The path is absent from any non-FULL profile and is not an authentication bypass; replay, wrong origin, wrong account and cancelled enrollment leave the unit non-operational, each proved by its own test, and the anti-enumeration, lockout, CSRF and session properties the Run 1 tests assert are unchanged
- [ ] #3 Independent passkey access survives loss of the unit, and the enrolled credential is distinct from every Wallet Unit key
- [ ] #4 Enrollment introduces no new notification class: the only notice this path can cause is the admitted lifecycle notice the selected template set already carries, produced by a governed lifecycle action rather than by enrollment itself. A test proves that completing enrollment sends no notice, and that the notice a governed revocation produces is the admitted template with its existing envelope
- [ ] #5 The pinned axe accessibility gate runs over the self-care enrollment and post-enrollment screens in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #6 A human executes enrolling a WebAuthn credential for a synthetic account, authenticating with the credential, completing one governed lifecycle action and reading the admitted lifecycle notice that action produces in the mailbox in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 For exactly these selected FULL controls - SRV-033-C01, SRV-033-C03 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.89/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #8 APP-SELFCARE runs as the selfcare-service execution unit (release artifact oci-selfcare-service) with the bundled SPA and BFF, keeping its own Dockerfile and bounded Compose profile; its selfcare.bg-open-wallet.test authority is served through the BGOW-001.86 derived route map from that profile, and BGOW-001.87 proves it live.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the FULL-only enrollment ceremony to the portal and provider under the DEC-029 WebAuthn parameters and the CTR-024 owner, keeping every security property already tested. Prove the four failure branches, the profile absence and the independent-passkey property. Demonstrate the flow as enrollment, assertion and one governed lifecycle action whose admitted notice is then read in the mailbox; do not invent an enrollment or activation notification class the selected template set does not carry.

Execute the accepted BGOW-001.144 FULL controls for SRV-033-C01, SRV-033-C03 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
