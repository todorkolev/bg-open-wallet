---
id: BGOW-001.76
title: >-
  Reconcile the Proof-of-Age grant and token profile_id between PID and
  attestation
status: Done
assignee: []
created_date: '2026-08-26 20:05'
updated_date: '2026-08-26 22:30'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.14
  - BGOW-001.15
  - BGOW-001.16
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/requirements/services.md
modified_files:
  - services/pid-provider
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 76000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: make svc-pid stamp the nested proof-of-age profile_id
(`synthetic-proof-of-age-mdoc-v1`) into the two cross-service Proof-of-Age
artifacts (the PoA access token and the derivation grant), instead of the
file-level root profile_id (`onboarding-synthetic-v1`), so the real PID grant/token
is accepted by the real attestation issuer. Fixes a never-connected cross-service
contract mismatch exposed by driving the real PID->attest chain.
component_ids: SVC-PID; SVC-ATTEST
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 svc-pid stamps the nested proof-of-age profile_id (synthetic-proof-of-age-mdoc-v1, baseline proof_of_age block) into the PoA access token, the derivation grant, and the grant-request profile_id check, NOT the file-level root profile_id; the global root profileId used by activation/snapshot artifacts is unchanged
- [x] #2 A controlled reproduction fails before and passes after: the real svc-pid grantPoa/refreshPoa output verifies through the real svc-attest verifyAccessToken and verifyGrant, where before the fix svc-attest rejects it wrong_body on profile_id
- [x] #3 The svc-pid unit tests build the PoA grant request and assert the PoA grant/token profile_id using the nested value, not the root; svc-attest tests are unchanged (already canonical)
- [x] #4 No cross-service PoA artifact (access token or grant) carries the root profile_id, proven by grep in the evidence table, and the declared gate passes
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

svc-pid and svc-attest parse the same canonical profile, but svc-pid extracts the
FIRST `profile_id` (the file-level root `onboarding-synthetic-v1`, baseline line 2)
and stamps it into the PoA access token and derivation grant, while svc-attest keys
those artifacts to the NESTED proof-of-age profile
(`synthetic-proof-of-age-mdoc-v1`, baseline line 520, under the `proof_of_age:`
block). Both values are canonical, but the PoA cross-service artifacts belong to the
nested profile — the trust projection that vouches for the PoA signing keys is bound
to `synthetic-proof-of-age-mdoc-v1`, so a grant/token signed by those keys but
carrying the root profile is internally inconsistent. The two sides' unit tests each
fabricated matching values, so the mismatch was never exercised until BGOW-001.18
drove the real PID->attest chain, which failed `wrong_body` at
`AttestationService.kt:175` (token) / `:198` (grant).

**Owner ruling: a `Done` task found defective is fixed immediately, because `Done`
must mean working.** As with BGOW-001.65 and BGOW-001.75, this is a dedicated leaf
remediation rather than reopening the foundational tasks BGOW-001.14/.15/.16 (which
would cascade-invalidate their `Done` dependents and the serial runtime permits one
active task); none of their original acceptance criteria change.

### The defect and fix (svc-pid only; svc-attest is canonical)

- `services/pid-provider/.../Profiles.kt:45` extracts `profileId` from the first
  `profile_id` = root. Add a distinct `poaProfileId` from the `proof_of_age:` section
  (`= synthetic-proof-of-age-mdoc-v1`); keep the root `profileId` unchanged.
- `services/pid-provider/.../PidIssuanceService.kt:528` (access-token `profile_id`),
  `:638` (grant `profile_id`) and `:583` (grant-request `profile_id` check) use
  `poaProfileId`. (Keep the PID-internal replay/idempotency bindings at `:495`/`:608`
  self-consistent.)
- svc-pid tests (`PidProviderTest.kt` grant request `:2345`, oracle) use the nested
  value; introduce a nested profile-id oracle. svc-attest tests unchanged.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add a distinct poaProfileId to CanonicalPidProfile read from the proof_of_age section of the canonical profile, and use it for the PoA access token profile_id, the derivation grant profile_id, and the grant-request profile_id check in PidIssuanceService, leaving the global root profileId used by activation and snapshot artifacts unchanged. Update the svc-pid unit tests to build the PoA grant request and assert the PoA grant/token profile_id with the nested value. Add a controlled reproduction that drives the real svc-pid grantPoa/refreshPoa output through the real svc-attest verifyAccessToken/verifyGrant and confirm it fails before the fix and passes after. Prove by grep that no cross-service PoA artifact carries the root profile_id, and run the declared gate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-76-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: b625decc8a525d045c4b65be0f91de2062f60ba6
Candidate commit: 0558beac203dc1dde941972b67f864373dd571b5
Reviewed candidate: 0558beac203dc1dde941972b67f864373dd571b5
Review verdict: PASS
Verification result: PASS
Integration commit: 0558beac203dc1dde941972b67f864373dd571b5
<!-- SECTION:SUMMARY:END -->
