---
id: BGOW-001.162
title: Fix expired TLS certificates in the synthetic attestation E2E fixture
status: Demo Pending
assignee:
  - '@bgow-162-implementation-opus55-a1'
created_date: '2026-09-27 02:48'
updated_date: '2026-09-27 22:09'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - baseline/README.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/delivery/quality-gates.md
  - docs/requirements/services.md
  - docs/requirements/acceptance-criteria.md
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/Canon.kt
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/RealChain.kt
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/RawH2Client.kt
modified_files:
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/AttestationFixtures.kt
parent_task_id: BGOW-001
priority: high
type: bug
ordinal: 162000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: Repair the synthetic attestation E2E TLS fixtures after the required devcontainer `make verify` reached `:attest-e2e:attestTest` and failed because the fixed 2026-08-24 application clock produced certificates expiring on 2026-09-24 while JVM TLS validity checks used the actual 2026-09-27 system date. Use deterministic validity bounds that cover the supported campaign test horizon without ambient wall-clock time or rolling expiry, preserving strict TLS verification and the fixed application clock. This test-infrastructure follow-up is outside the fixed 80-path scope of BGOW-001.144.
requirement_ids: SRV-021
acceptance_ids: ACC-003
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The attestation E2E TLS root and leaf use deterministic explicit validity bounds that remain valid on the current date and throughout the campaign horizon; fixture construction does not use ambient wall-clock time or a rolling 31-day expiry.
- [x] #2 The initial and daily real-chain E2E path passes TLS 1.3 and HTTP/2 with certificate-chain, SAN, key-usage and validity checks enabled; no trust-manager bypass or weakened certificate verification is introduced.
- [x] #3 The fixed Canon.now application clock, mdoc signer/CRL validity behavior, all existing attestation E2E assertions and test names remain unchanged; only AttestationFixtures.kt changes.
- [ ] #4 A human runs the existing initial and daily attestation flow in the FULL demo environment and confirms successful TLS 1.3/HTTP/2 operation with certificate-chain, SAN, key-usage and validity checks enabled. A fresh reviewer independently repeats the walkthrough; the focused :attest-e2e:attestTest is the automated smoke drive. Record the exact candidate, environment, command, result and human execution.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Focused attestation E2E verification and the required repository verification pass.
- [x] #2 Fresh independent review passes on the exact candidate commit.
- [x] #3 The reviewed candidate is integrated and task status/evidence are recorded.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Change only AttestationFixtures.kt. Keep Canon.now and the application MutableClock fixed. Give the synthetic transport root and leaf a deterministic fixed validity interval whose start precedes the canonical test instant and whose end remains comfortably in the future. Preserve signing, trust chain, SAN, key usage and the actual JVM TLS verifier. A human walkthrough and independent repeat use the existing initial and daily attestation flow in the FULL demo environment; the focused :attest-e2e:attestTest is the automated smoke drive. Record the exact candidate, environment, command, result and human execution. Run this targeted check before expensive gates; after exact-candidate PASS, run make verify in the project's devcontainer.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-162-attempt-3
Verification commands: ./gradlew :attest-e2e:attestTest; make verify
Causal correction: Attempt 2 fixed the expired certificate and the exact-candidate independent review found no code defects; it returned BLOCKED only because human-only AC #4 lacked a demo, and make verify was unproven. Defer human AC #4 to the final campaign walkthrough under BGOW-001.163; keep it unchecked and make no human-pass claim. The later Blocked-state checkpoint changed this task after attempt 2, so reproduce the same one-file fix as a new single commit on this attempt base; do not reuse the stale candidate SHA. Run the focused synthetic test, then the full devcontainer gate after fresh exact-candidate review.
<!-- SECTION:NOTES:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: Codex manager
created: 2026-09-27 02:57
---
Pre-dispatch recovery correction: the original task draft included an absolute evidence-log path in references, which the backlog validator rejects. Return to To Do and review this corrected plan at a clean P before a fresh single-file active checkpoint. The failure evidence remains in /home/user/bgow-scratch/evidence/BGOW-001.144/13/manager/make-verify-devcontainer.log (SHA-256 43dd410ba221386c5f31403298dd7cb32d562fd41c07878911292eb91a143b3b).
---

author: Codex manager
created: 2026-09-27 03:30
---
Planning review REWORK closed from P=8a5cdbfe3e93210d1a1fb70571297d70ec3cf2b4. RP-162-01: .162 now maps directly to SRV-021/ACC-003; .160 and .161 map support-only to GOV-002/SUP-001/ACC-035 and reference those canonical ID sources. RP-162-02: AC4 records the required human walkthrough, independent repeat and focused suite as automated smoke. One-file product scope remains unchanged. Review report: /home/user/bgow-scratch/evidence/planning/8a5cdbfe3e93210d1a1fb70571297d70ec3cf2b4/bgow_recovery_plan_162/review.md (SHA-256 321b8fb1a1cf74e11e817a4ada007ba3d33b8a6991adb91fed261d651a787b51).
---

author: Codex manager
created: 2026-09-27 04:40
---
Attempt 1 recovery: verify-candidate rejected the candidate before code review because the active checkpoint chain was invalid; the earlier active task parent lacked Verification commands. The code candidate 9c777001f10a990d2030a400a276df0e63397 and its focused test passed, but the candidate was not reviewed or integrated. Causal correction: return to To Do and start attempt 2 with all active-checkpoint metadata present before worker dispatch.
---

author: Codex manager
created: 2026-09-27 07:54
---
Manager disposition 2026-09-27: attempt 2 candidate 5b0c9ab90a749c8473f1a5eb5b7bbde4d2428091 received independent BLOCKED review solely for F-01 / AC4: the required human FULL demo and fresh reviewer repeat are still absent. Owner will complete the human demo later. Exact-C automated control and M1/M2 passed; no code finding. Preserve the candidate unintegrated; do not mark AC4 or DoD complete. Review report: /home/user/bgow-scratch/evidence/BGOW-001.162/2/bgow-162-native-review-g6sol-a1/review.md (SHA-256 49c8ffa1d79ffdd6959a60a7c9cbb422d51fe9ac1caaa307cb0e0da92640fbca).
---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 1e010e53bdd31957cb11a2b94176b7b2ea05907d
Candidate commit: 2c5c3f4397e5aa0a29ffc0ccb67f0564f06a577f
Reviewed candidate: 2c5c3f4397e5aa0a29ffc0ccb67f0564f06a577f
Review verdict: PASS
Verification result: PASS
Integration commit: 2c5c3f4397e5aa0a29ffc0ccb67f0564f06a577f
Deferred human-demo ACs: #4

Repository gate evidence: `make verify` passed in the project devcontainer at exact candidate C3; `git diff --check` exit code 0. The complete log is `/home/user/bgow-scratch/evidence/BGOW-001.162/3/manager-codex-bgow-supervision-20260927/make-verify-c3-container-exact.log` (SHA-256 `9c3fb99ecc700e7b4c9d5d25c6b276493f689d7c8f75a9faf831c8a0cb994634`); `make_verify_exit_code=0`, completed 2026-09-27T22:01:52Z. AC #4 remains unchecked for the final human walkthrough.
<!-- SECTION:FINAL_SUMMARY:END -->
