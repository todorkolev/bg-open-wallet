---
id: BGOW-001.162
title: Fix expired TLS certificates in the synthetic attestation E2E fixture
status: In Progress
assignee:
  - '@bgow-144-rebind-opus55-a10-20260926'
created_date: '2026-09-27 02:48'
labels:
  - implementation
milestone: m-0
dependencies: []
references:
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/Canon.kt
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/RealChain.kt
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/RawH2Client.kt
  - >-
    /home/user/bgow-scratch/evidence/BGOW-001.144/13/manager/make-verify-devcontainer.log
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
Work package: WP-10 test-infrastructure maintenance. C13 passed independent review, but the required devcontainer make verify failed at :attest-e2e:attestTest. The unchanged attestation fixture fixes Canon.now at 2026-08-24T12:00:05Z; tlsCerts(now) sets both TLS certificates to expire after 31 days, on 2026-09-24. The JVM validates the in-process TLS chain against the actual 2026-09-27 system clock, so the full repository gate is now time-brittle. Make the synthetic TLS fixtures deterministic and valid throughout the supported campaign test horizon, while preserving the injected application clock and strict certificate validation. This test-only path is outside BGOW-001.144's fixed 80-entry scope and must remain a separate task.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The attestation E2E TLS root and leaf use deterministic explicit validity bounds that remain valid on the current date and throughout the campaign horizon; fixture construction does not use ambient wall-clock time or a rolling 31-day expiry.
- [ ] #2 The initial and daily real-chain E2E path passes TLS 1.3 and HTTP/2 with certificate-chain, SAN, key-usage and validity checks enabled; no trust-manager bypass or weakened certificate verification is introduced.
- [ ] #3 The fixed Canon.now application clock, mdoc signer/CRL validity behavior, all existing attestation E2E assertions and test names remain unchanged; only AttestationFixtures.kt changes.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Focused attestation E2E verification and the required repository verification pass.
- [ ] #2 Fresh independent review passes on the exact candidate commit.
- [ ] #3 The reviewed candidate is integrated and task status/evidence are recorded.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Change only AttestationFixtures.kt. Keep Canon.now and the application MutableClock fixed. Give the synthetic transport root and leaf a deterministic fixed validity interval whose start precedes the canonical test instant and whose end remains comfortably in the future. Preserve signing, trust chain, SAN, key usage and the actual JVM TLS verifier. Run the targeted :attest-e2e:attestTest before expensive manager gates; after exact-candidate PASS, run make verify in the project's devcontainer.
<!-- SECTION:PLAN:END -->
