---
id: BGOW-001.162
title: Fix expired TLS certificates in the synthetic attestation E2E fixture
status: To Do
assignee:
  - '@bgow-144-rebind-opus55-a10-20260926'
created_date: '2026-09-27 02:48'
updated_date: '2026-09-27 02:59'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - baseline/README.md
  - baseline/test-profiles/synthetic-full-v1.yaml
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

## Comments

<!-- COMMENTS:BEGIN -->
author: Codex manager
created: 2026-09-27 02:57
---
Pre-dispatch recovery correction: the original task draft included an absolute evidence-log path in references, which the backlog validator rejects. Return to To Do and review this corrected plan at a clean P before a fresh single-file active checkpoint. The failure evidence remains in /home/user/bgow-scratch/evidence/BGOW-001.144/13/manager/make-verify-devcontainer.log (SHA-256 43dd410ba221386c5f31403298dd7cb32d562fd41c07878911292eb91a143b3b).
---
<!-- COMMENTS:END -->
