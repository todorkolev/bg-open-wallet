---
id: BGOW-001.79
title: >-
  Implement proximity session establishment and mdoc certificate-path
  enforcement
status: In Progress
assignee: []
created_date: '2026-09-02 07:48'
updated_date: '2026-09-02 17:45'
milestone: m-0
labels:
  - implementation
  - integration
  - security
dependencies:
  - BGOW-001.28
  - BGOW-001.31
  - BGOW-001.35
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/components/app-and.md
  - docs/components/svc-validation.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
  - apps/ios-wallet
  - services/validation-service
  - settings.gradle.kts
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
  - integration/presentation/online
  - integration/presentation/proximity
parent_task_id: BGOW-001
type: task
ordinal: 79000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the proximity lane establishes a real ISO 18013-5 synthetic session and the mdoc validator enforces the certificate-path rules canon requires, so BGOW-001.52 has conforming behaviour to test rather than an abstract snapshot.
requirement_ids: WAL-001; SEC-001
acceptance_ids: ACC-014
contract_ids: CTR-021
component_ids: APP-AND; APP-IOS; SVC-VALIDATION
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The proximity lane performs wallet-owned forward QR mdoc engagement with a QR CBOR null handover, derives the session keys over the synthetic transport, and encrypts SessionData and DeviceResponse with AES-256-GCM under four distinct key purposes as the synthetic ISO 18013-5:2021 profile requires
- [ ] #2 The mdoc validator enforces the full certificate path rather than direct adjacency alone: DS digitalSignature, IACA keyCertSign, self-signed anchor identity, AKI and SKI equality, every certificate's validity interval, and PKIX critical-extension processing, each with its own named refusal
- [ ] #3 Issuer authentication is verified over a tag-24 MSO signed with ES256 along the exact DS leaf to IACA path, and a chain that violates exactly one rule rejects for that rule and no other
- [ ] #4 A DS CRL whose nextUpdate is more than 24 hours old rejects as stale, and a fresh CRL that revokes the DS leaf rejects for revocation, each distinctly
- [ ] #5 The prohibited surfaces stay absent or reject: NFC, Wi-Fi Aware, L2CAP, reverse and server retrieval, DeviceMAC, extra requests or elements, and intentToRetain true; the assertion names the forbidden set and never freezes the present set
- [ ] #6 Every rejection above is exercised by a negative test that reaches the check it names and asserts that check's own reason, and deleting any single enforcement makes exactly one named test fail
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the proximity half of what BGOW-001.52 must test. The lane today operates on an abstract request and response snapshot with no session establishment, and the mdoc validator checks direct issuer adjacency without the certificate-path rules canon requires.

Outcome 1 - the session is established rather than assumed. Wallet-owned forward QR engagement, the CBOR null handover, key derivation over the synthetic transport, and AES-256-GCM under four distinct key purposes are executed, with the transport modelled honestly rather than claimed as real radio.

Outcome 2 - the certificate path is enforced in full: DS digitalSignature, IACA keyCertSign, self-signed anchor identity, AKI and SKI equality, every validity interval, and PKIX critical-extension processing, each with its own named refusal, and each read from the extension that defines it rather than found in the encoding.

Outcome 3 - issuer authentication is verified over a tag-24 MSO signed with ES256 along the exact DS leaf to IACA path, and a chain violating exactly one rule rejects for that rule and no other.

Outcome 4 - revocation is checked rather than assumed: a DS CRL whose nextUpdate is more than twenty-four hours old is stale, and a fresh list revoking the leaf rejects for revocation, distinctly.

Outcome 5 - the prohibited surfaces are refused or absent, asserted as a forbidden set rather than a frozen present set, so adding a permitted surface later cannot be blocked by this task.

Excluded: no external coordinate and no change to the locked dependency closure; no documentation, baseline, automation or backlog change; no production endpoint or credential.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-79-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
