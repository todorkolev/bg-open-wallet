---
id: BGOW-001.79
title: >-
  Implement proximity session establishment and mdoc certificate-path
  enforcement
status: Done
assignee: []
created_date: '2026-09-02 07:48'
updated_date: '2026-09-03 01:28'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.28
  - BGOW-001.31
  - BGOW-001.35
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/components/app-and.md
  - docs/components/svc-val.md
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
- [x] #1 The proximity lane performs wallet-owned forward QR mdoc engagement with a QR CBOR null handover, derives the session keys over the synthetic transport, and encrypts SessionData and DeviceResponse with AES-256-GCM under four distinct key purposes as the synthetic ISO 18013-5:2021 profile requires
- [x] #2 The mdoc validator enforces the full certificate path rather than direct adjacency alone: DS digitalSignature, IACA keyCertSign, self-signed anchor identity, AKI and SKI equality, every certificate's validity interval, and PKIX critical-extension processing, each with its own named refusal
- [x] #3 Issuer authentication is verified over a tag-24 MSO signed with ES256 along the exact DS leaf to IACA path, and a chain that violates exactly one rule rejects for that rule and no other
- [x] #4 A DS CRL whose nextUpdate is more than 24 hours old rejects as stale, and a fresh CRL that revokes the DS leaf rejects for revocation, each distinctly
- [x] #5 The prohibited surfaces stay absent or reject: NFC, Wi-Fi Aware, L2CAP, reverse and server retrieval, DeviceMAC, extra requests or elements, and intentToRetain true; the assertion names the forbidden set and never freezes the present set
- [x] #6 Every rejection above is exercised by a negative test that reaches the check it names and asserts that check's own reason, and deleting any single enforcement makes exactly one named test fail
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
Attempt: 2
Worker branch: codex/bgow-001-79-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 48e89da631255a8c3838b4e09a40014cfc24f7cc
Candidate commit: d0e8c557e6e0e09b5a86f047e24ce67f9a3590b2
Reviewed candidate: d0e8c557e6e0e09b5a86f047e24ce67f9a3590b2
Review verdict: PASS
Verification result: PASS
Integration commit: d0e8c557e6e0e09b5a86f047e24ce67f9a3590b2

Chartered alongside BGOW-001.78 after BGOW-001.52 reported BLOCKED. That task
covered the remote lane's request object; this one covers the proximity lane -
session establishment through wallet-owned QR engagement and CBOR null handover,
an HKDF salt bound to the session transcript, AES-256-GCM under four distinct key
purposes, and the mdoc certificate path enforced as a path rather than as direct
adjacency: DS digitalSignature, IACA keyCertSign, self-signed anchor identity,
AKI and SKI equality, every validity interval, PKIX critical-extension
processing, the tag-24 MSO along the exact leaf-to-IACA path, and stale and
revoked CRLs refused for their own distinct reasons.

The three review rounds walked the same defect one level outward each time, and
that progression is the useful record. Round one: the oracle extracted the AEAD
key width and then discarded it, comparing only the tag width, so canon could
say AES-128 while both wallets used AES-256 and nothing noticed. A partially
derived value is worse than an obviously absent one, because the surrounding
derivation makes the gap look covered. Round two moved from values to the
document: a duplicated top-level requested_elements member passed on both
platforms because each resolver read the first occurrence, and Android's
removeSuffix(":") made the colon optional so a malformed age_over_18 key passed
there while iOS rejected it.

The property that closed it: a resolver that derives from canon must reject a
canon document that is not itself canonical. Reading the first match of a member
is sampling the document, not deriving from it. Every member the resolvers read
is now required to appear exactly once at its level, and every grammar accepts
only the canonical spelling - no optional separator, no tolerated whitespace, no
suffix stripping that would also accept absence.

The divergence itself was the tool. Android and iOS disagreeing about one input
is the independence arrangement working, and it was cheaper to exploit
deliberately than to wait for a reviewer to stumble on it: both resolvers were
run over a set of deliberately non-canonical documents, and any input where they
disagreed was a defect in one of them. The final review extended that set with
six independent spelling probes, three further duplicated members and five
unseen non-canonical documents, and found no divergence remaining. The seven new
regressions on each platform were shown capable of failing by introducing a
scratch parser escape.

Independence holds and is now load-bearing rather than decorative: Kotlin on
JCA/JCE and Java X.509/PKIX, Swift on its own CBOR/COSE and OpenSSL-backed
machinery, neither reading the other, canon their only shared expectation
source. BGOW-001.52 runs them as its two sides, and a run whose sides share an
implementation is not evidence of interoperability.

One review finding was mine, not the worker's. I asked for exactly one named
test per enforcement and flagged multiple failures as a symptom; the second
failure was an older BGOW-001.30 test covering the same enforcement, which is
overlapping coverage and better protection, not a defect. It was withdrawn and
the older test was confirmed unnarrowed.
<!-- SECTION:SUMMARY:END -->
