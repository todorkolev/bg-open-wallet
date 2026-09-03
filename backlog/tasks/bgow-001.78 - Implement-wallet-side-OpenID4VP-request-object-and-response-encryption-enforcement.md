---
id: BGOW-001.78
title: >-
  Implement wallet-side OpenID4VP request-object and response-encryption
  enforcement
status: Done
assignee: []
created_date: '2026-09-02 07:48'
updated_date: '2026-09-02 10:15'
milestone: m-0
labels:
  - feature
  - implementation
  - integration
  - security
dependencies:
  - BGOW-001.28
  - BGOW-001.31
  - BGOW-001.34
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
  - apps/ios-wallet
  - services/verifier
  - settings.gradle.kts
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
  - integration/presentation/online
  - integration/presentation/proximity
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 78000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the wallet consumer side enforces the OpenID4VP 1.0 Final request object and encrypted response that canon requires, so BGOW-001.52 has conforming behaviour to test rather than a lifecycle stub.
requirement_ids: WAL-001; SEC-001
acceptance_ids: ACC-013
contract_ids: CTR-021
component_ids: APP-AND; APP-IOS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The wallet rejects a request object whose JAR is absent, unparseable, unsigned, or signed by a key that is not the leaf of the supplied x5c chain, and accepts only a chain presented leaf-to-root with the trust root omitted as canon requires at profile line 1859
- [x] #2 The client_id is verified against the canonical formula, the ASCII x509_hash prefix followed by a colon and the unpadded base64url SHA-256 of the exact leaf DER, and a mismatch between the client_id digest and the presented leaf rejects with its own named reason
- [x] #3 The JAR leaf DER digest, leaf SPKI digest and certificate policy bindings are each verified against the signed RP projection, and a mismatched, stale or revoked certificate rejects
- [x] #4 The request object carries iat and exp with exp exactly iat plus 300 seconds and no kid header for the x509_hash form, and any deviation rejects with a distinct reason per rule
- [x] #5 The response is encrypted as canon requires with ECDH-ES over a P-256 ephemeral key and A256GCM, the wallet refuses to respond when the verifier advertises an unsupported algorithm or curve, and a downgrade attempt rejects
- [x] #6 Every rejection above is exercised by a negative test that reaches the check it names and asserts that check's own reason, and deleting any single enforcement makes exactly one named test fail
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 5
Worker branch: codex/bgow-001-78-attempt-5
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the consumer half of the remote presentation lane that canon already fixes and nothing implemented. Before this task both wallets accepted a request object on nothing more than a non-empty byte check, while only the producer side named the wire fields at all, so BGOW-001.52 had no conforming behaviour to test.

Outcome 1 - two implementations, genuinely independent. The Kotlin and Swift wallets each enforce the same canon rules through different machinery, neither calling into the other nor taking its expected values from the other, because BGOW-001.52 will run them as its two sides and a run whose sides share an implementation is not evidence of interoperability.

Outcome 2 - every rule canon states is enforced with its own reason. The JAR structure and signature, the x5c chain form, the client_id formula over the exact leaf DER, the leaf DER and SPKI digest bindings, the certificate policy binding, the iat and exp relation, and the response encryption algorithm, curve and freshness each reject independently. Two rules sharing one reason would leave a test unable to tell them apart.

Outcome 3 - the certificate path is validated rather than sampled. Leaf usage and EKU are read from the extensions that define them rather than found in the encoding, and the path rules include basic-constraints path length counting non-self-issued subordinate CAs.

Outcome 4 - expected values are derived from the canonical profile rather than restated beside the implementation, so a canon change cannot drift silently past two hand-written copies.

Outcome 5 - no route accepts a request object without the client-id and trust bindings. An overload that would restore one is a regression, not a convenience.

Excluded: no external coordinate and no change to the locked dependency closure; no documentation, baseline, automation or backlog change; no production endpoint or credential.
<!-- SECTION:PLAN:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 5
Assigned base: 79e5059ecbda4025f5d1272ee5c9688a494699e9
Candidate commit: 7a988032399eef6d8a8453cc6d2528cb83304217
Reviewed candidate: 7a988032399eef6d8a8453cc6d2528cb83304217
Review verdict: PASS
Verification result: PASS
Integration commit: 7a988032399eef6d8a8453cc6d2528cb83304217

Chartered because BGOW-001.52 reported BLOCKED and was right: both wallets
accepted a request object on nothing more than a non-empty byte check, while
only the producer side named the wire fields at all, so a conformance suite had
nothing to conform. Canon fixes every rule at profile lines 1855 to 1879.

Both wallets now enforce the JAR structure and signature, the x5c chain form,
the client_id formula over the exact leaf DER, the leaf DER and SPKI digest
bindings, the certificate policy binding, the iat and exp relation, and ECDH-ES
over a fresh P-256 key with the canon preference order, each rejection carrying
its own reason. They stay genuinely independent - Kotlin through JCA and PKIX,
Swift through its own OpenSSL parser and path validator - because BGOW-001.52
will run them as its two sides and a run whose sides share an implementation is
not evidence of interoperability.

Three review rounds each repaired a property. Kotlin did not count
non-self-issued subordinate CAs against pathLenConstraint. Swift established the
ExtendedKeyUsage by scanning the whole DER for the OID rather than parsing the
extension, so a leaf whose real usage was serverAuth passed when the OID sat in
an unrelated non-critical extension - a substring match proves bytes occur
somewhere and says nothing about what a certificate asserts. And the DCQL
equality guard had no test at all, which the reported sweep had missed.

The last round fixed the subtlest one: the implementation and its oracle each
restated the same canon literals instead of deriving them. Behavioural
independence was real, but two hand-written copies drift together silently when
canon changes. The oracle now reads the profile, and the proof runs the other
way - change the value in canon and the oracle fails because the implementation
no longer matches it.

Three of the four blocks along the way were scope, not defect, and the worker
was right each time. It refused to restore a four-argument overload that would
have re-opened a route accepting a request object with no client-id or trust
binding, choosing to block rather than widen the hole the task exists to close.
One block was mine: chartering this task and BGOW-001.79 moved the backlog from
78 files to 80, which the key-management corpus literal pins. A later review
finding was also mine - the verifier accepting A128GCM is required by canon, not
a defect, and I had written the opposite into a brief without checking.
<!-- SECTION:SUMMARY:END -->
