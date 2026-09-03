---
id: BGOW-001.52
title: Implement mandatory project portable conformance suite
status: In Progress
assignee: []
created_date: '2026-07-27 19:05'
updated_date: '2026-09-03 01:46'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.14
  - BGOW-001.20
  - BGOW-001.26
  - BGOW-001.34
  - BGOW-001.35
  - BGOW-001.78
  - BGOW-001.79
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-rp-sdk.md
  - docs/components/pkg-testkit.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
modified_files:
  - packages/testkit/conformance
  - integration/presentation/conformance
  - settings.gradle.kts
  - package.json
parent_task_id: BGOW-001
ordinal: 52000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: deliver the exact-pinned portable producer/consumer conformance suite that GOV-004 makes mandatory for every enabled protocol lane and that ACC-036 is the only accepted route to, covering the same-device remote lane and the synthetic ISO proximity lane against two independent implementations, with executable disabled-profile oracles and no external interoperability or certification claim.
requirement_ids: GOV-004
acceptance_ids: ACC-002; ACC-017; ACC-032; ACC-036; ACC-039; ACC-050
capability_ids: CAP-055
contract_ids: CTR-020
delivery_gate_ids: DOR-001-DOR-012; DOD-001-DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The exact-pinned portable suite runs producer and consumer sides with positive, negative, malformed, replay, downgrade and version-skew fixtures against two independent implementations, and every result records suite and profile versions, implementation digests, environment, an immutable evidence URI and a named review
- [ ] #2 The same-device remote lane executes OpenID4VP 1.0 Final with HAIP 1.0 Final and SD-JWT VC draft-13 using vp_token, direct_post.jwt, DCQL trusted-authority AKI, JAR by request_uri, client_id prefix x509_hash and alg=ECDH-ES with P-256 epk, the verifier advertising A128GCM and A256GCM and the wallet preferring A256GCM then A128GCM with a fresh request and response key each time, and issuer-metadata images are never rendered
- [ ] #3 The proximity lane executes the synthetic ISO 18013-5:2021 profile with wallet-owned forward QR mdoc engagement, QR CBOR null handover, cipher suite 1, four distinct key purposes, AES-256-GCM and BLE GATT with wallet peripheral/server and reader central/client over one request and response; the wallet final SessionData status 20 carries an encrypted DeviceResponse status 0, a separate reader termination message is prohibited, and detached ES256 COSE_Sign1 ReaderAuth over the exact session transcript and items request plus ES256 DeviceSignature are mandatory
- [ ] #4 Mdoc issuer authentication is exercised with tag-24 MSO over ES256, the exact DS leaf to IACA path and a non-stale DS CRL whose nextUpdate is at most 24 hours; a stale CRL or any chain deviation rejects
- [ ] #5 Every prohibited surface rejects or is absent: NFC, Wi-Fi Aware, L2CAP, reverse and server retrieval, DeviceMAC, extra requests or elements, intentToRetain true, transport termination and downgrade all reject, while remote mdoc ISO 18013-7, cross-device and the Digital Credentials API remain absent with no route
- [ ] #6 Every unselected profile carries an executable disabled or gate test rather than a silent omission, generic unit or integration tests never substitute for the suite, and no result asserts external independence, interoperability, certification or legal conformance; a project PASS is recorded as project evidence only
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Deliver the mandatory project portable conformance suite that GOV-004 requires for every enabled protocol, format, cryptographic, cross-border and external-provider profile, and to which ACC-036 is the only accepted route. GOV-004 forbids making that suite conditional and forbids satisfying it with generic unit or integration tests, so the same-device and proximity end-to-end integrations delivered elsewhere cannot be relabelled into it. This is a separate exact-pinned portable producer and consumer artifact owned by PKG-TESTKIT, with PKG-RP-SDK, PKG-CONTRACTS and OPS-EVIDENCE as the other CAP-055 owners.

Outcome 1 - two independent implementations, not one implementation exercised twice. docs/components/pkg-testkit.md records the risk that simulator agreement can mask a shared defect and holds that a protocol claim requires at least one independently implemented target. Each lane therefore runs against two implementations that do not share the code under test, and the result names both with their digests. A run whose two sides derive from the same implementation is not evidence of interoperability and must fail rather than pass.

Outcome 2 - the fixture classes are themselves the requirement. Positive, negative, malformed, replay, downgrade and version-skew fixtures exist for every enabled lane; a class with no fixture is a failure rather than an omission. Every result records suite and profile versions, implementation digests, environment, an immutable evidence URI and a named review, as GOV-004 requires.

Outcome 3 - both lanes are exercised exactly as ACC-036 pins them, including the algorithm advertisement and the wallet's preference order, freshness of the request and response keys, the single request and response on the proximity lane, the wallet final status wrapping the encrypted device response, and the mandatory detached ReaderAuth and DeviceSignature. Where a pinned detail cannot be exercised, the suite reports that rather than passing the lane.

Outcome 4 - the issuer-authentication chain is exercised rather than assumed: tag-24 MSO over ES256, the exact document-signer leaf to IACA path, and a document-signer revocation list whose next update is at most twenty-four hours, with a stale list rejecting. Where the producing service does not yet emit those bytes, the suite names the producer it needs rather than substituting a fixture that proves nothing about the producer.

Outcome 5 - every prohibited surface is refused, and the refusal is established by attempting it. Absence claims for remote mdoc and ISO 18013-7, cross-device and the Digital Credentials API are discharged by showing there is no route to reach, not by asserting that something is missing.

Outcome 6 - the claim boundary is part of the evidence. Every unselected profile carries an executable disabled or gate test rather than a silent omission, and the recorded verdict states that a project pass is project evidence only, asserting no external independence, interoperability, certification or legal conformance. No external suite result is folded into the project verdict.

Cross-task dependency: packages/testkit is a component root whose drift-detection authority BGOW-001.03 corrects, so this task adds bytes there only on top of that correction.

Excluded: no Compose file and no file under packages/ that the component registry classifies as a native lock; no change to the locked dependency closure, the image or the toolchain lock; no documentation, baseline, automation, backlog, .gitmodules or upstream change; no production endpoint or credential.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-52-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
