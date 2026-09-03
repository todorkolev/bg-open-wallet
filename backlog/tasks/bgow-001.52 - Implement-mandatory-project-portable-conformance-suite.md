---
id: BGOW-001.52
title: Implement mandatory project portable conformance suite
status: Done
assignee: []
created_date: '2026-07-27 19:05'
updated_date: '2026-09-03 10:31'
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
- [x] #1 The exact-pinned portable suite runs producer and consumer sides with positive, negative, malformed, replay, downgrade and version-skew fixtures against two independent implementations, and every result records suite and profile versions, implementation digests, environment, an immutable evidence URI and a named review
- [x] #2 The same-device remote lane executes OpenID4VP 1.0 Final with HAIP 1.0 Final and SD-JWT VC draft-13 using vp_token, direct_post.jwt, DCQL trusted-authority AKI, JAR by request_uri, client_id prefix x509_hash and alg=ECDH-ES with P-256 epk, the verifier advertising A128GCM and A256GCM and the wallet preferring A256GCM then A128GCM with a fresh request and response key each time, and issuer-metadata images are never rendered
- [x] #3 The proximity lane executes the synthetic ISO 18013-5:2021 profile with wallet-owned forward QR mdoc engagement, QR CBOR null handover, cipher suite 1, four distinct key purposes, AES-256-GCM and BLE GATT with wallet peripheral/server and reader central/client over one request and response; the wallet final SessionData status 20 carries an encrypted DeviceResponse status 0, a separate reader termination message is prohibited, and detached ES256 COSE_Sign1 ReaderAuth over the exact session transcript and items request plus ES256 DeviceSignature are mandatory
- [x] #4 Mdoc issuer authentication is exercised with tag-24 MSO over ES256, the exact DS leaf to IACA path and a non-stale DS CRL whose nextUpdate is at most 24 hours; a stale CRL or any chain deviation rejects
- [x] #5 Every prohibited surface rejects or is absent: NFC, Wi-Fi Aware, L2CAP, reverse and server retrieval, DeviceMAC, extra requests or elements, intentToRetain true, transport termination and downgrade all reject, while remote mdoc ISO 18013-7, cross-device and the Digital Credentials API remain absent with no route
- [x] #6 Every unselected profile carries an executable disabled or gate test rather than a silent omission, generic unit or integration tests never substitute for the suite, and no result asserts external independence, interoperability, certification or legal conformance; a project PASS is recorded as project evidence only
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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
Attempt: 1
Assigned base: 843fe757dc19a54a59c0247182e91950ad544eb4
Candidate commit: 9144e4b513f3cb60b069d1b0bddb619a358afbf4
Reviewed candidate: 9144e4b513f3cb60b069d1b0bddb619a358afbf4
Review verdict: PASS
Verification result: PASS
Integration commit: 9144e4b513f3cb60b069d1b0bddb619a358afbf4

GOV-004 forbids satisfying the mandatory suite with generic unit or integration
tests, and the online and proximity integrations already existed and already
passed, so the likeliest way to fail this task was to relabel them. The suite is
a separate portable artifact: a Node coordinator over twelve fixtures spanning
both lanes and all six classes, driving two distinct executables - a JVM runner
linked to the real Android wallet core and a Swift runner linked to IOSWalletCore.
ACC-036's "both independent implementations" are the two wallets, which is why
BGOW-001.78 and BGOW-001.79 were chartered to make them independently correct
first. Independence is enforced rather than asserted: digests are computed from
the launched binaries, and pointing both sides at one binary fails with
IMPLEMENTATIONS_NOT_INDEPENDENT.

Three review rounds, and every finding was one property: an oracle must be able
to fail because of the thing it names. Each time the check was wired to something
the mutation could not touch.

Round one, three findings. The refusal probes called runner-local guards instead
of the wallet's refusal path, and expectRejected accepted any exception without
checking its reason - allowing NFC in the actual Android wallet core left the
suite green and still reporting NFC refused. The claim-boundary oracle compared
the emitted record against the same exported constant used to construct it, so
flipping interoperability_claim to true passed everything. And JSON.parse
collapsed duplicate keys before the exactly-once check ran, so a fixture with two
lane members was admitted - BGOW-001.79's property reappearing in a new component
because the format changed.

The repair mattered more than the three fixes: asked to find the siblings rather
than the instances, the worker's own audit found five more runner-local guards
behind the downgrade and version-skew fixtures. The suite grew from 40 checks to
57, and the second review confirmed all eleven prohibited surfaces now go red when
the refusal is removed from the wallet itself, on both platforms.

Round two left one finding, the same shape a third time: the duplicate check was
keyed on one spelling, so a quoted YAML key evaded it. Enumerating spellings is
the defect, not the repair - a denylist over a grammar never converges. Member
identity is now derived through each format's own parser: SnakeYAML with strict
duplicate reporting, and recursive JSON uniqueness over decoded member names. The
final review tested fourteen YAML spellings including tags, anchors,
alias-resolved and explicit keys and three escape forms, and JSON including
surrogate pairs, and found none accepted and no literal-spelling list remaining.

Two environment defects surfaced only under the sealed gate and are worth
recording: swiftc defaults its module cache under a read-only container root, and
the Node launcher resolved fixtures from the wrong staged source root. Neither is
visible on the host.

The result records suite and profile versions, both implementation digests, the
environment, a content-addressed evidence URI and a named review, each derived
from what ran; omitting any field is rejected by name. The claim boundary is part
of the evidence: a project PASS is project evidence only, and no external suite
result is folded into the verdict. SnakeYAML was reused from the existing
:ops-keys test runtime, so the 325 pinned artifacts and the verification metadata
are unchanged.
<!-- SECTION:SUMMARY:END -->
