---
id: BGOW-001.38
title: Integrate synthetic device-held PAdES signing
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 00:10'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.22
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.37
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/components/svc-val.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/wallet.md
modified_files:
  - integration/qes/device-signing
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 38000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: integrate generated-PDF PAdES Baseline B-B signing for both wallets with exactly one manifest lane, fresh authorization, typed final validation and bounded key/certificate rotation.
requirement_ids: WAL-012; WAL-019
contract_ids: CTR-011; CTR-043; CTR-044
acceptance_ids: ACC-018; ACC-028; ACC-032; ACC-037; ACC-038
journey_ids: J-06
risk_ids: R-01; R-03; R-08; R-15; R-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Generate the test PDF, show explicit synthetic WYSIWYS and use exactly one manifest-selected physical or synthetic opaque lane with a separate non-exportable key and fresh authorization
- [x] #2 Issue only identity-free non-qualified P-256 leaves after exact challenge, CSR and proof-of-possession; produce PAdES Baseline B-B ECDSA P-256/SHA-256 with no timestamp or qualification claim
- [x] #3 Require final typed VALID before success and preserve truthful local history for cancellation, tamper, stale/unknown status, wrong profile/lane/key and validation non-success
- [x] #4 Exercise one rotation with at most 120-second drain, atomic single active handle, predecessor destruction, idempotent revocation and a fresh CRL before completion; then the old untimestamped signature is INVALID_REVOKED; an in-flight operation still nonterminal at the drain timeout aborts the cutover, destroys the staged successor and leaves the predecessor active with no partial state, and a crash injected immediately before and immediately after the atomic commit each recovers exactly one active handle
- [x] #5 Canonical rendering of the exact data to be signed is verified on Android and iOS, and compromised-display, overlay, truncation, substitution and rendered-versus-signed-digest mismatch cases are exercised and fail closed; a signature produced over data that differs from what was rendered fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the cross-platform signing orchestration, synthetic signing-CA test boundary, PDF/PAdES fixtures and rotation journal. Run both wallet cores through success, cancel, tamper, stale, lane mismatch, crash and post-revocation validation matrices.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-38-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 1 (candidate e91c6a20) passed the full sealed gate; independent review confirmed AC1-AC4 and the ANDROID
side of AC5 GENUINE + load-bearing (forged CSR/challenge/JWS each rejected with distinct codes; real Postgres
crash-before/after-commit recovery with a device_signing_one_active unique constraint; real SVC-VAL INVALID+REVOKED;
WYSIWYS signature-over-unrendered-data rejected). FAILED on ONE narrow AC5 sub-point: the iOS "parity" evidence is
ALIASED/rubber-stamped — DeviceSigningE2eTest.kt:235 constructs the iOS result directly from the Android flow's own
values (prepared.permit.renderedDigest, completed.typedValidation) and compares the adapter output to those SAME
objects, and IosDeviceSigningAdapter (DeviceSigningFlow.kt:167) only trusts two supplied booleans + checks digest
syntax + requires VALID — it never independently renders/canonicalizes/hashes, so a consistently-wrong Android
rendered digest would not be caught. The AC5 "both wallets" independent JCS/digest oracle is an echo, not genuine
(oracle-must-not-import-implementation, iOS side). Attempt 2 fixes ONLY this, IN-SCOPE within
integration/qes/device-signing: make the iOS parity an INDEPENDENT oracle that recomputes the canonical WYSIWYS
rendered digest from the DTBS/document (payload-free — the document is what is signed, not a secret) via an
implementation that does NOT reuse the production DeviceSigningFlow renderer, and assert the iOS-computed digest
equals the SIGNED content digest (byteRangeContent) and Android's — so that a mutation to the Android renderer
makes the iOS parity FAIL. Mirror the .34/.35 IndependentPresentationOracle pattern. AC1-AC4 and the Android AC5
are retained unchanged.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 5da60d54dac933a6f4a737aefefd51791afc938f
Candidate commit: 43febc34c9747b29e1e0fe9da78ab66f28cec005
Reviewed candidate: 43febc34c9747b29e1e0fe9da78ab66f28cec005
Review verdict: PASS
Verification result: PASS
Integration commit: 43febc34c9747b29e1e0fe9da78ab66f28cec005

Candidate == reviewed == integration commit. :device-signing-e2e (integration/qes/device-signing) integrates
synthetic device-held PAdES Baseline B-B signing for both wallets, driving the REAL Android
SyntheticDeviceSigningClient, SVC-VAL ValidationService, and svc-status CrlPublisher read-only, plus three
in-module builds: a stable-key synthetic-signing-CA authority (verifies the exact bgow-project-wire-v1
challenge/CSR/PoP with 24h idempotency, issues the identity-free ≤30d leaf, signs the CRL), a PostgreSQL-backed
rotation journal + revocation outbox, and a canonical WYSIWYS renderer. Converged over two attempts.
AC1: real KeyAdapterSelector single manifest lane + non-exportable SyntheticOpaqueKeyAdapter + single-use fresh
authorization (runtime lane-swap rejected; PHYSICAL_DEVICE typed-only). AC2: verified challenge/CSR/PoP (forged
CSR/challenge/JWS each rejected with distinct codes), 24h idempotency, identity-free 128-bit-serial
digitalSignature-only ≤30d leaf, real PAdES B-B ECDSA P-256/SHA-256 no-timestamp/no-qualification. AC3: success
gated on real SVC-VAL VALID; truthful local history for cancel/tamper/stale/wrong-profile/lane/key/validation-fail
with no false successful entry. AC4: durable atomic single-active-handle rotation (device_signing_one_active
unique constraint), ≤120s drain with abort-keeps-predecessor, predecessor destruction, idempotent revoke, fresh
CRL ≤15m, old signature → INVALID_REVOKED (SVC-VAL INVALID+REVOKED mapped), and real EmbeddedPostgres
crash-before/after-commit each recovering exactly one handle. AC5: canonical WYSIWYS rendering verified on Android
(real) and iOS via a GENUINE INDEPENDENT oracle that recomputes the canonical render digest + signed ByteRange
digest itself and asserts three-way agreement (a consistently-wrong Android renderer makes iOS parity fail —
load-bearing both ways); compromised-display/overlay/truncation/substitution/rendered-vs-signed-mismatch and
signature-over-unrendered-data all fail closed. iOS is a payload-free typed adapter (no PDF/CMS/key bytes;
apps/ios-wallet not in settings; no Swift compiled). All guards proven load-bearing by mutation; independent
JCS/digest oracle does not alias production objects. Full sealed gate green (BUILD SUCCESSFUL 31m27s, 101 tasks,
331 build-foundation tests, B10 passed, git diff --check clean); scope confined to integration/qes/device-signing
+ settings.gradle.kts. Verification is the reviewer's independent full sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
