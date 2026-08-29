---
id: BGOW-001.35
title: Integrate QR/BLE proximity presentation end to end
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-29 03:45'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.24
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.34
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/components/app-verifier.md
  - docs/components/svc-status.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/presentation/proximity
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 35000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: integrate exact ISO-project QR-forward/BLE proximity transport, mandatory RP ReaderAuth, single-use Proof-of-Age consumption and strict offline privacy for both wallets.
requirement_ids: WAL-004–WAL-006; WAL-008; WAL-016; WAL-018; SRV-022; DAT-002
contract_ids: CTR-005; CTR-006; CTR-008–CTR-010; CTR-028; CTR-043
acceptance_ids: ACC-003–ACC-007; ACC-013; ACC-017; ACC-018; ACC-024; ACC-028; ACC-030; ACC-032; ACC-036; ACC-039; ACC-047; ACC-063; ACC-064
journey_ids: J-04; J-11; J-16
risk_ids: R-03; R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Execute QR-forward/BLE-GATT wallet-peripheral flow with cipher suite 1, four distinct session keys and valid RP-bound ReaderAuth on Android and iOS
- [x] #2 Disclose only age_over_18=true with intentToRetain=false, DeviceSignature, outer status 20 and inner status 0; consume the PoA before the first response byte
- [x] #3 Packet/process evidence proves zero network and telemetry during presentation and deterministic termination under success, cancellation, timeout and malformed transport
- [x] #4 Raw date of birth/age, DeviceMAC, extra element, missing/unset ReaderAuth, downgrade, reverse/server retrieval, replay and wallet-to-wallet all reject or remain no-route
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the exact QR/BLE transport harness and ReaderAuth adapters, run both wallet domain cores and the verifier fixture, and capture byte/packet/process evidence. Exercise success plus disclosure, consumption, transport, replay and no-phone-home negatives.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-35-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: cddc747bd41dc19b0e19b90a0a1745da95f87d5f
Candidate commit: 289716f576e38d319c7e536703a4ccc51a4773f7
Reviewed candidate: 289716f576e38d319c7e536703a4ccc51a4773f7
Review verdict: PASS
Verification result: PASS
Integration commit: 289716f576e38d319c7e536703a4ccc51a4773f7

Candidate == reviewed == integration commit. :proximity-presentation-e2e drives the QR/BLE-GATT proximity
age-check (RP-SYN-AGE-CHECK, ISO 18013-5 mdoc Proof-of-Age) presentation across the REAL Android wallet
proximity core (:app-and ProximityPresentationClient), :svc-verifier, :svc-pid/:svc-status/:svc-trust/
:svc-wp + the .21 trust/status/time cache, with a payload-free typed iOS seam (iOS Swift covered by .33).
Passed on the FIRST attempt by reusing the BGOW-001.34 connected patterns: the cache/status/purpose/review
orchestrator is the sole entry into respond(); AC#3 zero-network is the real /proc/self/fd socket-inode
observer (honest run zero; injected real DatagramSocket detected); the PoA pool ordinal reaches CONSUMED
before respond() returns; four distinct P-256 session keys (cipher suite 1); RP-bound detached-ES256
ReaderAuth chaining to rp-access-ca-v1; disclose only age_over_18=true, intentToRetain=false,
DeviceSignature, outer status 20 / inner status 0; negatives (raw DoB/extra element/DeviceMAC/missing
ReaderAuth/downgrade/reverse retrieval/replay/wallet-to-wallet) reject or no-route payload-free. All guards
proven load-bearing (socket-bypass/cache-gate/review-gate/ReaderAuth/PoA mutations reddened). Independent
review PASS on the exact commit; full sealed gate green (BUILD SUCCESSFUL, B10 build-foundation passed, git
diff --check clean). Verification is the reviewer's independent full sealed gate on the exact commit.
<!-- SECTION:SUMMARY:END -->
