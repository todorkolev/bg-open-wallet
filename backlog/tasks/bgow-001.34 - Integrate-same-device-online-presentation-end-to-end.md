---
id: BGOW-001.34
title: Integrate same-device online presentation end to end
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-28 22:15'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.21
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.33
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/components/app-verifier.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/presentation/online
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 34000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: integrate both wallet clients, verifier/RP, PID, generated trust/status/time and typed validation contracts for the exact same-device government-login journey.
requirement_ids: WAL-004–WAL-006; WAL-008; WAL-016–WAL-017; SRV-021; SRV-022; DAT-002
contract_ids: CTR-002; CTR-005; CTR-006; CTR-008–CTR-011; CTR-027; CTR-028
acceptance_ids: ACC-003–ACC-007; ACC-016; ACC-020; ACC-030; ACC-032; ACC-036; ACC-047; ACC-063; ACC-064; ACC-067
journey_ids: J-03; J-16
risk_ids: R-03; R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Android and iOS complete exact RP-SYN-EGOV-LOGIN same-device flow only after atomic PID-pair activation with explicit purpose, attribute minimisation and disclosure choice
- [ ] #2 Only registered policy and fresh complete local trust/status/time caches authorize disclosure; stale, revoked, wrong-purpose, replay, downgrade and partial/mixed state fail closed
- [ ] #3 Encrypted wallet response and RP result are delivered exactly once within their bounds and packet evidence proves no per-use WP, issuer, registry, status or telemetry callback
- [ ] #4 Browser, combined, intermediary, ZKP and representation branches remain absent/no-route and every negative path emits payload-free typed evidence
- [ ] #5 Before fresh disclosure authorization both clients display the verified RP identity, purpose, exact attributes, controller, lawful-basis field, recipients, retention declaration and the explicit NOT_APPLICABLE_SYNTHETIC marker, and no disclosure occurs before that review completes; a missing element, or any disclosure preceding review, fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the deterministic online E2E driver, start the real synthetic services and both wallet protocol cores, execute the exact RP fixture and collect packet/evidence assertions. Add replay, expiry, cancellation, wrong-policy, mixed-cache and disabled-channel matrices.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-34-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 2 (candidate 4d2b27c3) genuinely connected AC1/AC2/AC5 (reddened correctly) but FAILED review on
AC3: the ConnectionLedger counts explicit ledger.connect{} calls, NOT real sockets. The reviewer injected a
real UDP send into the actual Android acceptResponse path (REVIEW_INJECTED_REAL_UDP_SEND local_port=40018)
and the AC3 test stayed green at presentation_legs=0; injected_legs=1 came only from the synthetic
ledger.connect call. AC#3 requires PACKET evidence of no callback, so a synthetic in-code ledger is
insufficient — a real socket bypasses it. Attempt 3 fixes AC3 to observe REAL sockets around the presentation
phase (snapshot /proc/self/fd socket entries or /proc/self/net/{udp,tcp,udp6,tcp6} before/after; any real
socket open is detected and reddens; the injected UDP send must be caught). Keep AC1/AC2/AC4/AC5.
Attempt 1 (candidate 81e63e23) passed the gate + all mutations but FAILED review: the drives are
DISCONNECTED (same class as .21 attempt 2), not genuine end-to-end. (AC1) acceptResponse->receive->process
->deliver are real calls but the disclosed payload does not actually travel wallet->verifier. (AC3)
PresentationConnectionLedger.leg() has NO caller — the reviewer injected a real UDP send in
OnlinePresentationClient.acceptResponse and presentation_legs still read 0 (tautological). (AC2) the full
encrypted flow succeeds WITHOUT constructing or consulting AtomicTrustStatusCache; the "wrong-purpose" case
only removes a claim (PresentationIntent has no purpose field) — a missing-claim mismatch, not a
wrong-purpose attack. (AC5) the pre-disclosure review validates the 8 values but is NOT required by
authorization — removing the acknowledgement still authorizes (dead gate). Attempt 2 makes the flow
genuinely connected: ledger wired so injecting a network call reddens; disclosed payload travels
wallet->verifier; the real cache gates authorization; the review acknowledgement is a required precondition.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
