---
id: BGOW-001.21
title: 'Integrate active synthetic trust, status and time for issuance lifecycle'
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-28 18:40'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.18
  - BGOW-001.19
  - BGOW-001.20
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-status.md
  - docs/components/svc-trust.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/presentation/trust-status
  - services/status-service
  - services/trust-publication
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 22000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: replace G2 trust/status doubles with the implemented generated synthetic services across PID and Proof-of-Age issuance, cache recovery, lost-unit cascade, offline policy and final teardown.
requirement_ids: WAL-016; SRV-006; SRV-009–SRV-010; SRV-016; SRV-020–SRV-023
control_ids: SRV-010-C01–C06; SRV-021-C08; SRV-023-C01
acceptance_ids: ACC-003; ACC-005–ACC-008; ACC-030; ACC-032; ACC-039; ACC-043; ACC-047–ACC-048; ACC-056; ACC-064
contract_ids: CTR-009–CTR-010; CTR-025; CTR-028
journey_ids: J-04; J-07; J-21
risk_ids: R-03–R-04; R-14; R-17; R-19; R-24–R-25; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Clients atomically cache exact trust, trusted-time, PID pair snapshot and complete type-separated list sets and reject every partial/mixed/cross-run state
- [x] #2 LOW at most 24h and ELEVATED at most 1h accept only within plus/minus 5m trusted-time skew; HIGH, reboot-loss, stale, unknown, rollback or fork fail with zero presentation-time network
- [x] #3 Terminal unit invalidation cascades every WIA/KA/PoA reference and one omitted row blocks successor; restart/rotation/rollback preserves durable invariants
- [x] #4 Early shutdown takes effect immediately and prohibits every new issuance and operation from that moment, and early shutdown and exact teardown delete identity state while retaining only immutable anonymous final status/trust/time/static material to the original signed horizon; neither ever rewrites, backdates or extends a signed certificate, credential, status, key-history or retention horizon, and an issuance or operation accepted after early shutdown, or any rewritten horizon, fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create integration drivers for publication, cache acquisition/recovery and lifecycle invalidation. Replace simulators with the implemented synthetic endpoints, inject clock/network/process/database failures, assert atomic cache/head behavior and verify exact final teardown plus no-phone-home packet traces.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-21-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 2 (candidate acb1b08b) passed the gate + all mutations but FAILED review: AC2-AC4 evidence is
disconnected/tautological/fabricated, not genuine end-to-end. (AC2/AC7) ConnectionLedger is instantiated
but never wired into any route/client, and the forbidden-route sweep only compares a constant list, so
network_legs=0 is tautological — not no-phone-home evidence. (AC3) the WP and status halves run
independently: the status outbox is never consumed to acknowledge/gate the WP successor, downstreamReceipt
locally fabricates HMAC receipts fed to WP, and device_contact=absent is only printed — so the composite
WP->status->WP durable lifecycle is unproven. (AC4) post-seal allocation/association/retirement
short-circuit at requirePrivateOperationAllowed()/error("unreachable") without reaching the real beans, and
the retained anonymous static material is never exercised. Attempt 3 makes the drives genuinely end-to-end.
Attempt 1 BLOCKED (no candidate): the worker misread the seam and tried to back the :svc-attest
StatusLifecycleCounterpart/EpochTerminalizer SPI (a test-only collaborator doubled by .18, not in .21's
references) with :svc-status. Investigation established .21 drives the real :svc-status/:svc-trust/:svc-wp
beans directly; four of five claimed gaps are misattributions (WIA-digest lookup forbidden in svc-status;
WIA/KA invalidation owned by svc-wp; epoch terminalization by svc-pid/svc-wp; signed receipts are the
doubled svc-attest seam). The one real gap is early operational shutdown, assigned to .21 AC#4 by
bgow-001.05:534; modified_files widened to add services/status-service + services/trust-publication so
attempt 2 exposes the immediate early-shutdown seal (PrivateOperationSeal.seal / analogous on svc-trust)
without rewriting any signed time.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 543b1cd4596986cf3f5cacc8ecbd61ded885bf20
Candidate commit: 9106bb0ca17b4f22f338ef77fe78ca6589b13a0b
Reviewed candidate: 9106bb0ca17b4f22f338ef77fe78ca6589b13a0b
Review verdict: PASS
Verification result: PASS
Integration commit: 9106bb0ca17b4f22f338ef77fe78ca6589b13a0b

Candidate == reviewed == integration commit. :trust-status-e2e integration drives the REAL
:svc-trust/:svc-status/:svc-wp beans in-process (replacing the G2 status/trust simulators) plus a minimal
additive early-operational-shutdown seal added to :svc-status (Teardown) and :svc-trust (TrustProjection/
TrustedTimeAnchor) — the one gap canon assigns to .21 AC#4 (bgow-001.05:534), for which modified_files was
widened to the two services. Attempt 1 BLOCKED (worker misread the :svc-attest SPI seam; investigation
established .21 drives real beans directly). Attempt 2 (acb1b08b) passed the gate + mutations but FAILED
review: AC2/AC3/AC4/AC7 evidence was disconnected/tautological/fabricated. Attempt 3 made the drives
genuinely end-to-end: ConnectionLedger wired into the real clients (acquisition_legs=7 / presentation_legs=0
real observation, forbidden-route sweep issues real requests); WP successor gated on the REAL consumed
:svc-status outbox commit (OUTBOX_COMMIT_INVALID when missing, not a fabricated HMAC receipt), 30 PoA in one
outbox tx, device_legs=0 observed; post-seal allocation/association/retirement/signing attempted through the
REAL beans (StatusStateStore/LifecycleCascadeService/PoaRetirementService/StatusListPublisher) and refused
TEARDOWN_SEALED/FINALIZED at the real call site, anonymous static material fetched byte-identical to the
original horizon. All guards proven load-bearing. Independent review PASS on the exact commit; full sealed
gate green (BUILD SUCCESSFUL 29m 6s, 331 tests OK, B10 build-foundation passed, git diff --check clean); the
additive seal did not regress :svc-trust(.19)/:svc-status(.20).
<!-- SECTION:SUMMARY:END -->
