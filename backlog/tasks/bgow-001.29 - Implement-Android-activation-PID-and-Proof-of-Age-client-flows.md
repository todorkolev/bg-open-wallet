---
id: BGOW-001.29
title: 'Implement Android activation, PID and Proof-of-Age client flows'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-25 04:41'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.11
  - BGOW-001.15
  - BGOW-001.28
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-and.md
  - docs/components/svc-attest.md
  - docs/components/svc-pid.md
  - docs/components/svc-wp.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
parent_task_id: BGOW-001
type: task
ordinal: 29000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: implement Android wallet clients for unit activation, recovery enrollment, dual-format PID and crash-safe Proof-of-Age pool lifecycle against exact contracts.
requirement_ids: WAL-001–WAL-003; WAL-010; WAL-017; WAL-022–WAL-023; WAL-025; WAL-034; SRV-021; SRV-023; SRV-026
contract_ids: CTR-001; CTR-002; CTR-010; CTR-025; CTR-026; CTR-043
acceptance_ids: ACC-001; ACC-002; ACC-008; ACC-016; ACC-021–ACC-022; ACC-038–ACC-039; ACC-043–ACC-044; ACC-046; ACC-053; ACC-055–ACC-056; ACC-059
component_ids: APP-AND
journey_ids: J-01–J-02; J-14
risk_ids: R-01; R-03; R-06; R-08; R-14; R-18; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Activation stays non-operational until independent WebAuthn recovery and separate fresh keystore/user-control evidence are confirmed, and accepts no activation-time credential WIA/KA
- [x] #2 Execute one PID authorization/token transaction plus ordered mdoc and SD-JWT nonce-bound KA/proof subflows with exact single invalid_nonce recovery and atomic pair receipt activation
- [x] #3 Implement dedicated PoA-family DPoP, exact initial/daily fixed-leg epochs, thirty-key batch, barriers, one permitted authenticated nonce restart, byte-idempotent ambiguity recovery and atomic old-generation retirement
- [x] #4 Crashes, expiry, cancellation, replay, wrong binding, mixed state, SVC-WUS/generic-attestation routes and insufficient teardown time fail closed without key/token/credential leakage
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 FAILED review — AC #4 leakage: PoA guards throw without terminating

**AC #1, #2, #3 all PASS**, verified by boundary mutation: removing the recovery guard reddens AC1;
the PID recovery bound 1→2 reddens AC2 at its independent equality; the PoA 30→29 reddens AC3; the
count/epoch oracles are independent literals with equality back to production (no production-derived
expectation anywhere); base64 round-trips; facades correctly defer physical evidence to
BGOW-001.48; disabled SVC-WUS / generic-attestation routes reject before any call or write
(`externalCallCount=0 durableWriteCount=0`); PoA retirement fires at exactly +120s. Keep all of it.

Two interlocking AC #4 defects remain, both established by the reviewer's own runtime probes.

### Finding A (BLOCKING, implementation) — PoA pre-terminal failures retain the live key set
`ProofOfAge.kt:87` throws from the **order, binding, deadline and retirement** guards **without
calling `terminate()`**. The reviewer's probes:

```
REVIEWER_POA_OUT_OF_ORDER   rejected=true  snapshot=(state=RUNNING, targetKeyCount=30)
REVIEWER_POA_INSUFFICIENT   rejected=true  snapshot=(state=RUNNING, targetKeyCount=30)
```

Canon requires other protocol errors and insufficient-time failures to **terminate and destroy the
target keys**. Rejecting the operation is not enough — the epoch must move to a terminal state and
its 30-key material must be destroyed. Every PoA guard that throws must terminate first.

### Finding B (BLOCKING, oracle) — the leakage test proves emptiness, not destruction
The AC #4 test observes only `retainedMaterialCount() == 0` (`ActivationPidPoaTest.kt:360`).
Removing **only** the byte overwrite `material.forEach { it.fill(0) }` while keeping
`material.clear()` left AC #4 **green** — the oracle cannot tell destruction from dropping
references. Also `EphemeralProtocolSecrets` is **disconnected** from the PoA state machine and from
any physical private-key facade, so the wipe it does perform is not the wipe AC #4 needs.

**Fix the oracle to prove actual destruction**: assert the underlying bytes are zeroed after a
failure, not merely that a container is empty — removing the byte overwrite must redden. And wire
`EphemeralProtocolSecrets` (or the real key material) into the PoA state machine so its destruction
is the one exercised on every AC #4 failure path.

### Why these are one bug seen twice
Finding A is why the live keys survive; Finding B is why the test didn't catch it. Fixing only one
leaves the other: terminate the keys **and** make the oracle prove the bytes are gone. Then sweep
the other AC #4 failure paths (crash, expiry, cancellation, replay, wrong binding, mixed state,
insufficient teardown) and confirm each both **reaches a terminal state** and **destroys** its
material — apply the remove-the-wipe mutation to each and confirm it reddens.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement durable Android activation, PID and PoA state machines over the generated client contracts and secure key facade. Add property, crash/restart, virtual-clock, padding/framing, replay, cancellation, mixed-state and disabled-route suites against G2 simulators.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-29-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: fb1d8bc8f67b5cd3b6d7729e286b1da7e11ce270
Candidate commit: 06417dc644adbf0e7fbb24ff37ecbd0a3949d3f4
Reviewed candidate: 06417dc644adbf0e7fbb24ff37ecbd0a3949d3f4
Review verdict: PASS
Verification result: PASS
Integration commit: 06417dc644adbf0e7fbb24ff37ecbd0a3949d3f4
<!-- SECTION:SUMMARY:END -->
