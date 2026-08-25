---
id: BGOW-001.32
title: 'Implement iOS activation, PID and Proof-of-Age client flows'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-25 12:53'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.11
  - BGOW-001.15
  - BGOW-001.31
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-ios.md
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
  - apps/ios-wallet
parent_task_id: BGOW-001
type: task
ordinal: 32000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: implement iOS wallet clients for unit activation, recovery enrollment, dual-format PID and crash-safe Proof-of-Age pool lifecycle against exact contracts.
requirement_ids: WAL-001–WAL-003; WAL-010; WAL-017; WAL-022–WAL-023; WAL-025; WAL-034; SRV-021; SRV-023; SRV-026
contract_ids: CTR-001; CTR-002; CTR-010; CTR-025; CTR-026; CTR-043
acceptance_ids: ACC-001; ACC-002; ACC-008; ACC-016; ACC-021–ACC-022; ACC-038–ACC-039; ACC-043–ACC-044; ACC-046; ACC-053; ACC-055–ACC-056; ACC-059
component_ids: APP-IOS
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

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement durable iOS activation, PID and PoA state machines over generated Swift client contracts and the secure key facade. Add Swift property, crash/restart, virtual-clock, padding/framing, replay, cancellation, mixed-state and disabled-route suites against G2 simulators.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-32-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 45cd014bdd02bd393dde12ae689379e3a8c665ff
Candidate commit: 143a05cb933476c1bbc59922052eabca77bcd87e
Reviewed candidate: 143a05cb933476c1bbc59922052eabca77bcd87e
Review verdict: PASS
Verification result: PASS
Integration commit: 143a05cb933476c1bbc59922052eabca77bcd87e
<!-- SECTION:SUMMARY:END -->
