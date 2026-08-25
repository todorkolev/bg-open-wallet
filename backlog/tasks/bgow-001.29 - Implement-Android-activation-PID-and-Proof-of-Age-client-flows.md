---
id: BGOW-001.29
title: 'Implement Android activation, PID and Proof-of-Age client flows'
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-25 01:54'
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
- [ ] #1 Activation stays non-operational until independent WebAuthn recovery and separate fresh keystore/user-control evidence are confirmed, and accepts no activation-time credential WIA/KA
- [ ] #2 Execute one PID authorization/token transaction plus ordered mdoc and SD-JWT nonce-bound KA/proof subflows with exact single invalid_nonce recovery and atomic pair receipt activation
- [ ] #3 Implement dedicated PoA-family DPoP, exact initial/daily fixed-leg epochs, thirty-key batch, barriers, one permitted authenticated nonce restart, byte-idempotent ambiguity recovery and atomic old-generation retirement
- [ ] #4 Crashes, expiry, cancellation, replay, wrong binding, mixed state, SVC-WUS/generic-attestation routes and insufficient teardown time fail closed without key/token/credential leakage
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement durable Android activation, PID and PoA state machines over the generated client contracts and secure key facade. Add property, crash/restart, virtual-clock, padding/framing, replay, cancellation, mixed-state and disabled-route suites against G2 simulators.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-29-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
