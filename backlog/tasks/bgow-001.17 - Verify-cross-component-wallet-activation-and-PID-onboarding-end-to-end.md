---
id: BGOW-001.17
title: Verify cross-component wallet activation and PID onboarding end to end
status: In Progress
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-26 01:42'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.11
  - BGOW-001.15
  - BGOW-001.29
  - BGOW-001.32
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/onboarding
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 18000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: integrate both mobile-neutral client fixtures through Wallet Provider, proofing, source and PID services for activation, initial issuance, atomic activation and reissuance fault matrices.
requirement_ids: WAL-001–WAL-003; WAL-017; SRV-001–SRV-005; SRV-020; SRV-026–SRV-027
acceptance_ids: ACC-001–ACC-002; ACC-008; ACC-016; ACC-038–ACC-039; ACC-042; ACC-053–ACC-055; ACC-059
contract_ids: CTR-001–CTR-004; CTR-010; CTR-025; CTR-029; CTR-031–CTR-032; CTR-043
journey_ids: J-01–J-02; J-07; J-19; J-21
risk_ids: R-03–R-05; R-14; R-17; R-22; R-24–R-25; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Portable clients complete activation, proofing/source, ordered dual-format PID issuance, atomic activation and ordinary/lost-unit reissuance against real component services
- [ ] #2 Fault matrix covers cancellation, replay, mismatch, ambiguity, wrong WIA/KA/nonce/DPoP/callback, partial issuer failure, crash and exact idempotent recovery
- [ ] #3 Matching, catalogue, WUS and real-provider attempts reject before external egress or durable state and only reserved generated data appears in stores/logs/evidence
- [ ] #4 All component images run in the isolated Docker topology with no mock fallback and emit digest-bound integration results
- [ ] #5 The end-to-end activation run proves mutual Wallet Instance and Wallet Provider authentication and produces an explicit SYNTHETIC_ONLY non-LoA-High outcome before the unit becomes OPERATIONAL; one-sided authentication, a missing outcome, or any LoA-High claim fails
- [ ] #6 Before PID activation each portable client displays the issuer, credential type, exact attributes and expiry, and confirmation and cancellation are proved against those exact issued values; a missing or differing displayed value, or activation without the review step, fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create black-box Docker orchestration and portable client drivers over the implemented services. Run complete happy and fault paths with network/database/process cuts, inspect state/outbox/log/evidence invariants, and assert all disabled boundaries have zero call/state.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-17-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
