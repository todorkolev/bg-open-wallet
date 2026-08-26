---
id: BGOW-001.18
title: Verify Proof-of-Age issuance and replenishment end to end
status: In Progress
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-26 10:28'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.16
  - BGOW-001.17
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/pkg-testkit.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/attestation
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 19000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: exercise initial and daily 30-item Proof-of-Age issuance sagas, no-grant branch, transport cover, recovery, retirement and lifecycle cascade against the real component services.
requirement_ids: WAL-016; WAL-034; WAL-036; SRV-020–SRV-021
control_ids: SRV-021-C01–C08
acceptance_ids: ACC-003; ACC-030; ACC-039; ACC-042–ACC-043; ACC-046; ACC-053–ACC-054
contract_ids: CTR-002; CTR-010; CTR-026; CTR-031–CTR-032; CTR-039
journey_ids: J-14
risk_ids: R-03–R-04; R-17; R-19; R-22; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Initial and daily admitted-true epochs issue exactly 30 credentials with exact 5/6 connection shapes, all padding/timing/proof bindings and no presentation-triggered refill
- [ ] #2 False/unknown stops after grant leg four, returns fixed typed no-grant, destroys sensitive family/pool state and cannot create dummy credentials or a privacy oracle
- [ ] #3 Every documented connection/commit/crash cut point, invalid_nonce restart, UTC retry gate, status association, generation cutover and all-30 retirement is deterministic and at most once
- [ ] #4 Generic, real, catalogue, matching and qualification paths have zero calls/queues/state and the suite emits only digest plus typed outcome evidence
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the black-box attestation saga suite using G2 fault injection and the real WP/PID/ATTEST services. Capture exact wire sizes/timing and durable state at each cut point, validate cleanup/retirement/cascade and preserve only bounded typed evidence.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-18-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
