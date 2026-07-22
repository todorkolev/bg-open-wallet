---
id: BGOW-001.36
title: Verify coordinated teardown and post-run static publication
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-22 09:12'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.19
  - BGOW-001.20
  - BGOW-001.21
  - BGOW-001.34
  - BGOW-001.35
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/delivery/operations.md
  - docs/components/svc-trust.md
  - docs/components/svc-status.md
modified_files:
  - integration/presentation/lifecycle
parent_task_id: BGOW-001
type: task
ordinal: 36000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: integrate final status, PID snapshot, trusted-time and trust-projection publication as one exact-teardown cutover followed by bounded anonymous static history only.
requirement_ids: WAL-016; SRV-006; SRV-009–SRV-010; SRV-020–SRV-022
contract_ids: CTR-009; CTR-010; CTR-021; CTR-028
acceptance_ids: ACC-006; ACC-007; ACC-030; ACC-032; ACC-043; ACC-064
journey_ids: J-04; J-21
risk_ids: R-04; R-17; R-19; R-21; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Exact-teardown all-invalid lists, PID snapshot, trusted-time anchor and final trust successor become current atomically only after every referenced byte is durable and fetchable
- [ ] #2 Crash matrices around prepare, outbox and head CAS either recover the same complete candidate or retain the prior complete unexpired snapshot without partial visibility
- [ ] #3 Dynamic routes and identity state disappear at teardown while byte-identical anonymous GET/HEAD final/history material remains only through the signed teardown-plus-31-day horizon
- [ ] #4 Backdating, resigning, a nonidentical successor, post-teardown allocation/reactivation and retained listener/key custody after expiry all fail
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build virtual-clock teardown integration, pre-stage exact immutable bytes, inject crash/restart at every transaction/CAS edge and verify atomic publication, static edge routing, identity deletion, stored-byte replay and final listener/key termination.
<!-- SECTION:PLAN:END -->
