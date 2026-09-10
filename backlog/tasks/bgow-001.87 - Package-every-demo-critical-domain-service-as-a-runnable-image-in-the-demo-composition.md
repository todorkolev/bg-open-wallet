---
id: BGOW-001.87
title: >-
  Bring up the complete Tier A composition behind the edge with an all-host
  smoke drive
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 23:44'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.88
  - BGOW-001.100
  - BGOW-001.103
  - BGOW-001.104
  - BGOW-001.105
  - BGOW-001.92
  - BGOW-001.99
  - BGOW-001.133
  - BGOW-001.134
  - BGOW-001.135
  - BGOW-001.136
  - BGOW-001.132
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/architecture/deployment.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
modified_files:
  - infra/platform
  - scripts/platform
parent_task_id: BGOW-001
type: task
ordinal: 87000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: one documented command brings the whole demo composition up together - edge, DNS, identity, mailbox, every packaged domain service and every web surface - and an all-host smoke drive proves that every declared host resolves, terminates TLS and answers from its own service rather than from a typed not-deployed response.
requirement_ids: OPS-001; SRV-030; SUP-001; GOV-003; DAT-002
acceptance_ids: ACC-013; ACC-014; ACC-043; ACC-058
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-IAM; PKG-TESTKIT; SVC-WP; SVC-PID; SVC-ATTEST; SVC-RPREG; SVC-TRUST; SVC-STATUS; SVC-VAL; SVC-TLOG; SVC-WIT; SVC-INCIDENT; SVC-PREG; SVC-CATALOG; ADP-SUPPORT; ADP-PROVIDER-NOTIF; APP-OPERATOR; APP-SELFCARE; APP-VERIFIER; APP-IOS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 One documented command starts the whole composition with the edge, DNS, identity and every packaged service and surface, and one documented command stops it and removes every run-scoped artefact; state surviving teardown fails the drive
- [ ] #2 The all-host smoke drive resolves every host on the exact allowlist, completes a TLS 1.3 handshake and fetches one live response from the owning service; a typed not-deployed response now fails the drive, and so does an unresolved name or a handshake failure
- [ ] #3 With every required runtime packaged and running together for the first time, one cross-service drive completes the sequences no single packaging task could complete on its own: a live Wallet Unit activation and PID issuance with atomic pair activation, one Proof-of-Age epoch, and one revocation whose status cascade and CTR-015 notice both complete. Each sequence names the exact set of running services it crossed, and a sequence whose predecessor service was unavailable fails the drive instead of being recorded as an unavailable-but-passing step
- [ ] #4 Service configuration comes from the composition with synthetic roots, run identifiers and provisioned databases only, egress stays deny-by-default, and the component profile and composition gates stay green
- [ ] #5 A human executes bringing up the whole composition, reaching every declared host by name from a browser and from the emulator, and observing one live issuance and one live revocation cascade across the running services in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - DAT-001-C04, DAT-001-C07, OPS-001-C01 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.87/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the composition profiles the component tasks contributed into one bring-up and one teardown, and turn the earlier per-host reachability check into an all-host live-response smoke drive in which a typed not-deployed response is a failure. Add the cross-service issuance and revocation drive here, where every required runtime is a dependency, rather than inside a packaging task whose predecessors are not yet running. Journey execution belongs to the demo scenario task.

Execute and retain the BGOW-001.144 FULL control evidence for DAT-001-C04, DAT-001-C07, OPS-001-C01 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
