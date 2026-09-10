---
id: BGOW-001.85
title: Produce the synthetic transport and key-provider locks for the demo domain
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 23:44'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.144
  - BGOW-001.83
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.62
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/components/ops-keys.md
  - docs/requirements/cross-cutting.md
modified_files:
  - infra/key-management
  - infra/platform
  - scripts/platform
  - integration/release
parent_task_id: BGOW-001
type: task
ordinal: 85000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the synthetic transport lock and the key-provider lock are written from real digest-pinned edge, DNS and provider artefacts instead of being frozen absent, the admission-order cycle between them is resolved by a documented owner order, and the oracles that asserted their absence assert their validity.
Ownership: This task follows the emulator lane because both produce inside the shared scripts/platform root and the ledger orders every shared-root writer.
requirement_ids: SRV-014; SRV-030; SEC-001; OPS-001; SUP-001
acceptance_ids: ACC-013; ACC-014; ACC-038; ACC-058
contract_ids: CTR-021; CTR-036
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The synthetic transport lock and the key-provider lock exist, validate against their generated schemas, bind the digest-pinned CoreDNS, nginx and provider images and the PKCS#11 edge signer, and a lock whose CoreDNS or provider digest does not match the pinned image is refused
- [ ] #2 The admission-order cycle between the transport lock and the key-provider lock is resolved by an explicit documented owner order recorded in the runtime README, not by an unchecked file; reversing that order is refused
- [ ] #3 The tests and runtime README that froze both locks as absent now assert them present and valid and reject a tampered or foreign-input lock; a negative check demonstrates the rejection
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as TLS termination and name resolution at every demo host in the demo domain edge task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #5 For exactly these selected FULL controls - OPS-001-C02, SEC-001-C02 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.85/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. Missing slots, stale or cross-profile inputs, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Decide and document the lock admission order, produce both locks from the real digest-pinned artefacts using the CoreDNS field the contract producer added, and invert the absence oracles into validity oracles with a tamper negative. This task owns the locks; the running edge belongs to the demo-domain task.

Execute and retain the BGOW-001.144 FULL control evidence for OPS-001-C02, SEC-001-C02 from this task's real candidate outputs. Capture every declared slot, run both the accepted predicate and its mutation, and hand the exact-candidate bound results to the release index without manufacturing a source or reusing E2E evidence.
<!-- SECTION:PLAN:END -->
