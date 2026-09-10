---
id: BGOW-001.144
title: 'Add the FULL transport, run-context and release-tail schema variants'
status: To Do
assignee: []
created_date: '2026-09-09 09:04'
updated_date: '2026-09-10 21:35'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.129
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/components/ops-evidence.md
  - docs/architecture/interfaces.md
modified_files:
  - packages/contracts
  - scripts/contracts
  - >-
    packages/testkit/onboarding/manifests/foundation-reproducibility-v1.schema.json
  - packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json
  - packages/testkit/onboarding/oracle/result/run-result.mjs
parent_task_id: BGOW-001
type: task
ordinal: 144000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the four generated schema gaps that block Run 2 runtime and release producers are closed as separate, independently reviewable contract changes: the CoreDNS image-digest field the transport-lock schema is missing, the DEC-030 emulator qualification input class on the run-context lock schema, and the FULL-profile variants of the final-review-request and real-teardown-observation schemas, each closed and each with its own negative fixture.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-030; SUP-001; SEC-001
acceptance_ids: ACC-014; ACC-036; ACC-041
contract_ids: CTR-021; CTR-036
component_ids: PKG-CONTRACTS; OPS-PLATFORM; OPS-EVIDENCE
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The synthetic-run-transport-v1 schema gains the CoreDNS image-digest field its runtime needs, produced by regeneration rather than by editing the generated file, and a transport lock whose CoreDNS digest is absent or malformed is refused
- [ ] #2 The run-context lock schema admits the DEC-030 emulator qualification input class as a named input class beside the physical one; the physical input class and its rows keep their meaning, and a lock that records an emulator result against a physical-hardware input class is refused
- [ ] #3 FULL-profile variants of the final-review-request and real-teardown-observation schemas exist with profile_id synthetic-full-v1 and execution_overlay SYNTHETIC_FULL_V1: the request variant carries no reviewer-trust-set and no verdict-envelope member, and the observation variant carries no external-handoff-store and no physical-IPA member
- [ ] #4 Every one of these four schemas stays closed and still rejects unknown, missing, duplicate and wrong-typed members, proved by a negative fixture per schema, and the SYNTHETIC_E2E_V1 variants of the same schemas are byte-identical to their bytes at the base
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the demo-domain edge, the emulator qualification lane and the release-tail observation these schemas admit in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the four schema generators over the FULL canon the contract producer admitted, regenerate, and prove each schema still closed with its own negative fixture. Keep every E2E variant byte-identical and prove the emulator input class cannot be written against a physical-hardware row. The locks themselves belong to the transport-lock, emulator-qualification and run-context tasks.

Carry the accepted .129 provenance handoff: regenerated FULL additions are covered by the existing foundation reproducibility manifest and its exact output cardinality. The only testkit changes allocated here are packages/testkit/onboarding/manifests/foundation-reproducibility-v1.schema.json, packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json and the corresponding REPRODUCIBILITY_SHA256 binding in packages/testkit/onboarding/oracle/result/run-result.mjs. Preserve that consumer's validation behavior and all four E2E schema bytes; no canonical input, source-base, profile selection, production assurance or later runtime-lock obligation changes.
<!-- SECTION:PLAN:END -->
