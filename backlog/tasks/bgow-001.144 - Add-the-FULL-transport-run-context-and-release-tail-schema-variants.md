---
id: BGOW-001.144
title: Add the FULL runtime schemas and control-execution contracts
status: To Do
assignee: []
created_date: '2026-09-09 09:04'
updated_date: '2026-09-11 00:24'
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
  - >-
    packages/testkit/onboarding/manifests/canonical-delta-contract-registry-v1.json
  - >-
    packages/testkit/onboarding/manifests/canonical-delta-contract-registry-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-contract-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-contract-vectors-v1.schema.json
  - scripts/build/component_registry.py
  - scripts/build/test_component_registry.py
  - packages/testkit/control-plans/synthetic-full-v1.json
  - packages/testkit/control-execution
  - >-
    packages/testkit/onboarding/reference-traces/full-control-plan-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/full-control-plan-vectors-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/full-control-oracle-regression-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/full-control-oracle-regression-v1.schema.json
parent_task_id: BGOW-001
type: task
ordinal: 144000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the four generated schema gaps that block Run 2 runtime and release producers are closed as separate, independently reviewable contract changes: the CoreDNS image-digest field the transport-lock schema is missing, the DEC-030 emulator qualification input class on the run-context lock schema, and the FULL-profile variants of the final-review-request and real-teardown-observation schemas, each closed and each with its own negative fixture.
The same contract-producer task also materializes the selected-profile five-field component-manifest schema required by the FULL component delta. It re-derives the complete 136-row selected-FULL control plan, freezes its owner and predicate contract before feature execution, and supplies the shared source-slot, evaluator, mutation and content-addressed result contract used by every later evidence producer. Its existing schema-validation and digest consumers stay coherent while the committed E2E topology remains unchanged; BGOW-001.81 performs the subsequent FULL topology switch.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-030; SUP-001; SEC-001
acceptance_ids: ACC-014; ACC-036; ACC-041; ACC-042; ACC-062
control_ids: all 136 selected SYNTHETIC_FULL_V1 control-plan rows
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
- [ ] #6 The generated component-manifest schema at packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json supports the exact build/deployment-selected E2E or FULL profile and its matching overlay with the same five closed fields. Valid FULL active/inactive and E2E-selected controls pass; unknown, missing, duplicate, wrong-typed, wrong-profile and mismatched-overlay inputs are refused at their intended constraints, with no runtime fallback or global profile relaxation. The existing schema-validation and digest consumers are coherent in this candidate; the committed 38/29/9 E2E topology, manifests and selected E2E behavior remain unchanged. BGOW-001.81 remains the owner of the later 39/35/4 FULL topology and component-manifest activation.
- [ ] #7 The 136-row synthetic-full-v1 control plan is re-derived as a selected-FULL instance. Its schema accepts exact owner task IDs matching ^BGOW-001\.[0-9]{2,3}$, every row has the owner and selector declared by the accepted outstanding task graph, all 88 inherited IMPLEMENT rows add selected-FULL preconditions, and the 26 FULL_ONLY rows prove their admitted positive behaviour plus a canonical refusal mutation, absence of real or promotion capability and absence of a production claim instead of copying the parent disabled predicate. The 88 inherited IMPLEMENT and 26 FULL_ONLY rows have disposition IMPLEMENT; the 5 DISABLED_GATE and 17 PROMOTION_BLOCKED rows remain honest absence controls. The E2E control plan and its schema bytes remain identical to the base.
- [ ] #8 The exact FULL_ONLY owner allocation is: BGOW-001.103 owns SRV-024-C02; .105 owns SRV-024-C03 and C04; .104 owns SRV-025-C02 and C03; .121 owns SRV-027-C02 and C03; .119 owns SRV-031-C02 through C05; .118 owns WAL-029-C02, C03 and WAL-030-C02 through C04; .125 owns WAL-031-C02; .137 owns WAL-031-C03; .120 owns WAL-032-C02 through C06; and .116 owns WAL-034-C02 through C04. Every FULL_ONLY selector is task/<exact-three-digit-owner>/control/<lowercase-control-id>/oracle-v1. The other 88 IMPLEMENT rows use the exact two- or three-digit To Do owner declared by their task contracts, and the 22 absence rows use task/BGOW-001.45/control/<lowercase-control-id>/oracle-v1. A stale or mismatched owner, a Done Run 1 owner substituted for the accepted remaining owner, a misallocated FULL_ONLY owner, a wrong selector or a copied E2E-disabled predicate fails generation.
- [ ] #9 A shared FULL control-execution kit reads the frozen accepted FULL control plan and the current validated FULL readiness record, resolves and captures every declared source slot from the producing task's real candidate execution, runs a pinned FULL predicate evaluator, exercises the canonical mutation as a can-fail proof and emits one immutable typed result with all eleven declared bindings to the exact candidate. Missing or invented slots, unexecuted predicates, a false positive, wrong candidate/run/profile/plan/evaluator/manifest binding or E2E result substitution fail closed. Each accepted result is addressed as urn:sha256:<exact-result-digest> under the canonical evidence URI allowlist; its producer handoff and eventual Final Summary record that URI, digest, selector and exact candidate so BGOW-001.46 can retrieve and verify it. Separate FULL predicate definitions and an execution adapter preserve scripts/contracts/control_domain_specs.py, control_evaluator.py and control_selftest.py byte-identically at the base.
- [ ] #10 Separate FULL-profile control-plan vectors and an oracle-regression corpus cover owner IDs, selectors, selected-FULL preconditions, all 26 admitted predicates, all 22 absence predicates, slot capture, mutation failure, content addressing and result binding; the E2E-bound vector and regression files remain byte-identical. The coherent FULL readiness CTR-038 digest, foundation reproducibility manifest and every digest/provenance consumer are regenerated from the new bytes; this is an initial contract-producer handoff, and BGOW-001.137 regenerates the final readiness instance after all later contract artefacts while preserving this control-plan byte-for-byte. A stale digest or candidate-READY row without actual accepted task evidence remains ineffective. BGOW-001.45, .46 and .47 consume the frozen control plan and final accepted readiness lineage, and the E2E evidence lab remains unchanged.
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

Carry the accepted .129 provenance handoff: regenerated FULL additions are covered by the existing foundation reproducibility manifest and its exact output cardinality. That reproducibility handoff covers packages/testkit/onboarding/manifests/foundation-reproducibility-v1.schema.json, packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json and the corresponding REPRODUCIBILITY_SHA256 binding in packages/testkit/onboarding/oracle/result/run-result.mjs. Preserve that consumer's validation behavior and all four E2E schema bytes; no canonical input, source-base, profile selection, production assurance or later runtime-lock obligation changes.

Produce the common five-field component-manifest schema with exact selected-profile/overlay constraints alongside the four runtime variants, using the current FULL component delta and preserving E2E-selected validation. Close its six declared canonical-delta registry/fixture/vector files and existing provenance outputs in the same producer commit. The two declared scripts/build component-registry files permit only the schema selection/validation compatibility, corresponding digest and required regression tests; the component registry membership, activation, manifest bytes, native-lock attribution, topology and existing E2E-selected behavior remain unchanged. Record the exact accepted schema and selection/validation handoff for BGOW-001.81, which performs the consumer topology change in its later commit. No consumer bypass or relaxation of an incompatible pinned schema; actual-root regeneration equality remains required. Keep scripts/contracts/control_domain_specs.py, scripts/contracts/control_evaluator.py and scripts/contracts/control_selftest.py byte-identical to the assigned base: their embedded source-digest consumers are outside this schema allocation.

Re-derive the complete selected-FULL control plan from the current canonical rows and accepted task allocation, including profile-aware inherited predicates, positive FULL-only predicates and honest disabled or promotion-blocked predicates. Add a separate FULL execution contract and vectors that collect real task source slots, execute the pinned predicate and mutation and emit the eleven-bound immutable result. Keep the original E2E plan, schema, evaluator, domain specifications and self-test bytes unchanged by putting FULL-specific definitions and adaptation in separate sources. Regenerate the FULL readiness, vectors, regression and reproducibility digest closure together, and prove stale, misallocated-FULL_ONLY-owner, wrong-selector, cross-profile, missing-slot, unexecuted and mutation-insensitive inputs fail before recording the handoff to every producer and final consumer.

Freeze the accepted FULL control-plan, its schema, predicate specifications and execution contract at this task's candidate so later implementation evidence can bind one stable digest. Generate separate FULL-bound vector and regression files and keep the inherited E2E-bound files byte-identical. Treat this task's readiness output as the coherent initial handoff; the final contract producer regenerates readiness after later contract artefacts without changing the frozen control plan. Emit only canonical allowlisted urn:sha256 result identifiers and make URI, digest, selector and exact-candidate handoff mandatory for each producer.
<!-- SECTION:PLAN:END -->
