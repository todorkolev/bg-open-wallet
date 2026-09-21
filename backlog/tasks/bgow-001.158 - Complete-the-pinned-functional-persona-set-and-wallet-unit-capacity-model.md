---
id: BGOW-001.158
title: Complete the pinned functional persona set and wallet-unit capacity model
status: To Do
assignee: []
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 12:37'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.03
references:
  - docs/governance/decisions/DEC-003.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/delivery/operations.md
  - docs/requirements/cross-cutting.md
  - docs/governance/decision-register.md
modified_files:
  - packages/testkit/onboarding/fixtures
  - packages/testkit/onboarding/scenarios/run-scenarios.mjs
  - >-
    packages/testkit/onboarding/scenarios/onboarding-fixture-determinism-v1.scenario.json
  - packages/testkit/onboarding/scenarios/scenario-manifest-v1.schema.json
  - packages/testkit/onboarding/oracle/sweeps/load-bearing.mjs
  - scripts/build/test_g2_semantic_lab.py
  - scripts/contracts/ownership_specs.py
  - scripts/contracts/test_foundation.py
  - >-
    packages/testkit/onboarding/scenarios/onboarding-digest-bound-result-v1.scenario.json
  - >-
    packages/testkit/onboarding/scenarios/onboarding-disabled-route-v1.scenario.json
  - >-
    packages/testkit/onboarding/scenarios/onboarding-success-path-v1.scenario.json
  - >-
    integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/Canon.kt
  - >-
    integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/OnboardingTest.kt
parent_task_id: BGOW-001
type: task
ordinal: 158000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none
Materialize the canon-derived 100-persona functional set and a schema-validated capacity model for the pinned 10,000 Wallet Units and related isolated test targets. Preserve BGOW-001.03 history and static committed persona/no-seeded-security-provider semantics; do not add a generator, load driver, or performance claim.
requirement_ids: DAT-001; DAT-003; GOV-004; SUP-001
acceptance_ids: ACC-041; ACC-043
component_ids: PKG-TESTKIT
journey_ids: J-01
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. This inherited onboarding fixture/capacity producer contributes to FULL and carries the task-local human-demo and automated-smoke obligation.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The onboarding fixture contains exactly the persona count read independently from baseline/test-profiles/onboarding-synthetic-v1.yaml at assertion time; causal mismatch tests fail in both directions.
- [ ] #2 The persona set remains exact committed RFC 8785 JCS bytes with no generator or seeded security provider, validates against the existing schema, and reproduces the same digest across runs.
- [ ] #3 All personas retain unique stable PERSONA-ONBOARDING-* fixture handles and carry a separate unique reserved SYN-* synthetic_identifier, with no real/pseudonymized values and no security-randomness dependency; the existing selected profile and per-account/unit ceilings remain intact.
- [ ] #4 A schema-validated capacity model expresses the canon-derived 10,000 Wallet Units and the exact operations.md concurrency/burst targets with assumptions, relationships, and an explicit isolated-test-target/non-SLO statement; it is not a copied constant or achieved-load claim.
- [ ] #5 An independent oracle reads the canonical profile and operations targets separately from the artifacts and causally rejects canonical/artifact mismatches, including a changed canonical value and a changed artifact.
- [ ] #6 Existing scenario consumers, initial phase gates and G2 semantic-lab checks pass without weakening prior coverage; BGOW-001.03's historical task/evidence remain byte-intact. ownership_specs.py changes are confined to re-attributing the two persona fixture/schema paths and assigning the new capacity artifact/schema paths to this task. The onboarding integration suite preserves the three existing journeys and unsupported-phase-combination refusal while exercising a deterministic representative for each supported initial-phase combination; inventory properties independently verify canonical count, uniqueness, locale binding and phase-combination closure across the entire fixture. Persona-independent campaign transaction and metric counts remain unchanged, and historical BGOW-001.17 task/evidence are not rewritten.
- [ ] #7 This task has no product surface. A human inspects the committed persona set and capacity model against the canonical profile and operations targets, confirming persona count, Wallet Unit capacity, concurrency/burst assumptions and the isolated-test-target/non-SLO statement; the reviewer repeats that trace. One automated smoke drive over this task's own outputs validates both artifacts against their schemas, re-derives the fixture digest and exercises canonical/artifact mismatch refusals as part of declared verification; it makes no achieved-load claim.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Keep personas as committed static JCS bytes and re-attribute only the two persona fixture/schema paths and assign the new capacity artifact/schema paths in ownership_specs.py. Extend the existing scenario, load-bearing oracle, and G2 lab checks to read expected values from the canonical profile and operations capacity profile at runtime. Add a schema-validated declarative model with assumptions and non-claim metadata; do not build a generator or execute a load drive.

Keep the exact declared-path drift test consistent with the two new capacity artifact/schema paths, preserving every existing ownership assertion. Update the existing scenario digest pins affected by the persona and shared-schema bytes while preserving their initial persona phases, environment bindings and execution outcomes; no additional scenario is required. The persona artifact itself must be committed as RFC 8785 JCS bytes, with its digest stable across runs. These are bounded consequences of the existing acceptance criteria, not changes to the canonical product contract.

Keep the capacity artifact and its schema under the already declared fixtures directory. Preserve existing PERSONA-ONBOARDING handles and scenario bindings, including the three historical representatives, while widening their schema domain to include the hundredth persona and modeling the separate synthetic_identifier required by AC3. Decouple Kotlin inventory assertions from the original three-entry fixture without weakening their independent canonical and phase/locale checks. Deterministic phase representatives preserve prior journey coverage without multiplying identical phase-shaped journeys by the fixture size. Read operations capacity targets from their current canonical prose and fail closed if the required target is absent, unparseable or ambiguous; causal checks alter canonical and artifact values separately in disposable copies outside the repository.
<!-- SECTION:PLAN:END -->
