---
id: BGOW-001.147
title: >-
  Extend the mandatory portable producer-consumer conformance suite to the FULL
  profiles
status: To Do
assignee: []
created_date: '2026-09-10 05:03'
updated_date: '2026-09-27 11:28'
labels:
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.52
  - BGOW-001.129
  - BGOW-001.137
  - BGOW-001.112
  - BGOW-001.114
  - BGOW-001.118
  - BGOW-001.126
  - BGOW-001.146
  - BGOW-001.120
references:
  - docs/requirements/cross-cutting.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/wallet.md
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/synthetic-full-v1.md
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/components/pkg-testkit.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-rp-sdk.md
  - docs/governance/decisions/DEC-026.md
  - docs/governance/decisions/DEC-027.md
  - docs/governance/decisions/DEC-030.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/test-profiles/synthetic-full-v1.yaml
modified_files:
  - packages/testkit/conformance
  - integration/presentation/conformance
  - scripts/contracts/ownership_specs.py
  - scripts/contracts/test_foundation.py
parent_task_id: BGOW-001
type: task
ordinal: 147000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the existing mandatory CAP-055 portable project producer/consumer suite covers the SYNTHETIC_FULL_V1 additions required by ACC-036 before aggregate Tier B acceptance and RC, while preserving the accepted E2E suite and exact disabled-profile boundaries. This task owns suite execution and evidence; component implementations, canonical profiles and native adoption remain with their existing owners.
Ownership: Producer for the WP-00 PKG-TESTKIT conformance root, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates; integration/presentation/conformance is its execution harness.
requirement_ids: GOV-004; SUP-001; WAL-018; WAL-023; WAL-029; WAL-030; WAL-031; SEC-001; DAT-002
acceptance_ids: ACC-017; ACC-022; ACC-032; ACC-036; ACC-039; ACC-048; ACC-049; ACC-050
capability_ids: CAP-055
contract_ids: CTR-008; CTR-011; CTR-018; CTR-020; CTR-027; CTR-028; CTR-031
component_ids: PKG-TESTKIT; PKG-CONTRACTS; PKG-RP-SDK; APP-AND; APP-IOS; SVC-VERIFIER; SVC-VAL; OPS-EVIDENCE
journey_ids: J-11; J-12; J-15; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The exact-pinned portable producer/consumer suite covers synthetic-browser-intermediary-v1, DEC-026 wallet-to-wallet, DEC-027 migration and the scoped AgeAtLeast18V1 remote proof consumer under the accepted FULL profiles. Each family exercises positive, negative, malformed-input, replay, downgrade and version-skew cases against both independent implementations as ACC-036 requires; reusing one implementation under two identities or substituting generic unit/integration drives is refused. Independence is established from the actual targets and code under test, not from different runner names alone.
- [ ] #2 Every result is bound to the actual suite and profile versions, the digests of the implementation bytes executed, the environment, an immutable evidence URI and a named review. Missing, stale, wrong-profile, incomplete or unsuccessful applicable evidence produces an explicit non-success; no fixture class, target or family is silently omitted or recorded as executed when it was not.
- [ ] #3 The browser/intermediary, W2W, migration and proof-family producer/consumer oracles exercise the exact accepted wire, transcript, actor/session, replay and failure semantics from their pinned contracts and independently derived vectors. Inputs that change the named property fail for its intended reason; a valid unmutated control and targeted mutation demonstrate every added or changed regression. Project encoder output alone is not an independent expected vector.
- [ ] #4 The accepted E2E same-device and proximity suites remain valid and profile-scoped. FULL retains the original proximity transport exclusions and admits no generic remote-mdoc, arbitrary cross-device, ZKP proximity or unselected-profile fallback; every applicable disabled/no-entry boundary has an executable refusal. Existing E2E no-route outcomes are not globally flipped to enable FULL.
- [ ] #5 The scoped AgeAtLeast18V1 cases exercise the admitted Android-local producer and JVM remote verification boundary with actual pinned proof/circuit bytes and honest typed results. They preserve unresolved holder/status and non-production findings and demonstrate that a synthetic proof result cannot become business acceptance. The iOS core/web ceiling and unavailable native proof remain explicitly unsupported; the suite cannot manufacture native success, add a cloud prover or claim an unapproved platform/crypto profile to fill a test cell.
- [ ] #6 The separate portable suite is executed through the existing mandatory repository verification path and retains all prior test names and oracles. All added nongenerated shared-root files get exact-path ownership declarations naming BGOW-001.147 in scripts/contracts/ownership_specs.py within this candidate; an unregistered file or skipped suite blocks verification. Full sealed verification and git diff --check pass on the exact candidate. scripts/contracts/test_foundation.py extends its exact expected declared-path set by exactly those claims, keeping every existing test name, and python3 -B -m unittest scripts.contracts.test_foundation passes.
- [ ] #7 This task delivers no UI surface of its own. Its project-only suite command and truthful verdict are included in the Tier B demo runbook through BGOW-001.127; a human and the independent reviewer execute it in the demo environment. One automated smoke drive over this task's own suite outputs is part of its declared verification. Project PASS asserts no external independence, interoperability, certification, legal conformance or production qualification; separately selected external suites remain promotion evidence.
- [ ] #8 For exactly these selected FULL controls - SRV-022-C01, SRV-022-C03, SRV-022-C04, SRV-022-C05, SRV-022-C06, SRV-022-C07 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.147/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #9 An approved synthetic defect-reproduction request yields a redacted replay bundle in this task's existing conformance package that recreates the recorded scenario from its pinned inputs and actual result/evidence references. It contains no production data, stable subject identifier or secret; a replay reproduces the expected outcome and a privacy check rejects a forbidden item. Existing control-plan/result contracts stay unchanged, and any new files receive the exact task ownership declarations already required by this task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the accepted .52 portable suite as a distinct versioned producer/consumer artifact for the four FULL families named by ACC-036. Read its accepted evidence and the completed contract/component providers; exercise their actual behavior against independently implemented targets and independently derived pinned vectors, preserving each profile's permitted platform and claim boundary. Keep the required six fixture classes complete and prove every changed oracle fails at its intended property. Record exact suite/profile/implementation/environment/evidence/review bindings from execution, retain E2E behavior and disabled gates, and feed the accepted suite evidence to the Tier B aggregate and RC. The existing conformance Gradle module already participates in root verification; use its declared suite roots without an unrelated build or product change. Shared-root file additions get exact-path ownership declarations naming BGOW-001.147 in scripts/contracts/ownership_specs.py within this candidate; an unforeseen missing allocation is returned to the manager rather than repaired outside scope. No new native adoption, product implementation, canonical change or replacement of this suite by integration-test labels is authorized.

Execute the accepted BGOW-001.144 FULL controls for SRV-022-C01, SRV-022-C03, SRV-022-C04, SRV-022-C05, SRV-022-C06, SRV-022-C07 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Package the canonical redacted synthetic reproduction bundle alongside the existing portable suite under packages/testkit/conformance. Reuse admitted input/result formats and execution paths, with privacy-minimised evidence references and a replay check. No packages/testkit/control-execution scope expansion, new replay framework, or edit to frozen control-plan/result bytes is needed.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
P14 allocates P13 F2 against existing GOV-004 and ACC-036. .52 remains historical accepted E2E evidence, not FULL acceptance. This is a distinct outstanding successor; no Done task is reopened or relabelled. .127 and .45 depend on this task. Attempt and worker branch are recorded only after actual dispatch preflight.
<!-- SECTION:NOTES:END -->
