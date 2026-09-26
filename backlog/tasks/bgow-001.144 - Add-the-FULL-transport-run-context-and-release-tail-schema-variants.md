---
id: BGOW-001.144
title: Add the FULL runtime schemas and control-execution contracts
status: To Do
assignee:
  - claude-opus-5-high
created_date: '2026-09-09 09:04'
updated_date: '2026-09-26 18:54'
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
  - adapters/authentic-sources/scripts/contract_oracle.py
  - >-
    adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt
  - >-
    adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt
  - infra/observability/condition-ledger.tsv
  - infra/key-management/condition-ledger.tsv
  - packages/policy-model/compatibility
  - packages/policy-model/core
  - packages/policy-model/data-rights
  - packages/policy-model/evidence
  - packages/policy-model/onboarding
  - packages/policy-model/privacy
  - packages/policy-model/runtime
  - packages/testkit/control-plans/synthetic-e2e-v1.json
  - >-
    packages/testkit/onboarding/manifests/active-local-profile-reference-resource-set-v1.json
  - packages/testkit/onboarding/manifests/active-local-profile-reference-v1.json
  - packages/testkit/onboarding/manifests/canonical-input-set-v1.json
  - packages/testkit/onboarding/manifests/contract-schema-set-v1.json
  - packages/testkit/onboarding/manifests/foundation-source-lock-v1.json
  - packages/testkit/onboarding/manifests/foundation-source-lock-v1.schema.json
  - >-
    packages/testkit/onboarding/manifests/key-contract-g1-readiness-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/contract-readiness-candidate-results-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/control-oracle-regression-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/control-oracle-regression-v1.schema.json
  - packages/testkit/onboarding/reference-traces/control-plan-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/control-plan-vectors-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/deterministic-run-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/deterministic-run-vectors-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/foundation-failure-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/foundation-failure-vectors-v1.schema.json
  - packages/testkit/onboarding/reference-traces/full-contract-admission-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/full-contract-admission-v1.schema.json
  - >-
    packages/testkit/onboarding/reference-traces/full-contract-case-results-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/full-contract-case-results-v1.schema.json
  - >-
    packages/testkit/onboarding/scenarios/onboarding-digest-bound-result-v1.scenario.json
  - >-
    packages/testkit/onboarding/scenarios/onboarding-disabled-route-v1.scenario.json
  - >-
    packages/testkit/onboarding/scenarios/onboarding-fixture-determinism-v1.scenario.json
  - >-
    packages/testkit/onboarding/scenarios/onboarding-success-path-v1.scenario.json
  - >-
    integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json
  - >-
    integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/Canon.kt
  - scripts/build/toolchains.lock.json
  - scripts/build/verify_lock.py
  - scripts/build/container-entrypoint.sh
  - scripts/build/test_g2_semantic_lab.py
  - integration/release/release-candidate/release_candidate.py
  - scripts/release/SECURITY-EXIT.json
  - scripts/build/test_release_tooling.py
  - infra/platform/local/fixtures/transport-lock-placeholder.json
  - infra/platform/local/fixtures/transport-lock-mismatched.json
  - scripts/platform/test_lock_admission_runtime.py
  - infra/platform/local/locks/README.md
  - scripts/platform/tls_matrix.py
  - >-
    integration/qes/disabled-capabilities/src/main/kotlin/bg/openwallet/integration/disabledcapabilities/DisabledCapabilitiesOracle.kt
  - integration/release/release-candidate/test_release_candidate.py
  - >-
    integration/release/run-context/src/main/kotlin/bg/openwallet/integration/runcontext/RunContext.kt
  - >-
    integration/release/run-context/src/test/kotlin/bg/openwallet/integration/runcontext/RunContextTest.kt
  - scripts/build/mobile-static-assessment/mobsf-offline-assess.py
  - >-
    packages/testkit/onboarding/manifests/active-local-profile-reference-resources-v1
  - >-
    packages/testkit/onboarding/reference-traces/active-local-profile-reference-regression-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/active-local-profile-reference-regression-v1.schema.json
parent_task_id: BGOW-001
type: task
ordinal: 144000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the five generated schema changes that block Run 2 runtime and release producers are closed as separate, independently reviewable contract changes: the canon-required CoreDNS image-digest correction of the shared synthetic-run-transport-v1 schema, the FULL variants of the android-qualification and release-run-context owner-lock schemas, and the FULL-profile variants of the final-review-request and real-teardown-observation schemas, each closed and each with its own negative fixture.
The same contract-producer task also materializes the selected-profile five-field component-manifest schema required by the FULL component delta. It also publishes the closed versioned data-inventory schema consumed by every active-component dossier and teardown derivation. It re-derives the complete 136-row selected-FULL control plan, freezes its owner and predicate contract before feature execution, and supplies the shared source-slot, evaluator, mutation and content-addressed result contract used by every later evidence producer. Its existing schema-validation and digest consumers stay coherent while the committed E2E topology remains unchanged; BGOW-001.81 performs the subsequent FULL topology switch.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-030; SUP-001; SEC-001
acceptance_ids: ACC-014; ACC-036; ACC-041; ACC-042; ACC-062
control_ids: all 136 selected SYNTHETIC_FULL_V1 control-plan rows
contract_ids: CTR-020; CTR-021; CTR-036; CTR-038
component_ids: PKG-CONTRACTS; PKG-TESTKIT; OPS-PLATFORM; OPS-EVIDENCE
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The synthetic-run-transport-v1 schema gains the CoreDNS image-digest field its runtime needs, produced by regeneration rather than by editing the generated file, and a transport lock whose CoreDNS digest is absent or malformed is refused
- [ ] #2 A separate FULL variant of the release-run-context owner-lock schema is generated at packages/contracts/generated/implementation-locks/synthetic-release-run-context-full-v1.schema.json for the unchanged owner path infra/platform/local/locks/synthetic-release-run-context-v1.lock.json, with profile_id synthetic-full-v1, execution_overlay SYNTHETIC_FULL_V1, owner_task BGOW-001.128 and status ACCEPTED_RELEASE_RUN_CONTEXT. Its members are exactly the inherited E2E members without final_reviewer_trust_set_sha256 and external_handoff_readiness_sha256, plus android_qualification_input_class const ACCEPTED_SYNTHETIC_QUALIFICATION, android_qualification_lock_sha256 of the exact accepted FULL Android lock bytes and teardown_evidence_store_sha256 of the exact non-secret configuration of the run-external write-once content-addressed store used by the controller purge export and final observer. A removed member, another input class, a missing qualification/store digest or a cross-profile binding is refused.
- [ ] #3 FULL-profile variants of the final-review-request and real-teardown-observation schemas exist with profile_id synthetic-full-v1 and execution_overlay SYNTHETIC_FULL_V1: the request variant carries no reviewer-trust-set and no verdict-envelope member, and the observation variant carries no external-handoff-store and no physical-IPA member
- [ ] #4 Every one of these five schemas stays closed and still rejects unknown, missing, duplicate and wrong-typed members, proved by a negative fixture per schema. The SYNTHETIC_E2E_V1 android-qualification, release-run-context, final-review-request, real-teardown-observation, synthetic-key-provider, toolchains and trivy-trust-lock schemas differ from their bytes at the base only in the x-bgow-canonical-input-set-sha256, x-bgow-source-base-commit, x-bgow-profile-sha256 and exact profile-digest values, and their directly derived binding digests, that the AC14 canon rebind regenerates for the single reviewed onboarding-profile scalar correction; apart from those values the only E2E schema byte change is the AC1 CoreDNS member, which baseline/test-profiles/onboarding-synthetic-v1.yaml and docs/requirements/cross-cutting.md require for both overlays, so the one shared transport schema serves both.
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the demo-domain edge and emulator lane these schemas admit in the Tier A demo scenario task (BGOW-001.107), and as the release-tail teardown observation in the FINAL task (BGOW-001.47), where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #6 The generated component-manifest schema at packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json supports the exact build/deployment-selected E2E or FULL profile and its matching overlay with the same five closed fields. Valid FULL active/inactive and E2E-selected controls pass; unknown, missing, duplicate, wrong-typed, wrong-profile and mismatched-overlay inputs are refused at their intended constraints, with no runtime fallback or global profile relaxation. The existing schema-validation and digest consumers are coherent in this candidate; the committed 38/29/9 E2E topology, manifests and selected E2E behavior remain unchanged. BGOW-001.81 remains the owner of the later 39/35/4 FULL topology and component-manifest activation.
- [ ] #7 The 136-row synthetic-full-v1 control plan is re-derived as a selected-FULL instance. Its schema accepts exact owner task IDs matching ^BGOW-001\.[0-9]{2,3}$, every row has the owner and selector declared by the accepted outstanding task graph, and generation verifies that each owner descends from every source producer named by that control's selected-FULL required-slot manifest. All 88 inherited IMPLEMENT rows add selected-FULL preconditions, and the 26 FULL_ONLY rows prove their admitted positive behaviour plus a canonical refusal mutation, absence of real or promotion capability and absence of a production claim instead of copying the parent disabled predicate. The 88 inherited IMPLEMENT and 26 FULL_ONLY rows have disposition IMPLEMENT; the 5 DISABLED_GATE and 17 PROMOTION_BLOCKED rows remain honest absence controls. The canonical 146-control inventory is machine-checkably bijective with the 136 selected rows plus exactly these 10 E2E-only exclusion records - SRV-021-C01, SRV-024-C01, SRV-025-C01, SRV-027-C01, SRV-031-C01, WAL-029-C01, WAL-030-C01, WAL-031-C01, WAL-032-C01, WAL-034-C01. Each exclusion binds the canonical row digest, source profile and exclusion reason; a missing or duplicate exclusion, an exclusion for a selected row, or substitution of a selected result for an exclusion fails generation. The E2E control plan and its schema differ from the base only in the canonical input-set digest, source-base commit and profile-digest values that the AC14 canon rebind regenerates.
- [ ] #8 The exact 114-row IMPLEMENT allocation is: BGOW-001.89 owns SRV-033-C01, SRV-033-C03; BGOW-001.93 owns WAL-035-C04; BGOW-001.101 owns SRV-028-C01, SRV-028-C02, SRV-028-C03; BGOW-001.105 owns SRV-024-C03, SRV-024-C04; BGOW-001.114 owns DAT-001-C05, SRV-029-C01, SRV-029-C02, SRV-029-C03, SRV-029-C05, SRV-033-C02, SRV-033-C04; BGOW-001.116 owns WAL-034-C02, WAL-034-C03, WAL-034-C04; BGOW-001.118 owns WAL-029-C02, WAL-029-C03, WAL-030-C02, WAL-030-C03, WAL-030-C04; BGOW-001.119 owns SRV-031-C02, SRV-031-C03, SRV-031-C04, SRV-031-C05; BGOW-001.120 owns WAL-032-C02, WAL-032-C03, WAL-032-C04, WAL-032-C05, WAL-032-C06; BGOW-001.121 owns SRV-026-C01, SRV-026-C02, SRV-026-C03, SRV-027-C02, SRV-027-C03; BGOW-001.125 owns WAL-031-C02; BGOW-001.126 owns WAL-031-C03; BGOW-001.127 owns DAT-002-C01, DAT-002-C02, DAT-002-C03, DAT-002-C04, DAT-002-C05, DAT-003-C01, DAT-003-C02, DAT-003-C03, DAT-003-C04, DAT-003-C05, SRV-001-C01, SRV-010-C01, SRV-010-C02, SRV-010-C03, SRV-010-C04, SRV-010-C05, SRV-010-C06, SRV-012-C01, SRV-012-C02, SRV-012-C03, SRV-012-C04, SRV-021-C07, SRV-022-C02, SRV-024-C02, SRV-025-C02, SRV-025-C03, SRV-029-C04, WAL-001-C01, WAL-006-C01, WAL-006-C02; BGOW-001.128 owns DAT-001-C01, DAT-001-C03, DAT-001-C04, DAT-001-C06, DAT-001-C07, OPS-001-C01, OPS-001-C02, SEC-001-C01, SEC-001-C02, SRV-033-C05; BGOW-001.133 owns SRV-021-C02, SRV-021-C03, SRV-021-C04, SRV-021-C08; BGOW-001.134 owns DAT-001-C08; BGOW-001.136 owns WAL-024-C01; BGOW-001.142 owns SRV-021-C05, SRV-021-C06, WAL-005-C01, WAL-005-C02, WAL-005-C03, WAL-006-C03, WAL-009-C01, WAL-009-C02, WAL-009-C03, WAL-013-C01, WAL-013-C02, WAL-017-C01, WAL-024-C02, WAL-028-C01, WAL-028-C02, WAL-028-C03, WAL-028-C04, WAL-036-C01, WAL-036-C02, WAL-036-C03, WAL-036-C04, WAL-036-C05; BGOW-001.146 owns WAL-017-C02; BGOW-001.147 owns SRV-022-C01, SRV-022-C03, SRV-022-C04, SRV-022-C05, SRV-022-C06, SRV-022-C07. Every selector is task/<exact-declared-owner>/control/<lowercase-control-id>/oracle-v1; the 22 absence rows use task/BGOW-001.45/control/<lowercase-control-id>/oracle-v1. A stale or mismatched owner, an owner preceding a declared source producer, a Done Run 1 owner substituted for the accepted remaining owner, a wrong selector or a copied E2E-disabled predicate fails generation.
- [ ] #9 A shared FULL control-execution kit reads the frozen accepted FULL control plan and the applicable validated FULL readiness record, resolves and captures every declared source slot from the producing task's real candidate execution, runs a pinned FULL predicate evaluator, exercises the canonical mutation as a can-fail proof and emits one immutable RFC 8785 JCS typed result with all eleven declared bindings to the exact candidate. It provides render-handoff and resolve-handoff operations for an append-only Backlog Done Final Summary carrier: each fenced record contains the exact single-line result bytes, selector, urn:sha256 digest and candidate, and resolution verifies the digest before parsing. A round-trip test covers one task carrying the maximum 30 records. Missing or invented slots, unexecuted predicates, false positives, altered bytes, wrong candidate/run/profile/plan/evaluator/manifest binding or E2E result substitution fail closed. Separate FULL predicate definitions and an execution adapter preserve scripts/contracts/control_domain_specs.py, control_evaluator.py and control_selftest.py byte-identically at the base.
- [ ] #10 Separate FULL-profile control-plan vectors and an oracle-regression corpus cover owner IDs, selectors, selected-FULL preconditions, all 26 admitted predicates, all 22 absence predicates, slot capture, mutation failure, content addressing and result binding; the E2E-bound vector and regression files differ from the base only in the values that the AC14 canon rebind regenerates. The coherent FULL readiness CTR-038 digest, foundation reproducibility manifest and every digest/provenance consumer are regenerated from the new bytes; this is an initial contract-producer handoff, and BGOW-001.137 regenerates the final readiness instance after all later contract artefacts while preserving this control-plan byte-for-byte. A stale digest or candidate-READY row without actual accepted task evidence remains ineffective. BGOW-001.45, .46 and .47 consume the frozen control plan and final accepted readiness lineage, and the E2E evidence lab remains unchanged.
- [ ] #11 A closed versioned data-inventory schema defines the machine-readable component identity, selected profile, data-governance controller/processor and transfer roles, data classes and identifiers, purpose/lawful-basis category, recipients, logical surface IDs and kinds, stores and backups, retention trigger/period, deletion and verification method, legal hold, subject-rights route, teardown surfaces and referenced artefacts. It contains no deployment controller-adapter or final resource binding; BGOW-001.128 joins each declared surface to the deployed resource and adapter. Valid active-component inventories pass; unknown, missing, duplicate, wrong-profile, dangling-reference, undeclared-store, unbounded-retention and inactive-component runtime inventories fail, with deterministic positive and negative fixtures.
- [ ] #12 A separate FULL variant of the android-qualification owner-lock schema is generated at packages/contracts/generated/implementation-locks/android-qualification-full-v1.schema.json for the unchanged owner path integration/mobile/android-qualification/locks/android-qualification-v1.lock.json, with profile_id synthetic-full-v1, execution_overlay SYNTHETIC_FULL_V1, owner_task BGOW-001.142, status ACCEPTED_QUALIFICATION_INPUT and assurance_claim NONE. It keeps baseline_versions_lock_sha256, toolchains_lock_sha256, source_inputs, native_locks, android_toolchain and android_sdk with their inherited rules; verifier_tools is exactly ADB and APKSIGNER whose binary digests equal BGOW-001.82 platform-tools and build-tools rows, while BUNDLETOOL remains only in the prohibited promotion AAB/Play flow. It removes run_id, release_run_context_lock_sha256, signer and static_assessment_tool; adds exact emulator and system-images;android-37.0;google_apis;x86_64 revision/package digests with abi x86_64; and constrains the runner to HARDWARE_ACCELERATED_KVM_EMULATOR on LINUX/AMD64 with KVM REQUIRED. No member references a run context. A run-bound, physical-class, MobSF, signer, hardware-assurance, missing-digest or post-build member is refused.
- [ ] #13 The three authored sites that pin the canonical input-set digest and source-base commit outside the generator - adapters/authentic-sources/scripts/contract_oracle.py, adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt and adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt - equal the canonical input-set digest, source-base commit and raw SHA-256 of baseline/test-profiles/onboarding-synthetic-v1.yaml this candidate generates. If the canonical inputs changed after they were written, this task rebinds exactly those three binding values in each file, including each corresponding equality expectation and changes nothing else there, and all prior test names and oracles of both adapters are retained.
- [ ] #14 Canon rebind: scripts/contracts/foundation.py sets SOURCE_BASE_COMMIT to the last commit that changed docs/, baseline/, .gitmodules or upstream at this task's base, CANONICAL_SNAPSHOT_SHA256 to the snapshot digest computed from it, PROFILE_SHA256 to the raw SHA-256 of baseline/test-profiles/onboarding-synthetic-v1.yaml and FULL_PROFILE_SHA256 to the raw SHA-256 of baseline/test-profiles/synthetic-full-v1.yaml, and every foundation output is rewritten only by foundation generate. Apart from this task's AC1-AC12 additions, each regenerated output differs from the base only in the canonical input-set digest, source-base commit and profile digest and the digests derived from them, which a recorded comparison against the base proves. Files that pin a regenerated value are rebound in value only: the onboarding-digest-bound-result-v1, onboarding-disabled-route-v1, onboarding-fixture-determinism-v1 and onboarding-success-path-v1 scenario files, integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json, the POLICY_DIGEST in integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/Canon.kt, the schema and lock digests in scripts/build/toolchains.lock.json, scripts/build/verify_lock.py, scripts/build/container-entrypoint.sh and scripts/build/test_g2_semantic_lab.py, and the canonical snapshot assertion in scripts/contracts/test_foundation.py. As in BGOW-001.129 (d0d4f63d), the offline MobSF assessment image manifest digest pinned in scripts/build/verify_lock.py, scripts/build/toolchains.lock.json and integration/release/release-candidate/release_candidate.py and the negative_case_id identities in scripts/release/SECURITY-EXIT.json are re-derived by executing their producers, never typed. No other byte of these files changes, all prior test names and oracles are retained, and the sealed-lane generated-output drift check passes on the exact candidate.
- [ ] #15 Preserve and revalidate the line-anchor rebind established by canonical commit 35389c370e80fbff6039bb81f89ecd4d3b8ea74d: in infra/observability/condition-ledger.tsv the anchors of R-STK-001 to R-STK-006 become exactly 1575-1587, 1589-1595, 1597-1606, 1608-1612, 1614-1620 and 1627-1632, and in infra/key-management/condition-ledger.tsv SPIRE-01 to SPIRE-06 become 1501 to 1504 and SPIRE-07 becomes 1511 to 1512, because 35389c370e80fbff6039bb81f89ecd4d3b8ea74d inserted two lines above them in docs/architecture/implementation-technology-stack.md. No other byte of either ledger changes and every canon_phrase_utf8_base64 value stays identical; for each of the 13 rows the bytes the new range addresses at this task's base equal the bytes the old range addressed at the parent of that canon commit, which a recorded check proves. OpsObservabilityTest.testLiveCanonAnchors passes with all 84 anchors, the OPS-KEYS ledger tests pass, and all prior test names are retained.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the five schema generators over the FULL canon the contract producer admitted, regenerate, and prove each schema still closed with its own negative fixture. Keep every E2E variant byte-identical apart from the AC14 canon-rebind values and prove the emulator input class cannot be written against a physical-hardware row. The locks themselves belong to the transport-lock, emulator-qualification and run-context tasks.

Carry the accepted .129 provenance handoff: regenerated FULL additions are covered by the existing foundation reproducibility manifest and its exact output cardinality. That reproducibility handoff covers packages/testkit/onboarding/manifests/foundation-reproducibility-v1.schema.json, packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json and the corresponding REPRODUCIBILITY_SHA256 binding in packages/testkit/onboarding/oracle/result/run-result.mjs. Preserve that consumer's validation behavior and all four E2E schemas apart from the AC14 canon-rebind values; no canonical input, profile selection, production assurance or later runtime-lock obligation changes, and only the AC14 reviewed source-base, canonical-input-set, parent-profile and FULL-profile identities and their derived bindings may change.

Produce the common five-field component-manifest schema with exact selected-profile/overlay constraints alongside the four runtime variants, using the current FULL component delta and preserving E2E-selected validation. Close its six declared canonical-delta registry/fixture/vector files and existing provenance outputs in the same producer commit. The two declared scripts/build component-registry files permit only the schema selection/validation compatibility, corresponding digest and required regression tests; the component registry membership, activation, manifest bytes, native-lock attribution, topology and existing E2E-selected behavior remain unchanged. Record the exact accepted schema and selection/validation handoff for BGOW-001.81, which performs the consumer topology change in its later commit. No consumer bypass or relaxation of an incompatible pinned schema; actual-root regeneration equality remains required. Keep scripts/contracts/control_domain_specs.py, scripts/contracts/control_evaluator.py and scripts/contracts/control_selftest.py byte-identical to the assigned base: their embedded source-digest consumers are outside this schema allocation.

Re-derive the complete selected-FULL control plan from the current canonical rows and accepted task allocation, including profile-aware inherited predicates, positive FULL-only predicates and honest disabled or promotion-blocked predicates. Add a separate FULL execution contract and vectors that collect real task source slots, execute the pinned predicate and mutation and emit the eleven-bound immutable result. Keep the original E2E evaluator, domain specifications and self-test bytes unchanged and the E2E plan and schema unchanged apart from the AC14 canon-rebind values by putting FULL-specific definitions and adaptation in separate sources. Regenerate the FULL readiness, vectors, regression and reproducibility digest closure together, and prove stale, misallocated-FULL_ONLY-owner, wrong-selector, cross-profile, missing-slot, unexecuted and mutation-insensitive inputs fail before recording the handoff to every producer and final consumer.

Freeze the accepted FULL control-plan, its schema, predicate specifications and execution contract at this task's candidate so later implementation evidence can bind one stable digest. Generate separate FULL-bound vector and regression files and keep the inherited E2E-bound files byte-identical apart from the AC14 canon-rebind values. Treat this task's readiness output as the coherent initial handoff; the final contract producer regenerates readiness after later contract artefacts without changing the frozen control plan. Emit only canonical allowlisted urn:sha256 result identifiers and make URI, digest, selector and exact-candidate handoff mandatory for each producer.

Publish the closed data-inventory schema and fixtures before component dossiers are materialised. Make control ownership generation verify source-producer ordering, and provide a digest-first append-only Done-record handoff that round-trips the maximum 30-control owner without changing automation or canonical evidence paths. First rebind the foundation to the current canon (AC14) and re-anchor the two line-anchored ledgers the same canon commit shifted (AC15), so the sealed gate is green before any FULL schema or control-plan change is judged.

Keep the existing release-tooling present-set assertions aligned with the five schemas added by this task: scripts/build/test_release_tooling.py may change only the two integer cardinalities, from 27 to 32 discovered schema kinds and from 24 to 27 binding-graph nodes (three added schemas carry binding edges). Retain both test names, every assertion, role-noun resolution and graph-alias behavior; no test is removed, skipped, relaxed or replaced with a dynamically self-derived expected count.

Close the existing E2E transport-schema consumer fixtures when AC1 adds the required coredns_image_manifest_sha256 member. The two declared infra/platform/local/fixtures transport-lock files remain negative fixtures: the placeholder remains schema-valid and fails for a zero digest, while the mismatched fixture remains schema-valid with nonzero digest fields and fails for its baseline mismatch. Preserve OWNER_ZERO_DIGEST, LOCK-PLACEHOLDER and LOCK-BASELINE assertions and all pre-existing test cases. In scripts/platform/test_lock_admission_runtime.py retain a hard thirteen-field cardinality rather than deriving the expected count from the schema, and make the README assertion reflect the resolved missing-CoreDNS-field obstacle. infra/platform/local/locks/README.md must distinguish that resolved schema omission from the remaining accepted-lock/runtime qualification constraints. Limit these four files to the new required member, cardinality and directly related current-obstacle wording/test alignment. No accepted transport lock, runtime producer, topology, provider binding or canonical document changes; the historical Done BGOW-001.05 record remains intact. Prove the narrow release and lock-admission tests before expensive repository gates, with no removed or weakened refusal coverage.

Close the remaining authored CoreDNS-schema-obstacle statement in scripts/platform/tls_matrix.py by changing only the TLS-30-BLOCKED reason to the absent accepted transport-lock instance. Preserve BLOCKED_ROWS membership, every TLS-30 predicate, the refusal prefix, coverage-map.json and condition-proof-report.md byte-for-byte; this task does not qualify or unblock row 30. Keep every existing test name, including the historical test_closed_twelve_field_lock_can_be_validated_in_memory_only name, while its hard expected count becomes thirteen. Preserve the README's old missing-CoreDNS-field statement as an explicitly attributed historical BGOW-001.05 obstacle and mark it resolved by BGOW-001.144, with a corresponding current-resolution assertion. Preserve verbatim the two still-current accepted-lock lifecycle/no-eventual-writer assertions and their README statements. No fixture or runtime lock gains an acceptance claim.

Close the existing disabled-capabilities source oracle over the component-registry selection point already introduced by AC6. In the declared DisabledCapabilitiesOracle.kt file change only the expected execution_overlays source expression from OVERLAY to SELECTED_OVERLAY. Preserve the conditional inactive-to-empty rule, every assertion and test name, the 38-row/29-active E2E topology and disabled ADP-QTSP/ADP-SCA NO_LOCKS behavior. Do not revert the registry to a hardcoded E2E overlay, alter runtime topology, activate disabled rows or change any fixture, canonical document or historical Done task. Prove the existing normal and mutation Kotlin tests in the sealed lane and demonstrate that a disposable mutation assigning a nonempty overlay to inactive rows is still rejected. Run this narrow consumer check before expensive full repository gates; this is compatibility closure for the existing selector, not a new capability or weakened acceptance.

Close the second authored generated-binding-graph present-set consumer in integration/release/release-candidate/test_release_candidate.py: change only its hard expected edge count from 24 to 27, matching this task's already declared graph expansion and scripts/build/test_release_tooling.py. Preserve the existing test name, all sibling assertions, release_candidate_pass false and REJECTED_UNRESOLVED_QUALIFICATION refusal; do not derive the expected count from the producer, change graph semantics, remove tests or grant qualification. Run the existing release-candidate unit suite before the sealed workload and expensive full gates. This exact integer alignment is the only permitted change in this added file.

Reopened after canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096. Retain every implemented schema, predicate, owner allocation, refusal and consumer behavior while re-deriving current input identities and their digest closure. AC12's generator constant and all generated Android qualification/positive-fixture outputs use the corrected published android-37.0 package identity in this candidate; this canonical rebind is not deferred to BGOW-001.82. Apart from that exact identity correction and required derived bindings, unchanged semantic content and all existing test names remain intact. All AC and DoD receive fresh exact-candidate validation and review; historical evidence is not current acceptance.

The three added paths close the release run-context baseline constant and its test expectation, and the offline mobile-assessment baseline guard, against the tracked baseline/versions.lock. Re-derive the assessment image and downstream digest/negative-case identities using their existing producers. Restore the live binding properties previously established by BGOW-001.143 and BGOW-001.129 in this one rebind, without claiming their historical PASS for this candidate. Its accepted output precedes BGOW-001.81 reacceptance, then BGOW-001.82, whose literal frozen-FULL-family AC9 remains unchanged. No duplicate foundation gate, canonical edit, security relaxation or later component implementation belongs to this task.

RP-03 current-canon recovery: apply AC13-14 to the one-paragraph APP-IOS erratum, preserving all intervening accepted FULL topology, SDK/module registrations, runtime behavior, semantic control allocations and every existing test property. Refresh the actual canonical source/snapshot identities and complete producer/consumer binding closure using existing generators and real image/security producers; no invented digests or historical PASS. The sole PoA machine-profile value correction is proof_of_age.replenishment.epoch_dependency_deadline.batch_request_ever_sent_ambiguous at onboarding-synthetic-v1.yaml:944, replacing stale24h shorthand with the already-authoritative single next-UTC-minute recovery window and server-invalidation-before-target-key-destruction rule. All other PoA values, interface semantics, validity gates and invalidation duties remain unchanged. Revalidate every retained AC/DoD on the new exact candidate. Existing historical Plan references describe completed changes, not instructions to roll back the current base. Record current-image identity and the binding-only comparison to this assigned base.

For this exact reviewed scalar erratum, rebind foundation.py PROFILE_SHA256 and the third parent-profile SHA value/equality expectations in the three AC13 adapter sites; generate the seven active-local-profile reference resources and two regression outputs in the added scope. Preserve scripts/contracts/control_domain_specs.py, control_evaluator.py and control_selftest.py byte-identically, as they have no static parent-profile binding to update. Record the exhaustive changed-versus-unchanged producer/consumer comparison against the assigned base, with no selected control/predicate/owner/evaluator change, no test removal or weakening and no remaining stale live binding. Re-derive image/security digests through their existing real producers, then perform fresh exact-candidate G1/B10/G2, retained AC/DoD and mandatory repository checks. If an unexpected changed output falls outside the declared scope, return that precise path to the manager for plan allocation; do not broaden scope silently.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 8
Worker branch: codex/bgow-001-144-attempt-8
Verification commands: make verify; git diff --check; foundation generator drift and reproducibility checks; existing targeted schema, FULL/E2E control, adapter, run-context, mobile-assessment and digest-consumer checks in the sealed build environment

Reopened for RP-03: the deterministic APP-IOS committed-credential replay erratum restores the unchanged CTR-026 and machine-profile single UTC-minute validity rule. Canonical source identities and their affected dependency closure require fresh exact-candidate acceptance; old PASS remains historical only.
Superseded task revision: ae57da690d24b58701842fd1d672f5b28058b859
Superseded task blob SHA256: 45c16300feb071630bb055f136bec5d92ef893ac8a85193399a1b67963391215
Superseded canonical snapshot: 0c5e127de3fa0252cdefa89cae527d64896ef9c6073788d12dfd26c40bbdd229
Superseded task archive: /home/vscode/bgow-scratch/evidence/recovery-20260926/rp03-reopening/BGOW-001.144.superseded.md

Immutable superseded evidence; not current completion:
`````text
Previous implementation notes:
Attempt: 8
Worker branch: codex/bgow-001-144-attempt-8
Verification commands: make verify; git diff --check; foundation generator drift and reproducibility checks; existing targeted schema, FULL/E2E control, adapter, run-context, mobile-assessment and digest-consumer checks in the sealed build environment

Execute exactly the committed BGOW-001.144 contract at this active checkpoint. P7 06734c79401aebea615e2229dd9994c7063bf8b9 has current semantic planning PASS in /home/user/bgow-scratch/evidence/canonical-correction/20260922/review/P7-FOLLOWUP-REVIEW-20260922.md SHA256 e2c37d8d99667a1a3675ae6054cc615530551efeee75a4eb7e745cafdaed93ee, following the full current-document P6 review. P7 validate and verify-automation passed. Last canonical commit is K 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096; API37/min29 and all product/trust/security semantics remain unchanged.

This is a fresh ordinary implementation of the bounded canonical identity/digest rebind over the current accepted source, not a replay of the old .144 tree. Preserve all intervening accepted work, including .81 FULL admission, .158 fixture ownership and .159 local-history fixes. All 77 declared scope entries remain the only writable source paths. Rebind generator inputs and every producer/consumer closure, including the corrected android-37.0 constant and its generated outputs, before freezing one sole-parent candidate. Do not edit canonical docs, baseline, automation, agent files, Backlog, upstream or .gitmodules. No .160 implementation belongs here.

Use the manifest /tmp/bgow-82-canonical-packet-20260922/affected-manifest-d18ea06.txt SHA256 60053f2c61e992d238cf738f1afaa0e6918dd95fb0c5fa7cf53e420a1593e427 as a search input; actual current producer outputs, the exhaustive consumer sweep and scope checks establish the changed/unchanged closure. No 48-path estimate is credited as proof. Every generated file comes from its producer; authored sites change only their required bindings. Preserve semantic FULL/E2E control content and all existing test names. AC15 retains the historical 35389c37 line-anchor obligation; K shifted no lines. AC12 is the closed schema/cross-task invariant; .82 owns later materialized SDK and verifier-tool pins, which must not be invented.

Normal host Claude authentication and the trusted project launch; all Git/build/image/scratch operations go through docker exec -u vscode in fa2385b377cb. Reuse the isolated physical worktree at /workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3; it currently contains clean accepted .159 candidate f379326cd0570d3ff2860b7190d13f632ad2622f. Verify it, then create the new branch from this actual active checkpoint; preserve the old branch. Do not mistake the old worktree HEAD for the assigned base. Worktrees are not prunable from the host Git view.

Keep evidence outside the repository under /home/vscode/bgow-scratch/evidence/BGOW-001.144/8/ and large scratch under /home/vscode/bgow-scratch. Do not put bulk builds in RAM/tmp or delete other agents' data. Existing pinned offline toolchain/image is the bootstrap, not an immutable claim about the rederived image. Report the exact resulting sealed image tag and ID, its real selection path and reproducibility/binding evidence so the root gate records the actual execution environment. Root owns the final full make verify once the candidate is frozen; do not duplicate that gate. Run the focused proof needed for all retained AC and this rebind, with full immutable command/exit/log-SHA evidence and honest limitations.

P7 nonblocking F5 disposition for successor BGOW-001.160: the exact reserved label literal is revalidation, as already committed on .81; its implementation and fresh review must confirm that literal. No plan or label edit is needed here. The task's earlier acceptance and notes below remain immutable superseded evidence only.

Preserved reviewed planning and superseded history:

Reopened/planned after canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096, under the user's standing authorization for all needed work. Exactly six package-name corrections preserve API37/min29 and all product/trust/security semantics. Historical PASS is not transferred to a new candidate.
Superseded task contract: d18ea06f45fd4a2239100f602946a29e07bd4d8c:backlog/tasks/bgow-001.144 - Add-the-FULL-transport-run-context-and-release-tail-schema-variants.md
Superseded task SHA256: 66452d84177cc6a79aca0e2ec1e11e97e6f13598f5fc077618cdd62163c9fe3a
Superseded task archive: /home/vscode/bgow-scratch/evidence/canonical-correction/20260922/plan/BGOW-001.144.superseded-d18ea06.md
Superseded canonical input-set digest: 1df902a4e93e5d17f5e7e3a0cc16b367b8f2f9379f24901a965d6f66f4a45eef
Superseded attempt: 7
Next attempt after reviewed planning checkpoint: 8

Immutable superseded evidence; not current completion:
````text
Previous notes:
Attempt: 7
Worker branch: codex/bgow-001-144-attempt-7
Planning checkpoint: 003f06c774186a3b89ad145b29a1dfdc2a040691
Planning review: PASS; Claude Opus5 high; bgow-144-transport-plan-review-20260920. P6-REPORT.md under /home/vscode/bgow-scratch/evidence/planning/20260920-bgow144-release-count-closure/bgow-144-transport-plan-review-20260920/. Zero blocking; exact delta and full affected consumer closure checked over retained P4 143-file semantic record. P6 clean make verify-automation and dispatch preflight PASS. No canonical/ownership/boundary change.
Prior candidate to preserve: ab3b174d36dcbac4fba3ab27a30a1d3b5af7005d, parent e5ba7df850e593d3b448a921a8588bf4a575210c. Rejected/unintegrated: sealed workload passed all Kotlin suites, including repaired disabled-capabilities, OPS-KEYS and84 observability anchors, then release-candidate had73/74 passing with sole stale edge-count24 versus27. Later gates not run; no final PASS and no prior-SHA result transfer.
Remaining delta: apply that exact prior candidate product diff to this checkpoint and change only the newly scoped release-candidate test hard expected edge count24 to27 in the last Plan paragraph. Preserve every other C6 product byte, all sibling assertions/test names, unresolved qualification refusal and prior fixes. No generation.
Previous finding areas: stale authored-consumer closure, including both edge-count tests and source oracle; hard cardinality oracles; real source-producer ancestry guard; authored reproducibility pin; direct/module import compatibility; AC15 actual Kotlin anchors. Compare all changed test properties with C6, with no removed or weakened cases. Latest bounded diagnosis and triage: /home/vscode/bgow-scratch/evidence/BGOW-001.144/6/bgow-144-implementation-a6/DIAGNOSIS-sealed-workload.md and ../manager/seventh-attempt-triage.md. Worker and reviewer independently swept edge-count/schema-kind consumers; no third consumer found.
Verification commands: first the existing release-candidate unit suite in supported direct mode; FULL control-execution unittest and smoke; python3 scripts/contracts/foundation.py check; python3 scripts/contracts/foundation.py test; python3 -m unittest -v scripts/contracts/test_foundation.py; make verify; git diff --check. Manager runs supported sealed ./scripts/build/run-target.sh verify before full expensive gates. Actual Kotlin OpsObservabilityTest.testLiveCanonAnchors and OPS-KEYS mandatory for AC15; Python mirror insufficient. Preserve the exact-C inactive-overlay negative proof obligation without out-of-scope committed test changes.
Verification coordination: freeze one clean non-merge child first and emit CANDIDATE_READY. Manager executes broad exact-candidate checks while a fresh independent reviewer evaluates source. No worker duplicate broad suite; no final PASS before all applicable checks succeed. Use PYTHONDONTWRITEBYTECODE=1 for Python commands so test imports do not contaminate the generated set; retain failures. Temporary copies and evidence live under /home/vscode/bgow-scratch, not /tmp.
Planning and source nonblocking dispositions: P5-N1 BGOW-001.81 must scope this oracle and scripts/build/component_registry.py for its later 39/35/4 topology switch, resolving its AC6 frozen-present-set constraint; carry to Final Summary. P5-N2 historic four-file paragraph governs its four files, later paragraphs govern TLS wording and the sixth oracle path; no contradiction. P4-N2 ext-distribution.md reference hygiene belongs to .45 next planning checkpoint. DAT-005 and the CoreDNS zone placement discrepancy remain canon-owner issues (operations.md:30 transport lock vs onboarding profile:113 run manifest); this task adds only the unambiguous image digest. TLS-30 reason wording is reviewed directly, stable failure prefix tested, no new prose-test requirement.
Successor handoffs for Final Summary: BGOW-001.85 owns real CoreDNS image-byte binding in Python transport_lock.py and Kotlin ProviderLock.kt resolved-digest allowlists with zero/mismatch refusal coverage. Generated-schema producers .44/.50/.131/.137/.82 need explicit cardinality-test ownership. .86 reviewer must include extra IP/URI/email/wildcard SAN and non-ASCII ordering refusals. Preserve data-inventory path and historical .144/.93 names. Plan binding count is27 edges (three extra edges from two FULL schemas). Eleven old digest hits only in historical Done .129 are inert evidence. Profile-name/SUC traceability and institutional risk owners are promotion/hygiene obligations.
Worker model: claude-opus-5; effort high; ponytail full. One implementation and candidate at a time. Quiet deterministic native observation; only actionable result/decision or declared deadline wakes manager. Implementation/proof deadline45minutes; manager gates initial wall budget3hours with explicit bounded triage before extension. Check/renew claim internally before expiry; no status/log polling via model. Background tasks use ToolSearch then blocking TaskOutput.
Evidence root: /home/vscode/bgow-scratch/evidence/BGOW-001.144/7/<agent-id>/ (bgow-devcontainer). Disposable copies: /home/vscode/bgow-scratch/copies/BGOW-001.144/7/<agent-id>/.
Additional Final Summary handoffs: P6-N1 name integration/release/release-candidate/test_release_candidate.py:357 alongside scripts/build/test_release_tooling.py for later generated-schema cardinality ownership (.44/.50/.131/.137/.82). C6-N1 preexisting present-anywhere source-literal oracle admits an inert constant decoy; BGOW-001.81 must address or explicitly retain that limitation with its already-required oracle/registry topology scope. P6-N2 the earlier four-file paragraph still governs only those files; later paragraphs govern added consumers, no contradiction.

Previous final summary:
Attempt: 7
Assigned base: 64393c7c66f3efad3c58a0f7e8e1021b18724179
Candidate commit: 42085ea3f3f3f9acfcf8ea17a03e6c986e982a60
Reviewed candidate: 42085ea3f3f3f9acfcf8ea17a03e6c986e982a60
Review verdict: PASS
Verification result: PASS
Integration commit: 42085ea3f3f3f9acfcf8ea17a03e6c986e982a60

Delivered the common transport CoreDNS digest contract, closed FULL transport/run-context/release-tail/Android/data-inventory variants, selected-profile component schema compatibility, FULL136-control plan and execution handoff, current-canon digest/anchor rebindings and complete generated provenance closure. Preserved the E2E topology and evaluator behavior, hard independent oracles and disabled/qualification refusals. All15AC and3DoD are satisfied for this task; later runtime qualification and human-executed surfaces remain with their declared owners.

Exact-candidate evidence (bgow-devcontainer fa2385b377cb): /home/vscode/bgow-scratch/evidence/BGOW-001.144/7/manager/gate-results.json and accepted-gate-evidence.json, with command arguments, environment/toolchain identity,117 recursive pins, timestamps, exits and SHA256 log bindings. All9 manager commands passed: focused release-candidate74/74, sealed workload, FULL control kit and contract smoke, foundation check650files, foundation test, full foundation111tests, make verify and diff check. Both sealed runs actually executed disabled-capabilities normal/mutation, OPS-KEYS condition-ledger and OpsObservabilityTest.testLiveCanonAnchors for all84 anchors; source ordering of its success marker independently confirmed. No result was transferred from an earlier candidate SHA. A7 active-checkpoint validation also passed.

Independent Claude Opus5 high final review: /home/vscode/bgow-scratch/evidence/BGOW-001.144/7/bgow-144-independent-review-a7/REVIEW.md; report SHA256 84f6ad558745d39c42549c701bd42df20f189424edb211138cdc372bb5a86f35. All15AC covered, zero blocking/outstanding candidate findings. Scope608paths within74 declarations;27 graph edges independently derived and a separate producer mutation failed at the intended count assertion. Implementer SUMMARY.md, narrow74-case suite and two causal refusal drives are in /home/vscode/bgow-scratch/evidence/BGOW-001.144/7/bgow-144-implementation-a7/. Prior inactive-overlay proof inputs were independently rebound by exact current-blob hashes, with real current-candidate sealed execution. This is procedural engineering acceptance, not certification or production approval.

Retained dispositions and successor constraints:
- BGOW-001.81 owns the later39/35/4 FULL topology. Its next plan must include scripts/build/component_registry.py and integration/qes/disabled-capabilities/src/main/kotlin/bg/openwallet/integration/disabledcapabilities/DisabledCapabilitiesOracle.kt, reconcile its AC6 frozen-present-set constraint, and address or explicitly retain the pre-existing present-anywhere source-literal/decoy limitation. This task preserves38/29/9 and disabled ADP-QTSP/ADP-SCA NO_LOCKS.
- BGOW-001.85 owns real CoreDNS image-byte binding in Python transport_lock.py and Kotlin ProviderLock.kt resolved-digest allowlists, including actual-image and zero/mismatch refusals. No transport lock or runtime qualification was accepted here. TLS-30 remains blocked; reason wording reviewed directly and stable failure-prefix tests preserved.
- Generated-schema producers BGOW-001.44/.50/.131/.137/.82 must scope both scripts/build/test_release_tooling.py and integration/release/release-candidate/test_release_candidate.py when counts change, plus scripts/contracts/test_foundation.py's exact byte-closure-fault membership set near2702 when closure-proof membership changes. Maintain hard independent expectations, test names and refusal coverage. The accepted current count is27 EDGES, not nodes: three added edges come from two FULL schemas; schema-kind count32. The later explicit Plan edge-count clause resolves the older noun without changing the contract.
- BGOW-001.45/.46/.47 consume the frozen FULL control-plan/schema/predicate/execution-contract digests and readiness lineage; source-owner tasks emit the eleven-bound immutable execution records and max30-control append-only Done handoff. BGOW-001.137 regenerates final readiness after later contract outputs without changing the frozen plan. DECLARED_ONLY_NOT_SATISFIED_G1 bindings still require actual evidence from their owners.
- BGOW-001.107/.47 own the human-executed demo-domain/emulator and final teardown surfaces explicitly deferred by AC5. BGOW-001.86 review must cover extra IP/URI/email/wildcard SAN and non-ASCII ordering refusals.
- BGOW-001.45 carries ext-distribution.md reference hygiene at its next planning checkpoint. DAT-005 dangling reference and CoreDNS zone placement (operations.md transport lock versus onboarding profile run manifest) remain canon-owner issues; only the unambiguous image digest was added. Profile-name/SUC traceability and institutional risk owners remain promotion/hygiene obligations. Preserve data-inventory path, historical .144/.93 names and immutable Done .05/.129 evidence; eleven old .129 digest occurrences are inert history.
- Prior four-file paragraph governs those original consumers; later Plan paragraphs explicitly govern TLS wording, the oracle and release count. No acceptance contradiction or extra requirement. No findings discarded.
````

Planning-review dispositions on 62e80b83b01043b0e3fdd1f33b3192ca10eaeada: F1 is assigned to manager-owned BGOW-001.160 between this rebind and BGOW-001.81; no fake source diff or direct Done path. F2 is closed by naming the historical line-anchor commit in AC15; all ranges, bytes and proof obligations are unchanged. F3: the independently confirmed affected manifest has 578 consumer paths, all covered by 77 scope entries. The earlier separate 48-path no-op estimate is not relied on as evidence; actual generation and the exhaustive consumer sweep establish changed versus unchanged bindings. F4: AC12 defines the closed schema and cross-task constraint, while BGOW-001.82 AC1 owns materialised SDK and ADB/APKSIGNER pins; pending owner-lock values are not fabricated.

Previous final summary:
Attempt: 8
Assigned base: e24c4affe5db5fa115a693ac67fc04c870e634f0
Candidate commit: a6ae96ba7a3d2ce464aa61dcb77db60580172886
Reviewed candidate: a6ae96ba7a3d2ce464aa61dcb77db60580172886
Review verdict: PASS
Verification result: PASS
Integration commit: a6ae96ba7a3d2ce464aa61dcb77db60580172886

Accepted the current-canon binding closure without changing selected-FULL control semantics, consumer behavior, test names or the intervening accepted topology. All 595 changed paths are within the 77 declared entries. Canonical source is 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096; API 37/minSdk 29 are unchanged and the published Android package identity is android-37.0. The generator, authored consumers, MobSF image and executed SECURITY-EXIT identities are coherent.

Manager evidence (devcontainer fa2385b377cb): /home/vscode/bgow-scratch/evidence/BGOW-001.144/8/manager/official-gates.json. make verify and diff-check succeeded on the exact source tree aa05f27521b9dfe1aa835f61ae5018a306594df1; main/candidate/image remained unchanged. Full verification log SHA-256 64fc6657cff80ac11927cb4a3443034050e201111168ea86729503ed536a2dbf. Sealed build image bgow-build-foundation:f61cb43a3b491e29fbb0fa71, manifest/ID sha256:7f0604685f4f972dfc0ac843d28905f984ffbf062cfea6f8bd49790da036de73. Scope log SHA-256 f14e693b5cb055b3fe294bce0a1951b095395d9f593faedcebbd448164097a63.

Independent Claude Opus 5/high assessment is retained at /home/vscode/bgow-scratch/evidence/BGOW-001.144/8/bgow-144-candidate-review-a8/REVIEW-pre-followup.md, SHA-256 dcc9f09b4db33408c82e576f1e1bb892f5fb0da842eee6128a94898b84bd19c2. Root read its full 15-AC map, two non-blocking findings, two contract judgements and four limitations. A later supplemental request did not execute because of the provider weekly limit; no supplemental result is claimed. The completed original assessment remains the independent review.

Reviewer L1/L2 are limits of the reviewer's own execution: root's completed full gate actually ran opsObservabilityTest (all 84 anchors), opsKeysTest, disabledCapabilitiesTest/MutationTest, both adp-reg/adp-idproof adapter and condition tasks, and the remaining affected consumers. This is executable Kotlin evidence, not the reviewer's Python mirror. For L3, the worker's clean committed-source 111-case foundation suite succeeded (log SHA-256 f752948428eb380bfbc073f25f47bc35d3ede527700ef3bab5b562a8359877e3); the reviewer independently regenerated/checked/tested the foundation and exercised causal refusal proofs. Its stopped 111-case run is not a success and is not represented as a root full-suite run. Worker final packet SHA-256 3da8c6c37e772a71e13060ebf171a984d3ace57ff4248d796015f7ce3ae5a2d9, in the sibling bgow-144-implementation-a8 evidence directory.

F1 retained as a non-blocking future-regression limitation in packages/testkit/control-execution/test_full_control_execution.py: tests derive the 30-record maximum from the implementation constant. At this source 30 succeeds, 31 fails, and removal of the limit fails independently. Bounded repeat-area triage: the required bound is proportionate and achievable, canonical meaning/ownership are unchanged, and the cause is a self-derived test expectation, not an actual current limit defect. No further rework or weakened requirement follows. A future eligible edit to these tests should assert literal 30/31. F2 retained in scripts/contracts/foundation.py and canonical-delta-contract-vectors-v1.json: generic schema refusal labels do not expose the oneOf branch cause; valid controls and intended refusals were independently confirmed. Future changes to those generators should distinguish classification from the observed diagnostic. Both findings remain here as their durable home.

J1 disposition: the original 38/29/9 wording describes the pre-.81 stage; the reviewed reopening contract preserves intervening .81 work. Measured topology is unchanged at 39/35/4 and no manifest is altered; no E2E rollback or new activation is claimed. J2 handoff: BGOW-001.82 must supply actual platform-tools/build-tools/emulator/system-image pins; BGOW-001.142 must bind those exact values in its qualification lock. Pattern-only schema fields are not accepted toolchain evidence. BGOW-001.160 precedes the separate .81 revalidation, then .82; .82's frozen FULL-family AC9 remains literal byte identity against its newly assigned base. No historical task verdict transfers to those candidates. Procedural engineering acceptance is not certification or production approval.
`````

Complete exact-P143-file semantic review found B1-B4; this reviewed plan repairs all reported deterministic authority summaries and allocates actual terminal cleanup to133/134/142. N1: immutable DEC017 five-field shorthand remains nonblocking; exact machine and45AC enforce six fields including candidate cut. N2: undefined DAT005 identifier removed without adding or dropping any data duty. Full prior report: /home/vscode/bgow-scratch/evidence/recovery-20260926/plan-0befd871/coordinator/report.md SHA256f386c6828d545a472221d600acbfead5f4e9e45c1101b3e8f6801483356ed217; historical BLOCKING is not current PASS. No new policy, control-owner change or source-scope expansion beyond the three explicitly added generated bindings. All earlier immutable superseded evidence remains historical.

The owner-authorized deterministic canonical-maintenance change also aligns only the proof_of_age expected-section SHA literal in scripts/check-docs (c93e1f8696896010e62c95ddf1d8453013095d7e554eda9c1466a6515bbff4c8 to 7cde9a419d89480bb8352196f7dafe32a6f903ee9e3b1f9a07bf21a5b75e6a66). Independent bounded analysis used the checker compact sorted JSON projection; restoring only the old944scalar in memory reproduces the old hash. Strict full-section equality, readable-subset and cross-field controls are unchanged; no two-hash acceptance or dynamic expected digest. This is already corrected canonical-maintenance input, not this task candidate work or permission to edit scripts/check-docs. Fresh independent review assesses this companion fixture and current source directly.
<!-- SECTION:NOTES:END -->
