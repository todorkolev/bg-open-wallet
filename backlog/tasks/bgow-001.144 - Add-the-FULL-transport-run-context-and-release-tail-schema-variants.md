---
id: BGOW-001.144
title: Add the FULL runtime schemas and control-execution contracts
status: To Do
assignee:
  - '@bgow-144-rebind-opus55-a10-20260926'
created_date: '2026-09-09 09:04'
updated_date: '2026-09-27 22:24'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.129
  - BGOW-001.162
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
- [ ] #5 This task delivers no surface of its own; during the pre-INDEX Tier A segment of the single final campaign walkthrough, its human-facing demonstration is the schema-admitted demo-domain edge and emulator lane executed by BGOW-001.107, which the reviewer confirms. It does not require the post-teardown observation: BGOW-001.47 AC6 owns that later demonstration against actual accepted roots and archive after cutover. One automated smoke drive over this task's own outputs is part of the declared verification.
- [ ] #6 The generated component-manifest schema at packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json supports the exact build/deployment-selected E2E or FULL profile and its matching overlay with the same five closed fields. Valid FULL active/inactive and E2E-selected controls pass; unknown, missing, duplicate, wrong-typed, wrong-profile and mismatched-overlay inputs are refused at their intended constraints, with no runtime fallback or global profile relaxation. The existing schema-validation and digest consumers are coherent in this candidate; the committed 38/29/9 E2E topology, manifests and selected E2E behavior remain unchanged. BGOW-001.81 remains the owner of the later 39/35/4 FULL topology and component-manifest activation.
- [ ] #7 The 136-row synthetic-full-v1 control plan is re-derived as a selected-FULL instance. Its schema accepts exact owner task IDs matching ^BGOW-001\.[0-9]{2,3}$, every row has the owner and selector declared by the accepted outstanding task graph, and generation verifies that each owner descends from every source producer named by that control's selected-FULL required-slot manifest. All 88 inherited IMPLEMENT rows add selected-FULL preconditions, and the 26 FULL_ONLY rows prove their admitted positive behaviour plus a canonical refusal mutation, absence of real or promotion capability and absence of a production claim instead of copying the parent disabled predicate. The 88 inherited IMPLEMENT and 26 FULL_ONLY rows have disposition IMPLEMENT; the 5 DISABLED_GATE and 17 PROMOTION_BLOCKED rows remain honest absence controls. The canonical 146-control inventory is machine-checkably bijective with the 136 selected rows plus exactly these 10 E2E-only exclusion records - SRV-021-C01, SRV-024-C01, SRV-025-C01, SRV-027-C01, SRV-031-C01, WAL-029-C01, WAL-030-C01, WAL-031-C01, WAL-032-C01, WAL-034-C01. Each exclusion binds the canonical row digest, source profile and exclusion reason; a missing or duplicate exclusion, an exclusion for a selected row, or substitution of a selected result for an exclusion fails generation. The E2E control plan and its schema differ from the base only in the canonical input-set digest, source-base commit and profile-digest values that the AC14 canon rebind regenerates.
- [ ] #8 The exact 114-row IMPLEMENT allocation is: BGOW-001.89 owns SRV-033-C01, SRV-033-C03; BGOW-001.93 owns WAL-035-C04; BGOW-001.101 owns SRV-028-C01, SRV-028-C02, SRV-028-C03; BGOW-001.105 owns SRV-024-C03, SRV-024-C04; BGOW-001.114 owns DAT-001-C05, SRV-029-C01, SRV-029-C02, SRV-029-C03, SRV-029-C05, SRV-033-C02, SRV-033-C04; BGOW-001.116 owns WAL-034-C02, WAL-034-C03, WAL-034-C04; BGOW-001.118 owns WAL-029-C02, WAL-029-C03, WAL-030-C02, WAL-030-C03, WAL-030-C04; BGOW-001.119 owns SRV-031-C02, SRV-031-C03, SRV-031-C04, SRV-031-C05; BGOW-001.120 owns WAL-032-C02, WAL-032-C03, WAL-032-C04, WAL-032-C05, WAL-032-C06; BGOW-001.121 owns SRV-026-C01, SRV-026-C02, SRV-026-C03, SRV-027-C02, SRV-027-C03; BGOW-001.125 owns WAL-031-C02; BGOW-001.126 owns WAL-031-C03; BGOW-001.127 owns DAT-002-C01, DAT-002-C02, DAT-002-C03, DAT-002-C04, DAT-002-C05, DAT-003-C01, DAT-003-C02, DAT-003-C03, DAT-003-C04, DAT-003-C05, SRV-001-C01, SRV-010-C01, SRV-010-C02, SRV-010-C03, SRV-010-C04, SRV-010-C05, SRV-010-C06, SRV-012-C01, SRV-012-C02, SRV-012-C03, SRV-012-C04, SRV-021-C07, SRV-022-C02, SRV-024-C02, SRV-025-C02, SRV-025-C03, SRV-029-C04, WAL-001-C01, WAL-006-C01, WAL-006-C02; BGOW-001.128 owns DAT-001-C01, DAT-001-C03, DAT-001-C04, DAT-001-C06, DAT-001-C07, OPS-001-C01, OPS-001-C02, SEC-001-C01, SEC-001-C02, SRV-033-C05; BGOW-001.133 owns SRV-021-C02, SRV-021-C03, SRV-021-C04, SRV-021-C08; BGOW-001.134 owns DAT-001-C08; BGOW-001.136 owns WAL-024-C01; BGOW-001.142 owns SRV-021-C05, SRV-021-C06, WAL-005-C01, WAL-005-C02, WAL-005-C03, WAL-006-C03, WAL-009-C01, WAL-009-C02, WAL-009-C03, WAL-013-C01, WAL-013-C02, WAL-017-C01, WAL-024-C02, WAL-028-C01, WAL-028-C02, WAL-028-C03, WAL-028-C04, WAL-036-C01, WAL-036-C02, WAL-036-C03, WAL-036-C04, WAL-036-C05; BGOW-001.146 owns WAL-017-C02; BGOW-001.147 owns SRV-022-C01, SRV-022-C03, SRV-022-C04, SRV-022-C05, SRV-022-C06, SRV-022-C07. Every selector is task/<exact-declared-owner>/control/<lowercase-control-id>/oracle-v1; the 22 absence rows use task/BGOW-001.45/control/<lowercase-control-id>/oracle-v1. A stale or mismatched owner, an owner preceding a declared source producer, a Done Run 1 owner substituted for the accepted remaining owner, a wrong selector or a copied E2E-disabled predicate fails generation.
- [ ] #9 A shared FULL control-execution kit reads the frozen accepted FULL control plan and the applicable validated FULL readiness record, resolves and captures every declared source slot from the producing task's real candidate execution, runs a pinned FULL predicate evaluator, exercises the canonical mutation as a can-fail proof and emits one immutable RFC 8785 JCS typed result with all eleven declared bindings to the exact candidate. It provides render-handoff and resolve-handoff operations for an append-only Backlog Demo Pending or Done Final Summary carrier: a Demo Pending record is an exact staged engineering handoff only, never human-demo PASS, and the later Done checkpoint preserves those bytes; each fenced record contains the exact single-line result bytes, selector, urn:sha256 digest and candidate, and resolution verifies the digest before parsing. A round-trip test covers one task carrying the maximum 30 records. Missing or invented slots, unexecuted predicates, false positives, altered bytes, wrong candidate/run/profile/plan/evaluator/manifest binding or E2E result substitution fail closed. Separate FULL predicate definitions and an execution adapter preserve scripts/contracts/control_domain_specs.py, control_evaluator.py and control_selftest.py byte-identically at the base.
- [ ] #10 Separate FULL-profile control-plan vectors and an oracle-regression corpus cover owner IDs, selectors, selected-FULL preconditions, all 26 admitted predicates, all 22 absence predicates, slot capture, mutation failure, content addressing and result binding; the E2E-bound vector and regression files differ from the base only in the values that the AC14 canon rebind regenerates. The coherent FULL readiness CTR-038 digest, foundation reproducibility manifest and every digest/provenance consumer are regenerated from the new bytes; this is an initial engineering handoff only; if this task is Demo Pending, it may be read solely for ordinary downstream engineering and provisional RC materialization, never as effective READY or INDEX/FINAL evidence. BGOW-001.137 regenerates final readiness after the later contract artefacts while preserving this control-plan byte-for-byte. A stale digest or candidate-READY row without actual accepted task evidence remains ineffective. BGOW-001.45, .46 and .47 consume the frozen control plan and final accepted readiness lineage, and the E2E evidence lab remains unchanged.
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

Freeze the accepted FULL control-plan, its schema, predicate specifications and execution contract at this task's candidate so later implementation evidence can bind one stable digest. Generate separate FULL-bound vector and regression files and keep the inherited E2E-bound files byte-identical apart from the AC14 canon-rebind values. Treat this task's readiness output as the coherent initial engineering handoff; when this task is Demo Pending it may be read only for ordinary downstream engineering and provisional RC materialization, never as effective READY or INDEX/FINAL evidence. The final contract producer regenerates readiness after later contract artefacts without changing the frozen control plan. Emit only canonical allowlisted urn:sha256 result identifiers and make URI, digest, selector and exact-candidate handoff mandatory for each producer.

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

The control-result carrier may be read from a Demo Pending predecessor only for exact candidate/review-bound engineering work; it remains staged and cannot satisfy the final evidence index or any human-demo AC until that owner has passed the final walkthrough and reached Done.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 13
Worker branch: codex/bgow-001-144-attempt-13
Assigned plan commit P: e448f7a8d6435cc9f47d1c76b99217632a439a9e
Verification commands: `git diff --check`; `automation/bin/swarm verify-candidate BGOW-001.144 --base A13 --candidate C13`; focused AC9/AC10 handoff and readiness tests with unmutated controls and can-fail mutations; the declared foundation, reproducibility, sealed Kotlin, and actual image/security producer checks. The main manager owns `make verify` after a fresh exact-C PASS.

Rework from attempt 9: C9=f97c625c9c793ae651d999ab6797154e0fc7e5b3 remains unintegrated. Independent verdict: REWORK, 2 BLOCKING and 1 NON-BLOCKING. Review report: `/home/user/bgow-scratch/evidence/BGOW-001.144/9/bgow_144_a9_review/REVIEW.md` (SHA-256 `dbf64583c2a71e20df7d3d32873971c86d951609b4a8b7cca047b779687809f9`); evidence directory `/home/user/bgow-scratch/evidence/BGOW-001.144/9/bgow_144_a9_review/`. Worker report: `/home/vscode/bgow-scratch/evidence/BGOW-001.144/9/bgow-144-rebind-opus55-a9-20260926/REPORT.md`.

- R1 BLOCKING, AC9: handoff resolution must validate the complete typed result and exact declared source set. Reject missing/invented slots, unknown members, wrong schema version, changed manifest/derived decision even when content digests are recomputed.
- R2 BLOCKING, AC9/AC10: validate FULL readiness contents and bindings before execution. Reject empty contract inventory, stale CTR-038 artifact digest, or wrong source base; none may produce PASS.
- R3 NON-BLOCKING: the maximum-30-record round-trip test currently uses four owners. Align its body to the one-task owner in BGOW-001.127 and a literal count of 30.

Repeat-review areas to provide to the next reviewer: AC9/AC10 refusal-oracle enforcement; owner-specific hard cardinality and test discrimination for the 30-record round trip. Both repeat prior-review areas. Keep the reviewed Plan and scope80 unchanged; preserve all unrelated tests and the E2E control sources.

Repeated-finding cause assessment: prior proofs exercised stale-digest refusal and the generic record limit, but did not mutate a validly re-digested malformed handoff/readiness body through the actual resolution and file-reading paths. The validators therefore established integrity bindings without enforcing the required typed source set and readiness evidence relationships. In attempt 10, establish a passing control first, then mutate one semantic property at a time and recompute all relevant content digests so the intended refusal is reached. The 30-record test must carry exactly BGOW-001.127's records and retain a literal expected count of 30.

Recovery plan review at 92cdc89575165c65750677d6eb89f4f68cad2d6b returned PASS; non-blocking finding backlog/README.md:5 incorrectly says the populated ledger is empty. Disposition: outside BGOW-001.144 scope; defer to an explicit maintenance follow-up after the campaign, with no dispatch impact.

Review of attempt 11: C11=c63cf4bd20bc07084a5a49cf933b3ec2e7f4ebd5 remains unintegrated. Independent verdict: REWORK, 1 BLOCKING, 0 NON-BLOCKING. Report: /home/user/bgow-scratch/evidence/BGOW-001.144/11/bgow_144_c11_review/REVIEW.md (SHA-256 1bed8ae66bfdbba4a821a0d2dedccd21e276cf5dc38521c29fc24566bd4afd43).

- R2 BLOCKING, AC9/AC10, repeat: after a passing control, four digest-recomputed readiness mutations passed through raw and default-file paths: substitute CTR-036 artifact or admission-schema references for CTR-038; alter CTR-038 domain-fixture digest; mark disabled CTR-041 READY/active. `_validate_readiness` checks references individually but omits joins to independent admission vectors, domain-fixture evidence and disabled-control disposition. The prior empty-inventory, stale-artifact-digest and wrong-source-base cases now refuse.
- Repeat-area disposition: R2 repeats the previous AC9/AC10 readiness-binding area; previous R1 complete handoff/source-set cases are addressed; R3 is addressed with BGOW-001.127's exact 30 controls and literal cardinality.

Bounded repeated-finding triage after exact C11 review: (1) Proportionate: yes; AC9/AC10 require coherent evidence-bound readiness and fail-closed execution, while the synthetic profile makes no production claim. (2) Ownership overlap: no; `.144` owns the declared `packages/testkit/control-execution` consumer/validator; `.137` owns later final-readiness generation, which does not own runtime binding enforcement. (3) Canonical-document cause: no; AC9/AC10 and `docs/delivery/onboarding-implementation-plan.md` require profile/digest-bound readiness and say candidate READY is not accepted automatically; no contradictory requirement was found. (4) Achievable: yes; the canonical admission vectors, contract rows, referenced artifacts and existing domain evidence provide independent expected bindings, and exact-C controls reproduced four false-positive mutations. (5) Conclusion: genuine implementation defect in the already reviewed scope. Preserve P, Plan, AC/DoD and all 80 scope entries; join artifact/schema/domain/disposition fields to their existing evidence authorities, with passing controls and recomputed-digest refusals through raw and default-file execution.

Checkpoint sequencing: this Rework checkpoint records Attempt 12; `validate_active_checkpoint` requires the next active checkpoint A13 to record Attempt 13 from this durable parent. No candidate is based on an Attempt-12 checkpoint.

Manager gate blocker 2026-09-27: C13 is integrated and independent review PASS, but devcontainer make verify exits at :attest-e2e:attestTest because the unchanged test TLS certificate expires 2026-09-24 while JVM validation uses actual 2026-09-27. This path is outside this task's 80-entry scope. Follow-up BGOW-001.162 fixes the isolated fixture; no .144 scope or plan changes.
<!-- SECTION:NOTES:END -->

## Comments

<!-- COMMENTS:BEGIN -->
created: 2026-09-27 02:49
---
C13 is integrated and independently reviewed, but manager make verify failed on the unchanged, out-of-scope attestation TLS fixture: Canon.now=2026-08-24T12:00:05Z makes tlsCerts expire 2026-09-24; current system date is 2026-09-27. See /home/user/bgow-scratch/evidence/BGOW-001.144/13/manager/make-verify-devcontainer.log (SHA-256 43dd410ba221386c5f31403298dd7cb32d562fd41c07878911292eb91a143b3b). Preserve C13 and the fixed 80-path plan; unblock only after BGOW-001.162 repairs the separate test fixture and the current full gate passes.
---

author: Codex manager
created: 2026-09-27 22:24
---
Recovery 2026-09-27: attempt 13 C13=bcc9dcab8491ae2feda1e4e85a894f0b0bec6d1d received independent PASS and is integrated, but it cannot close the current contract because commits 12422c9b, 8a5cdbfe, 01b84bc1 and b0332755 changed this task after C13: BGOW-001.162 became a dependency, AC5 now belongs to the single final walkthrough, and the control-result handoff explicitly distinguishes Demo Pending engineering from human/INDEX/FINAL evidence. BGOW-001.162 is now Demo Pending after exact-C make verify PASS. Reopen for a fresh clean P and attempt 14; preserve current requirements and declared scope. Carry the prior review areas (AC9/AC10 evidence joins and exact 30-record owner cardinality); C13's code findings were closed, but all current obligations require exact-candidate proof.
---
<!-- COMMENTS:END -->
