---
id: BGOW-001.129
title: >-
  Materialize the SYNTHETIC_FULL_V1 shared contracts, policy model and testkit
  foundation
status: Done
assignee:
  - claude-opus-high
created_date: '2026-09-09 00:57'
updated_date: '2026-09-10 21:29'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.143
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
  - BGOW-001.62
  - BGOW-001.80
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-policy.md
  - docs/components/pkg-testkit.md
  - docs/architecture/interfaces.md
  - docs/components/adp-reg.md
  - docs/components/adp-idproof.md
  - docs/architecture/data-and-events.md
  - docs/architecture/implementation-technology-stack.md
  - docs/components/ops-platform.md
  - docs/delivery/onboarding-implementation-plan.md
modified_files:
  - packages/contracts
  - packages/policy-model
  - packages/testkit
  - scripts/contracts
  - >-
    adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt
  - adapters/authentic-sources/scripts/contract_oracle.py
  - >-
    adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt
  - scripts/build/component_registry.py
  - scripts/build/verify_lock.py
  - scripts/build/toolchains.lock.json
  - scripts/build/container-entrypoint.sh
  - scripts/build/test_g2_semantic_lab.py
  - integration/release/release-candidate/release_candidate.py
  - >-
    integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json
  - >-
    integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/Canon.kt
  - scripts/release/SECURITY-EXIT.json
parent_task_id: BGOW-001
type: task
ordinal: 129000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every FULL execution contract a later task consumes exists as generated, reviewed shared source before its first dependent hermetic build: the generator's canonical source base advances from the Run 1 commit to the accepted FULL canon, the FULL branches of the generated contract profiles and the FULL policy-model outputs and control-plan derivation are produced by regeneration, and the shared-root ownership declarations every later Run 2 file needs exist.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-015; SUP-001; SEC-001; DAT-001; DAT-002
acceptance_ids: ACC-014; ACC-032; ACC-036; ACC-041
contract_ids: CTR-003; CTR-004; CTR-005; CTR-009; CTR-018; CTR-019; CTR-020; CTR-008; CTR-010; CTR-011; CTR-015; CTR-024; CTR-026; CTR-027; CTR-028; CTR-030; CTR-031; CTR-032; CTR-033; CTR-034; CTR-035; CTR-037; CTR-038; CTR-039; CTR-040
component_ids: PKG-CONTRACTS; PKG-POLICY; PKG-TESTKIT; ADP-REG; ADP-IDPROOF
journey_ids: J-09; J-11; J-12; J-14; J-15; J-17; J-18; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The generator's canonical source base advances from the Run 1 source-base commit to the accepted FULL canon commit, and every literal that bound the old base moves with it in the same candidate: the source-base commit, the canonical-input-set digest, the record and upstream-gitlink cardinalities and the generator's own tests. The new canonical descriptor contains baseline/test-profiles/synthetic-full-v1.yaml and the current baseline/versions.lock bytes, and a test proves the generator still refuses to produce output when the descriptor and its declared digest disagree The exact adapter consumer allocation is limited to the existing canonical-input-set digest, source-base commit, onboarding-profile SHA-256 and canonical-contract-row SHA-256 binding values in adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt, the corresponding fixture binding values in adapters/authentic-sources/scripts/contract_oracle.py, and the corresponding binding values in adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt. Only existing default and matching comparison literals for those four fields may be re-derived; correct values stay unchanged, including the CTR-004 row digest when its source row is unchanged. Those values move with their authoritative generated CTR-003/CTR-004 profile bindings in this candidate; every other adapter behavior, fixture value, validator, test oracle and capability remains unchanged by this allocation. The existing actual-envelope published-schema checks and wrong-binding refusals remain required; functional FULL component changes stay with their existing owners.
- [x] #2 Every generated artefact under packages/contracts, packages/policy-model and packages/testkit equals its generator's output over that advanced base, every generated owner/task attribution and embedded canonical-input digest is re-derived rather than hand-edited, and the bytes of profiles whose canon did not change stay byte-identical
- [x] #3 The generated contract profiles carry the FULL execution disposition of CTR-005, CTR-008, CTR-009, CTR-010, CTR-011, CTR-015, CTR-024, CTR-026, CTR-027, CTR-028, CTR-030, CTR-031, CTR-032, CTR-033, CTR-034, CTR-035, CTR-037, CTR-038, CTR-039 and CTR-040 exactly as docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and docs/architecture/data-and-events.md define their owner, peer, data and failure rows; each disposition is produced by regeneration, never by editing a flag, and the SYNTHETIC_E2E_V1 disposition of the same contract is unchanged
- [x] #4 scripts/contracts/ownership_specs.py declares every non-generated shared-root file Run 2 adds under packages/contracts, packages/policy-model and packages/testkit; a shared-root file added without a declaration is refused as drift, and that refusal is demonstrated
- [x] #5 This task delivers no surface of its own; its result becomes human-visible as the mailbox, operator-portal and provider-registry flows built on these contracts in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [x] #6 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, no test name is removed or weakened, and a negative check proves the generator still fails when one canonical input byte changes
- [x] #7 Every existing first-gate consumer of regenerated output bytes is closed in this same candidate within the following exact binding-only allocation: scripts/build/component_registry.py may re-derive only its component-manifest schema digest; scripts/build/verify_lock.py may re-derive only its toolchains-schema digest, two mobile request/result schema digests and repository-owned MobSF image manifest digest; scripts/build/toolchains.lock.json may re-derive only those two mobile schema digest fields and the derived image manifest field; scripts/build/container-entrypoint.sh and scripts/build/test_g2_semantic_lab.py may change only their existing toolchains-lock digest literals; integration/release/release-candidate/release_candidate.py may re-derive only its existing repository-owned MobSF image manifest digest literal; integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json may re-derive only the existing seven referenced generated release-schema digest values; integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/Canon.kt may re-derive only POLICY_DIGEST from its existing compiled RP-disclosure-policy output. scripts/release/SECURITY-EXIT.json may change only negative_case_id values whose exact existing fixture bytes change, independently re-derived rather than copied from a failure; preserve all 54 rows, every other field, fixture builder, expected refusal, validator and deletion oracle. Rebuild and independently verify the repository-owned MobSF image over the exact regenerated schemas while preserving its upstream parent/version, Dockerfile, command, policy, configuration, rules and all six toolchain rows. Prove the complete producer-to-consumer bindings with valid positive controls and intended-reason corrupt-input refusals, including the whole security record. No test removal, skip, weakening, control-path change, unrelated value or functional adapter/integration change is permitted by this allocation; new FULL release-tail/transport variants remain with .144.
- [x] #8 Separate SYNTHETIC_FULL_V1 contract-readiness and implementation-control-plan instances are generated under the existing readiness/control-plan roots from the current canonical inputs. The FULL readiness instance covers CTR-001 through CTR-044 exactly once with the selected profile, source/snapshot and contract-row bindings, effective FULL execution dispositions, owner and reviewer-role attribution, compatibility result and immutable passing candidate contract-test evidence; the control plan carries the applicable canonical atomic-control, owner, oracle and expected-evidence join. FULL-admitted boundaries have their own positive and negative contract evidence and cannot reuse E2E no-route results. The generated schemas, instances, CTR-020 artifact reference and in-scope readiness/selection validators agree on the explicitly selected profile; runtime fallback, missing or duplicate rows, wrong-profile or stale bindings and invocation of a disabled contract are refused, each proved with a valid control and an intended-site negative. Generated READY is candidate readiness only: effective READY additionally requires fresh PASS on the exact candidate and the evidence-bearing Done commit, both external to the generated artifacts; no future review or self-referential candidate claim is fabricated. E2E execution dispositions, permitted behavior and refusal oracles are preserved while every changed source/profile/row/artifact binding is re-derived under AC1 and AC2. The accepted instances and their exact digests/lineage are the inputs to BGOW-001.46 and the final join verified by BGOW-001.47.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Advance the generator's canonical source base to the accepted FULL canon commit and move every literal that bound the old base in the same candidate. Run every contract, policy-model and testkit generator over that base and commit its output. Add the FULL branch of each contract profile from docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and the FULL aggregate/transition tables of docs/architecture/data-and-events.md, leaving the E2E branch untouched, and extend the shared-root ownership allowlist. Prove the generator fails on a changed canonical byte. The release-tail and transport schema variants are produced by the following task. Close the existing CTR-003/CTR-004 adapter consumers of the advanced canonical-input-set digest and source-base commit within the exact three-file binding-only allocation. Preserve the independent schema validators, existing positive/negative checks, E2E behavior, and all non-binding adapter/fixture bytes; do not defer a producer-created mandatory gate failure to a later component task. Close all existing profile/contract-row binding fields and the exact first-gate schema/policy/image/lock/negative-fixture digest consumers listed in AC7 in the same candidate, preserving their behavior and rejection oracles. Select the source base from the last actual canonical-input change as the existing foundation lineage rule defines; an attempt-only checkpoint must not create needless regenerated output drift. Prove existing E2E consumers remain valid after re-derivation; .144 still owns new release-tail and transport variants. Materialize separate FULL contract-readiness and control-plan instances alongside the regenerated E2E instances, derive all selected-profile rows and their actual evidence from the current canonical sources, and close the generated schemas, CTR-020 artifact reference and in-scope selection/readiness validators. Preserve E2E semantics while regenerating changed bindings. Prove profile separation, complete joins and intended refusals without treating generated candidate READY as an already-issued independent review or Done state. Hand off exact accepted instance paths, digests and lineage to the manager and BGOW-001.46/BGOW-001.47.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-129-attempt-2
Verification commands: python -B scripts/contracts/foundation.py check && make verify && git diff --check; complete FoundationTests and task-specific regressions, output smoke, binding controls and intended-site mutation proofs.

Previous attempt review areas: deterministic certificate fixture time and complete FoundationTests evidence. Superseded candidate 9617b658f5af5a772e58f12d48ed0672382a89db remains unintegrated; independent exact-candidate REWORK report SHA256 b1e56213cf42c81b140f6e6954a654f93dad23d63b2e3007fc81670f71596e4c. The sealed make verify and actual-root foundation check passed; the full FoundationTests suite fails because OpenSSL verifies frozen synthetic certificates against the wall clock. Repair this in-scope test-time defect without changing frozen certificate windows, production validation, canonical requirements or the reviewed planning contract. Preserve positive chain and CRL validation and explicit not-yet-valid and expired refusals. Carry forward the existing implementation after independently verifying the manager delta assessment; this is normal first rework, not a planning change.

Preserve nonblocking category-specific provider dispatch coverage for existing home BGOW-001.105 AC1/AC2; BGOW-001.131 and BGOW-001.106 own subsequent receiver and operator exercises. Record this home in eventual Final Summary. Full previous review and prior task Notes remain immutable in Git and the preserved review evidence. Main stays at this new task-only checkpoint until fresh exact-candidate review passes.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 2
Assigned base: a3f871f97d695061c85e8cc38dffdcfeebbf3783
Candidate commit: d0d4f63d93b9f09c4a0aaf1cd054cec28da48e29
Reviewed candidate: d0d4f63d93b9f09c4a0aaf1cd054cec28da48e29
Review verdict: PASS
Verification result: PASS
Integration commit: d0d4f63d93b9f09c4a0aaf1cd054cec28da48e29

Materialized the current SYNTHETIC_FULL_V1 contract/policy/testkit foundation: separate FULL readiness/control-plan instances; all 44 contracts once, 40 candidate-ready and four disabled; 114 replayable domain cases across six newly routed boundaries; selected-profile standards E2E16/FULL20; exact canonical and first-gate schema/policy/lock/image/security consumer bindings; exact shared-root ownership declarations preserving all17 existing .52 conformance files. Canonical source is f5b6d1cb0c83e6c2a8808a4fd5445a465e593660, descriptor261 records, digest14a1c5fad6d70c0e0691b873b90be0b6682927c0f16ece04a0c8b60770d4f9a3. Generated READY is candidate-only; the external review and this evidence-bearing Done state establish effective task readiness, never production/conformity approval.

Review wording/coverage observations retained here: schema-valid semantic negatives include duplicate/reordered sequence and inadmissible transitions; stale canonical-row binding is correctly refused by the schema and is not described as semantic-layer evidence. For unchanged-canon E2E profiles, behavior/dispositions are preserved while required source/profile/output bindings and the added FULL block change; literal byte identity is not asserted across those re-derived bindings. The direct generator certificate-window branch lacks its own targeted temporal negative; temporal refusals are directly exercised through independent OpenSSL verification over the same frozen chains. This is an explicitly retained nonblocking coverage limitation, not an unmet task criterion or a claim of new work completed.

First rework preserved all prior implementation bytes and repaired the inherited certificate-test wall-clock dependency. Both frozen chains verify at the scenario signing instant2026-07-22T12:00:00Z; not-yet-valid and expired probes still refuse. Frozen certificate windows, CRL signature checks, production validation and canonical files remain intact. No test removed; one temporal regression added versus prior candidate. Bounded controls pass; five worker mutations and independent reviewer mutations fail at intended sites. Historical setup/import attempts are not acceptance evidence.

Exact-candidate verification: actual-root foundation check validates641 deterministic files (log SHA25686ee1654d74316faa012cdd63e9860cccba40c65e81e3bc739ec0a6c181f0a4b); full FoundationTests PASS, 62 tests, 1605.551 seconds, zero failures/errors/skips, exit0; log SHA25630537f6080eaf1505c32fe36296af29165b6ad15d27e45bbb18396715a2a24ae; sealed make verify PASS, exit0, including smoke, offline MobSF rebuild and all five reproducibility builds; log SHA256379359fb8117adde6c7f9bb02b28871e45da26e9212ad16e68fd50689fde4417; terminal MARKER-EXIT G3 exit=0 2026-09-10T21:19:57Z; explicit A2..C2 git diff --check exit0. Fresh Claude Opus5 HIGH independent review PASS on exact C2, zero blocking findings; report SHA256ff2ac47bbbd8c865e3abf1e5264c745734b09d10c6fad99e62de8f6fe7c39ce8. Complete evidence stored outside repository in129-a2-evidence and129-a2-review-evidence; historical attempt1 report SHA256b1e56213cf42c81b140f6e6954a654f93dad23d63b2e3007fc81670f71596e4c remains preserved as REWORK, not acceptance.

Downstream constraints: .46/.47 consume the exact separate FULL instances below, retaining explicit-profile refusal and external effective-readiness rule. .130 owns remaining Android/npm/workspace configuration, including packages/testkit/package.json; .81 consumes existing native locks through real build/runtime behavior and owns FULL topology/artifact inventory; .147 owns later FULL portable conformance while preserving existing .52 files. The exact path/owner mapping is committed in scripts/contracts/ownership_specs.py with an independent expected-set test; undeclared files remain refused.

Before .144 dispatch, reconcile its schema-generator output closure: foundation.py binds the generator and every output in packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json, with output cardinality in its .schema.json, and packages/testkit/onboarding/oracle/result/run-result.mjs consumes the manifest digest. Any required changes to these paths must belong to the reviewed .144 scope; do not bypass provenance or actual-root equality. This is a successor planning constraint, not a change to the .129 contract.

Informational dispatch handoff has existing homes: .105 AC1/AC2 must execute positive cases for all four admitted provider categories and their rejection cases, consuming .129 CTR-030 bytes unchanged per its AC5. .131 AC1/AC3 owns the synthetic TS2 receiver and pinned wire; .106 owns registrar E2E. No new task or scope expansion is implied. .144 remains owner of new release-tail/transport variants, .132 protected reads, .121 IDP descriptive bindings, .102 functional RP behavior, and .82 Gradle anchors/new dependencies.

Accepted instance paths and SHA256 digests for .46/.47:
2425bee66fc4de03a7c2e6240ad16e6d2674330496b9694b596eed9478bc0f22  packages/contracts/readiness/synthetic-full-v1.json
443d1bca3bd4127a3eb61e488974f1242b47113702434632ff070c7891125e95  packages/contracts/readiness/contract-readiness/v1/synthetic-full-v1.schema.json
5442c9a7ed78aaf277ee6ac7eaff162942f5dad0d33f64442dc5a144fd2750fe  packages/testkit/control-plans/synthetic-full-v1.json
3e24ce43ce2c7ce8b1f406032356b48daa78f9b4c6ecc0d197a6b62e67a8f033  packages/contracts/evidence/implementation-control-plan/v1/synthetic-full-v1.schema.json
828f01fa9637e2e6ba8711371afbfd64c9ab12a0266e42b771a687adfaba58a5  packages/testkit/onboarding/reference-traces/full-contract-admission-v1.json
8f6483c31823c2e8c84d65d87fd7e14b8b757442c0d504dd5e2375b82474328d  packages/testkit/onboarding/reference-traces/full-contract-admission-v1.schema.json
3c5c67a6fa39b7dd3f9cfff7a67c74c70982b709df88b7930eaa332a80dd2b87  packages/testkit/onboarding/reference-traces/full-contract-case-results-v1.json
b3a2867ddbad228ae6d725f18874a19b3a1846bd195ef24f80e73e4e538074a4  packages/testkit/onboarding/reference-traces/full-contract-case-results-v1.schema.json
a9e066d740cd6dbabb86b8903d12545d335b05727e7759960a929089bc231357  packages/contracts/meta/v1/full-contract-profile.schema.json
b90791c903da5d351f34e6b3dd48b7bd3b10e43bf88d8069994dd860c977f97a  packages/contracts/readiness/synthetic-e2e-v1.json
29da70227d6287d7dbd495d0ca7f6054cec5c2cbf5e9362def988acb879304ac  packages/testkit/control-plans/synthetic-e2e-v1.json
<!-- SECTION:FINAL_SUMMARY:END -->
