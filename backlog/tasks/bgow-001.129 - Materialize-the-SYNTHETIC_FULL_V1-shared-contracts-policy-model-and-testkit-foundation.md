---
id: BGOW-001.129
title: >-
  Materialize the SYNTHETIC_FULL_V1 shared contracts, policy model and testkit
  foundation
status: Rework
assignee:
  - claude-opus-high
created_date: '2026-09-09 00:57'
updated_date: '2026-09-10 19:47'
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
- [ ] #1 The generator's canonical source base advances from the Run 1 source-base commit to the accepted FULL canon commit, and every literal that bound the old base moves with it in the same candidate: the source-base commit, the canonical-input-set digest, the record and upstream-gitlink cardinalities and the generator's own tests. The new canonical descriptor contains baseline/test-profiles/synthetic-full-v1.yaml and the current baseline/versions.lock bytes, and a test proves the generator still refuses to produce output when the descriptor and its declared digest disagree The exact adapter consumer allocation is limited to the existing canonical-input-set digest, source-base commit, onboarding-profile SHA-256 and canonical-contract-row SHA-256 binding values in adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt, the corresponding fixture binding values in adapters/authentic-sources/scripts/contract_oracle.py, and the corresponding binding values in adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt. Only existing default and matching comparison literals for those four fields may be re-derived; correct values stay unchanged, including the CTR-004 row digest when its source row is unchanged. Those values move with their authoritative generated CTR-003/CTR-004 profile bindings in this candidate; every other adapter behavior, fixture value, validator, test oracle and capability remains unchanged by this allocation. The existing actual-envelope published-schema checks and wrong-binding refusals remain required; functional FULL component changes stay with their existing owners.
- [ ] #2 Every generated artefact under packages/contracts, packages/policy-model and packages/testkit equals its generator's output over that advanced base, every generated owner/task attribution and embedded canonical-input digest is re-derived rather than hand-edited, and the bytes of profiles whose canon did not change stay byte-identical
- [ ] #3 The generated contract profiles carry the FULL execution disposition of CTR-005, CTR-008, CTR-009, CTR-010, CTR-011, CTR-015, CTR-024, CTR-026, CTR-027, CTR-028, CTR-030, CTR-031, CTR-032, CTR-033, CTR-034, CTR-035, CTR-037, CTR-038, CTR-039 and CTR-040 exactly as docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and docs/architecture/data-and-events.md define their owner, peer, data and failure rows; each disposition is produced by regeneration, never by editing a flag, and the SYNTHETIC_E2E_V1 disposition of the same contract is unchanged
- [ ] #4 scripts/contracts/ownership_specs.py declares every non-generated shared-root file Run 2 adds under packages/contracts, packages/policy-model and packages/testkit; a shared-root file added without a declaration is refused as drift, and that refusal is demonstrated
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the mailbox, operator-portal and provider-registry flows built on these contracts in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #6 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, no test name is removed or weakened, and a negative check proves the generator still fails when one canonical input byte changes
- [ ] #7 Every existing first-gate consumer of regenerated output bytes is closed in this same candidate within the following exact binding-only allocation: scripts/build/component_registry.py may re-derive only its component-manifest schema digest; scripts/build/verify_lock.py may re-derive only its toolchains-schema digest, two mobile request/result schema digests and repository-owned MobSF image manifest digest; scripts/build/toolchains.lock.json may re-derive only those two mobile schema digest fields and the derived image manifest field; scripts/build/container-entrypoint.sh and scripts/build/test_g2_semantic_lab.py may change only their existing toolchains-lock digest literals; integration/release/release-candidate/release_candidate.py may re-derive only its existing repository-owned MobSF image manifest digest literal; integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json may re-derive only the existing seven referenced generated release-schema digest values; integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/Canon.kt may re-derive only POLICY_DIGEST from its existing compiled RP-disclosure-policy output. scripts/release/SECURITY-EXIT.json may change only negative_case_id values whose exact existing fixture bytes change, independently re-derived rather than copied from a failure; preserve all 54 rows, every other field, fixture builder, expected refusal, validator and deletion oracle. Rebuild and independently verify the repository-owned MobSF image over the exact regenerated schemas while preserving its upstream parent/version, Dockerfile, command, policy, configuration, rules and all six toolchain rows. Prove the complete producer-to-consumer bindings with valid positive controls and intended-reason corrupt-input refusals, including the whole security record. No test removal, skip, weakening, control-path change, unrelated value or functional adapter/integration change is permitted by this allocation; new FULL release-tail/transport variants remain with .144.
- [ ] #8 Separate SYNTHETIC_FULL_V1 contract-readiness and implementation-control-plan instances are generated under the existing readiness/control-plan roots from the current canonical inputs. The FULL readiness instance covers CTR-001 through CTR-044 exactly once with the selected profile, source/snapshot and contract-row bindings, effective FULL execution dispositions, owner and reviewer-role attribution, compatibility result and immutable passing candidate contract-test evidence; the control plan carries the applicable canonical atomic-control, owner, oracle and expected-evidence join. FULL-admitted boundaries have their own positive and negative contract evidence and cannot reuse E2E no-route results. The generated schemas, instances, CTR-020 artifact reference and in-scope readiness/selection validators agree on the explicitly selected profile; runtime fallback, missing or duplicate rows, wrong-profile or stale bindings and invocation of a disabled contract are refused, each proved with a valid control and an intended-site negative. Generated READY is candidate readiness only: effective READY additionally requires fresh PASS on the exact candidate and the evidence-bearing Done commit, both external to the generated artifacts; no future review or self-referential candidate claim is fabricated. E2E execution dispositions, permitted behavior and refusal oracles are preserved while every changed source/profile/row/artifact binding is re-derived under AC1 and AC2. The accepted instances and their exact digests/lineage are the inputs to BGOW-001.46 and the final join verified by BGOW-001.47.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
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
