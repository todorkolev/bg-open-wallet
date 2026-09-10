---
id: BGOW-001.129
title: >-
  Materialize the SYNTHETIC_FULL_V1 shared contracts, policy model and testkit
  foundation
status: In Progress
assignee:
  - claude-opus-high
created_date: '2026-09-09 00:57'
updated_date: '2026-09-10 11:54'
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
Manager pre-dispatch assessment at f8d102585a36a263982f7cd82acc09f1058a23ff found three omitted consumers of the source-base/digest values that AC1 already requires to move together. Actual registered CTR-003 and CTR-004 adapter tests send envelopes with those literals to the generated schemas. The current CTR-003 fixture/schema control passes; changing only the generated digest consts in memory makes the unchanged validator reject the old fixture. No source was changed in this assessment. P10 adds only the three exact binding-consumer files, their canonical references and traceability IDs, retaining every existing obligation and limiting this exception to the existing binding values. This is a routine internal allocation of the existing same-candidate closure requirement, not a new feature or canonical change. Evidence: /home/vscode/bgow-scratch/run2/p10-129-consumer-assessment.md and 129-producer-consumer-preflight.json. Before dispatch, independently assess the actual advanced profile and complete consumer closure; the planning counterfactual is not candidate verification. BGOW-001.143 remains the sole next implementation task.

P13 actual accepted-state assessment at e6ae5cb0513f4b7f0decc9246ff00b2aaaf4abbd supersedes the prior note only as to readiness/allocation: .143 is Done with exact-C6 full gate and independent PASS. No .129 attempt is active. The current accepted canonical-input commit is f5b6d1cb0c83e6c2a8808a4fd5445a465e593660 (last docs/baseline/.gitmodules/upstream change, not a checkpoint); its descriptor has 261 records: 143 canonical blobs, 115 gitlinks, two owned upstream blobs and .gitmodules. Manager measured descriptor digest 14a1c5fad6d70c0e0691b873b90be0b6682927c0f16ece04a0c8b60770d4f9a3, onboarding profile digest 40aee8895be1e7a95e21fc54318845d65e8bb6a0a670cff2d1e757e6925d17d0, and CTR-003 row digest 63e855f8354019e3dd39ba07419c2ed2eed3ff4c2c66a2dc7e245c18ab02c9e6; CTR-004 row bytes are unchanged. An in-memory published-schema control passes; advancing only the two P10-named fields still refuses, while re-deriving all four existing binding fields passes without changing non-binding bytes. A tracked-file raw-output-digest census and transitive scan found nine further exact consumer files; the four schemas embedded into MobSF carry the old source/profile/canonical metadata, so the image and downstream lock/negative-fixture bindings must move with the genuine source-base advance. No canonical consumer or canonical edit was found/required. This is allocation of the already required same-candidate producer/consumer closure, not new functionality. Evidence: /home/vscode/bgow-scratch/run2/129-current-state-assessment.json, 129-output-pin-consumers.json and 129-transitive-pin-preflight.json. These are planning observations and counterfactuals, not candidate acceptance. Worker independently verifies actual source values, generated deltas, consumer completeness and no-op fields before relying on them; any additional required out-of-scope repair returns to planning. The earlier .143 final dispositions remain recorded in its Final Summary and are not silently added to .129 scope.

P14 resolves the complete P13 planning review (ba46fc430bc79ce01b3c8338ce7e5b65a35e82d5, REWORK, report SHA-256 d824120ca3c7dc58411eb86c724430db3b69f779952d463caea341cd547bf1a7). F1: release_candidate.py binds the repository-owned MobSF image manifest, while container-entrypoint.sh and test_g2_semantic_lab.py bind the whole toolchains lock; AC7 now names the distinct existing literals exactly. F2: BGOW-001.147 owns the existing mandatory FULL portable producer/consumer suite before Tier B aggregate acceptance and RC; .129 retains its shared-root ownership producer obligation for every exact new suite file as for the other Run 2 tasks. N1: CTR-005 and CTR-009 attribution is explicit without moving .102 functional ownership. N2: CAP-037 branch precision is allocated to .45; canonical adoption references and the two deferred Gradle comment anchors to .82. N3: R-15 and R-20 are linked on .108 and .121. Existing filename/title and .138/.141 declaration hygiene remains deferred to those owners' next planning opportunity; 35-versus-34 canonical prose remains a future authorized canonical batch. .143 F2/J1-J3 and P11/P12 advisory dispositions remain in its accepted Final Summary, not new .129 implementation scope. This corrects internal allocation of existing requirements, changes no canonical bytes and authorizes no production claim. P13 did not grant dispatch and its bulk-source/unchanged-Markdown coverage limitations are recorded; fresh exact-P14 full-source semantic review is required.

P15 disposition of the final P14 review (42348ec14164f73f1a0a1718e1b35e2638e3a9b3; REWORK, report SHA256 b86053735498724ab7b339b12540194e032dea5bcc81c487ffa4d7cf672f9657): B1/N2 are allocated to BGOW-001.81 release artifact-set tooling and BGOW-001.45 exact-C inventory consumption. The reviewer fully withdrew the suggested need for a canonical fixed FULL count or a new iOS disposition: existing active-row/owner-lock derivation and BGOW-001.99 core/web outputs are sufficient. N1 is this task's existing implementation delta: preserve the 17 BGOW-001.52 conformance files and declare them individually in ownership_specs.py and the independent exact-set literal in test_foundation.py; no directory/prefix exemption or weakened oracle. Run foundation.py check on the actual regenerated candidate checkout as well as the full gate. N3 manager judgement: the explicit current FULL rules and BGOW-001.47 AC4 govern its fresh internal technical/security/privacy exact-candidate review; generic E2E skill prose does not impose external institutional keyholders on FULL. This is an explicit profile-applicability interpretation, not an automation source change, and all E2E requirements retain their scope. Any later automation maintenance must be a separately committed controlled-change task, never an implementation worker edit. N3 dossier qualifier hygiene (ops-platform/ops-evidence), N4 dangling DAT-005 and the previously recorded cosmetic canon items remain a future owner-authorized canonical maintenance batch with no implementation change or invented requirement. No .129 attempt or candidate exists at this planning checkpoint.

P16 resolves P15 F7 with explicit FULL readiness/control-plan instances and selected-profile consumer closure inside the existing generator/output scope. Final P15 REWORK report SHA256 b7e111a69b78c6e90e94c3499f10d3c5e350e88cd630e92e3b2b7d46cc29c68e. The reviewer withdrew byte-identical E2E instance wording: their stale source/profile/row/digest bindings must advance under AC1/AC2, with E2E semantics and refusals retained. Candidate READY becomes effective only through the actual fresh exact-candidate PASS and Done record; the manager checks this before later invoked contracts. P15 F1/F2 remain implementation handoff deltas: exact planned top-level shared-root files and real three-digit declaration owner IDs must be supported, with the 17 existing .52 conformance files retained and both exact declaration/test sites updated; preserve invalid/undeclared/directory/prefix/duplicate refusals. Owner-lock schema task encoding is a different domain and is unchanged. Supply a closed exact path/owner handoff for later shared-root additions; .147 may extend already-declared files or use its other declared integration scope without a new shared-root filename. No .129 attempt has been activated.

Attempt: 1
Worker branch: codex/bgow-001-129-attempt-1
Verification commands: python -B scripts/contracts/foundation.py check && make verify && git diff --check; task-specific output smoke, binding controls and intended-site mutation proofs required by the committed AC and implement-task skill.

Activation after exact reviewed plan 03999a0058b2f22aa656cc3da6ca26517823e073 received fresh full-current-document PASS and green dispatch preflight. This supersedes earlier readiness-only prose, not the reviewed task contract. Main remains at this task-only checkpoint throughout candidate verification and independent review. The worker independently confirms the manager accepted-state assessment before reliance: actual source base is last canonical-input change, not this checkpoint; all four existing adapter binding values and the exact image/schema/policy/lock/security-record consumers are closed under AC1/AC7, with no changes to other behavior or oracles. Existing E2E gate behavior and exact shared-root ownership declarations remain required; .147 owns the later FULL portable suite, .144 the new release-tail/transport variants, .81 topology, .102 functional RP lifecycle, .121 IDP descriptive bindings and .82 deferred Gradle comment anchors. No functional work allocated to another owner or canonical source change is included. The 17 existing .52 conformance files missing shared-root ownership declarations must be preserved and declared exactly in ownership_specs.py and the independent test_foundation.py expected set, alongside the actual Run 2 owned files; AC4 is a positive obligation and does not prohibit repairing this existing ownership gap. Do not delete conformance files, replace exact declarations with prefix exemptions, or weaken the actual-root generated-file-set oracle. Run foundation.py check against the actual candidate checkout after regeneration; the prior whole-repository gate alone did not establish this actual-root equality. Required evidence: exact committed candidate C with sole parent this checkpoint; full gate, output smoke, negative controls, test-name census and fresh independent review. P13 findings and P14/current-plan dispositions are recorded above; no implementation candidate has previously existed on .129.

Current planning-review nonblocking disposition: N1 belongs to .129: advance the16-standard generator registry/schema to current20-row canonical source with actual selected-profile applicability; do not mark FULL-only TS9/10/12 READY in E2E. Derive impact mappings from current clauses, preserve exact synthetic/promotion distinctions and prove valid-control/wrong-profile refusal under AC1/AC2/AC8. N2 belongs to .81, not this task: actual per-component lock consumption/re-attribution including existing false Gradle claims; full35 inventory preserved in p16-work/B1-generalization.md. Existing .129 shared-root declaration handoff and all17 .52 conformance files remain required. FULL readiness/control-plan AC8 requires actual separate FULL instance,44rows,selected-profile control joins,actual immutable candidate-test evidence; effectiveREADY remains external freshPASS/Done, with exact digests/lineage handed to .46/.47.
<!-- SECTION:NOTES:END -->
