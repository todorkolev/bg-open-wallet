---
id: BGOW-001.03
title: Materialize G2 deterministic semantic lab and protocol simulators
status: To Do
assignee:
  - '@codex-g2-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-27 18:54'
labels:
  - foundation
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/adr/ADR-002.md
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-policy.md
  - docs/components/pkg-testkit.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - packages/testkit
  - scripts/contracts
  - scripts/build/container-entrypoint.sh
  - scripts/build/test_g2_semantic_lab.py
parent_task_id: BGOW-001
type: task
ordinal: 4000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-00
Foundation gate: G2
Blocking decisions: none

Outcome: turn G1 contracts into a headless executable semantic oracle, isolated protocol simulators, portable positive/negative/privacy/failure fixtures and digest-bound result evidence for every active and disabled route.
requirement_ids: GOV-003–GOV-004; SEC-001; SUP-001; DAT-002–DAT-003; SRV-015; SRV-033; WAL-009; WAL-036
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
capability_ids: CAP-055
journey_ids: J-01–J-27
delivery_gate_ids: DOR-001–DOR-012; DOD-001–DOD-006; DOD-009–DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every READY G1 contract has portable success, malformed, replay, authorization, privacy, outage and crash-boundary oracles using only generated reserved synthetic data
- [ ] #2 Every DISABLED_GATE route rejects before external call, egress, queue, durable state or capability claim and cannot be enabled through runtime fallback
- [ ] #3 Non-security fixtures are reproducible while runtime keys, nonces and challenges use OS CSPRNG; no deployable deterministic cryptographic provider exists
- [ ] #4 The lab emits immutable digest-bound typed results and runs headlessly in Docker through the B10 verification interface
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Materialize a versioned, non-production semantic lab owned by PKG-TESTKIT under the canonical tree of docs/delivery/onboarding-implementation-plan.md: packages/testkit/onboarding/ with oracle, scenarios, fixtures and simulators for device-evidence, holder-auth, identity-proofing, authentic-source and pid-activation. The sibling manifests and reference-traces directories hold G1 output; read them and never write into them. Inputs are the readiness ledger packages/contracts/readiness/synthetic-e2e-v1.json (34 READY, 10 DISABLED_GATE), the control plan packages/testkit/control-plans/synthetic-e2e-v1.json (146 controls), the fixture bundle each vector row names, and the wire, admission, state and error schema digests each row pins. Every count here is orientation and must be re-derived from the current bytes before it is relied on.

Outcome 1 - the verdict is a function of the input bytes and of nothing else. The reference vectors publish expected_* and observed_* for every case and those agree in all of them, so they are the comparison target and never an input to derivation. Three properties hold together, each discharged by a regression rather than by inspection, and the third exists because two weaker sets were defeated by construction during plan review. First, replacing every expected_* and observed_* value in the input with a wrong value moves no derived verdict and no derived execution type. Second, altering a fixture's bytes so that the correct outcome changes moves that case's verdict correspondingly; where a class admits only one direction because its fixture is already the pristine base, the candidate names the class and says so. Third, altering a fixture's bytes in a way that does not change the correct outcome moves no verdict. The first two alone are satisfied by an oracle that returns a verdict from the fixture digest without parsing anything, which was demonstrated during review over all 3425 cases; the third is what refuses it. The sample discharging the second and third properties covers at least one case for every pair of category and derived rejection layer that the run reports EXECUTED, not merely the seven classes AC#1 names, because a lab that derives honestly for those seven and reads a committed table for the rest was also demonstrated during review and left 85% of cases unable to fail. Structurally, and in the same shape Outcome 6 uses for randomness, the shipped lab file set contains no per-case or per-category outcome table and no copy of expected_* or observed_* values: the second cheat is made unrepresentable rather than detected.

Outcome 2 - the seven AC#1 classes are executed, not typed. Each READY contract carries a typed row for each of the seven classes AC#1 names, every row EXECUTED, NOT_APPLICABLE or NOT_EXECUTABLE with recorded rationale; a silent omission and an untyped row both fail. Six of the seven are decidable from the fixture bytes against the schema each row pins. The seventh is not: the REPLAY fixture is byte-identical to the SUCCESS fixture and the pinned schema accepts it, so replay is decidable only from the ordered submission sequence, by presenting the same bytes a second time and requiring the first to accept and the second to reject. Reading the category or the rule id to reach that verdict is the answer key by another name. CTR-020 is the single READY contract carrying no cases and the only one whose seven rows may all be NOT_APPLICABLE.

Outcome 3 - the rejection layer is derived and then compared, never read to choose a path. Every case's rejection layer is derived from evaluation and compared with expected_rejection_layer as an outcome; routing on that field would contradict the first property of Outcome 1. Cases decided at the none, schema and state-graph layers are decidable from the row's pinned schema digests and fixture bytes; stateful cases are decidable from the submission sequence as Outcome 2 describes. Semantic-layer cases are evaluated through predicates registered against a contract invariant, and only a rule id for which no invariant predicate exists yields NOT_EXECUTABLE with a recorded rationale, never a pass. Rule ids the G1 generator writes as GENERIC placeholders are excluded from that hatch by construction, exactly as the generator excludes them when it builds the ledger: their rejections are generic byte-derivable checks such as canonical base64url form, octet round-trip and pairwise identifier distinctness, and they must be EXECUTED. Do not instruct any row to cite the invariant ledger's DECLARED_ONLY_NO_BEHAVIORAL_PASS disposition: only 42 of the 102 semantic-layer rule ids appear in that ledger at all, so such a citation would be fabricated for the majority. An executable predicate for every generated rule id is not an acceptance condition of AC#1 and must not be read into it, on one ground alone: none of the seven classes AC#1 names is a semantic-layer class, and docs/architecture/capabilities.md holds under CAP-048 that G2 executes only non-deployable semantic and model oracles. Executable predicate coverage is counted and reported so that the gap is visible rather than implied.

Outcome 4 - the one control this task owns is discharged or its deferral is recorded. The control plan assigns exactly one control to this task, SEC-001-C01, with disposition IMPLEMENT, accountable component PKG-TESTKIT, requirement SEC-001 and acceptance identifiers ACC-035 and ACC-063 through ACC-066 and ACC-070. Its predicate spec names a mutation and four required source slots - base coverage, mutated coverage, coverage result and an effect journal - in the media types it declares, and its expected evidence requires the eleven bindings the control itself lists. That control is the canonical form of the proof Outcome 1 states informally: coverage measured against a base, coverage measured against a mutant, and the comparison between them. Discharge it by emitting those artifacts from the lab's own run, or record in the candidate precisely why it cannot be discharged at this gate, which input it lacks and what would supply it. Silence is not an option; a control owned by this task and mentioned by neither plan nor candidate is how an obligation disappears.

Outcome 5 - disabled routes unreachable rather than guarded, with an observer that can fail. The route registry is closed and built from the readiness ledger and control plan bytes, so the DISABLED_GATE contracts and DISABLED_GATE controls resolve to no handler entry at all and no configuration, negotiation, mock or fallback has anything to reach; docs/components/pkg-testkit.md holds that disabled roles expose only negative admission gates and not success simulators, which is the same disposition. The failable evidence is set equality between registry keys and the ledger's READY set, failing when a DISABLED_GATE id acquires an entry. Because no handler exists, an assertion that no external call, egress, queue, retry, durable state or capability effect was observed passes unconditionally and proves nothing on its own; the candidate must therefore say that this observation is structural by construction and must supply a positive control in which a deliberately registered route produces each effect type and the observer records it, so the observer's own correctness is established rather than assumed. Execute the enable-route, enable-external-call, enable-queue-or-retry, enable-durable-state and enable-disabled-surface vectors already present in the G1 data, each terminating with the failure semantics the control plan itself declares. A requirement that enablement attempts reach actual admission logic is not carried forward: every services and adapters root is an empty skeleton at this gate, so any admission logic such a harness reaches is written by this same candidate and the observation is self-referential however it is instrumented.

Outcome 6 - determinism without a deterministic provider. No seedable randomness abstraction exists on the lab's execution path: non-security fixture data is committed bytes, and the only randomness call site is the platform CSPRNG for runtime keys, nonces and challenges, which are evaluated for uniqueness and entropy shape and never recorded. The scenario manifest schema may still carry the optional fixed-seed field that baseline/conformance-profile.md permits for non-security persona and content fixtures; the structural absence assertion is about executable seeding, not about a declarative schema member, and must not fail on the latter. The absence is a property of the shipped file set, so no deployable deterministic cryptographic provider can exist to be found.

Outcome 7 - immutable typed digest-bound evidence over canonical bytes the lab can produce. Results are validated against a committed versioned testkit-owned result schema before they are written, with required members, closed objects and constrained enums, and each result binds every name the control plan declares required at implementation execution. Those names are not enumerated here on purpose: the controls declare eleven, an earlier plan named five, and the declared set in the bytes is the authority. Canonical bytes are RFC 8785 JCS with lowercase-hex SHA-256. No JCS implementation exists in any runtime the B10 image pins - every one in this repository is Python, which that image does not install - so the lab must carry its own, and that implementation needs its own regression proving byte equality against the repository's Python canonicalizer as an oracle over the committed corpus. Hand-assembled canonical strings are not acceptable.

Outcome 8 - integrity by construction rather than by check. A prior review of this task recorded a security-blocking requirement that the lab's integrity verification enumerate its directory exhaustively and demand exact manifest and file-set equality, so an unlisted file fails, and that it reject symbolic links in entries and in path components with containment beneath the lab root and validate entry type and size bounds before reading. That requirement is carried forward, and elimination is preferred to guarding: make an unlisted file and an escaping link unrepresentable rather than detected. The generator's own drift walk in this repository is a worked example of that shape, using lstat rather than a link-following test, anchored directory descriptors that refuse a link at any component, and links counted as drift rather than skipped. State in the candidate which hazard was removed and which, if any, was guarded and why.

Outcome 9 - headless execution through the locked B10 interface. The lab runs inside the B10 container against exactly the committed input bytes and refuses to run when it is missing or digest-corrupt, and repository verification refuses in the same case through the existing verify-foundation unittest discovery. It adds nothing to the locked dependency closure, which stays at exactly three packages, and introduces no runtime the image does not already pin. On the technology stack the question is settled by the stack document itself: it allocates Playwright and MSW to PKG-TESTKIT, so the Node runtime the image pins is part of this component's declared test stack rather than a parallel runtime requiring an ADR. The service-contract stack it also names is not available here, because the declared scope contains no Gradle settings, no build-logic and no package manifest; the candidate should say so rather than leave the choice open for a reviewer to reopen. Copying inputs into a work root is not required: the repository is already mounted read-only in the container, and copying costs about 65 MB per invocation against a 1 GiB tmpfs. Three machine-enforced constraints must survive: the literal expected_lock_sha256 line in the entrypoint that scripts/build/verify_lock.py requires; no new Compose file anywhere, because scripts/build/component_compose.py asserts exact equality over the twenty-nine existing profiles; and no file under packages/ carrying a name that scripts/build/component_registry.py classifies as a native lock, that classifier being the authority on which basenames and suffixes qualify.

Outcome 10 - isolated simulators, an oracle pure in the way that matters, and an honest scenario boundary. The oracle is a deterministic function of the inputs it is handed - fixture bytes, the schemas its row pins, and the ordered submission sequence - with no ambient input and no coupling to a simulator; per-run evaluation state such as the accepted-message set replay requires is part of that function and is not the protocol state this separates it from. An oracle that can observe a simulator can be made to agree with it, which is why the separation is the requirement rather than a preference. Simulators exist for the roles this gate's contracts and scenarios exercise, under the five onboarding directories the canonical tree fixes; docs/components/pkg-testkit.md lists the wider synthetic topology, and roles outside onboarding belong to the work packages that own them. They hold no shared state across scenarios, perform no network egress and can serve no DISABLED_GATE route. A scenario manifest schema pins everything docs/delivery/onboarding-implementation-plan.md requires a scenario to pin, including injectable clock and timezone, the optional non-security fixed seed, scenario-manifest and testkit versions with digests, contract, policy and profile versions with digests, synthetic namespace, provider identifiers and trust roots, initial phase, injected failure and permitted retry, expected ordered state trace and stable result or failure code, and the applicable controls, acceptance identifiers and expected evidence files. This gate delivers that schema and the scenarios its own four acceptance criteria need. The minimum portable scenario matrix in the same document is delivered by the feature work packages that own those journeys, which docs/delivery/work-packages.md supports where it scopes G2 to the executable semantic oracle and protocol simulators and where it makes the project portable suite a gate of WP-60 rather than of this one. Create no directory for work this gate does not deliver.

Cross-task constraint inherited from BGOW-001.01. The G1 generator derives its drift-detection scope as the component roots packages/contracts, packages/policy-model and packages/testkit in full and exempts six non-generated paths by exact name, so any file this task adds under packages/testkit is reported as drift and breaks BGOW-001.01's own declared verification commands, which make verify never runs and so never reports. This task is the first to add bytes at a shared component root and later tasks add more, so an exemption that enumerates this task's files resolves nothing. Outcome: the generator reports drift only over bytes it generates, its declared verification commands pass unchanged, and an arbitrary new non-generated file placed under a shared component root fails no G1 command. Declared scope therefore includes scripts/contracts, whose regressions move with the change. The generator's hardcoded source base commit and generated outputs are unaffected by a change to its drift logic and must not be regenerated.

Excluded: no documentation, baseline, automation, backlog, .gitmodules or upstream change; no image, toolchain lock or dependency closure change; no production endpoint or credential; no writes into G1 output directories.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded evidence (immutable; not current acceptance):
Superseded attempt: 3
Superseded base: df228285fb4cb10b5289fbcc015d9682e0b25288
Superseded candidate: f54e42ae42449e00e8ef8d86f5287f5b42c8175f
Superseded worker branch: codex/bgow-001-03-attempt-3
Superseded review verdict: NOT_REVIEWED_CANONICAL_DOCS_CHANGED
Superseded verification result: NOT_REVALIDATED_AFTER_CANONICAL_DOCS_CHANGED
Superseded integration result: NOT_INTEGRATED
Superseded canonical input-set digest: 546dc9476bee9f5054a11cdfe111b6f8ebd34ff77b39ca16d5c88193d1f8b301
Superseded canonical source base: 4c19af0ece16521cf13024162bb8da96723da9da
Superseded ADR-002 SHA-256: 3bcd9e39f4063896eb0b0b56cf74f8cc59dfa2e4648fafe14a2948e02e3e7086
Supersession reason: canonical input docs changed after the attempt-3 checkpoint and candidate; the unintegrated candidate is stale and is not current acceptance.

Superseded attempt-3 dispatch notes:
Rework of unintegrated candidate 007ad4764f4ac2792fdf215941bb857e69adf004 (attempt 2, base ab20d113ae5fbae063ec2120d6f9e192a53abcc0). Both fresh independent reviews returned REWORK bound to that exact SHA; manager-side swarm verify-candidate and full make verify (including in-container G2 execution and reproducibility) were green, so the wiring stands and the rework must preserve it. Reviewed contract (Plan, scope, AC/DoD) is unchanged; all findings fit the declared scope. Findings to fix, building on the previous work: (1) AC#1 High: replace expected/observed label comparison with contract-specific evaluators that derive outcomes from fixture bytes, contract schemas, semantic rules, state graphs and the G1 vectors; never trust fixture-provided observed_* as oracle output; a digest-consistent fixture with a prohibited payload must fail. (2) AC#2 High: exercise every DISABLED_GATE contract and control through an instrumented route harness where configuration/negotiation/mock/fallback attempts reach actual admission logic and zero external-call/egress/queue/durable-state/capability effects are independently observed, not self-asserted by an always-reject simulator. (3) AC#4 Medium: fully type contract_results, disabled_contract_results and summary in semantic-lab-result-v1.schema.json (required members, enums/patterns, additionalProperties false) and validate the final report against that committed schema before writing. (4) Security BLOCKING: verify-integrity.mjs must recursively enumerate the lab directory and require exact manifest/file-set equality (an unlisted file must fail), reject symlinks in entries and path components with realpath containment beneath the lab root, validate entry types and size bounds before reading, and gain runtime regressions for an unlisted file and an escaping symlink; genuinely inapplicable oracle classes must be typed NOT_APPLICABLE rows with recorded rationale instead of tautological EXECUTED rows.
Superseded verification commands: make verify && git diff --check

Independent defect map of the superseded candidate f54e42ae42449e00e8ef8d86f5287f5b42c8175f (retain for the next attempt): both blocking findings were confirmed from the candidate bytes and are broader than previously recorded. AC#1: 99 schema-valid SEMANTIC_NEGATIVE vectors, not 4, reach the circular branch at oracle.mjs:392-429 and receive their result from vectorCase.expected_error_code; 8 further semantic negatives reject at the schema layer; 228 vectors declare expected_rejection_layer SEMANTIC. CTR-001 carries 22 rules and CTR-002 carries 52. semantic_rule_id values originate in CONTRACT_SEMANTIC_CASES in scripts/contracts/foundation.py and are not members of contract-model.json invariants; the invariant ledger marks them DECLARED_ONLY_NO_BEHAVIORAL_PASS, so each schema-valid rule needs an explicit executable evaluator that fails closed when unregistered. scripts/contracts is not copied into the Docker lab, so the logic must be materialized under packages/testkit. AC#2: 10 DISABLED_GATE contracts and 15 DISABLED_GATE controls carry authoritative dispositions in the input bytes, but InstrumentedRouteHarness receives a hardcoded disposition plus a caller-supplied finished decision, and the four enablement attempt types are labels only. Additional confirmed weaknesses to fix in the same pass: schema-error classification is also circular at oracle.mjs:350-367; runStatefulProtocolChecks is generic and self-confirming yet its digest is attached to every READY contract row; CTR-020 SUCCESS is unconditionally true; RETRY is omitted from the disabled-control forbidden-effect check; contract and control input reads follow symlinks in jcs.mjs:63-103 unlike verify-integrity.mjs; and cli.mjs modes are labels that all execute the identical report.

Current canonical input-set digest: bc88a3f97c20083158240a909a8e53f570ceb11c7c91b381645d6444273e1078
Current ADR-002 SHA-256: 7287e5cb58bfebb7e0e28e77847cb8381baa718ad37ef4cd7bc4751185d885f4
Replan focus after canonical refresh: preserve f54e42ae42449e00e8ef8d86f5287f5b42c8175f as immutable historical evidence only. After refreshed G1 and B10 are Done, create attempt 4 from a fresh task-only checkpoint and implement and verify G2 against the current regenerated G1/B10 inputs; do not integrate, rebase or claim the stale candidate.

Bounded triage before attempt 4 (required: two superseded attempts, and attempt 2's review plus the independent defect map raised findings in the same AC#1 area). One analysis, no generation, no review during it.

Q1 - is the requirement proportionate to its threat model? Partly not. The plan and the attempt-2 rework note together required an executable evaluator for every generated semantic_rule_id. That obligation is disproportionate on one ground and one only: none of the seven classes AC#1 names is a semantic-layer class, and docs/architecture/capabilities.md holds under CAP-048 that G2 executes only non-deployable semantic and model oracles, while no current document requires an executable predicate per generated rule id. The proportionate requirement is that no rule may silently pass.

Q2 - is the cause an ownership or boundary overlap? Yes, twice. BGOW-001.01 took drift-detection authority over the whole packages/testkit component root at db19d16, after both superseded attempts were written, so any G2 file beneath it now breaks G1's own declared verification commands; this constraint was recorded against no task. And the lab's location was unconstrained: this plan said packages/testkit/onboarding/, the canonical implementation plan fixes oracle, scenarios, fixtures and simulators beneath it, and the superseded attempt used a lab/ directory that appears in neither, so a reviewer could reject any choice by citing another document.

Q3 - is a canonical document the cause? No. The documents are current and consistent; the plan had drifted from them. It named five result bindings where all 146 controls declare eleven, named a directory tree the canonical implementation plan does not contain, and carried a defect-map rule count for CTR-001 that the current bytes contradict by one.

Q4 - is the property achievable at all? One carried requirement is not. Attempt 2's rework note required enablement attempts to reach actual admission logic and be observed independently. No admission logic exists at this gate: every services and adapters root is an empty skeleton, so such a harness can only reach logic this same candidate writes and the observation is self-referential. That obligation grew from a review finding rather than from AC#2 and is not carried forward. AC#1 itself is fully achievable and was never the problem: none of its seven classes is a semantic-layer class. Success and outage declare no rejection, malformed, privacy and authorization reject at the schema layer, replay at the stateful layer and crash-boundary at the state-graph layer, and every one of those is derivable from the fixture bytes and the schema digests each vector row pins.

Q5 - is it a genuine defect against a proportionate requirement? Yes, one, and only this one is mine to settle alone. Both superseded candidates derived case verdicts from the vectors' own expected_error_code, which is a test that cannot fail. It is now stated as an executable property - mutating every expected_* and observed_* value must not move a single verdict - because the instruction alone was issued once and did not hold.

Scope decisions taken: declared scope gains scripts/contracts to discharge the Q2 overlap; the canonical directory tree replaces the unconstrained location; acceptance criteria text is unchanged.
Verification commands for attempt 4: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest -v scripts/contracts/test_foundation.py && make verify && git diff --check

Plan review record for plan commit 495663d. Two independent fresh reviews both returned REWORK, and both are recorded here so a later attempt does not relitigate what they settled.

Both reviewers independently confirmed the ground that survives: for the 33 READY contracts carrying cases, the seven AC#1 classes are SUCCESS none/wire, MALFORMED schema/wire, REPLAY stateful/wire, AUTHORIZATION schema/admission, PRIVACY schema/wire, OUTAGE none/error and CRASH state-graph/state. None is semantic-layer, so dropping the per-rule predicate obligation lowers no acceptance bar.

Two grounds this triage originally recorded were false and have been removed rather than repaired. The container can reach the generator: the repository is bind-mounted read-only at /workspace. The predicates are not the mutation tuples in CONTRACT_SEMANTIC_CASES but the executable deciders in _validate_contract_semantics and _validate_contract_specific_rules. And the invariant ledger covers only 42 of the 102 semantic-layer rule ids, so an instruction to cite its DECLARED_ONLY_NO_BEHAVIORAL_PASS disposition would have produced a fabricated citation for the majority; that instruction is gone.

The plan's anti-circularity properties were defeated twice by construction, which is why the revised plan carries three properties plus a structural absence rather than two properties. One reviewer built an oracle returning verdicts from the fixture digest alone: it reproduced all 3425 committed answers, parsed nothing, and was caught in none of the seven classes. The other built an oracle deriving honestly for the seven classes and reading a committed category-outcome table for the remaining twenty-three, leaving 2595 of 3024 READY cases unable to fail while reporting them EXECUTED. The third property refuses the first cheat; the wider sample and the structural absence of any committed outcome table refuse the second.

Three further omissions were found and are now carried in the plan: the control plan assigns SEC-001-C01 to this task with disposition IMPLEMENT and it was mentioned nowhere; the disabled-route effect observation cannot fail when no handler exists and needs a positive control; and the integrity requirement a prior review raised as security-blocking had been dropped without a recorded decision. The REPLAY class was also shown to be undecidable from bytes alone - its fixture is byte-identical to the SUCCESS fixture and the pinned schema accepts it - which contradicted the oracle purity clause as first written.

Open coverage question for the manager, outside this task: one reviewer reports that the portable conformance row of the minimum portable scenarios, CAP-055 and ACC-036, has no owning task acceptance criterion anywhere in the backlog, and that no task mentions the PID wire and issuerAuth scenario group. Verify before accepting this task's scenario boundary.
<!-- SECTION:NOTES:END -->
