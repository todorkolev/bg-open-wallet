---
id: BGOW-001.03
title: Materialize G2 deterministic semantic lab and protocol simulators
status: To Do
assignee:
  - '@codex-g2-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-27 18:25'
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
Materialize a versioned, non-production semantic lab owned by PKG-TESTKIT under the canonical tree of docs/delivery/onboarding-implementation-plan.md: packages/testkit/onboarding/ with oracle, scenarios, fixtures and simulators for device-evidence, holder-auth, identity-proofing, authentic-source and pid-activation. The sibling manifests and reference-traces directories are G1 output; read them and never write into them. Inputs are the readiness ledger packages/contracts/readiness/synthetic-e2e-v1.json (34 READY, 10 DISABLED_GATE), the control plan packages/testkit/control-plans/synthetic-e2e-v1.json (146 controls), the fixture bundle each vector row names, and the wire, admission, state and error schema digests each row pins. Every count in this plan is orientation and must be re-derived from the current bytes before it is relied on.

Outcome 1 - verdicts derived from bytes, with circularity made impossible rather than discouraged. The reference vectors publish expected_* and observed_* for every case and those two agree in all of them, so they are the comparison target and never an input to derivation. Two properties are required together, each discharged by a regression rather than by inspection, because either alone is satisfiable by a circular build. First, replacing every expected_* and observed_* value in the input with a wrong value leaves every derived verdict unchanged: the verdict does not depend on the answer. Second, altering a fixture's bytes so that the correct outcome changes moves that case's derived verdict correspondingly, over a sample spanning all seven classes in both directions - repairing a rejected case's fixture makes it accept, corrupting an accepted case's fixture makes it reject: the verdict does depend on the input. The first property alone is passed by a lab that copies the answers into its own source once; the second is what refuses that. Both superseded candidates failed exactly here, so this is stated as executable properties because the instruction alone was given once and did not hold.

Outcome 2 - the seven AC#1 classes are executed, not typed. Each READY contract carries a typed row for each of the seven classes AC#1 names, every row EXECUTED, NOT_APPLICABLE or NOT_EXECUTABLE with recorded rationale; a silent omission and an untyped row both fail. All seven classes are derivable from committed bytes for every READY contract that carries cases: success and outage declare no rejection and validate against the pinned wire and error schemas, malformed and privacy reject at the schema layer against the pinned wire schema, authorization rejects at the schema layer against the pinned admission schema, replay rejects at the stateful layer, and crash-boundary rejects at the state-graph layer against the pinned state schema. None of the seven is a semantic-layer class, so every one of them must be EXECUTED with a derived verdict. CTR-020 is the single READY contract carrying no cases and is the only one whose seven rows may all be NOT_APPLICABLE.

Outcome 3 - derivability is decided by the layer the data declares, not by convenience. Beyond the seven classes the vectors carry roughly thirty categories. Every case whose declared rejection layer is none, schema, stateful or state-graph is derivable from the row's pinned schema digests and its fixture bytes and is EXECUTED. Semantic-layer cases are evaluated through predicates registered against semantic_rule_id, and a rule id with no registered predicate yields NOT_EXECUTABLE citing the invariant ledger's own DECLARED_ONLY_NO_BEHAVIORAL_PASS disposition, never a pass; executable predicate coverage is counted and reported. An executable predicate for every generated rule id is not an acceptance condition and must not be read into AC#1: those predicates exist only as mutation tuples inside G1 generator source that the lab cannot reach, none of the seven AC#1 classes is semantic, and packages/contracts/meta/v1/invariant-ledger.json already declines to claim behavioural proof for these invariants. A rule that silently passes is a defect; a rule honestly typed NOT_EXECUTABLE is not.

Outcome 4 - disabled routes unreachable rather than guarded. The route registry is closed and built from the readiness ledger and control plan bytes, so the DISABLED_GATE contracts and DISABLED_GATE controls resolve to no handler entry at all and no configuration, negotiation, mock or fallback has anything to reach. The discharging evidence is set equality between registry keys and the ledger's READY set, failing when a DISABLED_GATE id acquires an entry, together with execution of the enable-route, enable-external-call, enable-queue-or-retry, enable-durable-state and enable-disabled-surface vectors already present in the G1 data, each terminating with the failure semantics the control plan itself declares and recording no external call, egress, queue, retry, durable state or capability effect through an observer the route cannot write to. A requirement that enablement attempts reach actual admission logic is not carried forward: every services and adapters root is an empty skeleton at this gate, so any admission logic such a harness reaches is written by this same candidate and the observation is self-referential however it is instrumented.

Outcome 5 - determinism without a deterministic provider. No seedable randomness abstraction exists anywhere in the lab: non-security fixture data is committed bytes, and the only randomness call site is the platform CSPRNG for runtime keys, nonces and challenges, which are evaluated for uniqueness and entropy shape and never recorded. The absence is a property of the shipped file set and is asserted structurally, so no deployable deterministic cryptographic provider can exist to be found.

Outcome 6 - immutable typed digest-bound evidence. Results are validated against a committed versioned testkit-owned result schema before they are written, with required members, closed objects and constrained enums, and each result binds every name the control plan declares required at implementation execution. Those names are not enumerated here on purpose: the controls declare eleven, an earlier plan named five, and the declared set in the bytes is the authority. Canonical bytes are RFC 8785 JCS with lowercase-hex SHA-256, produced and verified with the repository's own canonical serializer rather than hand-assembled.

Outcome 7 - headless execution through the locked B10 interface. The lab runs inside the B10 container against exactly the committed input bytes and refuses to run when it is missing or digest-corrupt, and repository verification refuses in the same case through the existing verify-foundation unittest discovery. It adds nothing to the locked dependency closure, which stays at exactly three packages, and introduces no runtime the image does not already pin; the container already executes Node for build tooling, so testkit tooling on that same pinned runtime is not the parallel language runtime for which docs/delivery/onboarding-implementation-plan.md requires an ADR. Copying inputs into a work root is not required and costs about 65 MB per invocation against a 1 GiB tmpfs while the repository is already mounted read-only in the container. Three machine-enforced constraints must survive: the literal expected_lock_sha256 line in the entrypoint that scripts/build/verify_lock.py requires; no new Compose file anywhere, because scripts/build/component_compose.py asserts exact equality over the twenty-nine existing profiles; and no file under packages/ carrying a name that scripts/build/component_registry.py classifies as a native lock, because it fails on an unregistered or untracked one; that classifier is the authority on which basenames and suffixes qualify and this plan deliberately does not restate the list.

Outcome 8 - isolated simulators, a pure oracle and a scenario manifest with an honest boundary. Protocol simulators exist for the five domains the canonical tree names, expose the endpoints their contracts describe, hold no shared state across scenarios, perform no network egress and can serve no DISABLED_GATE route. The oracle stays a pure evaluator that holds no protocol state and reaches no simulator; separating the two is the requirement rather than a preference, because an oracle that can observe a simulator can be made to agree with it. A scenario manifest schema pins everything docs/delivery/onboarding-implementation-plan.md requires a scenario to pin, including injectable clock and timezone, any fixed seed scoped to non-security persona and content fixtures only, scenario-manifest and testkit versions with digests, contract, policy and profile versions with digests, synthetic namespace, provider identifiers and trust roots, initial phase, injected failure and permitted retry, expected ordered state trace and stable result or failure code, and the applicable controls, ACC identifiers and expected evidence files. This gate delivers that schema and the scenarios its own four acceptance criteria need. The minimum portable scenario matrix in the same document is delivered by the feature work packages that own those journeys, as that document itself holds when it states that G1 or G2 schemas and a simulator alone do not satisfy the vertical-slice gates. Create no directory for work this gate does not deliver.

Cross-task constraint inherited from BGOW-001.01. The G1 generator derives its drift-detection scope as the component roots packages/contracts, packages/policy-model and packages/testkit in full and exempts six non-generated paths by exact name, so any file this task adds under packages/testkit is reported as drift and breaks BGOW-001.01's own declared verification commands. This task is the first to add bytes at a shared component root and later tasks add more, so an exemption that enumerates this task's files resolves nothing. Outcome: the generator reports drift only over bytes it generates, its declared verification commands pass unchanged, and an arbitrary new non-generated file placed under a shared component root fails no G1 command. Declared scope therefore includes scripts/contracts, whose regressions move with the change.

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

Q1 - is the requirement proportionate to its threat model? Partly not. The plan and the attempt-2 rework note together required an executable evaluator for every generated semantic_rule_id. Those rule predicates exist only as mutation tuples in CONTRACT_SEMANTIC_CASES inside scripts/contracts/foundation.py, which the container cannot reach, and packages/contracts/meta/v1/invariant-ledger.json already records these invariants as DECLARED_ONLY_NO_BEHAVIORAL_PASS. Requiring behavioural proof that the canonical ledger itself declines to claim is not proportionate. The proportionate requirement is that no rule may silently pass.

Q2 - is the cause an ownership or boundary overlap? Yes, twice. BGOW-001.01 took drift-detection authority over the whole packages/testkit component root at db19d16, after both superseded attempts were written, so any G2 file beneath it now breaks G1's own declared verification commands; this constraint was recorded against no task. And the lab's location was unconstrained: this plan said packages/testkit/onboarding/, the canonical implementation plan fixes oracle, scenarios, fixtures and simulators beneath it, and the superseded attempt used a lab/ directory that appears in neither, so a reviewer could reject any choice by citing another document.

Q3 - is a canonical document the cause? No. The documents are current and consistent; the plan had drifted from them. It named five result bindings where all 146 controls declare eleven, named a directory tree the canonical implementation plan does not contain, and carried a defect-map rule count for CTR-001 that the current bytes contradict by one.

Q4 - is the property achievable at all? One carried requirement is not. Attempt 2's rework note required enablement attempts to reach actual admission logic and be observed independently. No admission logic exists at this gate: every services and adapters root is an empty skeleton, so such a harness can only reach logic this same candidate writes and the observation is self-referential. That obligation grew from a review finding rather than from AC#2 and is not carried forward. AC#1 itself is fully achievable and was never the problem: none of its seven classes is a semantic-layer class. Success and outage declare no rejection, malformed, privacy and authorization reject at the schema layer, replay at the stateful layer and crash-boundary at the state-graph layer, and every one of those is derivable from the fixture bytes and the schema digests each vector row pins.

Q5 - is it a genuine defect against a proportionate requirement? Yes, one, and only this one is mine to settle alone. Both superseded candidates derived case verdicts from the vectors' own expected_error_code, which is a test that cannot fail. It is now stated as an executable property - mutating every expected_* and observed_* value must not move a single verdict - because the instruction alone was issued once and did not hold.

Scope decisions taken: declared scope gains scripts/contracts to discharge the Q2 overlap; the canonical directory tree replaces the unconstrained location; acceptance criteria text is unchanged.
Verification commands for attempt 4: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest -v scripts/contracts/test_foundation.py && make verify && git diff --check
<!-- SECTION:NOTES:END -->
