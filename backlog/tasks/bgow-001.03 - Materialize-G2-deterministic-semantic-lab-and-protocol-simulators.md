---
id: BGOW-001.03
title: Materialize G2 deterministic semantic lab and protocol simulators
status: To Do
assignee:
  - '@codex-g2-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-27 17:33'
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
Implement a versioned semantic lab in packages/testkit (under packages/testkit/onboarding/ per component ownership) over the G1 readiness ledger packages/contracts/readiness/synthetic-e2e-v1.json (34 READY, 10 DISABLED_GATE contracts) and control plan packages/testkit/control-plans/synthetic-e2e-v1.json (146 controls), separating pure deterministic oracles from isolated stateful simulators. For every READY contract provide portable success, malformed, replay, authorization, privacy, outage and crash-boundary oracles; an inapplicable class must appear as an explicit typed NOT_APPLICABLE row with recorded rationale, never a silent omission. For every DISABLED_GATE contract and DISABLED_GATE control route prove fail-closed rejection before any external call, egress, queue, durable state or capability claim, with no configuration, negotiation, mock or runtime fallback able to enable the route. Use bounded parsers, fault injection and virtual clocks; keep non-security fixtures reproducible (any fixed seed explicitly scoped to non-security fixture data) while runtime keys, nonces and challenges use unseeded OS CSPRNG recording only uniqueness/entropy-shape verdicts; ship no deployable deterministic cryptographic provider. Emit immutable typed digest-bound results through a testkit-owned versioned result schema binding RUN_ID, CONTROL_ID, CONTROL_PLAN_SHA256, PROFILE_SHA256, canonical_input_set_digest and per-contract row/artifact digests using RFC 8785 JCS and lowercase-hex SHA-256. The lab is plain zero-dependency Node executed directly with the pinned node binary: no npm workspace, package.json or package-lock.json change; the locked npm closure stays exactly three packages. Wire headless execution through the locked B10 Docker interface: scripts/build/container-entrypoint.sh copies packages/testkit plus its read-only packages/contracts and packages/policy-model inputs into the work root, refuses a missing or digest-corrupt lab via the lab's own digest-bound manifest before running it, and executes the lab in the contract-test, integration-test, security-test and verify targets, keeping the existing expected_lock_sha256 binding line intact. Add scripts/build/test_g2_semantic_lab.py (auto-discovered by verify-foundation.sh unittest discovery) as a regression proving verification refuses when the G2 lab is missing or corrupted. No documentation, baseline, automation, backlog, .gitmodules or upstream changes and no production endpoints or credentials.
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
Verification commands after reactivation: make verify && git diff --check
<!-- SECTION:NOTES:END -->
