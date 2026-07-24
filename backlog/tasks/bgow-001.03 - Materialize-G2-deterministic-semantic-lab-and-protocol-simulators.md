---
id: BGOW-001.03
title: Materialize G2 deterministic semantic lab and protocol simulators
status: In Progress
assignee:
  - '@codex-g2-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-24 18:38'
labels:
  - foundation
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
references:
  - docs/components/pkg-testkit.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-policy.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/work-packages.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/requirements/acceptance-criteria.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/conformance-profile.md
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
Attempt: 2
Worker branch: codex/bgow-001-03-attempt-2
Implementation focus: materialize the complete headless G2 semantic lab per the reviewed plan at commit 34fcf297a5163474fa6e1b0dc1fa1396d7799495: versioned zero-dependency Node lab under packages/testkit/onboarding/ over the G1 readiness ledger (34 READY / 10 DISABLED_GATE contracts) and the 146-control plan; seven portable oracle classes per READY contract with typed NOT_APPLICABLE rationale rows; fail-closed DISABLED_GATE routes; reproducible non-security fixtures; unseeded OS CSPRNG for security material; immutable typed digest-bound results (JCS RFC 8785, lowercase-hex SHA-256); execution wired into scripts/build/container-entrypoint.sh (contract-test, integration-test, security-test, verify) with digest-bound lab-manifest refusal of a missing or corrupt lab, keeping expected_lock_sha256 intact; scripts/build/test_g2_semantic_lab.py regression proving verification refuses without a valid lab. Attempt 1 was never dispatched; attempt numbering continues at 2 per the monotonic attempt validator while reusing the reviewed plan unchanged.
Verification commands: make verify && git diff --check
<!-- SECTION:NOTES:END -->
