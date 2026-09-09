---
id: BGOW-001.143
title: Rebind the sealed gate to the current canon bytes and the Run 2 task corpus
status: In Progress
assignee:
  - claude-opus-max
created_date: '2026-09-09 09:04'
updated_date: '2026-09-09 11:17'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
  - BGOW-001.22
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
  - baseline/versions.lock
  - docs/delivery/work-packages.md
modified_files:
  - scripts/build
  - integration/release
  - infra/key-management
  - infra/evidence
  - integration/control-plane
parent_task_id: BGOW-001
type: task
ordinal: 143000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the sealed gate is green again at the head of Run 2: every first-party site that froze a canon byte, a canon line anchor or a repository cardinality read from the working tree - the baseline versions-lock digest carried by the toolchains lock and its dependants, and the backlog task-file corpus oracle - is re-derived from the bytes it claims to describe, so the first implementation candidate can pass its own declared verification within its own scope and no later task repairs an earlier candidate's mandatory gate.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. This task adds no behaviour: it only re-derives frozen bindings that the accepted canon batch invalidated, so the first Run 2 candidate has a green gate to build on.
requirement_ids: SUP-001; GOV-003; GOV-004; SEC-001
acceptance_ids: ACC-014; ACC-041
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-KEYS; OPS-EVIDENCE
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The toolchains lock's baseline binding equals the SHA-256 of the tracked baseline/versions.lock at the candidate, and every site that binds either that digest or the toolchains-lock digest moves with it in the same candidate: the lock itself, the foundation image entry point's expected lock digest, the offline mobile-assessment wrapper's baseline guard and the semantic-lab lock-digest fixture. Each stays an exact binding whose failure message names its source. The six toolchain entries and the upstream MobSF parent, version, policy, config, command, rule inventory and schema input bytes remain unchanged. The repository-owned assessment image is rebuilt from the changed wrapper, its exact container_manifest_sha256 is re-derived, and every consumer of that derived manifest and the resulting toolchains-lock digest is rebound in the same candidate. A deliberately wrong digest is demonstrated to fail the lock verifier
- [ ] #2 The release run-context oracle no longer carries the superseded baseline digest as a constant or as a test expectation: the constant and every fixture and oracle that asserted it are re-derived from the tracked baseline/versions.lock, and a test proves the oracle still fails when the file and the binding disagree
- [ ] #3 The backlog task-file corpus oracle is derived from the corpus it reads rather than retyped: it enumerates the tracked task files, asserts the properties it exists to assert (every file parses, every admitted differential field resolves, no duplicate or empty file) and reports the observed cardinality in its own output instead of freezing a number that a later ledger commit invalidates; a corrupted or unparsable task file still fails it, and that failure is demonstrated
- [ ] #4 The candidate enumerates every remaining first-party site that binds a canon byte, a canon line anchor or a repository cardinality read from the working tree, re-derives each one, and records that enumeration beside the sealed-gate output that proves it green. No such site is left for a later candidate: a site found outside this task's declared paths blocks this task with that exact path named rather than being deferred
- [ ] #5 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, the count of test names is not lower than at the base, and no test is deleted, skipped or weakened to reach green
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as every Run 2 demo flow, each of which is built on this green gate in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Start from the exact failures the accepted canon batch left: run the lock verifier, the build-foundation checks and the release and platform suites read-only and record every red check. Re-derive the baseline binding in the toolchains lock and move the entry-point, mobile-assessment and semantic-lab bindings with it. Rebuild the repository-owned MobSF assessment image after changing its wrapper, preserving its upstream parent/version and all policy/config/command/rule/schema inputs; bind the new exact derived manifest in the authoritative row and every verifier/release consumer, then close the resulting toolchains-lock digest bindings. Re-derive the run-context baseline oracle and the backlog corpus oracle from the bytes they describe rather than from a retyped constant. Then sweep for every other working-tree canon binding, re-derive it, and prove the whole gate green with the enumeration attached. Contract regeneration and the FULL topology belong to the following tasks.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-143-attempt-1
Verification commands: PATH=/workspaces/bg-open-wallet/.venv/bin:$PATH make verify (including scripts/build/run-target.sh verify and make verify-build-foundation); git diff --check; git diff --check HEAD^ HEAD; focused passing controls followed by exact-property mutations for every added or changed regression, in external home scratch copies; own-output automated smoke and base/candidate test-name comparison.
<!-- SECTION:NOTES:END -->
