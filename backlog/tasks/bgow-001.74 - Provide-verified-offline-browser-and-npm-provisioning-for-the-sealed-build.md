---
id: BGOW-001.74
title: Provide verified offline browser and npm provisioning for the sealed build
status: Done
assignee: []
created_date: '2026-08-23 21:45'
updated_date: '2026-08-24 10:00'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.58
references:
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
  - docs/requirements/wallet.md
  - docs/requirements/acceptance-criteria.md
modified_files:
  - scripts/build
  - Makefile
  - package.json
  - package-lock.json
  - scripts/release/SECURITY-EXIT.json
  - infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/OpsKeysTest.kt
parent_task_id: BGOW-001
type: task
ordinal: 27500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make a pinned headless browser and pinned npm packages resolvable inside the sealed no-network workload, verified against repository-tracked metadata, so the accessibility and browser/API obligations of BGOW-001.27, BGOW-001.40 and BGOW-001.53 can be executed rather than deferred.
requirement_ids: WAL-014; SUP-001; OPS-001
acceptance_ids: ACC-029
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The sealed container resolves a declared external npm package while running with no network and npm still offline: resolution comes only from a provisioned local store mounted read-only, and no remote registry is declared
- [x] #2 A pinned headless browser is launchable inside the sealed workload, resolved from provisioned content by digest, never from the network, and its exact version is fixed in repository-tracked metadata
- [x] #3 Provisioning runs outside the sealed container, accepts only coordinates pinned in repository-tracked metadata, and verifies every artefact against its recorded digest; an artefact with one flipped byte, an unpinned coordinate and a missing digest each refuse by name
- [x] #4 The sealed runner fails closed and names the offending coordinate when the provisioned store is missing, incomplete or digest-mismatched, and never falls back to the network or to a warm cache left over from an earlier run
- [x] #5 Provisioning is reproducible and additive: two runs over the same manifest produce identical artefact digests, and with the provisioned store absent every component that declares no external npm dependency still builds and passes its tests
- [x] #6 Disabling only the digest enforcement admits a mutated artefact, and restoring it refuses that artefact again, so the refusal is owned by the enforcement rather than by any string the candidate writes
- [x] #7 The npm closure oracles admit exactly the newly pinned entries and nothing else, and continue to reject an unpinned or floating addition
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

BGOW-001.27 attempt 1 returned BLOCKED with execution evidence, and the block was correct. Probing
the exact sealed image it found:

- no Chromium, Chrome or Firefox executable present;
- the runner npm cache empty, `npm view axe-core version --offline` returning `ENOTCACHED` rc 1;
- the runner enforcing `NPM_CONFIG_OFFLINE=true` and Docker `--network none`.

Three tasks depend on browser and axe-core execution and none can proceed without this:

- **BGOW-001.27** (reference verifier application) AC #4 — local Docker browser/API integration
  tests covering accessibility, expiry, cancellation, replay, malformed input and privacy leakage.
- **BGOW-001.40** (independent WebAuthn self-care portal) AC #4 — accessible bilingual browser and
  API tests consuming the exact axe-core `package-lock` entry accepted by BGOW-001.27.
- **BGOW-001.53** (bilingual critical-flow accessibility suite) AC #3 — the web gate passing with
  that same pinned entry, keyboard-only, 320 CSS px reflow, 200% zoom and contrast thresholds.

Canon requires the coverage: `docs/requirements/wallet.md:33` (WAL-014) and
`docs/requirements/acceptance-criteria.md:51` (ACC-029) both mandate a web accessibility gate using
an exact pinned axe-core version and integrity.

## The precedent to follow

**BGOW-001.58 solved exactly this problem for the JVM** and is `Done`: provisioning runs outside
the sealed container, accepts only pinned coordinates, verifies each artefact against
`gradle/verification-metadata.xml`, mounts the result read-only, and fails closed by name. Mirror
its shape rather than inventing a second pattern — `make provision-jvm-dependencies`,
`scripts/build/provision-dependencies.sh` and `scripts/build/provision_dependencies.py` are the
working reference.

## The oracle this task must update, and must not weaken

The npm closure is currently pinned to exactly three entries by set equality in two independent
places, both under `scripts/build` and therefore owned by this task:

- `scripts/build/verify_lock.py:86`
- `scripts/build/node-check.mjs:60-68`, which additionally asserts the root package declares no
  `dependencies` and no `devDependencies`

Admitting the new pinned entries is in scope. **Weakening the closure is not**: after the change an
unpinned or floating addition must still refuse, which is what AC #7 exists to prove.

## Attempt 1 completed the work and returned BLOCKED on two gate-owned files — both legitimate

**Every acceptance criterion was proven by execution.** The implementation is complete and remains
uncommitted in the worktree:

- **AC #1–2**: the sealed `--network none` run resolved `axe-core@4.10.3` offline and launched
  `chrome-headless-shell 152.0.7977.54`, archive SHA-256
  `11cedb5568cd374a76eb738e40bd434cd0c9956820fb406b8bd9edca53428d3e`.
- **AC #3–4**: named refusals for a flipped `ubuntu:libxrender1@0.9.10-1.1build1`, an undeclared
  `npm:playwright@1.55.0`, a missing browser digest, an absent store, and an incomplete
  `npm:axe-core@4.10.3` store. **Warm-cache fallback was also refused.**
- **AC #5**: two fresh stores produced the identical aggregate SHA-256
  `57c7dfd610420a81866dbad1a598fb746f73b38c093badbb9489055062bc9cc1`, and `packages/rp-sdk` still
  passed with the web store absent.
- **AC #6**: with only the digest comparison disabled a mutated artefact passed (`rc 0`); the
  restored verifier rejected that identical artefact (`rc 1`). The refusal is owned by the
  enforcement.
- **AC #7**: both the Python and Node closure oracles reject a floating `playwright: latest`, and
  **neither oracle was weakened**.

Six focused regression tests pass, each proven to redden when its guard is removed.

### The two blockers, and why the scope is widened rather than the controls bypassed

**1. `scripts/release/SECURITY-EXIT.json:43`** binds the
`DEPENDENCY_LICENCE_OR_NOTICE_OMISSION` negative fixture to digest `ea6ced…`. The fourth npm row
this task legitimately adds changes that closure to `57fafe…`. The fixture must move with the
closure it describes; that is the control working, not failing.

**2. `infra/key-management/.../OpsKeysTest.kt:462`** asserts
`taskFiles.size == 74`, and the assigned base contains **75**.

**The second is my error, not the worker's.** Chartering BGOW-001.74 added the 75th task and broke a
control that pins the differential corpus by exact count. The count is *correct design* — deriving
it from the directory listing would make the assertion vacuous — so it is an independent literal
that must be maintained whenever a task is chartered. **Any future charter must update it in the
same commit.**

Both files are added to this task's declared paths as exact file paths rather than whole
directories, so the widening is the minimum that lets the work be committed and verified.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Mirror BGOW-001.58 for the npm and browser lanes. Add a provisioning step that runs outside the sealed container, reads only repository-tracked pinned coordinates and digests, materialises a local npm store and a pinned headless browser, and verifies every artefact against its recorded digest before use. Mount the result read-only into the sealed workload and keep the workload on no network with npm offline. Update the two npm closure oracles to admit exactly the newly pinned entries while still refusing unpinned or floating additions. Prove refusal is owned by the enforcement by flipping one artefact byte, removing a digest and disabling only the digest check, each refusing by name and each restored refusal returning. Prove reproducibility with two provisioning runs producing identical digests, and prove additivity by building with the provisioned store absent.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-74-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: d2d06e0bf1dac0cca0ef0b055dd11dc89c03688e
Candidate commit: 57a4b6d9faa9ea83854ffe779455448056d2161c
Reviewed candidate: 57a4b6d9faa9ea83854ffe779455448056d2161c
Review verdict: PASS
Verification result: PASS
Integration commit: 57a4b6d9faa9ea83854ffe779455448056d2161c
<!-- SECTION:SUMMARY:END -->
