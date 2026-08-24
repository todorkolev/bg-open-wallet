---
id: BGOW-001.74
title: Provide verified offline browser and npm provisioning for the sealed build
status: In Progress
assignee: []
created_date: '2026-08-23 21:45'
updated_date: '2026-08-24 08:42'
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
- [ ] #1 The sealed container resolves a declared external npm package while running with no network and npm still offline: resolution comes only from a provisioned local store mounted read-only, and no remote registry is declared
- [ ] #2 A pinned headless browser is launchable inside the sealed workload, resolved from provisioned content by digest, never from the network, and its exact version is fixed in repository-tracked metadata
- [ ] #3 Provisioning runs outside the sealed container, accepts only coordinates pinned in repository-tracked metadata, and verifies every artefact against its recorded digest; an artefact with one flipped byte, an unpinned coordinate and a missing digest each refuse by name
- [ ] #4 The sealed runner fails closed and names the offending coordinate when the provisioned store is missing, incomplete or digest-mismatched, and never falls back to the network or to a warm cache left over from an earlier run
- [ ] #5 Provisioning is reproducible and additive: two runs over the same manifest produce identical artefact digests, and with the provisioned store absent every component that declares no external npm dependency still builds and passes its tests
- [ ] #6 Disabling only the digest enforcement admits a mutated artefact, and restoring it refuses that artefact again, so the refusal is owned by the enforcement rather than by any string the candidate writes
- [ ] #7 The npm closure oracles admit exactly the newly pinned entries and nothing else, and continue to reject an unpinned or floating addition
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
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

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Mirror BGOW-001.58 for the npm and browser lanes. Add a provisioning step that runs outside the sealed container, reads only repository-tracked pinned coordinates and digests, materialises a local npm store and a pinned headless browser, and verifies every artefact against its recorded digest before use. Mount the result read-only into the sealed workload and keep the workload on no network with npm offline. Update the two npm closure oracles to admit exactly the newly pinned entries while still refusing unpinned or floating additions. Prove refusal is owned by the enforcement by flipping one artefact byte, removing a digest and disabling only the digest check, each refusing by name and each restored refusal returning. Prove reproducibility with two provisioning runs producing identical digests, and prove additivity by building with the provisioned store absent.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-74-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
