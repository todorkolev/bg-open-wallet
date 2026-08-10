---
id: BGOW-001.58
title: Provide verified offline JVM dependency provisioning for the sealed build
status: Done
assignee: []
updated_date: '2026-08-10 11:40'
created_date: '2026-08-09 22:45'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.57
references:
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
modified_files:
  - scripts/build
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
  - Makefile
parent_task_id: BGOW-001
type: task
ordinal: 58000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: give the sealed offline build one verified way to obtain the external JVM dependencies the canonical technology stack mandates, so no component task has to reach the network out of band to make its own verification pass.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-BUILD
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The sealed container resolves a declared external Maven coordinate while still running with no network and Gradle still offline: resolution comes only from a provisioned local repository mounted read-only, and settings.gradle.kts declares no remote repository
- [x] #2 Provisioning runs outside the sealed container, accepts only coordinates pinned in repository-tracked metadata, and verifies every artefact against gradle/verification-metadata.xml; an artefact with one flipped byte, an unpinned coordinate and a missing digest each refuse by name
- [x] #3 The sealed runner fails closed and names the offending coordinate when the provisioned tree is missing, incomplete or digest-mismatched, and never falls back to the network or to a warm Gradle cache left over from an earlier run
- [x] #4 Provisioning is reproducible and additive: two runs over the same manifest produce identical artefact digests, and with the provisioned tree absent every module that declares no external coordinate still builds and passes its tests
- [x] #5 Disabling only the digest enforcement admits a mutated artefact, and restoring it refuses that artefact again, so the refusal is owned by the enforcement rather than by any string the candidate writes
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add a repository-tracked dependency manifest and a provisioning step that runs on the manager, where network access exists, and writes a local Maven repository outside the sealed container. Verify every fetched artefact against gradle/verification-metadata.xml before it is written, refusing unpinned coordinates and digest mismatches by name. Mount that repository read-only into the foundation container and declare it as the only Gradle repository, leaving the container with no network and Gradle offline. Make the runner fail closed with the offending coordinate when the tree is missing, incomplete or mismatched, and prove the enforcement owns the refusal by disabling only the digest check, admitting a mutated artefact, restoring the check and refusing it again.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-58-attempt-2
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Fault from review 1

**The full-tree verifier is copied into the container and never invoked, so the
sealed runner accepts an invalid provisioned tree.** `run-target.sh:103` mounts
the dependency volume after only `docker volume inspect`, and
`container-entrypoint.sh:47` copies the verifier without running it, so the only
enforcement left is `--dependency-verification=strict` at line 134 — which
covers exactly the artefacts Gradle happens to resolve and nothing else.

Reproduced by review: with the provisioned volume's manifest-binding marker
altered by one character, `provision-dependencies.sh` refused it, and the sealed
`run-target.sh dependency-probe` then mounted the same volume and returned
`BUILD SUCCESSFUL` resolving 18 artefacts. Criterion 3 requires the runner to
fail closed and name the offending coordinate when the tree is missing,
**incomplete or digest-mismatched**; a tree whose binding no longer matches is
digest-mismatched, and nothing stopped it.

Everything else in the candidate held under independent attack, including the
four-step proof at a review-chosen byte offset, a genuinely warm hostile Gradle
cache, determinism across two provisioning runs, and the additive case.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 1f209889c4ac8fa1b0be3575bb67a70ff3ae27c7
Candidate commit: 43688c4aedf2b804d0dbf01a93661635323a6d5b
Reviewed candidate: 43688c4aedf2b804d0dbf01a93661635323a6d5b
Review verdict: PASS
Verification result: PASS
Integration commit: 43688c4aedf2b804d0dbf01a93661635323a6d5b
<!-- SECTION:SUMMARY:END -->
