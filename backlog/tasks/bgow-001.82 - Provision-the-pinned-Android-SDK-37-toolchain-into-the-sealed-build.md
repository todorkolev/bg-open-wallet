---
id: BGOW-001.82
title: >-
  Provision the pinned Android SDK 37, emulator and FULL dependency closure into
  the build
status: To Do
assignee:
  - '@bgow-worker'
created_date: '2026-09-08 15:03'
updated_date: '2026-09-22 02:22'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.58
  - BGOW-001.60
  - BGOW-001.74
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/architecture/implementation-technology-stack.md
  - baseline/versions.lock
  - docs/components/app-and.md
  - docs/delivery/work-packages.md
  - docs/upstream/README.md
modified_files:
  - scripts/build
  - scripts/contracts
  - packages/contracts
  - gradle
  - build-logic
  - Makefile
  - settings.gradle.kts
  - .dockerignore
  - .github
  - packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json
  - packages/testkit/onboarding/oracle/result/run-result.mjs
  - integration/release/release-candidate/test_release_candidate.py
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.schema.json
parent_task_id: BGOW-001
type: task
ordinal: 82000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the sealed build image contains a pinned, offline-resolvable Android SDK platform 37, build-tools, platform-tools, command-line tools, emulator and x86_64 system image plus AGP 9.2.1, Kotlin 2.4.0, Jetpack Compose, Multipaz multipaz-longfellow 0.100.0 and every other FULL coordinate in the verified dependency closure, and the gate can run a KVM-accelerated emulator target, so no later FULL build reaches the network for a pin.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: SUP-001; GOV-004; OPS-001; SEC-001
acceptance_ids: ACC-014; ACC-026; ACC-043
contract_ids: CTR-021; CTR-043
component_ids: OPS-PLATFORM; APP-AND; APP-VERIFIER
journey_ids: J-01; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The toolchains lock, its closed schema, the lock verifier, the licence verifier and the evidence generator grow together to carry the Android SDK platform 37, build-tools, platform-tools, command-line tools, emulator and system-images;android-37.0;google_apis;x86_64 rows by exact version and digest; every site that froze the six-tool closure is extended in the same candidate and none is left contradicting another. The same candidate adds the ANDROID toolchain row at version 2.4.0 and a Temurin JDK 21 distribution row by exact digest for the Android qualification binding (Kotlin 2.4.0, AGP 9.2.1, Gradle 9.5.0, Temurin JDK 21 and JVM target 17), plus exact platform-tools adb and build-tools apksigner binary digests. The Kotlin/JDK/AGP reconciliation keeps JDK 21 for Android and the existing JDK 25 row for server builds rather than collapsing them.
- [ ] #2 gradle/verification-metadata.xml, gradle/libs.versions.toml and the provisioning manifest carry every AGP 9.2.1, Kotlin 2.4.0, AndroidX, Compose and multipaz-longfellow 0.100.0 coordinate the FULL modules need, mirrored into the offline dependency volume; a coordinate missing from the closure fails the build instead of reaching the network, and that failure is demonstrated
- [ ] #3 Before the multipaz-longfellow, Longfellow, circuits-v7 and libzk coordinates enter the verified closure, the supply-chain half of the scoped DEC-030 adoption exception is closed for them as required by the accepted scoped DEC-030 exception and the canonical adoption map in docs/upstream/README.md: the immutable upstream commit, the exact native payload and circuit artefact digests, the transitive licence and SBOM closure and the compatibility evidence are recorded as an accepted adoption record. A coordinate whose commit, payload digest, licence row or SBOM row is missing or unresolved fails the build rather than being admitted as a pin, and that refusal is demonstrated; the security and maintenance review and the negative-suite admission are closed by the Tier B contract producer before the first dependent product build
- [ ] #4 A gate target passes /dev/kvm through to the workload, boots the pinned system image headless to a ready state with adb reachable, and refuses with a typed reason instead of falling back to software emulation when KVM is absent; the KVM device is wired only into that target and does not widen the read-only, capability-dropped posture of the ordinary verify target
- [ ] #5 A throwaway Android library module and a throwaway Compose application module compile hermetically inside the gate and a probe APK installs and launches on the emulator over adb; both probes are removed or kept only as build-foundation probes and never become product code
- [ ] #6 Image reproducibility is unchanged (two builds produce the same descriptor), the image-licence check and the evidence generator record the new toolchain rows, and the Kotlin/JDK/AGP matrix is reconciled into one tested combination rather than two competing compiler pins
- [ ] #7 This task delivers no surface of its own; its result becomes human-visible as the Android wallet activation flow that this toolchain builds and runs in the Android wallet application shell task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #8 Re-derive the two existing BouncyCastle and SVC-PID descriptive source-line anchors in gradle/libs.versions.toml against the current referenced canonical rows, closing .143 F1. These are comment-only traceability bindings; preserve the corresponding dependency values except for the separately required FULL coordinate updates, and verify the normal dependency-cache and build closure after the whole-file digest changes. No comment is treated as an executable policy oracle.
- [ ] #9 The accepted BGOW-001.144 selected-FULL control plan, schema, predicate specifications, evaluator anchors, vectors and execution/result contract remain byte-identical in this candidate. Any in-scope generator or package change that would alter those bytes fails and is returned for plan re-allocation before implementation; this task neither regenerates the plan nor invalidates already accepted owner evidence.
- [ ] #10 If this candidate changes any foundation generator input or generated output, packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json is regenerated and the REPRODUCIBILITY_SHA256 pin in packages/testkit/onboarding/oracle/result/run-result.mjs is set to its raw SHA-256 with no other byte of run-result.mjs changed; otherwise both stay byte-identical. The sealed-lane generated-output drift check passes on the exact candidate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Follow the Swift and PostgreSQL provisioning precedent: pin every SDK, emulator and system-image archive with its digest and licence, stage it outside the network-disabled step, mount it read-only, and extend the lock, licence and evidence descriptors together. Add the FULL Maven coordinates to the verified closure. Add one gate target with an explicit checked /dev/kvm pass-through and a narrowly writable AVD directory. Prove hermetic use with a throwaway library module, a throwaway Compose module and an adb install/launch probe.

Before freezing the candidate, compare every BGOW-001.144 selected-FULL control-plan and execution-contract byte with the assigned base and fail on drift. Keep task-owned implementation results outside the frozen plan and preserve their exact plan binding.

When this task changes generated-schema counts, update the release-candidate count expectations in the same candidate, and update scripts/contracts/test_foundation.py's exact-byte-closure-fault membership expectations; keep each expectation independently derived and preserve every existing test name and refusal case.

The package-name blocker is resolved by canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096 and the preceding BGOW-001.144 rebind, with BGOW-001.81 reaccepted before dispatch through the existing dependency graph. SDK/API37 and min API29 assertions remain unchanged; use the exact canonical platform/system-image package paths containing android-37.0. Reuse retained successful SDK/KVM/Compose investigation as navigation and already provisioned artifacts when measured inputs match, without transferring old candidate PASS. The two added positive-fixture paths permit only necessary generated Android-toolchain/schema digest closure. AC9 stays verbatim: the selected FULL control family is byte-identical to this task's newly assigned base. No regeneration of that frozen family or weakening of its gate is authorized.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Reopened/planned after canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096, under the user's standing authorization for all needed work. Exactly six package-name corrections preserve API37/min29 and all product/trust/security semantics. Historical PASS is not transferred to a new candidate.
Superseded task contract: d18ea06f45fd4a2239100f602946a29e07bd4d8c:backlog/tasks/bgow-001.82 - Provision-the-pinned-Android-SDK-37-toolchain-into-the-sealed-build.md
Superseded task SHA256: 0b750b00081deed8a0fa126b472197432858dcb014dfd856e6b1b8b6682e9b12
Superseded task archive: /home/vscode/bgow-scratch/evidence/canonical-correction/20260922/plan/BGOW-001.82.superseded-d18ea06.md
Superseded canonical input-set digest: 1df902a4e93e5d17f5e7e3a0cc16b367b8f2f9379f24901a965d6f66f4a45eef
Superseded attempt: 1
Next attempt after reviewed planning checkpoint: 2

Immutable superseded evidence; not current completion:
````text
Previous notes:
P14 carries P13 N2/P12 N-B and accepted .143 F1 into this declared owner: the adoption AC now cites accepted canonical sources rather than importing a draft, and the two descriptive Gradle source anchors receive an explicit closure criterion. No draft-only obligation, new native adoption or .129 scope is introduced.

Attempt: 1
Worker branch: codex/bgow-001-82-attempt-1
Verification commands: make verify; scripts/build/run-target.sh verify-android-toolchain; git diff --check
Assigned worker: Claude Opus 5, high effort, in the pre-created isolated candidate worktree; normal host authentication, with Git/build/test commands executed in its devcontainer path. No credential transfer is authorized by this checkpoint.
Planning acceptance: eb70905760ba5292db302656fb447b89caf0b991, fresh whole-graph semantic review and exact-diff PASS, report SHA256 8bd37cf179959d5270a23d11de8c973afa8bc195c288120b687add82a07af61f; current-P validation and dispatch preflight passed. F1 was withdrawn after behavior-level checking; F2/F3 are now explicit .86/.134 Plan handoffs. Cross-host path visibility is not evidence loss or a reason to prune worktrees.
Manager orientation to verify before reliance: .81 already delivered the six registered buildable foundation roots and their real existing-lock consumption. Preserve that delivered topology, E2E-selected behavior and all accepted .144 frozen FULL control/execution-contract bytes; do not recreate them. This task owns the additional pinned Android/emulator/JDK21 and FULL dependency/adoption closure, reconciliation and hermetic probes. Its actual remaining delta must be established from current source and locks before editing. D1 foundation preservation remains structurally guarded by .81 AC1/AC2.
Environment: real host /dev/kvm is readable and writable with AMD svm (ordinary sandbox hides it); runtime qualification is still required in the candidate. Workspace had approximately25GiB free at dispatch preparation: reuse accepted caches and the existing isolated worktree, bound scratch under /home/vscode/bgow-scratch, and never prune unrelated registrations, images or evidence.
Worker supplies focused regressions and causal control/mutation proof with captured exit codes. Root runs official gates once on the frozen complete candidate, including the separately scoped verify-android-toolchain target; ordinary verify must retain its current device-free, read-only, capability-dropped posture. Candidate is exactly one commit whose parent is this checkpoint. No partial READY, detached unfinished proof, new canonical pin, changed frozen plan or permission bypass. Implementation deadline: 2026-09-21T15:00:00Z.

Task-local blocker recorded 2026-09-21: attempt 1 stopped without a candidate or repository edits. Canonical platform/image package IDs android-37 are absent from the verified live Google indexes; published android-37.0 packages were downloaded, pinned, and successfully exercised under KVM. Six canonical literal corrections require owner authorization; a concrete proposal is pending at host /home/user/bgow-scratch/evidence/bgow-001.82/attempt-1/decision/canonical-six-site-patch.proposal.md (SHA-256 338246b17ec505a218a2480202f2d6d39ad7abcaea4e73119fdcf8160b48ae01). API 37 requirements remain unchanged. Verified pins/spikes are retained at container /home/vscode/bgow-scratch/evidence/bgow-001.82/attempt-1/claude-opus-5/. The original SCOPE-CONFLICT attribution to AC9 was withdrawn: android-qualification-full-v1 is outside the frozen selected-FULL control family. Independent scope defect: the toolchain schema change requires canonical-delta-positive-fixtures-v1.json and .schema.json; those paths must be added through a new reviewed To Do plan before attempt 2. Preserve accepted historical .144 AC/evidence; no retrospective acceptance rewrite. No Q-ID is invented; Blocking decisions remains none. Continue independent runnable tasks while this task is Blocked.
````

Current disposition: the former canonical-package approval blocker is resolved by the standing user permission and the canonical commit above. To Do waits on the existing dependencies, especially BGOW-001.81, after BGOW-001.144 rebind. AC9 scope-conflict remains withdrawn; no supply-chain or SDK admission proof is waived.
<!-- SECTION:NOTES:END -->
