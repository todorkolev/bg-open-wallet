---
id: BGOW-001.82
title: >-
  Provision the pinned Android SDK 37, emulator and FULL dependency closure into
  the build
status: Demo Pending
assignee:
  - bgow82_plan_review
created_date: '2026-09-08 15:03'
updated_date: '2026-09-29 01:00'
labels:
  - implementation
  - revalidation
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
  - >-
    packages/testkit/onboarding/manifests/canonical-delta-contract-registry-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-contract-vectors-v1.json
  - scripts/release/evidence.py
  - scripts/release/SECURITY-EXIT.json
  - >-
    integration/mobile/android-qualification/src/test/kotlin/bg/openwallet/integration/androidqualification/AndroidQualificationTest.kt
  - integration/mobile/android-qualification/README.md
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
- [x] #1 The toolchains lock, its closed schema, the lock verifier, the licence verifier and the evidence generator grow together to carry the Android SDK platform 37, build-tools, platform-tools, command-line tools, emulator and system-images;android-37.0;google_apis;x86_64 rows by exact version and digest; every site that froze the six-tool closure is extended in the same candidate and none is left contradicting another. The same candidate adds the ANDROID toolchain row at version 2.4.0 and a Temurin JDK 21 distribution row by exact digest for the Android qualification binding (Kotlin 2.4.0, AGP 9.2.1, Gradle 9.5.0, Temurin JDK 21 and JVM target 17), plus exact platform-tools adb and build-tools apksigner binary digests. The Kotlin/JDK/AGP reconciliation keeps JDK 21 for Android and the existing JDK 25 row for server builds rather than collapsing them.
- [x] #2 gradle/verification-metadata.xml, gradle/libs.versions.toml and the provisioning manifest carry every AGP 9.2.1, Kotlin 2.4.0, AndroidX, Compose and multipaz-longfellow 0.100.0 coordinate the FULL modules need, mirrored into the offline dependency volume; a coordinate missing from the closure fails the build instead of reaching the network, and that failure is demonstrated
- [x] #3 Before the multipaz-longfellow, Longfellow, circuits-v7 and libzk coordinates enter the verified closure, the supply-chain half of the scoped DEC-030 adoption exception is closed for them as required by the accepted scoped DEC-030 exception and the canonical adoption map in docs/upstream/README.md: the immutable upstream commit, the exact native payload and circuit artefact digests, the transitive licence and SBOM closure and the compatibility evidence are recorded as an accepted adoption record. A coordinate whose commit, payload digest, licence row or SBOM row is missing or unresolved fails the build rather than being admitted as a pin, and that refusal is demonstrated; the security and maintenance review and the negative-suite admission are closed by the Tier B contract producer before the first dependent product build
- [x] #4 A gate target passes /dev/kvm through to the workload, boots the pinned system image headless to a ready state with adb reachable, and refuses with a typed reason instead of falling back to software emulation when KVM is absent; the KVM device is wired only into that target and does not widen the read-only, capability-dropped posture of the ordinary verify target
- [x] #5 A throwaway Android library module and a throwaway Compose application module compile hermetically inside the gate and a probe APK installs and launches on the emulator over adb; both probes are removed or kept only as build-foundation probes and never become product code
- [x] #6 Image reproducibility is unchanged (two builds produce the same descriptor), the image-licence check and the evidence generator record the new toolchain rows, and the Kotlin/JDK/AGP matrix is reconciled into one tested combination rather than two competing compiler pins
- [ ] #7 This task delivers no surface of its own; its result becomes human-visible as the Android wallet activation flow that this toolchain builds and runs in the Android wallet application shell task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [x] #8 Re-derive the two existing BouncyCastle and SVC-PID descriptive source-line anchors in gradle/libs.versions.toml against the current referenced canonical rows, closing .143 F1. These are comment-only traceability bindings; preserve the corresponding dependency values except for the separately required FULL coordinate updates, and verify the normal dependency-cache and build closure after the whole-file digest changes. No comment is treated as an executable policy oracle.
- [x] #9 The accepted BGOW-001.144 selected-FULL control plan, schema, predicate specifications, evaluator anchors, vectors and execution/result contract remain byte-identical in this candidate. Any in-scope generator or package change that would alter those bytes fails and is returned for plan re-allocation before implementation; this task neither regenerates the plan nor invalidates already accepted owner evidence.
- [x] #10 If this candidate changes any foundation generator input or generated output, packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json is regenerated and the REPRODUCIBILITY_SHA256 pin in packages/testkit/onboarding/oracle/result/run-result.mjs is set to its raw SHA-256 with no other byte of run-result.mjs changed; otherwise both stay byte-identical. The sealed-lane generated-output drift check passes on the exact candidate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Follow the Swift and PostgreSQL provisioning precedent: pin every SDK, emulator and system-image archive with its digest and licence, stage it outside the network-disabled step, mount it read-only, and extend the lock, licence and evidence descriptors together. Add the FULL Maven coordinates to the verified closure. Add one gate target with an explicit checked /dev/kvm pass-through and a narrowly writable AVD directory. Prove hermetic use with a throwaway library module, a throwaway Compose module and an adb install/launch probe.

Before freezing the candidate, compare every BGOW-001.144 selected-FULL control-plan and execution-contract byte with the assigned base and fail on drift. Keep task-owned implementation results outside the frozen plan and preserve their exact plan binding.

When this task changes generated-schema counts, update the release-candidate count expectations in the same candidate, and update scripts/contracts/test_foundation.py's exact-byte-closure-fault membership expectations; keep each expectation independently derived and preserve every existing test name and refusal case.

The package-name blocker is resolved by canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096 and the preceding BGOW-001.144 rebind, with BGOW-001.81 reaccepted before dispatch through the existing dependency graph. SDK/API37 and min API29 assertions remain unchanged; use the exact canonical platform/system-image package paths containing android-37.0. Reuse retained successful SDK/KVM/Compose investigation as navigation and already provisioned artifacts when measured inputs match, without transferring old candidate PASS. The two added positive-fixture paths permit only necessary generated Android-toolchain/schema digest closure. AC9 stays verbatim: the selected FULL control family is byte-identical to this task's newly assigned base. No regeneration of that frozen family or weakening of its gate is authorized.

The generic canonical-delta contract registry and schema-negative vectors are included in this task solely to preserve the Android toolchains schema and fixture digest closure. Keep unaffected rows, diagnostics and refusal cases unchanged. These two generic outputs are distinct from the selected-FULL control-plan/vector/execution family; AC9 remains literal byte identity for that frozen family. Regenerate the already scoped foundation reproducibility manifest and its single run-result digest pin as AC10 requires, then check the complete generated-output set so no omitted stale binding is accepted.

Close the independently demonstrated SDK/adoption/evidence defects together. Bind every acquired SDK/JDK archive and complete installed payload to measured exact bytes, including functional files, parsed package/licence metadata and the complete JDK. Require an explicit verified licence disposition for each locked toolchain and explicit POM/licence/SBOM/source/native/circuit relationships for every admitted Multipaz coordinate; derive source/circuit bindings from independently verified official bytes and prove causal per-row omissions fail. Reuse measured caches and bounded acquisition within available disk space.

The two release-source paths scripts/release/evidence.py and scripts/release/SECURITY-EXIT.json are scoped solely for the corresponding licence/SBOM consumer and producer-dependent refusal-evidence bindings. Preserve all existing abuse-case IDs, order, criteria, test names and refusal behavior; re-derive affected negative-case identities and their dependent record binding after the final toolchain lock is frozen. Update the paired G2 verbatim digest expectation to that measured final lock without deriving the expected value from the file under test. Check the complete generated/refusal binding closure; the triage's four current affected SECURITY-EXIT rows are measured C4 orientation, not permission to ignore additional causal drift from the repaired producer. All ten AC and three DoD remain unchanged, including literal AC9 byte identity for the accepted selected-FULL family.

Complete the remaining causal regression proof through the real SDK/JDK and adoption admission functions: unmutated passing controls, precise typed refusals for payload and per-coordinate/material corruption, and independently disabled-guard controls that make the corresponding exact regression fail. The current C5 guards and payload are correct; the demonstrated gaps require test repairs, not lock, pin, schema or product changes. Use small deterministic regular-file fixtures and preserve original cache bytes.

The Android qualification test and module README are scoped solely for the direct consumer transition from absent to present pinned ANDROID 2.4.0. Require exactly one correct toolchain row, expect the existing artifact trigger to resolve ANDROID_TOOLCHAIN, update the resulting live unresolved count from 16 to 15, and stop the scratch helper from appending a duplicate row. Preserve all test names and unrelated counts/refusals. Keep unresolved-qualification.tsv byte-identical: its 16 conditional E2E rows remain the accepted ledger and later qualification owners retain their outcomes. Do not edit the trigger probe, Unresolved.kt, final qualification lock or any selected-FULL path. Update only the stale pre-provision README explanation. Verify both targeted regressions and the complete Android qualification module before candidate freeze.

RP-03 dependency/input revalidation: retain the latest accepted source behavior and every unchanged Description/AC/DoD/scope obligation. The newly accepted BGOW-001.144 binding closure is the current base input, not a transferred old PASS. Use the reviewed revalidation label only for a distinct empty candidate after confirming no task-local source repair is needed, then run every current obligation and obtain fresh independent exact-candidate review. If source repair is needed, return for an ordinary revised plan before writing. Reuse cached toolchain/input bytes only by verified digest; actual execution receipts bind the new candidate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 7
Worker branch: codex/bgow-001-82-attempt-7
Verification commands: make verify; make verify-android-toolchain; git diff --check
Worker identity: bgow82_plan_review (native Codex gpt-6-sol, xhigh)
Reviewed plan P: 0befd871e5fe8969b92cf26d56658cb09c0b5cc5; independent plan review PASS, zero blocking or omitted findings, two non-blocking notes. Report: /home/user/bgow-scratch/evidence/planning/20260928-bgow-82-rp03/REPORT.md SHA-256 6e35cd69912af225cc7337749550fb707d346a852bde94bd46bd2e3e755d3931.
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/vscode/bgow-scratch/evidence/BGOW-001.82/7/bgow82_plan_review/CRCP-PHASE-A.v2.md
CRCP Phase A SHA-256: e6cb6ac456da878a27e3aef30d6ee00114a8fdfa3ec996b6873b9f5f03950178
Phase A trigger: current-canon/input revalidation after accepted BGOW-001.144 C15 and .81 C4; compare from task-path P 0befd871e5fe8969b92cf26d56658cb09c0b5cc5; Next attempt: 7. Phase A finds no task-local source repair. All 20 declared .82 source paths are unchanged since .144 C15; previous C5 review gaps and aggregate qualification failure were closed by accepted C6, whose later inputs are revalidated rather than credited. Current canonical digest eefb8164806a8fe56e4e7718aab84add8bd205ad31bdaf1c99381b2317782262.
Pre-work correction: the original checkpoint A7 a55f0dd7bbf35dc7324b5b3eb7a9ca44cc404c0a stopped before source work because its Phase-A receipt lacked the validator-required literal “Next attempt: 7” (PHASE_A_BINDING_MISMATCH). No candidate, build, or product check was produced. The corrected immutable v2 receipt above rebinds the same unstarted attempt; rerun required pre-work against the corrected A before any implementation work.
Dependency receipt: .58/.60/.74 Done; .81 Demo Pending with only human AC #9 open, admitted to downstream engineering by .163. .82's human AC #7 stays unchecked and is recorded Demo Pending only after all engineering AC/DoD pass; close it only at final owner walkthrough.
Revalidation controls: produce a distinct empty sole-child C7 only if all current task obligations pass without a task-local repair. Recheck all current AC/DoD, including Android/JDK/adoption refusals, offline missing-coordinate refusal, KVM refusal and ready-state probe, AC9 selected-FULL literal byte identity, AC10 generated-output/pin closure, image reproducibility and current qualification consumer. Do not transfer C6 PASS or old receipts. If any source repair is needed, stop and return for ordinary revised planning before writing.
Disk receipt: scoped cleanup record /home/user/bgow-scratch/evidence/BGOW-001.81/4/bgow-162-implementation-opus55-a1/DISK-RISK-CLEANUP.md SHA-256 2a32ad9f15cf165d5e51fb746306613a5a55729f3c56b653328b00b1e8b1911a. Fresh host df after cleanup: 21,661,466,624 B free (~20.17 GiB); prior same-tree full-gate peak decline was 4.41 GiB, while the separate Android target's peak is not bounded by that receipt. Before each heavy gate, remeasure, estimate that gate's expected peak plus 10 GiB reserve, and stop before it if the reserve cannot be preserved. No gate ran during cleanup. Latest manager measurement after the 22:14 UTC warning: 21,600,374,784 B free (~20.12 GiB), above 20 GiB; no additional cleanup or tests were needed. Recheck expected cost plus the 10 GiB reserve before any heavy gate.
Independent candidate review must be fresh and exact C7. Main campaign HEAD remains A7 through validation/review; manager integrates only after PASS. The plan review's non-blocking notes: preserve superseded notes as history; explicitly record AC #7 as Demo Pending when eligible.

Prior Implementation Notes, preserved verbatim as fenced history (not current dispatch):
``````````text
Attempt: 6
Worker branch: codex/bgow-001-82-attempt-6
Verification commands: make verify; make verify-android-toolchain; git diff --check

Reopened for RP-03: the deterministic APP-IOS committed-credential replay erratum restores the unchanged CTR-026 and machine-profile single UTC-minute validity rule. Canonical source identities and their affected dependency closure require fresh exact-candidate acceptance; old PASS remains historical only.
Superseded task revision: ae57da690d24b58701842fd1d672f5b28058b859
Superseded task blob SHA256: c815ab80009c241f694ca8dcc031311e4ffa1c79afa8fdf771a968948fe0b45a
Superseded canonical snapshot: 0c5e127de3fa0252cdefa89cae527d64896ef9c6073788d12dfd26c40bbdd229
Superseded task archive: /home/vscode/bgow-scratch/evidence/recovery-20260926/rp03-reopening/BGOW-001.82.superseded.md

Immutable superseded evidence; not current completion:
```````text
Previous implementation notes:
Attempt: 6
Worker branch: codex/bgow-001-82-attempt-6
Verification commands: make verify; make verify-android-toolchain; git diff --check
Continue BGOW-001.82 (Provision the pinned Android SDK 37, emulator and FULL dependency closure into the build) on the same authorized gpt-5.6-sol/high worker, no /compact for the unfinished task. Read the complete committed task and current referenced docs. Root owns plan/claim/official checks/acceptance; Luna owns worker/reviewer coordination with one existing watcher.

Exact P10 8eab4bb38982f8184686b7c7431fb493f211ed7d received fresh independent whole-current-plan PASS with 0 blocking, 0 non-blocking, 0 omitted/unadjudicated findings. Root read the full report at /home/vscode/bgow-scratch/evidence/planning/20260922-p10/bgow-82-plan-review-p10-codex/REPORT.md, SHA256 3d190b31a1377b131db755f465ceeec372d6030b6c54393256a37348ab322781. Root P10 make verify-automation passed 23:21:46UTC. Reviewer could not locate that validation log; root independently completed the gate and rehashed its immutable log at /home/vscode/bgow-scratch/evidence/BGOW-001.82/5/manager/p10-validation.log, SHA256 f945b0d9b21de9b874e603ac2240ea83e3c6559e72a1e895e0481a9ffccc9f35. This is root execution evidence and is not relabelled as reviewer verification. All current semantic obligations were independently covered.

Preserve C5 5ba21033b1bd3f5c216081a02ae64c1b22c8834e and apply its source patch on this new exact base without an intermediate commit. Repair the two causal regression gaps from its complete review (SHA256 b7fe49cdfe3d12fb2f0ecbb9feee17eb92fba569e2aa804e15b40ae167e31323) and the root aggregate qualification regression. Bounded triage (SHA256 d50d86c507713e507090bf4f6d8b19fd6c2832904fab7b29460c07b2e47c6c44) read by root establishes proportionality, producer ownership, no canonical cause, offline attainability and test-only defects. Reports are in /home/vscode/bgow-scratch/evidence/BGOW-001.82/5/.

Current SDK/JDK and adoption guards and accepted material work. Use small regular-file fixtures to exercise real admission functions with passing controls, precise SDK/JDK and per-coordinate POM/licence/SBOM/source/native/circuit refusals. Demonstrate each exact targeted regression fails when its guard is disabled in a disposable copy. Patch unrelated prerequisites only, never the tested guard or manifest algorithm. Avoid raw KeyError, schema self-equality and whole-row omissions as substitutes for direct causal proof. Preserve original caches, all existing test names and refusal behavior. Do not rewrite current product code, lock, schema or pins merely to make these tests easier.

Coordinate only the declared Kotlin qualification test and module README: require exactly one ANDROID 2.4.0 row; existing trigger resolves ANDROID_TOOLCHAIN; live unresolved count becomes 15; scratch helper must not append a duplicate row. Preserve the other independently correct counts. Keep unresolved-qualification.tsv and the 16 selected-FULL files byte-identical to the assigned base, preserving later qualification ownership. Do not edit trigger probe, Unresolved.kt or final qualification lock. Run targeted regressions and the complete Android qualification module in the sealed offline image. No qualification, human, physical-device, Tier-B, certification or production claim follows.

All 10 AC, 3 DoD and 20 scope entries apply. Prove complete generated/refusal closure without an unnecessary generator run if producer inputs remain unchanged. C5 root actual Android PASS and build-foundation/E2E controls are retained navigation only; full make verify failed at qualification, and new exact-C checks/review are still required. Return one clean non-merge sole-child candidate and a full immutable packet with findings dispositions, test preservation, focused positive and causal-negative evidence, mutation diffs/inner exits/log digests, failed attempts and limitations. Root runs actual Android target, full aggregate and fresh independent review before accepting it.

Worktree host /home/user/work/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3, container fa2385b377cb:/workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3. Git/build as vscode. Evidence /home/vscode/bgow-scratch/evidence/BGOW-001.82/6/<worker-id>/. Preserve earlier branches and packets; reuse pinned caches, no unrelated cleanup or credential transfer.

Explicit new implementation wall deadline 2026-09-23T01:30:00Z replaces the superseded attempt's 00:30 deadline. Coordinator renews the same claim every 30 min and waits quietly through the existing watcher; finish on complete packet or concrete blocker. User authorizes sol/high through 2026-09-23T08:00Z, then check Claude and return Opus5/high.
C5 mutable worker final archived before reuse at /home/vscode/bgow-scratch/evidence/BGOW-001.82/5/manager/attempt5-worker-final.md, SHA256 79cd43b89eee8c4f171cd49e6727b0ac3d97aac09cb4a59cd1ee0536d3436137.

Preserved planning and immutable superseded history:

Current plan reallocation for BGOW-001.82 (Provision the pinned Android SDK 37, emulator and FULL dependency closure into the build): add exactly the Android qualification Kotlin test and its module README to ordinary scope. All 10 AC, 3 DoD, dependencies, references, canon and product semantics remain unchanged. Fresh independent current-document/outstanding-graph review and dispatch preflight precede activation.
Superseded attempt: 5
Superseded assigned base: e27e113cb7adc6d53aac4dac8b7b31823a6cb520
Superseded unaccepted candidate: 5ba21033b1bd3f5c216081a02ae64c1b22c8834e, preserved on codex/bgow-001-82-attempt-5.
Next attempt after the reviewed planning checkpoint: 6

Root read the complete exact C5 review at /home/vscode/bgow-scratch/evidence/BGOW-001.82/5/bgow-82-candidate-review-codex-a5/FINAL-REVIEW.md, SHA256 b7fe49cdfe3d12fb2f0ecbb9feee17eb92fba569e2aa804e15b40ae167e31323. REWORK: 2 blocking repeat-area findings, 0 non-blocking. Current complete SDK/JDK and per-coordinate adoption guards work; claimed causal tests remain green when those guards are disabled. These are regression-proof gaps, not current payload admission defects. Prior licence/G2/SECURITY-EXIT closure and selected-FULL byte identity passed, with no transferred acceptance.

Root actual Android gate PASS, log SHA256 f8c6aea884d2f0fc3552b6eed44be682182375fba5d8585494b38729495a58fe. Root make verify FAIL after 406 build tests and the recorded E2E groups passed: androidQualificationTest failed CANON_DEFECT_ANDROID_ROW_UNEXPECTEDLY_PRESENT at line66. Log SHA256 e03784bf5983557300fa32cac032aac73d13c3ac349bd2247fd4a11b85e86257; official-gates.json SHA256 658bb7eb7ccb282f027a5c2b07c3d91e35158f108124e787cdbc6e68681bb279. The immutable reviewer snapshot preceded the aggregate failure. Root's later workload/aggregate targets and final diff command were not completed.

Bounded triage read fully by root: /home/vscode/bgow-scratch/evidence/BGOW-001.82/5/triage-bgow-81-revalidation-codex-a3/TRIAGE-REPORT.md, SHA256 d50d86c507713e507090bf4f6d8b19fd6c2832904fab7b29460c07b2e47c6c44. Required order establishes proportionate causal tests, current producer ownership of exactly two stale integration consumers, no canonical cause, offline attainability and actual defects. Three coupled assumptions require correction: absence assertion, live unresolved count, duplicate scratch row; other qualification counts and the conditional ledger stay unchanged. No generator, test, implementation or source mutation ran during triage. No external blocker or controlled-change task is justified.

Keep all 16 selected-FULL paths and the 16-row unresolved qualification ledger byte-identical to the assigned base. Future candidate must retain exact root checks and fresh independent review. No qualification, physical-device, human, Tier-B, certification, production or platform-assurance claim follows. Luna coordinates the same authorized sol/high worker with one existing watcher; root owns plan/claim/checks/integration. Codex authorization ends2026-09-23T08:00Z, then check Claude and return Opus5/high.

Preserved planning and immutable superseded history:

``````text
Attempt: 5
Worker branch: codex/bgow-001-82-attempt-5
Verification commands: make verify; make verify-android-toolchain; git diff --check
Continue BGOW-001.82 (Provision the pinned Android SDK 37, emulator and FULL dependency closure into the build) on the same gpt-5.6-sol/high implementation worker, without /compact for this unfinished task. Read this committed task and current referenced docs directly. Root owns plan, claim, official checks and acceptance; Luna owns worker/reviewer coordination with one existing watcher.

Exact reviewed P9 bc38f7f209c91a830ac1987803a57c958284b903: fresh independent whole-current-plan review PASS, 0 blocking, 0 non-blocking, 0 omitted findings; all 143 current docs/baseline files and the outstanding graph covered. Root read the full report at /home/vscode/bgow-scratch/evidence/planning/20260922-p9/bgow-82-plan-review-codex-p9/REPORT.md, SHA256 964c180e3829534839f8d5cf27ec1b5af620d57c740572926fcb07688d385237. Root P9 make verify-automation PASS, log SHA256 b366eba26394a735df4f480d19ea4b625c415dcf12beb5fa52a67ce6700ae0c0. The five C4 defects remain open implementation obligations.

Repair every C4 blocking finding F1-F5 from the complete review SHA25656171ff1f4a87cca40d96b108cc454a304b1fffa3310d526b8d76aea8b86a69e. Bounded triage SHA25637f17bbe2a5ed3e81496fb51bdb7dd7d1823f97f1431e88bbe27ee7a1cc4b758 confirms proportionate, attainable ordinary-source repairs and precisely two scope additions. Both reports are under /home/vscode/bgow-scratch/evidence/BGOW-001.82/4/. No source/circuit digest becomes accepted through copying an assertion or reachability proof.

Apply the preserved C4 source patch from be1984743065e25c99b15fc3c82796ec46fe0d30 to the new exact assigned base, then implement the full correction within 18 declared scope entries. Freeze one sole-child non-merge candidate only after focused tests pass. Preserve all prior branches/packets; C4 was REWORK despite a passing real Android gate. Its root aggregate failed 11 tests / 6 errors; no previous proof transfers acceptance.

Manager orientation to independently verify: bind all SDK/JDK archives and complete installed payload/metadata/licence bytes; close every one of the 14 toolchain licence/evidence row and all 4 Multipaz coordinate POM/licence/SBOM/source/native/circuit relationships; use measured official bytes and causal per-row omission/payload-corruption controls. Keep the implementation minimal and coordinated with existing producers/consumers. Freeze final lock bytes before updating G2's independent literal oracle and re-deriving MobSF/dependent SECURITY-EXIT identities. Preserve all abuse IDs, order, criteria, test names and refusal behavior; trace all causal output drift rather than treating the four C4 rows as a fixed count after new changes.

All 10 AC / 3 DoD and literal AC9 stay unchanged. Prove all 16 selected-FULL files byte-identical to the assigned base. Generic canonical-delta registry/vectors/positive fixtures and foundation manifest/run-result pin remain a separate already-scoped family. Run the complete generated-output drift check after generation; keep unaffected rows and rejection semantics. No canonical, docs, baseline, automation, backlog, protected family or unrelated release edit is permitted. Report any genuinely necessary scope change before editing it.

Worktree host /home/user/work/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3, container fa2385b377cb:/workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3. Git/build as vscode. Evidence /home/vscode/bgow-scratch/evidence/BGOW-001.82/5/<worker-id>/. Root retained immutable C4 final /home/vscode/bgow-scratch/evidence/BGOW-001.82/4/manager/attempt4-worker-final.md SHAc2d94d45902aac9038941401a279ee880babf681330b0d7a9432fc818a163db2 and verified 45 packet entries. Reuse existing installed caches/verified inputs; roughly 4.1 GiB free. Stream or stage large inputs one at a time, no unrelated pruning or credential transfer.

Supply a complete READY_FOR_REVIEW packet only with exactA/C/parents/scope/cleanliness, all focused positive/causal-negative proof, unchanged-test mapping, failures and limitations. Root then runs actual make verify-android-toolchain, full make verify and a fresh exact-C review before acceptance. No arbitrary repeated aggregate runs by worker. No physical-device, human, Tier-B, qualification, certification or production claim.

This reworked implementation has an explicit new wall deadline 2026-09-23T00:30:00Z, replacing the superseded attempt's 22:30 deadline. Coordinator renews same claim every 30 min and waits quietly through the existing watcher; return early on complete result or concrete blocker. User's sol/high authorization expires 2026-09-23T08:00Z; then check Claude and return Opus5/high.

Preserved planning and immutable superseded history:

Current plan reallocation: add exactly scripts/release/evidence.py and scripts/release/SECURITY-EXIT.json to the ordinary implementation scope. All AC, DoD, dependencies, references, canon and product semantics remain unchanged. Fresh independent current-document/outstanding-graph plan review and dispatch preflight are required before activation.
Superseded attempt: 4
Superseded assigned base: b684a6c66fe5ce309100b36f665b0b534548d703
Superseded unaccepted candidate: be1984743065e25c99b15fc3c82796ec46fe0d30; preserved on codex/bgow-001-82-attempt-4.
Next attempt after the reviewed planning checkpoint: 5

Exact C4 review: /home/vscode/bgow-scratch/evidence/BGOW-001.82/4/bgow-82-candidate-review-codex-a4/FINAL-REVIEW.md SHA25656171ff1f4a87cca40d96b108cc454a304b1fffa3310d526b8d76aea8b86a69e. Root read the complete report: REWORK, five blocking findings, zero non-blocking and no exact prior repeats. F1 incomplete SDK/JDK payload accepted; F2 eight added toolchains missing release licence evidence; F3 per-coordinate adoption licence/SBOM and independently derived source/circuit provenance absent; F4 stale G2 lock digest oracle; F5 producer-dependent SECURITY-EXIT bindings stale.

Root exact-C gates: make verify-android-toolchain PASS SHA2563652bf0b062047fd7dfc07dfbd6562c44275e15088995eebc3b0ab7448572ec1; make verify FAIL exit2, 11failures/6errors SHA256962aff41e0d678a494bc8967e94c9b3cb1fc5576d0b7fd8511969fd06e805132, fully accounted for by F2/F4/F5. official-gates.json SHA256060c945a313b9605ec1ee531e3b4b75c8e59ca5796d9013f8b096a6439b53dab. Root's fail-fast pipeline did not reach its final diff command or later aggregate targets; reviewer diff-check PASS is separate evidence. No prior focused/gate success transfers acceptance.

Bounded pre-rework triage, read completely by root: /home/vscode/bgow-scratch/evidence/BGOW-001.82/4/triage-bgow-81-revalidation-codex-a3/TRIAGE-REPORT.md SHA25637f17bbe2a5ed3e81496fb51bdb7dd7d1823f97f1431e88bbe27ee7a1cc4b758. In required order it establishes proportionality, ordinary source ownership, no canonical cause, attainable official inputs and actual defects for all five findings. Exactly two omitted ordinary release paths are needed; no controlled-change task or canonical waiver is justified. The four current refusal bindings require re-derivation after the new lock; source/circuit constants require measured derivation, not assertion. HTTP availability is not archive-digest proof. About4.1GiB free requires streaming or bounded one-at-a-time large-input staging. No generators, implementation changes or tests were run during triage.

The selected-FULL16-file family stays literal byte-identical to the new assigned base; generic/foundation outputs remain a separate already-scoped family. Preserve the superseded branch and all failed/successful external packets. Work remains serial, root owns plan/claim/gates/integration and Luna coordinates the authorized worker. Codex gpt-5.6-sol/high authorization ends2026-09-23T08:00Z; then check Claude and return Opus5/high. No physical-device, human, Tier-B, qualification, certification or production claim follows from this task.

Preserved planning and immutable superseded history:

`````text
Attempt: 4
Worker branch: codex/bgow-001-82-attempt-4
Verification commands: make verify; make verify-android-toolchain; git diff --check
Continue BGOW-001.82 (Provision the pinned Android SDK 37, emulator and FULL dependency closure into the build) on the same gpt-5.6-sol/high worker without /compact. User authorization ends 2026-09-23T08:00Z; then check Claude and return to Opus 5 high.

Root rejected candidate 90de52b4d35e38a47fd9be21a89134ee1a0618a6 before independent review because the manager's recorded run-target.sh command did not expose the Android target. Scope verification passed; the declared command exited1, unknown target. Log container /home/vscode/bgow-scratch/evidence/BGOW-001.82/3/manager/declared-android-target.log SHA2560332468374f2d3c2f77c53811a6d963ab57ab51df24e17c3ada74d7ab4179856. Root did not start full make verify, the actual Android runtime gate or a reviewer on that SHA.

Bounded triage before attempt4: Android/KVM verification is still proportionate and required. The defect is manager dispatch metadata; there is no canonical, architecture, ownership or product-policy change. Existing Makefile target make verify-android-toolchain calls scripts/build/run-android-toolchain.sh. Correcting this new permitted Notes checkpoint suffices. No compatibility shim, widened ordinary-runner privilege, changed AC/scope/Plan or additional planning round is justified.

P8 9eda3bfade47e1aa3fc84fc7f4589a6f103951c5 remains reviewed with zero findings; report SHA256e0ccd550eb10339d8218630a4293fd5c6b17f22d5ecf073c43734b2a67a6fc1c. All10AC/3DoD/16scope entries, current canonical references, accepted handoffs and literal AC9 are unchanged. Root owns claim, checks, review, and integration.

Manager orientation to verify: apply the existing candidate's 35-file source patch to this new exact base, preserve its code/test properties and return one complete non-merge child. Do not rewrite code or add a shim to accommodate the superseded command. Repair an actual discovered defect only within scope. Preserve old branch/report/gates; no old proof transfers acceptance. Producer derives76 generic negative-vector fixture-digest changes through the shared toolchain/artifact bundle, with all167 IDs/mutations/diagnostics/refusals and91 unaffected rows preserved. Earlier two-row orientation was incomplete, not an AC change; prove this closure and actual selected-FULL literal byte identity.

Same warm worktree host /home/user/work/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3, container fa2385b377cb:/workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3. Git/build as vscode in that container. New evidence /home/vscode/bgow-scratch/evidence/BGOW-001.82/4/<worker-id>/. Preserve all previous evidence. Reuse pinned archives/volumes and bounded copies; about5.3GiB free. No unrelated pruning, credential transfer, permission bypass or protected-path changes.

Root runs corrected Android target first, full make verify next, and fresh independent review on frozenC. Supply all current AC/DoD focused/causal proof, preserved-test mapping and failed-attempt disclosure. No partial READY or qualification/physical-device/human/production claim. Wall deadline remains2026-09-22T22:30Z; same-claim renewal30m and quiet observation continue.
The first generic helper invoked To Do dispatch preflight while this task was already active, yielding NO_REPOSITORY_RUNNABLE_TASKS before any mutation. That result is retained. This same-task Rework follows Execute sequencing, checked active-task dependencies/decisions and the still-current P8 dispatch acceptance; exact checkpoint validation remains mandatory.

Immutable superseded active dispatch (not current activation):
````text
Attempt: 3
Worker branch: codex/bgow-001-82-attempt-3
Verification commands: make verify; scripts/build/run-target.sh verify-android-toolchain; git diff --check
Worker: continue the same unfinished Android task in bgow-81-revalidation-codex-a3, actual gpt-5.6-sol/high, preserving its implementation context and all33 saved changed/untracked source files. No new /compact during this same unfinished task. Provider authorization expires2026-09-23T08:00Z; then verify Claude availability and return to Opus5high. Normal host authentication and Docker-as-vscode execution remain required.

Reviewed plan: 9eda3bfade47e1aa3fc84fc7f4589a6f103951c5. Fresh independent whole-current-document/outstanding-graph review PASS, zero blocking/nonblocking findings, by bgow-plan-review-p8-codex (actual gpt-5.6-sol/high). Full report container /home/vscode/bgow-scratch/evidence/planning/20260922-p8/bgow-plan-review-p8-codex/REPORT.md SHA256e0ccd550eb10339d8218630a4293fd5c6b17f22d5ecf073c43734b2a67a6fc1c; root read it completely. All143 current canonical files and74 transitive consumers considered; canonical commit3ef9 remains unchanged. Root make verify-automation PASS on the plan, logSHA1eeea00522f004cff182bf807bedf77aaf76785653ce0fb6dc482b038c03b20a. No review or previous test result transfers candidate acceptance.

Remaining delta (manager reading; verify before reliance): resume the preserved Android/toolchain/adoption/KVM implementation, regenerate the two now-scoped generic canonical-delta registry/vector outputs and dependent foundation manifest/single run-result digest pin, complete current10AC evidence, and freeze exactly one complete sole-child commit on this checkpoint. Registry change is the toolchains schema digest; generic negative vectors change their2 fixture digests while case IDs/diagnostics/expected and actual refusals and all unaffected rows stay intact. Read current task and current referenced docs; this note is navigation, not a replacement contract.

AC9 remains verbatim and literal. Actual selected-FULL plan/schema/predicate/evaluator/FULL-vector/execution family is separate from the generic canonical-delta outputs. The old broad convenience checksum list included the generic vector; derive the actual protected family from roles/dataflow and assert all its bytes against this new base. Do not turn its correction into a weaker byte check or semantic-normalization waiver. All16 scoped paths are current; any additional causal omission must be fully evidenced before an out-of-scope edit.

Warm worktree host /home/user/work/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3, container fa2385b377cb:/workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3. Source salvage and prior failed/passing proofs are retained under /home/vscode/bgow-scratch/evidence/BGOW-001.82/2/; new packet belongs under /home/vscode/bgow-scratch/evidence/BGOW-001.82/3/<worker-id>/. Current scratch free approximately5.3GiB; reuse existing provisioned archives/volumes and bounded copies. No unrelated pruning or credential transfer. No docs/baseline/automation/backlog/source-owner changes outside the task. Main remains at this checkpoint.

Keep all previous test properties and supply focused positives/causal negatives, failed-attempt disclosure, exact pins/adoption/reproducibility evidence and allAC/DoD dispositions. Root runs official full aggregate plus separate Android target once on frozenC and obtains a fresh independent candidate review. No partial READY, invented native/physical-device/human/qualification claim or missing proof. Implementation wall deadline remains2026-09-22T22:30Z, progress check five minutes without meaningful journal activity; same manager claim renewed every30m.
````

Preserved planning and immutable superseded history:

Current plan reallocation: add exactly the two omitted generic canonical-delta registry/vector paths; all existing AC, DoD, dependencies, references and product semantics are unchanged. Fresh independent semantic plan review and dispatch preflight are required before the next activation.
Superseded attempt: 2
Superseded assigned base: cba0efe62eb0f4ecf229ddb8947c694f3f819682
Superseded candidate: none; no commit was created.
Next attempt after the reviewed planning checkpoint: 3
The unfinished Android implementation is preserved uncommitted in its isolated attempt2 worktree and independently archived. No partial readiness or previous proof is current acceptance.

Blocker evidence environment: container fa2385b377cb, /home/vscode/bgow-scratch/evidence/BGOW-001.82/2/bgow-81-revalidation-codex-a3/. PACKET-SHA256.txt digest180b01dbf3ea2f653aafe81f2b493138077c3207440aa55f77f0b9a4d52eacd6; SUMMARY ec6422b6a522fe1a99cd6b59f7068bdc2c731f1012b739b68f96d8141d79c004; README a5f8ccf42ad6fc4201ed12546f4658c27af0a9d9be702ebad603b8c010dcb844. Root verified all91 packet/evidence entries. Complete read-only generator inventory: missing0, changed2, exactly the newly scoped paths; the toolchains schema digest and two schema-negative fixture digests caused the drift.

Bounded triage: correct digest/refusal evidence is proportionate; this is an ordinary derived-output ownership omission, not a canonical, architecture or attainability defect. Independent source tracing confirms generic registry/vector construction is separate from selected-FULL construction and flows to the already scoped reproducibility manifest. Root triage artifact /home/vscode/bgow-scratch/evidence/BGOW-001.82/2/manager/bounded-scope-triage.md, SHA256 f6cccede8f409313f40cc028bb9a9cc3b074f7f0a7916ba08bac7c5c77649373. AC9 is unchanged, with no security or semantic-normalization waiver and no reopening of accepted owner evidence.

Salvage: same manager evidence directory, attempt2-source-salvage.tar.gz SHA2563d4b06ef02ec0106c9c1ac584bf782fbc9abb4ace9884e2f05f06042fe3f19ed, tracked patch SHA2562084d380863b2e6d59a2e13ba45ff322c80b1e4a169cb6bed27f7bdb0d30cfe8, all33 changed/untracked source files hash-bound in attempt2-salvage.json. Successful focused19 tests, prior topology101 tests and Android/KVM65-task compile-install-launch proof are retained with failed harness attempts; none substitutes for exact new candidate verification and independent review.

Immutable attempt2 dispatch notes (not current activation):
````text
Attempt: 2
Worker branch: codex/bgow-001-82-attempt-2
Verification commands: make verify; scripts/build/run-target.sh verify-android-toolchain; git diff --check
Assigned worker: Codex gpt-5.6-sol, high effort, reusing the finished implementation session only after completed /compact. User authorization ends 2026-09-23T08:00:00Z (Wednesday 11:00 Europe/Sofia); after that boundary verify Claude availability and return to Claude Opus 5 high. No unauthorized extension or provider fallback.
Execution environment: normal host provider authentication; source worktree /home/user/work/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3 corresponds to container fa2385b377cb:/workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3. Execute repository Git/build/test commands as vscode through the existing container. No credential transfer or permission bypass. Scratch/evidence under container /home/vscode/bgow-scratch/evidence/BGOW-001.82/2/ and disk-backed copies only; preserve unrelated data, worktrees and evidence.

Planning contract: reviewed P7 06734c79401aebea615e2229dd9994c7063bf8b9, semantic report SHA256 e2c37d8d99667a1a3675ae6054cc615530551efeee75a4eb7e745cafdaed93ee; canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096 remains current. This state-only checkpoint preserves the exact reviewed Description/Plan/10 AC/3 DoD/14-path scope. All dependencies are Done; root read .58/.60/.74 and newly accepted .81 Final Summaries for handoffs. Prior .82 attempt1 had no candidate or source edits and supplies navigation only.

Manager orientation to verify before reliance: current toolchain lock still has only the six existing rows and JDK25; Dockerfile uses node/go/swift/Gradle/JDK25; run-target.sh has no Android or KVM target. Kotlin2.4.0 is already in the dependency catalogue, but the admitted AGP/AndroidX/Compose/Longfellow closure and actual compiler reconciliation remain outstanding. Existing verified Maven provisioning is reusable. Actual .81 topology/35 consuming paths/six admitted roots already work; preserve them. Re-derive BouncyCastle and SVC-PID descriptive anchors; comments are not policy oracles.

Remaining work is the current committed 10-AC task: exact Android37.0 platform/system image, SDK/build/platform/command tools/emulator/adb/apksigner digests, Android JDK21 separately from server25, sealed native and Maven closure and accepted DEC-030 supply-chain adoption record; least-privilege KVM-only target; hermetic library/Compose APK install-launch probes; reproducibility and generated-evidence closure. Reuse measured successful attempt1 pins/caches/probes at container /home/vscode/bgow-scratch/evidence/bgow-001.82/attempt-1/claude-opus-5/ when still valid, but execute fresh candidate proof. SDK/API37 and min29 remain fixed. Task-local package-name blocker and the positive-fixture scope defect are resolved by current canonical/plan commits.

Preserve every accepted .144 selected-FULL control-plan/schema/predicate/evaluator/vector/execution-contract byte against this assigned base. AC9 is literal byte identity; no normalization, regeneration of that frozen family or weakening the gate. If a real source repair requires out-of-scope changes or would alter frozen bytes, stop with exact evidence for root re-planning before editing them. No invented pin, native adoption, toolchain qualification, device or human claim. Task changes no product surface; later Android shell owner owns human-visible validation.

Prior .143 F1 descriptive source anchors and .82 attempt1 package-identity/positive-fixture findings are explicit current scope. The previous AC9 scope-conflict attribution was withdrawn; android-qualification-full-v1 is outside the frozen selected-FULL family. All .81 non-blocking observations remain bounded and recorded in its Final Summary, including test-helper hygiene and the present-anywhere literal oracle; do not broaden this task to unrelated cleanup.

Supply focused passing controls plus causal negatives, captured commands/exits/log digests, preserved test-name/property mapping and any failed harness attempts. No detached unfinished proof or partial READY; root alone runs official full aggregate and separate verify-android-toolchain on the frozen complete candidate, validates scope, obtains fresh independent review and integrates. Produce exactly one non-merge commit directly on this checkpoint; main remains at the checkpoint.
Progress-check deadline: five minutes after dispatch, based on meaningful journal progress and liveness rather than repeated questions. Implementation wall deadline: 2026-09-22T22:30:00Z; root must explicitly triage/extend on expiry. Same manager claim is renewed every30 minutes and before expiry; no new claim owner.
````

Preserved planning and immutable superseded history:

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
`````
``````

Previous final summary:
Attempt: 6
Assigned base: 939332276757a27cdcbe106d6f699c71b2983d11
Candidate commit: 0bae77d587cd529ad9a908a5f6c27054483ef557
Reviewed candidate: 0bae77d587cd529ad9a908a5f6c27054483ef557
Review verdict: PASS
Verification result: PASS
Integration commit: 0bae77d587cd529ad9a908a5f6c27054483ef557

Accepted BGOW-001.82 (Provision the pinned Android SDK 37, emulator and FULL dependency closure into the build) on exact C6 after all 10 AC and the pre-integration DoD passed. The manager then fast-forwarded to that exact candidate and records DoD3 here. Source tree b9b70f1dfe137357854b14efb44fb6cc24b0890e; 41 changed files within 20 declared scope entries. Main remained A6 throughout candidate validation and review. Current P10/current-document and graph review remained valid with no intervening canonical change.

Fresh independent Codex gpt-5.6-sol/high review PASS, 0 blocking, 0 non-blocking, 0 omitted/unadjudicated findings. Root read the complete report at /home/vscode/bgow-scratch/evidence/BGOW-001.82/6/bgow-82-candidate-review-codex-a6/FINAL-REVIEW.md, SHA256 6fbbe9924234a3881ab44f495d800e0d4cf31db0d5abe381255efcdfe840786d. All seven prior reviewer findings closed without waiver: complete SDK/JDK payload admission, all-toolchain licence evidence, per-coordinate adoption provenance/licence/SBOM, G2 final-lock binding, SECURITY-EXIT producer binding, real SDK/JDK causal regression proof and per-binding/material adoption causal regression proof. The independent reviewer repeated eight representative complete-guard removals and inspected all 21 worker guard mutants. The separate stale qualification consumer failure is closed with all 20 module regressions retained/passing.

Root-owned exact-C official gates: make verify-android-toolchain PASS00:35:42UTC, log SHA25649d6308328061f27f126d5677a1003bddd3110aa4545e2ef29634baa03324659; full make verify PASS01:55:56UTC, log SHA25610e9842255fe3b7245bb8ba386d2629920449b8813e019125857136c7a45fac2; git diff --check PASS, empty-log SHA256e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855. Evidence root /home/vscode/bgow-scratch/evidence/BGOW-001.82/6/manager; official-gates.json SHA256da81a009dc1d26edfdfd7d4f48f47dfc817409cc7587a4cde8b43c317d6aaa23. Scope log SHA2562f42dd5f2db1dcf58f9c7cf23cd7d07b6539df8025e2a1b82f94b70ee552f85a. Record binds exact source/submodules, container fa2385b377cb, image bgow-build-foundation:877777a5e822dd789335a271 and measured image input877777a5e822dd789335a271571c233af9768550af89b211f4b13f602f276c76, no runner overrides. Root and candidate stayed clean and unchanged until acceptance.

Handoff: 14 exact tool rows, six SDK archive/tree packages, full Android JDK21 archive/tree and separate server JDK25; final toolchains lock SHA256f4835374f08872acdc5b97fbb0a102983262e812a341d2b21553d50b44d19509. AGP9.2.1/Kotlin2.4.0/Gradle9.5.0/JDK21/JVM17 with API37/min29. Dedicated KVM-only lane compiled the foundation library and Compose application, installed and cold-launched the probe in a 65-task build; ordinary runner has no KVM device. Offline closure verifies779components/1301Maven artifacts and27web artifacts. Four Multipaz coordinates bind exact POM/licence/SBOM/source/native/circuit material, with causal missing/misbound-row and changed-byte refusals. Later adoption security/maintenance, product flows and qualification remain later owners.

Preservation: all 16 selected-FULL files and the 16-row conditional qualification ledger are raw-byte identical to A6. Live qualification unresolved count becomes15 because the existing ANDROID_TOOLCHAIN artifact trigger resolves; scratch no longer adds a duplicate row, and unrelated counts/refusals/test names remain. The six prior FULL foundation roots/topology are retained. Generic registry partition1changed/31unaffected; vectors76fixture-digest-only/91unaffected with IDs, mutations, diagnostics and REJECT semantics unchanged. Foundation650outputs verified; manifest SHA256cffd8d232d346d3af987343f9b3de3089d9b97eb86909fe0b8e428b7beb39cba and its sole run-result pin coordinated. Descriptive Bouncy Castle/SVC-PID anchors retain their exact versions.

Worker packet /home/vscode/bgow-scratch/evidence/BGOW-001.82/6/bgow-81-revalidation-codex-a3: README SHA256c259ce2689e634888a4202d263399ef0b264be0d224b83b5a609a075b379bfa2; SUMMARY SHA256259abda7e76bb9735567c37d2fad17faf6b11eb973bd6bedf16bc301dd064f9c; evidence index SHA256b94fc440a2061f5300918130980297b46c9cdfc4b9316ff62d3b7504d4e23a81. Root verified38 manifest entries and read README/SUMMARY; independent reviewer verified packet, 14 real guard controls,21mutants,20qualification and219release/evidence tests. Immutable worker-final archive manager/attempt6-worker-final.md SHA256e24cb6fa54a369edcf5dc0ab3e73955a06e56cd0fdf8b519d63552acea8c0396. All failed/superseded harnesses remain disclosed in packet/report; none is credited. Prior candidate reports, gate failures, triages and planning checkpoints are retained in Notes and external evidence.

Execution limits: no bulk archive re-download; seven exact pins were independently matched to retained official downloaded-byte measurements and complete installed payloads verified. Runtime is one Linux x86_64/KVM host and pinned emulator; no physical-device, ARM, human/demo, Tier-B, certification, production or platform-assurance claim. Review PASS is procedural evidence; downstream tasks must read current docs and consume actual accepted source/locks rather than treating this summary as a frozen specification.
```````
``````````
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 7
Assigned base: 96311a1859c5a029e79ebd6ead0313216513a567
Candidate commit: 334dd656bd6520ad44da3d988e76bf1adcc75d81
Reviewed candidate: 334dd656bd6520ad44da3d988e76bf1adcc75d81
Review verdict: PASS
Verification result: PASS
Integration commit: 334dd656bd6520ad44da3d988e76bf1adcc75d81
Deferred human-demo ACs: #7

Accepted after the exact-candidate independent review. `make verify` exited 0; log: `/home/user/bgow-scratch/evidence/BGOW-001.82/7/manager/make-verify-c7.log` (SHA-256 `2f295faab33537a362965afb289353dced9ac64e5229bfdb7c4f6c1f1568b47a`). The restored-root `make verify-android-toolchain` exited 0; log: `/home/user/bgow-scratch/evidence/BGOW-001.82/7/bgow82_plan_review/recovery/make-verify-android-toolchain-c7-recovered.log` (SHA-256 `d432185d9c391ccd6f0c98da4eaf4d76232137d4c4e4c54cedd5cff53630f101`). Review: `/home/user/bgow-scratch/evidence/BGOW-001.82/7/bgow82_c7_review_recovered/REVIEW.md` (SHA-256 `d83bda63e079487cc9ee3e7ae5c1d49436ed3f3bca788f78f59c13419390e6e1`). Toolchain and disk receipts: `/home/user/bgow-scratch/evidence/BGOW-001.82/7/bgow82_plan_review/recovery/RESULT.json`. AC #7 remains for the final human demo.
<!-- SECTION:FINAL_SUMMARY:END -->
