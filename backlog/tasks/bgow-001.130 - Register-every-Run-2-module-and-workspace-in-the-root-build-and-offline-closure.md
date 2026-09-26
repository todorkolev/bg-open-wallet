---
id: BGOW-001.130
title: >-
  Register every Run 2 module and workspace in the root build and offline
  closure
status: To Do
assignee:
  - '@codex-manager'
created_date: '2026-09-09 00:57'
updated_date: '2026-09-26 18:27'
labels:
  - implementation
  - revalidation
milestone: m-0
dependencies:
  - BGOW-001.82
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/architecture/implementation-technology-stack.md
  - baseline/versions.lock
modified_files:
  - settings.gradle.kts
  - gradle
  - build-logic
  - package.json
  - package-lock.json
  - scripts/build
  - Makefile
  - .github
  - services/provider-registry/build.gradle.kts
  - services/catalogue/build.gradle.kts
  - adapters/provider-notifications/build.gradle.kts
  - adapters/payment-sca/build.gradle.kts
  - adapters/identity-matching/build.gradle.kts
  - apps/android-wallet/build.gradle.kts
  - apps/android-wallet/app/build.gradle.kts
  - apps/android-wallet/app/src/main/AndroidManifest.xml
  - apps/verifier/android/build.gradle.kts
  - apps/verifier/android/src/main/AndroidManifest.xml
  - apps/operator-portal/build.gradle.kts
  - apps/operator-portal/package.json
  - packages/testkit/package.json
  - apps/ios-wallet/package.json
  - packages/rp-sdk/test/rp-sdk.test.ts
  - apps/selfcare-portal/test/selfcare.unit.test.ts
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
  - go.work
  - infra/iam/spire-keymanager/go.mod
  - infra/iam/spire-keymanager/go.sum
  - infra/iam/keycloak-ops-keys-provider/build.gradle.kts
  - services/pid-provider/abca-extension/build.gradle.kts
  - infra/iam/COMPONENT.yaml
  - apps/operator-portal/COMPONENT.yaml
  - apps/ios-wallet/COMPONENT.yaml
  - packages/testkit/COMPONENT.yaml
  - apps/verifier/COMPONENT.yaml
  - scripts/contracts/foundation.py
  - packages/contracts/generated/implementation-locks/toolchains.schema.json
  - >-
    packages/testkit/onboarding/manifests/canonical-delta-contract-registry-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-contract-vectors-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.json
  - >-
    packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.schema.json
  - packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json
  - packages/testkit/onboarding/oracle/result/run-result.mjs
  - scripts/release/SECURITY-EXIT.json
  - scripts/release/evidence.py
  - go.work.sum
  - >-
    apps/operator-portal/src/main/kotlin/bg/openwallet/apps/operatorportal/ComponentFoundation.kt
  - >-
    apps/operator-portal/src/test/kotlin/bg/openwallet/apps/operatorportal/ComponentFoundationTest.kt
parent_task_id: BGOW-001
type: task
ordinal: 130000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every module and workspace Run 2 adds is registered in the root build with a minimal buildable descriptor and a verified offline dependency closure - the provider registry, catalogue, provider-notification, payment-SCA and identity-matching Gradle projects, the Android wallet and Android verifier application modules, the Kotlin/WebFlux operator-portal backend-for-frontend, the operator-portal frontend, mailbox-viewer and iOS web-rendering npm workspaces, the SPIRE KeyManager Go module in the root Go workspace and the bounded JDK 21 / Kotlin 2.3.10 Keycloak-extension builds for the OPS-KEYS provider and ABCA JARs - and every site that froze the singleton workspace set moves with them, so each later component task can declare a verification command that the sealed gate actually executes.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. The minimal module descriptor is workspace configuration: a Gradle or npm registration is not buildable without it, so this task also owns each new module's own descriptor file and the existing package tests that froze the previous workspace set. It never carries component implementation.
requirement_ids: SUP-001; GOV-003; GOV-004; OPS-001
acceptance_ids: ACC-014; ACC-026; ACC-041
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-IAM; SVC-PID; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF; ADP-SCA; ADP-MATCH; APP-OPERATOR; APP-AND; APP-VERIFIER; APP-IOS; PKG-TESTKIT
journey_ids: J-14; J-15; J-17; J-18; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The provider-registry, catalogue, provider-notification, payment-SCA, identity-matching and Kotlin/WebFlux operator-portal backend-for-frontend registrations and buildable descriptors accepted in BGOW-001.81 are preserved and verified in the root build, then extended only where this task's remaining configuration requires it. The existing :app-and project remains the wallet core library at apps/android-wallet with its existing domain regressions retained; :app-and-app is registered at apps/android-wallet/app and consumes :app-and without moving or duplicating its domain logic; :app-verifier-android is registered at apps/verifier/android alongside the existing verifier web application. Both Android child projects have their own build.gradle.kts and minimal src/main/AndroidManifest.xml within this candidate, so each registration compiles and reaches its empty test source set. A registered path without its descriptor, or a descriptor without its registration, fails the build
- [ ] #2 The root npm workspace list and package-lock.json carry the operator-portal frontend, the mailbox-viewer and the iOS web-rendering packages, each with its own package.json written here, and every site that froze the previous workspace closure is extended in the same candidate - the lock verifier's exact npm closure, the node-check and workspace test scripts, the evidence inputs, the staging and entrypoint assumptions, and the two package tests that assert the singleton workspace set in the RP SDK and the self-care portal. A site left asserting the old set fails the gate, and that failure is demonstrated before the fix
- [ ] #3 An unqualified gate task (for example run_gradle check and the npm workspace test script) provably reaches every newly registered module, including both halves of the operator portal - the Kotlin/WebFlux backend-for-frontend and its npm frontend: the candidate records the executed task list or dry-run output naming each module, not merely the presence of a hook
- [ ] #4 Every dependency the new modules need is in the verified offline closure with an exact version and digest; a coordinate missing from the closure fails the build instead of reaching the network
- [ ] #5 Every module this task registers has its buildable configuration inside this task's declared paths. The wallet core stays at its existing root; no additional core child project is introduced. Android child manifests contain only the minimal application declaration needed to build the empty modules, with no flow permissions, activities or domain implementation; the actual wallet and verifier shells remain BGOW-001.90 and BGOW-001.94. Adding the configuration regenerates the source-input digests of every qualified mobile root it touches. Any further required configuration path outside the declared scope blocks this task with the exact path named before a write; no registration is left unbuildable for a later task to repair
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the provider-registry, catalogue, operator-portal and Android flows these registrations make buildable in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 The SPIRE KeyManager Go module is registered at infra/iam/spire-keymanager in the root go.work with its own go.mod and go.sum, and the bounded JDK 21 / Kotlin 2.3.10 Keycloak-extension build is registered in the root build, separate from the JDK 25 application toolchain line, for the OPS-KEYS provider at infra/iam/keycloak-ops-keys-provider and for the ABCA extension at services/pid-provider/abca-extension. The go-spiffe, java-spiffe and Keycloak 26.6.2 SPI dependency closures are in the verified offline closure with exact versions and digests, and a missing coordinate fails without reaching the network, which is demonstrated. These registrations are buildable empty modules; the plugin and extension implementations remain with BGOW-001.152, BGOW-001.84 and BGOW-001.154.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Preserve and verify the six buildable foundation module registrations accepted in BGOW-001.81. Add each remaining Gradle project, its minimal descriptor and its settings registration together, and each npm package, its package.json and its root workspace and lock entry together, extending every peer that froze the previous sets - including the two package tests that assert the singleton workspace. The exact Android configuration handoff is :app-and at apps/android-wallet as the existing consumable core library, :app-and-app at apps/android-wallet/app with a dependency on :app-and, and :app-verifier-android at apps/verifier/android beside the existing web verifier. The child descriptor and minimal manifest files are named in scope because each registered Android application must be buildable in this producer; they add no product flow or domain logic. Add the new coordinates to the version catalogue and verification metadata. Prove execution by capturing the resolved task list of an unqualified gate invocation over every module, the retained core regressions and both operator-portal halves, and prove closure completeness by removing one coordinate and observing a build failure rather than a network fetch. Component implementation stays with the component tasks.

Coordinate the actual native-lock ownership at the same time as each new registration. The exact five added COMPONENT.yaml paths cover the IAM Go/JVM, operator frontend, iOS web renderer, testkit mailbox viewer and verifier Android consumers. Their lock arrays must equal the repository-owned component attribution, and their union must equal the discovered native lockfiles; extend the existing in-scope registry producer accordingly. Preserve the accepted topology and existing buildable roots. These are ordinary configuration consumers, not new component implementation.

New exact Maven coordinates change the global verification metadata and its Android/adoption digest, cardinality, SBOM and POM closure. Rebind the existing in-scope toolchain producer and the specifically scoped foundation generator/lock schema, generic canonical-delta registry, positive fixture/schema, negative vectors, reproducibility manifest and single run-result digest pin as one complete generated closure. Keep unaffected rows, case identities, diagnostics and refusal semantics. The selected-FULL control-plan/schema/predicate/evaluator/vector/execution/result family does not consume these registrations and remains byte-identical to the assigned base. No extra schema, source-lock, ownership declaration, docs or baseline change is authorized by this scope addition.

After final workspace, Maven and Go producer bytes are frozen, re-derive every causally affected SECURITY-EXIT negative-case identity and its dependent mapping binding, preserving all abuse-case rows, order, criteria, tests and rejection behavior. Expanded npm closure and changed toolchain bytes are exact fixture inputs; old fixture digests cannot be retained by assertion. Check complete output/refusal closure before candidate freeze. Existing mobile qualification scope owns required source-input updates while preserving its accepted conditional ledger and later qualification outcomes. A new necessity outside the exact scope must be reported before writing; The root go.work.sum is in scope only when actual Go workspace resolution needs checksum entries beyond the module go.sum files; retain the causal resolution evidence and exact native-lock attribution, and do not create an empty or speculative file. Follow existing licence evidence, never invent a licence or weaken a check to avoid an ownership boundary.

Extend scripts/release/evidence.py only for the first-party npm workspace licence-exception justifications and FIRST_PARTY_NPM_EXCEPTIONS membership required by the new workspace-directory and link rows. Preserve every existing justification, the PyYAML exception, EXCEPTION_PRODUCING_TASK and the required non-distribution wording. Match the real locked closure without fabricating a licence, weakening the evidence checks or changing unrelated release behavior.

The existing APP-OPERATOR foundation admission binding and its corresponding tests must admit the exact coordinated native-lock set in its component manifest: both gradle/verification-metadata.xml and package-lock.json. The two exact ComponentFoundation.kt/ComponentFoundationTest.kt paths are configuration-consumer closure, not new component behavior. Preserve exact canonical manifest-byte admission, all existing field and lock checks, and explicit refusal when either required lock row is missing or altered; do not disable the foundation gate or loosen the admitted manifest to work around the new registration.

For the new first-party npm exception rows introduced here, producing_task must identify BGOW-001.130. Preserve EXCEPTION_PRODUCING_TASK and the historical producing-task bindings of every existing exception row; preserving the old constant does not require attributing newly introduced rows to an earlier task. This is the bounded licence-evidence outcome already owned here, not a change to unrelated release semantics.

RP-03 dependency/input revalidation: retain the latest accepted source behavior and every unchanged Description/AC/DoD/scope obligation. The newly accepted BGOW-001.144 binding closure is the current base input, not a transferred old PASS. Use the reviewed revalidation label only for a distinct empty candidate after confirming no task-local source repair is needed, then run every current obligation and obtain fresh independent exact-candidate review. If source repair is needed, return for an ordinary revised plan before writing. Reuse cached toolchain/input bytes only by verified digest; actual execution receipts bind the new candidate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 6
Worker branch: codex/bgow-001-130-attempt-6
Verification commands: make verify; git diff --check

Reopened for RP-03: the deterministic APP-IOS committed-credential replay erratum restores the unchanged CTR-026 and machine-profile single UTC-minute validity rule. Canonical source identities and their affected dependency closure require fresh exact-candidate acceptance; old PASS remains historical only.
Superseded task revision: ae57da690d24b58701842fd1d672f5b28058b859
Superseded task blob SHA256: 4469911388ccae87a7954e667f3d0e064365ae5d50f2df1cd5851272c134b886
Superseded canonical snapshot: 0c5e127de3fa0252cdefa89cae527d64896ef9c6073788d12dfd26c40bbdd229
Superseded task archive: /home/vscode/bgow-scratch/evidence/recovery-20260926/rp03-reopening/BGOW-001.130.superseded.md

Immutable superseded evidence; not current completion:
```````````````text
Previous implementation notes:
Attempt: 6
Worker branch: codex/bgow-001-130-attempt-6
Verification commands: make verify; git diff --check

Current user instruction: complete the full Backlog campaign. Implementation is local to the main manager, without implementation workers. Only fresh independent review agents are authorized, using Codex gpt-6-sol/max. Campaign remains serial: do not start another task before this one is accepted.

C5 1d87a8033ab4e86cf91118fd882d61c6d5fd03c6 remains unintegrated. Manager exact-C5 make verify and git diff --check passed (official log SHA256 5a6157b9a5af0eadab2a4f095904e8d72e5f44dccd4ee01d2a3054c22de161d2), but fresh independent Codex6 Sol max review returned REWORK with 1 blocking/0 nonblocking: AC3 npm workspace reachability is only a metadata claim. Full report /home/vscode/bgow-scratch/evidence/BGOW-001.130/5/bgow-130-c5-review-codex6solmax/FULL-REVIEW.md SHA256 6e6bb883939a3ff0c93dc80cb567a45fd0fda5052baaf3bb4fe64dca73d891b9. The reviewer redirected the iOS workspace symlink to a foreign directory with byte-identical package metadata; both workspace-test and unqualified npm test:unit still passed and claimed the declared path. The three new npm workspaces had no actual invoked package task. Prior C3 G2/security findings and the C4 dependent self-mapping are resolved and are not repeat findings.

Mandatory repeated-rework causal triage completed read-only: /home/vscode/bgow-scratch/triage/BGOW-001.130/c5-ac3-npm-workspace-reachability/REPORT.md SHA256 ab606b550ac3a7ef9cd233e58ccecd015825d8ce9a65fedaf2647c53c3f018e4. AC3 is proportionate, current scope sufficient, current docs/Plan unchanged, repair achievable without new dependency or architecture; this is a genuine source defect.

Reuse C5 ordinary source without parent/task history. Correct only the bounded npm workspace execution and canonical target checks inside currently declared root package.json, scripts/build/node-check.mjs and the four workspace descriptors as needed. Prefer native pinned npm workspace dispatch and Node stdlib. The unqualified gate must run a named task or accepted dry run for each new npm module, with failure on missing task; a foreign symlink with identical metadata must fail before reachability is claimed. Preserve all prior G2, SECURITY-EXIT, offline closure, selected-FULL and module tests. Capture passing controls, one-site foreign-link and missing-task causal failures, a named executed task list, exact source scope/ancestry, and then root full make verify on exact C6. The manager owns code, official gates, fresh independent review, integration and Backlog. Do not integrate C5 or start BGOW-001.83 yet.

Disk bound: focused peak <=2 GiB +10 GiB reserve; root full gate <=20 GiB +10 GiB reserve. No new toolchain, dependency download or architecture work is expected. Retain prior evidence and the cold Ubuntu web archive404/cached verified payload disclosure.

Prior checkpoint notes:

``````````````text
Attempt: 5
Worker branch: codex/bgow-001-130-attempt-5
Verification commands: make verify; git diff --check

The user has directed the main session to work locally without workers. Root retains sole implementation, ledger, gates, and integration ownership. Stop after this task; do not start another task. No prior candidate is integrated.

Attempt 4 stopped before a candidate commit. Preserve its WIP and evidence under /home/vscode/bgow-scratch/evidence/BGOW-001.130/4/bgow-130-implementation-sol-c2/. Its BLOCKER.md identifies a transitive SECURITY-EXIT mapping fixture: rebinding three MOBSF IDs also changes SECURITY_EXIT_MAPPING_OR_GATE_BYPASS, because that fixture hashes the complete record with its own row removed. The active deterministic ID is sha256:c39ad5b73a6aa3fa6789208bc38758977671c22ec51947d17c05d6d2df325034. This checkpoint authorizes updating precisely that fourth negative_case_id in the already-declared scripts/release/SECURITY-EXIT.json path, in addition to the three previously authorized MOBSF IDs and the foundation manifest consumer. Preserve every other mapping row byte, order, criterion, test binding, and rejection behavior. No additional path, producer, dependency, or architecture work is authorized.

After the fourth scalar repair, rerun identity sensitivity and complete SECURITY-EXIT control/deletion mapping, preserve the 650 generated outputs and selected-FULL family, and create one nonmerge candidate whose sole parent is this checkpoint. Root executes exact candidate scope/ancestry check, full make verify, git diff --check and semantic review before integration. The task Definition of Done requires an independent exact-commit reviewer; do not claim that self-review satisfies it. Disk reserve remains at least 10 GiB above a conservative aggregate peak; root full gate estimated peak 20 GiB. Retain historical evidence and disclose the unchanged cold web archive404/cached-verified-payload limitation.

Prior checkpoint notes:

````````````text
Attempt: 4
Worker branch: codex/bgow-001-130-attempt-4
Verification commands: make verify; git diff --check

User boundary: finish only BGOW-001.130 (Register every Run 2 module and workspace in the root build and offline closure) with gpt-5.6-sol/high, then stop after exact acceptance, Done and push. No next task. Reuse implementation worker bgow-130-implementation-sol-c2 without compact; Luna coordinates it, root alone owns ledger, official gates, integration and push. All Git/build work uses Docker fa2385b377cb as vscode in the isolated aw-bgow-144-implementation-a3 worktree.

C3 fd9f237102a26d9f688cee358fa3dc5f4aad5217 remains unintegrated. Root exact-C3 make verify failed 9/411 at the foundation stage, log SHA2569536d3d39f4bfbe45503c7d240f88a826878bd5473d423f67cd32c7549fe3730, official-gates SHA2562a2339b7ff5df418ba314c4fbf34d9b1d58552243c95ef9b8e0a3ad02d1a2978. Fresh reviewer bgow-130-candidate-review-sol-c3 returned REWORK with exactly two blocking findings, zero nonblocking, report /home/vscode/bgow-scratch/evidence/BGOW-001.130/3/bgow-130-candidate-review-sol-c3/FULL-REVIEW.md SHA256d09bd3c418db4bd47ba6745b778c81f36b54d0427b4cf8e9e9661c48ef8ad899. Root read it fully. All C2 F1-F4 and AC1-AC4/AC6/AC7 are verified resolved/passing; C3-F1/C3-F2 are new generated-consumer edges, not prior-area repeats.

The mandatory pre-fourth-attempt read-only triage completed and root read its full report: /home/vscode/bgow-scratch/triage/BGOW-001.130/c3-official-gate-causal-triage/REPORT.md SHA256d9fdd8a66982b206c643c6f79beb53380c8d244d642d97c696d53beada5ad6e2. It found current49 scopes sufficient, unchanged contract/canonical inputs, no ownership/architecture blocker, and a proportionate two-file/four-scalar repair. Attempt4 is the first repair of these exact edges.

Reuse C3 ordinary-source delta without its parent/task state. Freeze all producer bytes before derivation. In packages/testkit/onboarding/oracle/result/run-result.mjs bind the final foundation-reproducibility-v1.json SHA256 15f37168329fe991e55d4e8a51e3cfc8bcf58fce54b82c2c770e6911d6c0b9b2. In scripts/release/SECURITY-EXIT.json replace only the three causally affected MOBSF negative_case_id values with final identities: COORDINATED_LOCK_DRIFT 5cc0c87a46efea374e34f8bf7bc7cb4a706a8cbc034effb57ee42769528b959c; MALFORMED_FINDING afc4b70764e3af71f630a19098f9b18cbd445880440b0e9a841bf2aa08c1851b; NONPASS_PUBLICATION bb28f473df25f4657adc96ec9d458f5a4390a9ac8e136a35a0924a5913ba3703. Preserve row order, criteria, test names, rejection behavior, all other rows and selected-FULL bytes.

Required order/evidence: snapshot/freeze producers; generate/check foundation; full650-output inventory; bind final manifest consumer; second generate/check with identical inventory; execute all three previously failing G2 tests; derive/compare the complete active SECURITY-EXIT mapping, change exactly the three affected IDs; run identity-sensitivity and full mapping control/deletion tests; confirm non-MOBSF rows, selected-FULL family and 650 generated outputs remain preserved; exact scope/ancestry/cleanliness/diff check. Do not rely on narrow lock-line or licence-only selectors. Root later reruns full make verify on exact C4.

No new SDK/JDK/Maven/npm/Go/image/download is needed. Focused additional peak <=2GiB; require >=12GiB free including 10GiB reserve. Root official aggregate later retains20GiB peak+10GiB reserve. Preserve historical evidence and C3 diagnostic failures. New attempt evidence /home/vscode/bgow-scratch/evidence/BGOW-001.130/4/<worker-id>/, manifest excludes itself and digest sidecar.

Carry forward cold web archive404/cached verified payload limitation and N3/N4/N5/N9 later-task handoffs. Produce one nonmerge candidate sole child of this checkpoint and wait for root review/gates.

Archived prior checkpoint notes:

`````````text
Attempt: 3
Worker branch: codex/bgow-001-130-attempt-3
Verification commands: make verify; git diff --check

User stop boundary: use gpt-5.6-sol/high only to finish BGOW-001.130 (Register every Run 2 module and workspace in the root build and offline closure), including independent review, root gates, exact integration, Done and push; then stop. No subsequent task is authorized by this dispatch. Reuse same implementation worker bgow-130-implementation-sol-c2 without compact. Luna coordinates workers; root alone owns campaign/ledger/gates. All Git/build commands use Docker fa2385b377cb as vscode in the isolated aw-bgow-144-implementation-a3 worktree.

Prior candidate 692f38c4fff2a627fdc360a5df522009818f6a77 remains unintegrated. Fresh exact-candidate review by bgow-130-candidate-review-sol-c2 returned REWORK with one blocking and three nonblocking findings. Root read FULL-REVIEW.md at /home/vscode/bgow-scratch/evidence/BGOW-001.130/2/bgow-130-candidate-review-sol-c2/, SHA2560580c1c1701fec66345db9c97e098e585a8ca099ea17f24105fe660ce4c82396. Scope/ancestry and all other AC passed its focused assessment; full manager verification was deliberately cancelled17:19UTC after this semantic rejection (exit-15, preserved cancellation record), not accepted or treated as a product-test failure.

Mandatory second-rework causal triage completed before this checkpoint: /home/vscode/bgow-scratch/triage/BGOW-001.130/c2-f1-causal-triage/REPORT.md SHA2563fa523f3ee69c25e6f4ddbdb4f717720d0b711752e9540eaa86c21448d9fe168. Root read the full report. The cause was conflating pinned dependency resolution/logged version values with executable compiler/runtime provenance. F1 is a real defect against unchanged AC7, not a new requirement; current49-entry scope suffices. Canonical docs, planning contract, sevenAC/threeDoD and dependencies remain unchanged, so this is bounded rework without replanning.

Reuse the ordinary-source delta of C2 without its parent/task state. Establish an executable, sealed/offline JDK21/Kotlin2.3.10/JVM21 compiler boundary reached by unqualified checks for both empty Keycloak extensions, separate from the application JDK25/Kotlin2.4 line. Prove actual compilation and causal refusal for missing/altered JDK, JDK25 crossing, Kotlin2.4 crossing and missing compiler coordinate/digest; no network/autodownload fallback. Empty modules, a printed version, stdlib-only resolution or NO-SOURCE cannot stand in for executable evidence. Choose the smallest contract-faithful mechanism; the triage implementation sketch is optional, not additional acceptance. Reuse the accepted pinned and fully verified JDK21 tree in the existing Android/toolchain store; avoid a duplicate SDK/JDK download. Freeze producer bytes, then regenerate the complete causally affected metadata/toolchain/generic fixture/reproducibility/security-exit/mobile input closure. Preserve unrelated selected-FULL and qualification ledgers, native-lock/workspace/Go properties, existing core regressions and all corrected operator/exception protections.

Address nonblocking findings in this candidate: F2 narration must match actual12 operator substitutions and5 native locks; F3 correct OPS-KEYS realm versus hardened-ABCA ownership comments against their committed tasks; F4 retain historical mutation evidence unchanged but repeat only the sibling-version causal test with truthful inner-exit/pipefail capture and a passing control. Map every changed/consolidated test property to retained or new causal evidence. This review introduced a distinct toolchain defect; do not reopen corrected native-lock behavior based only on a narration repeat.

Evidence belongs outside the repository under /home/vscode/bgow-scratch/evidence/BGOW-001.130/3/<agent-id>/. Report one nonmerge candidate whose sole parent is this checkpoint. Preserve all prior logs, disclose diagnostic failures, exclude the manifest itself from its payload inventory and report its digest separately. Worker executes focused and sealed task evidence; root owns aggregate make verify and exact independent acceptance.

Carry forward N3 incident-state verification, N4 immutable fenced history, N5 manager-owned FULL automation wording follow-up before release tail, and N9 later portal foundation-pair ownership. Keep the upstream pinned web archive404/cached verified payload disclosure; do not claim a successful cold refetch or weaken pins.

Disk constraint: before downloads/builds/images/copies measure free space and bound aggregate additional peak plus at least10GiB reserve; stop if insufficient. Triage estimates <=6GiB additional peak with existing store reused, so require >=16GiB free before work; recheck major stages. Preserve active caches/evidence and remove only own proven disposable copies.

Archived prior checkpoint notes:

````````text
Attempt: 2
Worker branch: codex/bgow-001-130-attempt-2
Verification commands: make verify; git diff --check

Reuse persistent worker bgow-130-implementation-claude-a1, Claude Opus5/high, for this same task without compact/restart. Luna coordinates its lifecycle; root retains gates/ledger/integration. All Git/build operations use Docker fa2385b377cb as vscode in the assigned isolated aw-bgow-144-implementation-a3 worktree, never the campaign checkout. The checkpoint commit supplies the exact new base.

Plan P13 205ed94f3c1f6745d1015f17c61a366f3c5a9cc6 has an independent exact-P13 PASS from retained reviewer bgow-130-plan-review-claude-p11. Root read full report /home/user/bgow-scratch/evidence/planning/20260923-p13/bgow-130-plan-review-p13-claude-a1/FINAL-REVIEW.md, SHA25649e650d7ed268763c2ba4b67dbc8a9762b67895cc0f688960daa02d0fb4766db. No blockers; N1/N2 closed by Plan and must be realized in this candidate. Report enumerates seven nonblocking entries N3-N9 (its total says six); individual findings are retained below. Current docs/baseline and P12 completed full-corpus coverage are unchanged. Root P13 make verify-automation PASS logSHA2565e1f2cb6f95c02fdeed1775dd7c2f9dd1d696655e52d5d29a4882074162a7898; dispatch preflight PASS15:17:25UTC logSHA256c3b7bdf98c52f261d0a474e9339d23b3b5647564129b03209e3a754387aec39f, under evidence/planning/20260923-p13/manager.

Remaining delta, based on root source/evidence inspection and to be verified by worker: reuse the ordinary-source diff of unintegrated C1 a5b1314449b182832f41f2bd9ed7e265cdfa742b, then fix the exact APP-OPERATOR two-lock foundation admission/main-test pair now in scope, preserve all byte/refusal protections and prior candidate properties, attribute new npm exceptions to this task while preserving all historical rows/constant, and update the stale in-scope build rationale. Do not import C1's parent/task state, redo accepted SDK/adoption setup, or start another broad implementation. Produce one nonmerge candidate child of the newly assigned checkpoint. Root verified C1 scope and36payload manifest entries; its self-hash row was invalid and remains archived. New MANIFEST.sha256 must exclude itself; report its digest separately.

Prior review areas: native-lock admission is the only proven out-of-scope consumer, now owned here. N7 requires preserving genuine foreign-lock refusal coverage: changing gradle lock to package-lock.json now makes duplicates, so use a genuinely foreign lock for the wrong-lock case and label any duplicate-row case separately. Map retained/changed test properties; no coverage may disappear behind green tests. N8 correct the stale operator Gradle rationale within existing scope. N6 is consciously resolved by assigning this active attempt to the same persistent worker.

Carry N3 incident seven-state verification to BGOW-001.136/final review, N4 fenced history unchanged, N5 FULL automation wording as manager-owned follow-up before release tail, and N9 foundation-pair ownership handoff to later operator tasks into Final Summary. Later portal modules must preserve this admission binding and regressions, not absorb or loosen them.

Keep the cold web-archive404/cache-copy disclosure from C1. Preserve and reverify the identical pinned store; never relax a digest/pin or claim a cold re-fetch succeeded. All new acceptance and review binds the new exact candidate; prior disposable-copy PASS is diagnosis only. Preserve already completed proof logs and avoid duplicate active probes.

Before every large operation measure free disk, conservatively estimate aggregate additional peak and reserve at least10GiB beyond it; stop if insufficient. Reuse existing SDK/JDK/offline stores and remove only proven disposable test copies after retaining logs.

Archived plan and prior dispatch:

```````text
Current plan correction after the first BGOW-001.130 (Register every Run 2 module and workspace in the root build and offline closure) candidate reported the AC5 scope boundary before retaining any forbidden edit. Scope47 becomes49, adding only the APP-OPERATOR ComponentFoundation.kt and ComponentFoundationTest.kt paths below. All7 AC,3 DoD, dependencies and canonical references stay unchanged. N1 producing-task attribution is clarified within the existing evidence.py scope; N2 SVC-PID traceability is corrected at this permitted planning checkpoint. No candidate is accepted and the next implementation attempt will be2 after current-plan review/preflight.

Prior unintegrated candidate a5b1314449b182832f41f2bd9ed7e265cdfa742b is a clean sole child of assigned checkpoint5ffe78fd5781c14f358a904b2b0fe09d09ac196a. Root verify-candidate passed53changed paths within47scope entries, logSHA2560ab31cd8ea414a7d47ba205b0b9daad39e30d04ab00d22cc5442987f4fcceb3e. Evidence root /home/vscode/bgow-scratch/evidence/BGOW-001.130/1/bgow-130-implementation-claude-a1/: SUMMARY.md SHA2561359d97f840916b10f0fe6607286bd0ebc5252f6d4a6d4698c9ad042e3c411e0; scope-blocker/BLOCKER.md SHA25639934c819c19e11b41d595ffed508fb5390e67d9d6a17b85621d3769cc7acc2d. Root read both. Original MANIFEST.sha256 digest d768a4f33bd3572242b6e049441f00761bc8f53b272eed32e6d43dbb4ba5c702 has36valid payload rows and one invalid self-reference; preserve it as historical evidence and omit self-inclusion in the next manifest.

The sealed workload refuses the current APP-OPERATOR manifest because its foundation binding still admits only one NATIVE_LOCK. The new npm registration correctly gives this component two native locks. A disposable copy changing exactly the two newly scoped source/test paths passed the full sealed workload:166tasks,39m4s, exit0. Minimal patch SHA2562d3e6b53a776e4b688a95d8e884db533a4855ef799ccef9b3dfe366354a2f91b; passing log SHA25641b6baba7c927612550b8fdb9a2263a59a0ffda1153d5bf4eca74186e642e8d4. Those files remained unchanged in the candidate. Root did not repeat the known failing expensive gate and does not transfer the disposable-copy result to a future candidate.

Reuse the completed candidate delta and the same idle Claude Opus5/high implementation context after the new assigned checkpoint; no compact or restart is needed for this same task. Keep one final nonmerge candidate child and retain every prior causal proof/property. Fresh checks and independent review still bind the new exact candidate. Current canonical docs did not change. N3 incident-handoff verification, N4 fenced historical evidence and N5 FULL automation wording retain the recorded dispositions in the archived dispatch below.

Cold re-fetch of one unchanged pinned web-store Ubuntu archive returned404; the existing content-addressed payload was copied to the new workspace-lock cache key and fully reverified against the unchanged repository manifest. Preserve that disclosure and the verified cache; no digest/pin relaxation or claimed cold reproducibility. Re-evaluate the limit at candidate review and hand it forward to offline-store packaging.

Keep the user disk rule: measure before every large operation, conservative additional peak plus at least10GiB reserve, stop if insufficient. Evidence, accepted SDK/JDK and verified stores are retained.

Archived prior dispatch and reviewed context:

``````text
Attempt: 1
Worker branch: codex/bgow-001-130-attempt-1
Verification commands: make verify; git diff --check

Assigned provider/model: Claude claude-opus-5, high effort. Luna coordinates persistent worker lifecycle; root owns official verification, review decision, ledger and integration. Use the already prepared isolated implementation worktree through Docker as vscode; never write the campaign checkout.

Reviewed plan P12 e620a18f24d27c1a54d8b4f488b87f20d738d84c: independent reviewer bgow-130-plan-review-claude-p11 PASS; 0 blocking, 5 nonblocking findings, F1-F3 closed. Root read full host report /home/user/bgow-scratch/evidence/planning/20260923-p12/bgow-130-plan-review-p12-claude-a1/FINAL-REVIEW.md SHA256 68cee7392e8cf6f0cfbb631d987cf9e4a558cfae79ff823223dbce7991c1a6ee and completed semantic corpus addendum ADDENDUM-CORPUS-COMPLETION.md there SHA256 f934c17657ceea5f30c9955058b4c6621bfbc0aaf8df319cf82fd481d189345d. Root P12 make verify-automation PASS log SHA256 dd1f8df216f5d2dbfa65126b753135767131bd82a632b45f69ad0665cdc2b94c; dispatch preflight PASS 2026-09-23T11:28:14Z log SHA256 a1936ebcf80a760d78a727f1826f9b3af75be5df6b2c6c3d7c56257b0a7ca708, both under /home/vscode/bgow-scratch/evidence/planning/20260923-p12/manager/.

Manager's current-source assessment, to be verified by the worker: six accepted foundation Gradle descriptors exist; root npm has only build-logic/node-foundation; go.work has only go-foundation, transparency-service and witness-service. Both Android child descriptors, all three new npm package descriptors, SPIRE go.mod and both Keycloak extension descriptors are absent. Preserve accepted Android SDK/adoption closure and add only the remaining configuration plus its causal lock/evidence consumers.

Nonblocking dispositions to carry into Final Summary: N1, preserve existing EXCEPTION_PRODUCING_TASK and accurate exception evidence; report any conflict between new-row attribution and the bounded reviewed Plan before an out-of-contract edit. N2, SVC-PID component_ids traceability deferred to the next permitted plan checkpoint, no Description change here. N3, carry INC-004/INC-006 seven-handoff-state verification to BGOW-001.136 and final completion review; do not reopen accepted incident work. N4, archival evidence labels in BGOW-001.81/.144 remain fenced validator-green history, no edit here. N5, FULL final-review follows current DEC-030/docs and BGOW-001.46/.47; older external-keyholder skill wording is a manager-owned automation follow-up before the release tail, never ordinary worker scope.

Before every download/build/image/copy operation measure free space, conservatively estimate extra peak and reserve at least 10 GiB beyond that peak. Stop if insufficient; recheck between major stages. Reuse retained SDK/JDK/offline caches, preserve evidence, avoid duplicate large copies.

Preserved reviewed planning context:

`````text
Current pre-dispatch plan correction for BGOW-001.130 (Register every Run 2 module and workspace in the root build and offline closure): resolve the independent P11 review findings before the first implementation attempt. Scope 45 becomes 47; all 7 AC, 3 DoD, dependencies and canonical references remain unchanged. Add OPS-IAM to Description component traceability because its COMPONENT.yaml is already owned here. No implementation attempt or candidate exists.

P11 ae0fa95d7eb20131e587a16ceabe01391295fe46 received REWORK from fresh Claude Opus5/high reviewer bgow-130-plan-review-p11-claude-a1. Host report /home/user/bgow-scratch/evidence/planning/20260923-p11/bgow-130-plan-review-p11-claude-a1/FINAL-REVIEW.md, SHA256 8abcf10e1b682777523ec0c85a8750af44b3ccc30af95b0998903b8b2e596c0f. F1 BLOCKING: scripts/release/evidence.py is a required licence/SBOM consumer of the six new first-party npm lock rows, not merely contingent; add its exact path with the bounded Plan outcome. F2 NON-BLOCKING: allow go.work.sum only if actual workspace resolution materializes necessary checksums. F3 NON-BLOCKING: correct OPS-IAM traceability at this permitted plan checkpoint. The reviewer disclosed that full current-corpus/outstanding-graph comparison was not completed; root requires completion of that omitted review, in addition to resolving F1-F3, before current-plan PASS and dispatch.

The prerequisite is accepted at D bdf0a076120386adf26bd20bafe07b9ba8389edc, exact source C6 0bae77d587cd529ad9a908a5f6c27054483ef557. Consume its current accepted source/locks and Final Summary handoffs directly; preserve six existing foundation registrations, selected-FULL16 bytes and the conditional qualification ledger. Prior PASS does not transfer to this candidate. Original fourteen-path static closure report: /home/vscode/bgow-scratch/evidence/planning/20260923-p11/manager/pre-dispatch-scope-triage.md SHA256 7a2aade6c81320811725e1ad76b0a6783e4d6e71cd426b0d8ca41c3937f81c41, now supplemented by F1. No implementation generator, build or download ran during planning.

Work remains serial. Root owns plan, claim, official gates and integration; Luna coordinates persistent Claude Opus5/high workers and quiet event waits. All Git/build operations for implementation run as vscode inside container fa2385b377cb in the assigned isolated worktree. Before space-consuming operations measure free disk and conservatively estimate additional peak plus at least 10 GiB reserve; stop if insufficient. Preserve evidence and reuse retained SDK/JDK caches. Temporary Codex authorization expired 2026-09-23T08:00Z. This preparation claims no product surface, human/device qualification, certification or production outcome.

Preserved planning and immutable superseded history:

````text
P16 F6 handoff: BGOW-001.81 now owns the initial six active-component foundation descriptors and shared Gradle registration needed for its native-lock-consumption acceptance. This task retains its scope and dependencies, preserves/verifies those accepted build paths and adds its remaining Android/npm configuration and required dependency closure. Do not recreate or discard prior registrations or their regressions; product behavior remains with component tasks.
````
`````
``````
```````
````````
`````````
````````````
``````````````

Previous final summary:
Attempt: 6
Assigned base: 58bf1caec12efaab23b9633124dc235cfd88453e
Candidate commit: e3ec70c053156e9b9ab848654dc956aafefea285
Reviewed candidate: e3ec70c053156e9b9ab848654dc956aafefea285
Review verdict: PASS
Verification result: PASS
Integration commit: e3ec70c053156e9b9ab848654dc956aafefea285

Accepted BGOW-001.130 (Register every Run 2 module and workspace in the root build and offline closure) after all seven acceptance items and the three Definition of Done items passed. The campaign fast-forwarded from the clean assigned checkpoint to the exact one-commit candidate, then records this task-only Done state. All 58 changed paths fit the 49 declared scope entries; current docs and baseline and the selected-FULL family were unchanged. The 650 generated foundation outputs and prior G2/SECURITY-EXIT refusals were preserved.

Root exact-candidate make verify passed in 4686 seconds with log SHA256 e0e0c352e4047ee3af1aafbfdc59453b13024b852c2ee65dae913d37ef890878; official-gates.json SHA256 450ae4a5acf87a0d564cc2a4871f6025c6945622de6476c95193a3e59dcda69a. Checkpoint make verify-automation passed, log SHA256 66183dd220faca6a79970ba9450e4ff34dfe6a684c6b199fbc51378c17bd80f1. Exact A-to-C git diff --check, scope/ancestry verification, and both clean-tree checks passed. The unqualified gate log executes all four named npm workspaces, both Android child modules, both Keycloak extension builds, the operator Kotlin and npm halves, the six retained FULL Gradle roots, and the registered Go workspace closure. Focused native npm dispatch and same-metadata foreign-link refusal logs have SHA256 a1846d6110d36544a720c0a26e514cf20bd982f3d03218fc2952f7c5df5327af and a0339775cf5c8749e0e232b3ca1351e55adada32bf83ce001e93aa4f92ee286d. The reviewer independently repeated the unqualified npm gate, foreign-link attack, one-site workspace failure, offline Go refusal and all 14 changed regression-test causal mutants; the manager's ambiguous seven-byte workspace-missing-task.log is not credited as causal proof.

Fresh independent Codex gpt-6-sol/max review found zero blocking and two non-blocking findings. Full report /home/vscode/bgow-scratch/evidence/BGOW-001.130/6/bgow-130-c6-review-gpt6sol/FULL-REVIEW.md SHA256 c30bc03811bc20f99d23da374c6aabe6a1698311761f6b1b1472c6f72abd35d6; regression proofs SHA256 251c083fa12754c2c1cc8e21e80b6de6720cd2a88f9847ee28ca2a712b634612. The prior C5 AC3 false workspace-reachability finding is closed. Deferred non-blocking editorial corrections: scripts/build/test_android_toolchain.py:144 names a mocked JDK21 invocation as execution, although the sealed gate executes JDK21; scripts/build/test_release_tooling.py:5354 miscounts workspace links only in a comment. Assertions and runtime behavior are correct; carry these to the next permitted housekeeping scope, without reopening this accepted candidate.

Handoffs: BGOW-001.83 (Run the KVM Android emulator lane and admit it as a qualification input class) consumes the pinned SDK37/image and the new buildable Android child projects, but must produce actual emulator and qualification evidence with assurance_claim NONE; this task does not claim it. BGOW-001.90 and BGOW-001.94 own wallet and verifier shells; BGOW-001.152, BGOW-001.84 and BGOW-001.154 own the SPIRE/Keycloak implementations. Later operator-portal tasks must preserve the two-native-lock APP-OPERATOR foundation admission and its refusals. BGOW-001.136 and final review must verify the INC-004/INC-006 seven-handoff-state obligation. Before BGOW-001.46/.47 release-tail work, a manager-owned controlled-change plan must reconcile old external-keyholder wording in automation/skills/manage-campaign/SKILL.md with current DEC-030; this ordinary candidate could not edit automation. The unchanged pinned Ubuntu web archive could not be cold-refetched because its former URL returned 404; exact content-addressed cached bytes and digests passed the offline gate. No cold-refetch, physical-device, certification, production or platform-assurance claim is made. Review PASS is a procedural engineering assessment.
```````````````
<!-- SECTION:NOTES:END -->
