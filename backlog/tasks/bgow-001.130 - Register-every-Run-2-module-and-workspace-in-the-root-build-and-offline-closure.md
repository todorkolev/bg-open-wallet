---
id: BGOW-001.130
title: >-
  Register every Run 2 module and workspace in the root build and offline
  closure
status: Demo Pending
assignee:
  - '@bgow130_revalidation_worker'
created_date: '2026-09-09 00:57'
updated_date: '2026-09-29 04:03'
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
- [x] #1 The provider-registry, catalogue, provider-notification, payment-SCA, identity-matching and Kotlin/WebFlux operator-portal backend-for-frontend registrations and buildable descriptors accepted in BGOW-001.81 are preserved and verified in the root build, then extended only where this task's remaining configuration requires it. The existing :app-and project remains the wallet core library at apps/android-wallet with its existing domain regressions retained; :app-and-app is registered at apps/android-wallet/app and consumes :app-and without moving or duplicating its domain logic; :app-verifier-android is registered at apps/verifier/android alongside the existing verifier web application. Both Android child projects have their own build.gradle.kts and minimal src/main/AndroidManifest.xml within this candidate, so each registration compiles and reaches its empty test source set. A registered path without its descriptor, or a descriptor without its registration, fails the build
- [x] #2 The root npm workspace list and package-lock.json carry the operator-portal frontend, the mailbox-viewer and the iOS web-rendering packages, each with its own package.json written here, and every site that froze the previous workspace closure is extended in the same candidate - the lock verifier's exact npm closure, the node-check and workspace test scripts, the evidence inputs, the staging and entrypoint assumptions, and the two package tests that assert the singleton workspace set in the RP SDK and the self-care portal. A site left asserting the old set fails the gate, and that failure is demonstrated before the fix
- [x] #3 An unqualified gate task (for example run_gradle check and the npm workspace test script) provably reaches every newly registered module, including both halves of the operator portal - the Kotlin/WebFlux backend-for-frontend and its npm frontend: the candidate records the executed task list or dry-run output naming each module, not merely the presence of a hook
- [x] #4 Every dependency the new modules need is in the verified offline closure with an exact version and digest; a coordinate missing from the closure fails the build instead of reaching the network
- [x] #5 Every module this task registers has its buildable configuration inside this task's declared paths. The wallet core stays at its existing root; no additional core child project is introduced. Android child manifests contain only the minimal application declaration needed to build the empty modules, with no flow permissions, activities or domain implementation; the actual wallet and verifier shells remain BGOW-001.90 and BGOW-001.94. Adding the configuration regenerates the source-input digests of every qualified mobile root it touches. Any further required configuration path outside the declared scope blocks this task with the exact path named before a write; no registration is left unbuildable for a later task to repair
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the provider-registry, catalogue, operator-portal and Android flows these registrations make buildable in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [x] #7 The SPIRE KeyManager Go module is registered at infra/iam/spire-keymanager in the root go.work with its own go.mod and go.sum, and the bounded JDK 21 / Kotlin 2.3.10 Keycloak-extension build is registered in the root build, separate from the JDK 25 application toolchain line, for the OPS-KEYS provider at infra/iam/keycloak-ops-keys-provider and for the ABCA extension at services/pid-provider/abca-extension. The go-spiffe, java-spiffe and Keycloak 26.6.2 SPI dependency closures are in the verified offline closure with exact versions and digests, and a missing coordinate fails without reaching the network, which is demonstrated. These registrations are buildable empty modules; the plugin and extension implementations remain with BGOW-001.152, BGOW-001.84 and BGOW-001.154.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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
Attempt: 7
Worker branch: codex/bgow-001-130-attempt-7
Verification commands: make verify; git diff --check
Assigned worker: native Codex gpt-6-sol xhigh, bgow130_revalidation_worker
Current planning checkpoint P: e96b5e29791171347824453e5ba896f9ed8f2eea
Last commit changing this task path: 0befd871e5fe8969b92cf26d56658cb09c0b5cc5
Previous accepted source candidate: e3ec70c053156e9b9ab848654dc956aafefea285
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/vscode/bgow-scratch/evidence/BGOW-001.130/7/bgow130-revalidation-worker/CRCP-PHASE-A.md
CRCP Phase A SHA-256: 8fd7a52695d0a7de89432a101de3f3aacb987c0005539018a1300fc7418f386a
Phase A records the RP-03/.144 canonical-input rebind, current consumers and users, five prior findings with fresh focused controls, and two deferred nonblocking editorial notes. No source change is allowed under revalidation; return to the manager before any repair or scope expansion.
Before creating/using the worker checkout or any heavy command, measure current shared-disk free bytes and compare expected worktree/build cost plus a 10 GiB reserve. Stop before heavy work if it does not fit. Run task-bound pre-work in the registered worktree inside devcontainer fa2385b377cb before generation/build.
Previous exact-C6 review: 0 blocking, 2 nonblocking (the mocked JDK invocation description and a test comment count); neither changes an assertion/runtime claim. Current-P planning review e96b5e29791171347824453e5ba896f9ed8f2eea: PASS, 0 blocking, 1 nonblocking handoff note for .130 Final Summary.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 7
Assigned base: 0499c035eb8f193ddc8032ac529d0a843a710883
Candidate commit: 717c790cfb21824236fea65edf4c6585dcd3d4fc
Reviewed candidate: 717c790cfb21824236fea65edf4c6585dcd3d4fc
Review verdict: PASS
Verification result: PASS
Integration commit: 717c790cfb21824236fea65edf4c6585dcd3d4fc
Deferred human-demo ACs: #6

C7 is a distinct empty direct child of A7 and is integrated. The exact-C make verify passed once; its complete log and gate receipt are bound to C7.
Verification log: /home/vscode/bgow-scratch/evidence/BGOW-001.130/7/bgow130-revalidation-worker/make-verify-retry2.log SHA-256 bdcb5fefdad80454b72bfa0734cbb9c0ed5f67f44d0a36d3dbc4cd6b61002087.
Independent review: /home/vscode/bgow-scratch/evidence/BGOW-001.130/7/bgow130-c7-review-gpt6sol/FULL-REVIEW.md SHA-256 c200d32a71b303f816df55ae59a4aa98343095adc596bb972613cb2444585865.
Non-blocking findings (0 blocking): N1, scripts/build/test_android_toolchain.py:144, the test name says it executes JDK 21 although it mocks subprocess; N2, scripts/build/test_release_tooling.py:5354, the comment miscounts workspace links. Both repeat C6 and do not affect assertions or runtime. C5 AC#3 false workspace-reachability finding did not recur.
Limit: cold refetch of the unchanged Ubuntu web archive remains UNPROVEN; the exact-C gate verified cached content-addressed bytes.
<!-- SECTION:FINAL_SUMMARY:END -->
