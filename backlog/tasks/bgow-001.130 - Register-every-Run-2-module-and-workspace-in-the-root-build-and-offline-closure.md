---
id: BGOW-001.130
title: >-
  Register every Run 2 module and workspace in the root build and offline
  closure
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-11 06:37'
labels:
  - implementation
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
component_ids: OPS-PLATFORM; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF; ADP-SCA; ADP-MATCH; APP-OPERATOR; APP-AND; APP-VERIFIER; APP-IOS; PKG-TESTKIT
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
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
P16 F6 handoff: BGOW-001.81 now owns the initial six active-component foundation descriptors and shared Gradle registration needed for its native-lock-consumption acceptance. This task retains its scope and dependencies, preserves/verifies those accepted build paths and adds its remaining Android/npm configuration and required dependency closure. Do not recreate or discard prior registrations or their regressions; product behavior remains with component tasks.
<!-- SECTION:NOTES:END -->
