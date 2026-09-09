---
id: BGOW-001.130
title: >-
  Register every Run 2 module and workspace in the root build and offline
  closure
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-09 09:06'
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
  - apps/verifier/build.gradle.kts
  - apps/operator-portal/build.gradle.kts
  - apps/operator-portal/package.json
  - packages/testkit/package.json
  - apps/ios-wallet/package.json
  - packages/rp-sdk/test/rp-sdk.test.ts
  - apps/selfcare-portal/test/selfcare.unit.test.ts
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 130000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every module and workspace Run 2 adds is registered in the root build with a minimal buildable descriptor and a verified offline dependency closure - the provider registry, catalogue, provider-notification, payment-SCA and identity-matching Gradle projects, the Android wallet and Android verifier application modules, the Kotlin/WebFlux operator-portal backend-for-frontend, and the operator-portal frontend, mailbox-viewer and iOS web-rendering npm workspaces - and every site that froze the singleton workspace set moves with them, so each later component task can declare a verification command that the sealed gate actually executes.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. The minimal module descriptor is workspace configuration: a Gradle or npm registration is not buildable without it, so this task also owns each new module's own descriptor file and the existing package tests that froze the previous workspace set. It never carries component implementation.
requirement_ids: SUP-001; GOV-003; GOV-004; OPS-001
acceptance_ids: ACC-014; ACC-026; ACC-041
contract_ids: CTR-021
component_ids: OPS-PLATFORM; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF; ADP-SCA; ADP-MATCH; APP-OPERATOR; APP-AND; APP-VERIFIER; APP-IOS; PKG-TESTKIT
journey_ids: J-14; J-15; J-17; J-18; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 settings.gradle.kts registers the provider-registry, catalogue, provider-notification, payment-SCA and identity-matching projects, the Android wallet and Android verifier application modules and the Kotlin/WebFlux operator-portal backend-for-frontend, and this candidate also writes each of those modules' own minimal descriptor so the registration compiles and runs an empty test source set; a registered path without a descriptor, or a descriptor without a registration, fails the build
- [ ] #2 The root npm workspace list and package-lock.json carry the operator-portal frontend, the mailbox-viewer and the iOS web-rendering packages, each with its own package.json written here, and every site that froze the previous workspace closure is extended in the same candidate - the lock verifier's exact npm closure, the node-check and workspace test scripts, the evidence inputs, the staging and entrypoint assumptions, and the two package tests that assert the singleton workspace set in the RP SDK and the self-care portal. A site left asserting the old set fails the gate, and that failure is demonstrated before the fix
- [ ] #3 An unqualified gate task (for example run_gradle check and the npm workspace test script) provably reaches every newly registered module, including both halves of the operator portal - the Kotlin/WebFlux backend-for-frontend and its npm frontend: the candidate records the executed task list or dry-run output naming each module, not merely the presence of a hook
- [ ] #4 Every dependency the new modules need is in the verified offline closure with an exact version and digest; a coordinate missing from the closure fails the build instead of reaching the network
- [ ] #5 Every module this task registers has its buildable descriptor inside this task's declared paths, and adding those descriptors regenerates the source-input digests of every qualified mobile root they touch. If a module's descriptor must live at a path this task does not declare, the task blocks with that exact path named rather than writing outside its scope or leaving a registration unbuildable for a later task to repair
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the provider-registry, catalogue, operator-portal and Android flows these registrations make buildable in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add each Gradle project, its minimal descriptor and its settings registration together, and each npm package, its package.json and its root workspace and lock entry together, extending every peer that froze the previous sets - including the two package tests that assert the singleton workspace. Add the new coordinates to the version catalogue and verification metadata. Prove execution by capturing the resolved task list of an unqualified gate invocation over every module including both operator-portal halves, and prove closure completeness by removing one coordinate and observing a build failure rather than a network fetch. Component implementation stays with the component tasks.
<!-- SECTION:PLAN:END -->
