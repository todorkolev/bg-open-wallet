---
id: BGOW-001.130
title: >-
  Register every Run 2 module and workspace in the root build and offline
  closure
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-09 00:59'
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
parent_task_id: BGOW-001
type: task
ordinal: 130000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every module and workspace Run 2 adds is registered in the root build with a minimal buildable descriptor and a verified offline dependency closure - the provider registry, catalogue, provider-notification, payment-SCA and identity-matching Gradle projects, the Android wallet application and Android verifier application modules, and the operator-portal, mailbox-viewer and iOS web-rendering npm workspaces - so each later component task can declare a verification command that the sealed gate actually executes.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. The minimal module descriptor is workspace configuration: a Gradle or npm registration is not buildable without it, so it is produced here and never carries component implementation.
requirement_ids: SUP-001; GOV-003; GOV-004; OPS-001
acceptance_ids: ACC-014; ACC-026; ACC-041
contract_ids: CTR-021
component_ids: OPS-PLATFORM; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF; ADP-SCA; ADP-MATCH; APP-OPERATOR; APP-AND; APP-VERIFIER; APP-IOS; PKG-TESTKIT
journey_ids: J-14; J-15; J-17; J-18; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 settings.gradle.kts registers the provider-registry, catalogue, provider-notification, payment-SCA and identity-matching projects and the Android wallet application and Android verifier application modules, each with a minimal descriptor that compiles and runs an empty test source set; a registered path without a descriptor, or a descriptor without a registration, fails the build
- [ ] #2 The root npm workspace list and package-lock.json carry the operator-portal, mailbox-viewer and iOS web-rendering packages together with the existing self-care and verifier packages, and every site that froze the single-workspace set (workspace tests, node-check, lock verifier, evidence inputs, staging and entrypoint assumptions) is extended in the same candidate
- [ ] #3 An unqualified gate task (for example run_gradle check and the npm workspace test script) provably reaches every newly registered module: the candidate records the executed task list or dry-run output naming each module, not merely the presence of a hook
- [ ] #4 Every dependency the new modules need is in the verified offline closure with an exact version and digest; a coordinate missing from the closure fails the build instead of reaching the network
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the provider-registry, catalogue, operator-portal and Android flows these registrations make buildable in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add each Gradle project and its minimal descriptor to settings.gradle.kts, and each npm package to the root workspace list and lock, extending every peer that froze those sets. Add the new coordinates to the version catalogue and verification metadata. Prove execution by capturing the resolved task list of an unqualified gate invocation, and prove closure completeness by removing one coordinate and observing a build failure rather than a network fetch.
<!-- SECTION:PLAN:END -->
