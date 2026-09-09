---
id: BGOW-001.81
title: >-
  Admit the exact SYNTHETIC_FULL_V1 component topology and re-derive every
  frozen literal
status: To Do
assignee: []
created_date: '2026-09-08 15:03'
updated_date: '2026-09-09 00:59'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.129
  - BGOW-001.02
  - BGOW-001.59
  - BGOW-001.80
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/components/README.md
  - docs/components/app-operator.md
  - docs/architecture/deployment.md
modified_files:
  - adapters/identity-matching
  - adapters/payment-sca
  - adapters/provider-notifications
  - apps/operator-portal
  - services/catalogue
  - services/provider-registry
  - adapters/authentic-sources/COMPONENT.yaml
  - adapters/identity-proofing/COMPONENT.yaml
  - adapters/incident-notifications/COMPONENT.yaml
  - adapters/notifications/COMPONENT.yaml
  - adapters/qtsp/COMPONENT.yaml
  - adapters/rp-access-ca/COMPONENT.yaml
  - adapters/rp-registration-ca/COMPONENT.yaml
  - adapters/support-reporting/COMPONENT.yaml
  - apps/android-wallet/COMPONENT.yaml
  - apps/ios-wallet/COMPONENT.yaml
  - apps/selfcare-portal/COMPONENT.yaml
  - apps/verifier/COMPONENT.yaml
  - infra/evidence/COMPONENT.yaml
  - infra/observability/COMPONENT.yaml
  - infra/platform/COMPONENT.yaml
  - packages/contracts/COMPONENT.yaml
  - packages/policy-model/COMPONENT.yaml
  - packages/rp-sdk/COMPONENT.yaml
  - packages/testkit/COMPONENT.yaml
  - services/attestation-provider/COMPONENT.yaml
  - services/incident-orchestration/COMPONENT.yaml
  - services/pid-provider/COMPONENT.yaml
  - services/rp-registry/COMPONENT.yaml
  - services/status-service/COMPONENT.yaml
  - services/transparency-service/COMPONENT.yaml
  - services/trust-publication/COMPONENT.yaml
  - services/validation-service/COMPONENT.yaml
  - services/verifier/COMPONENT.yaml
  - services/wallet-provider/COMPONENT.yaml
  - services/wallet-unit-services/COMPONENT.yaml
  - services/witness-service/COMPONENT.yaml
  - infra/iam/COMPONENT.yaml
  - scripts/build
  - scripts/release
  - scripts/platform
  - integration/qes/disabled-capabilities
  - infra/key-management
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 81000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the repository holds exactly one selected manifest set - the 39 SYNTHETIC_FULL_V1 COMPONENT.yaml files, 35 active with profile_id synthetic-full-v1, execution_overlays ["SYNTHETIC_FULL_V1"] and at least one tracked native-lock row, and 4 inactive with empty arrays - the six components the delta adds or activates carry their mandatory active-component dossier files, and every registry, lock-index, disabled-capability, qualification-ledger, IAM and backlog-corpus literal is re-derived to that topology, while the parent SYNTHETIC_E2E_V1 rules stay valid for an E2E-selected set.
Ownership: The FULL delta admits no intermediate topology (39 total, 35 active, 4 inactive), so the manifests, the registry, the fixed 54-row lock index and every topology oracle move in one candidate.
requirement_ids: GOV-002; GOV-003; GOV-004; SRV-015; SRV-030; SUP-001; SEC-001; DAT-001
acceptance_ids: ACC-035; ACC-040; ACC-041; ACC-042; ACC-058
contract_ids: CTR-018; CTR-021
component_ids: APP-OPERATOR; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF; ADP-SCA; ADP-MATCH; OPS-PLATFORM; OPS-KEYS
journey_ids: J-18; J-20; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Exactly one tracked regular RFC 8785 JCS manifest exists at each of the 39 effective registry paths with profile_id synthetic-full-v1: the 35 active carry execution_overlays ["SYNTHETIC_FULL_V1"] and at least one sorted unique consumed tracked native-lock row, the 4 inactive (ADP-NOTIF, ADP-QTSP, ADP-RP-REGCERT-CA, SVC-WUS) carry two empty arrays, and an unknown, missing, duplicate or mixed-profile manifest is refused
- [ ] #2 The six components the delta adds or activates (APP-OPERATOR, SVC-PREG, SVC-CATALOG, ADP-PROVIDER-NOTIF, ADP-SCA, ADP-MATCH) each carry the mandatory active-component dossier files with content derived from their canonical dossier under docs/components/: owner and backup owner, source/upstream and licence, runtime/toolchain, interfaces, data and retention, secrets/keys/trust, dependencies/consumers, verification, threat model, deployment and deviations. A missing or empty mandatory file fails the component gate
- [ ] #3 Every literal that froze the previous topology is re-derived from the effective registry and the canon at the candidate rather than retyped: the 38/29/9 cardinalities in the registry script and its tests, the 53-row fixed lock-index formula (now 54: seven owner locks, seven owner-lock schemas, one component-manifest schema and 39 component manifests), the disabled-capability topology oracle, the composition/profile gate, the four-role IAM set, the backlog task-file corpus count and the unresolved-ledger row counts. Each stays an exact literal with a message naming its source, and each is proved to still fail when one manifest or one task file is removed
- [ ] #4 Every check that asserts an absence asserts only the forbidden set, never a frozen full present-set or total count that a later Run 2 task must change; the candidate demonstrates that adding one new module or one new active route does not break any absence oracle it does not own
- [ ] #5 The SYNTHETIC_E2E_V1 rules remain valid for an E2E-selected manifest set: the parent profile, its 38/29/9 registry facts and its manifest/overlay rules are scoped to that selection and are not rewritten, and a test proves an E2E-selected set still validates
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the operator portal, provider registry and catalogue surfaces this topology admits in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, the count of test names is not lower than at the base, and no test is deleted or weakened to reach green
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Write the 39 FULL manifests as one selected set and materialise the six new active-component dossiers from their canonical dossiers. Then enumerate every site that carries a topology, ledger, registry, role or corpus literal and re-derive it from the effective registry and the canon, making each oracle profile-aware so an E2E-selected set stays valid. Restate every absence assertion as a forbidden-set assertion. Prove each re-derived literal still fails on removal, and prove that adding an unrelated module does not break an unrelated oracle.
<!-- SECTION:PLAN:END -->
