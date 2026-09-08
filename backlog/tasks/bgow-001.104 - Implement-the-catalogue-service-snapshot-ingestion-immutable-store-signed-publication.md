---
id: BGOW-001.104
title: >-
  Implement the catalogue service: snapshot ingestion, immutable store, signed
  publication
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.16
  - BGOW-001.22
  - BGOW-001.14
  - BGOW-001.59
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/svc-catalog.md
  - docs/architecture/interfaces.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - services/catalogue
  - settings.gradle.kts
  - gradle
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - infra/platform
  - services/attestation-provider
  - services/rp-registry
  - scripts/build
  - scripts/release
  - integration/qes
parent_task_id: BGOW-001
type: task
ordinal: 104000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: SVC-CATALOG runs as a real service: a restricted-egress ingestion worker mirrors a synthetic TS11 publisher, an immutable versioned store keeps entries and history, a signed publication API serves current and historical views, and namespaced project overlays pass a four-eyes workflow.
acceptance_ids: ACC-030; ACC-032; ACC-043; ACC-053
component_ids: SVC-CATALOG; OPS-KEYS
journey_ids: J-14; J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The code-side component registry, its cardinality oracles (registry script and tests, release lock index, disabled-capabilities topology oracle) and the composition gate move together with the activation so the sealed gate stays green
- [ ] #2 The service builds in the sealed gate, starts in the demo composition with a synthetic TS11 publisher fixture, ingests a snapshot under an isolated worker identity and publishes signed current and historical views; old versions stay identifiable and conflict or staleness is explicit
- [ ] #3 A namespaced overlay entry can be proposed and approved with four eyes and never impersonates an authoritative entry; an unapproved issuer, schema or standard pin is refused as trusted input
- [ ] #4 The generated CTR-031 contract profile is activated for the FULL overlay by regeneration under the TS11 pin canon now records, the absent-catalogue oracles in the attestation and RP-registry tests are narrowed to what stays absent, the G1 unsigned local manifest and its digest binding are unchanged so consumers that still embed it keep working, and a smoke drive ingests one snapshot and reads it back as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the catalogue over its generated contracts with the ingestion, store and publication elements the dossier names, keep the G1 embedded manifest as is, and prove it with contract tests and a smoke drive. Consumer wiring for generic attestation belongs to the J-14 tasks.
<!-- SECTION:PLAN:END -->
