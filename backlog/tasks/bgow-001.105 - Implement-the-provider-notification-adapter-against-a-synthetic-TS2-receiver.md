---
id: BGOW-001.105
title: Implement the provider notification adapter against a synthetic TS2 receiver
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.103
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/adp-provider-notif.md
  - docs/integrations/ext-ts2.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - adapters/provider-notifications
  - settings.gradle.kts
  - gradle
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - infra/platform
  - infra/iam
  - infra/observability
  - services/provider-registry
  - scripts/build
  - scripts/release
  - integration/qes
parent_task_id: BGOW-001
type: task
ordinal: 105000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: ADP-PROVIDER-NOTIF builds TS2-schema packages from approved provider records, submits them with ETag concurrency, approval and idempotency to a synthetic TS2 receiver in the composition, and reconciles submitted, accepted and published versions without ever reaching a real Commission system.
acceptance_ids: ACC-052
component_ids: ADP-PROVIDER-NOTIF; SVC-PREG
journey_ids: J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The code-side component registry, its cardinality oracles (registry script and tests, release lock index, disabled-capabilities topology oracle) and the composition gate move together with the activation so the sealed gate stays green
- [ ] #2 The adapter builds in the sealed gate, runs in the composition with the synthetic TS2 receiver, and an approved provider package is submitted, acknowledged and reflected as published in the reconciliation read model
- [ ] #3 A stale ETag, an unapproved package or a duplicate submission is refused; reconciliation never overwrites a newer receiver state
- [ ] #4 The generated CTR-030 contract profile is activated for the FULL overlay by regeneration, the rejected/queued/accepted/superseded/withdrawn states stay distinct, no real TS2 endpoint, credential or egress exists, the receiver is labelled synthetic, and a smoke drive submits one package end to end as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the adapter elements the dossier names over its generated contracts, add a synthetic TS2 receiver to the composition, and prove approval, submission, receipt and reconciliation with a smoke drive.
<!-- SECTION:PLAN:END -->
