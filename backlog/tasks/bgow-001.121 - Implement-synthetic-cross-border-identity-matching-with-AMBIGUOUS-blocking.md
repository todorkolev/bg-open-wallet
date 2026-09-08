---
id: BGOW-001.121
title: Implement synthetic cross-border identity matching with AMBIGUOUS blocking
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.91
  - BGOW-001.13
  - BGOW-001.14
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/adp-match.md
  - docs/components/svc-pid.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - adapters/identity-matching
  - services/pid-provider
  - adapters/identity-proofing
  - adapters/authentic-sources
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - settings.gradle.kts
  - gradle
  - infra/platform
  - scripts/build
  - scripts/release
  - integration/qes
parent_task_id: BGOW-001
type: task
ordinal: 121000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: ADP-MATCH matches the authorised minimum attributes of a synthetic foreign source with provenance, SVC-PID consumes the result before issuance, and AMBIGUOUS blocks issuance without any silent merge or RP-visible stable identifier.
acceptance_ids: ACC-006; ACC-041
component_ids: ADP-MATCH; SVC-PID; ADP-IDPROOF
journey_ids: J-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A synthetic foreign source produces MATCH, NO_MATCH and AMBIGUOUS outcomes with provenance; issuance proceeds only on MATCH, and AMBIGUOUS blocks with a typed reason and no remediation state that merges identities
- [ ] #2 The negative no-route gate is replaced by contract tests of the enabled path; egress goes only to the synthetic source under the declared adapter identity
- [ ] #3 A smoke drive exercises all three outcomes as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the matching adapter and its PID consumer over the generated contracts with the three outcomes and the no-merge invariant, and prove them with contract tests and a smoke drive.
<!-- SECTION:PLAN:END -->
