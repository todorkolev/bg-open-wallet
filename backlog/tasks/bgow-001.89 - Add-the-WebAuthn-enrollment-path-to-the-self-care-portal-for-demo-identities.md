---
id: BGOW-001.89
title: Add the WebAuthn enrollment path to the self-care portal for demo identities
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.88
  - BGOW-001.40
  - BGOW-001.77
  - BGOW-001.10
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/app-selfcare.md
  - docs/components/svc-wp.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - apps/selfcare-portal
  - services/wallet-provider
  - infra/platform
  - package.json
  - package-lock.json
parent_task_id: BGOW-001
type: task
ordinal: 89000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: a demo identity can enrol its independent WebAuthn recovery credential and the self-care account through an explicitly synthetic enrollment path, so the self-care journeys run end to end at the real demo domain without a pre-seeded fixture.
acceptance_ids: ACC-008; ACC-055
component_ids: APP-SELFCARE; SVC-WP
journey_ids: J-21; J-07; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human enrols a WebAuthn credential for a synthetic account at the self-care host served by the demo composition, receives the activation communication in the mailbox, authenticates with the credential, lists units and completes a lifecycle action; the reviewer confirms it in the demo environment
- [ ] #2 The enrollment path is visibly synthetic, disabled in any non-demo profile, bound to the wallet-provider account model and does not weaken the anti-enumeration, lockout, CSRF and session properties the Run 1 tests assert
- [ ] #3 A smoke drive performs enrollment, assertion and one lifecycle action through the running portal and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add an explicitly synthetic enrollment ceremony (or an activation-seeded credential) to the portal and provider, keeping every security property already tested. Prove the path with a browser-level smoke drive at the demo domain.
<!-- SECTION:PLAN:END -->
