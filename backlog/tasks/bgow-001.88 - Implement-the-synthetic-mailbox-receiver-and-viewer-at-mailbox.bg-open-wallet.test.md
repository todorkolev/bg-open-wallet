---
id: BGOW-001.88
title: >-
  Implement the synthetic mailbox receiver and viewer at
  mailbox.bg-open-wallet.test
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.87
  - BGOW-001.43
  - BGOW-001.41
  - BGOW-001.23
  - BGOW-001.77
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/adp-notif.md
  - docs/components/pkg-testkit.md
  - docs/architecture/interfaces.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - packages/testkit
  - scripts/contracts
  - services/wallet-provider
  - apps/selfcare-portal
  - infra/platform
  - package.json
  - package-lock.json
parent_task_id: BGOW-001
type: task
ordinal: 88000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: lifecycle notices and support hand-offs land in a running synthetic mailbox that enforces the synthetic-notification-sink boundary with a one-time challenge, and a human reads them in a viewer page; the mailbox stays isolated and never becomes a provider route.
acceptance_ids: ACC-031; ACC-044
component_ids: PKG-TESTKIT; ADP-NOTIF; SVC-WP
journey_ids: J-07; J-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A mailbox service runs in the demo composition, accepts only payloads that satisfy the synthetic-notification-sink boundary with a one-time 128-bit OS-CSPRNG challenge (replacing the deterministic truncated digest the provider sends today), rejects replay and unknown senders, and stores minimum metadata under the declared TTLs
- [ ] #2 A human opens the viewer page at the mailbox host, sees a revocation notice produced by the lost-unit flow and a support hand-off receipt, and the reviewer confirms this in the demo environment
- [ ] #3 The wallet-provider sender and every other CTR-015 producer deliver to the running mailbox; a smoke drive produces one notice end to end and is part of the declared verification
- [ ] #4 Labels state SYNTHETIC TEST / NOT CERTIFIED and no real e-mail, SMS or push provider exists or is configured
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Promote the test-sink contract into a small running receiver plus viewer under the testkit package (declared in the shared-root ownership allowlist, not added as a new root npm workspace), wire the existing producers to it, and keep the isolation properties the Run 1 tests assert. The viewer is an operator-free page for the demo, not a notification product.
<!-- SECTION:PLAN:END -->
