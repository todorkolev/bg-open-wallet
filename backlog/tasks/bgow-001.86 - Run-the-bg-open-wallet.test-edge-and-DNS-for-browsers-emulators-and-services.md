---
id: BGOW-001.86
title: 'Run the bg-open-wallet.test edge and DNS for browsers, emulators and services'
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:08'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.85
  - BGOW-001.54
  - BGOW-001.09
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/ops-platform.md
  - docs/architecture/deployment.md
  - docs/architecture/security-and-privacy.md
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - infra/platform
  - scripts/platform
  - scripts/build
  - Makefile
parent_task_id: BGOW-001
type: task
ordinal: 86000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the demo composition resolves and terminates every synthetic host under bg-open-wallet.test through the pinned CoreDNS and nginx edge with the PKCS#11-held edge key, routes each host to its service instead of a constant 503, and installs and removes the run-scoped resolver and trust anchor on the host and the emulator.
acceptance_ids: ACC-013; ACC-014
component_ids: OPS-PLATFORM; OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 CoreDNS serves the run zone with addresses that route to the composition (not the documentation address), the nginx edge terminates TLS 1.3 with the synthetic root and proxies each host (self-care, verifier, operator, mailbox, provider, catalogue and the services the apps call) to its service; a human reaches every host by name from a browser and from the emulator and the reviewer confirms it
- [ ] #2 Host and emulator resolver and trust-anchor installation is run-scoped, reversible and removed at teardown; state surviving teardown fails the drive
- [ ] #3 A smoke drive resolves every synthetic host, completes a TLS handshake and fetches one page per host; it is part of the declared verification and fails on a 503 or an unresolved name
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Replace the always-503 edge with routed hosts over the locks and images of the previous task, wire host and emulator resolution, and prove every name with a smoke drive. Demo-grade host access outside the repository remains the peer session's concern; this task owns in-repository runtime only.
<!-- SECTION:PLAN:END -->
