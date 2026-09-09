---
id: BGOW-001.86
title: >-
  Run the bg-open-wallet.test DNS, TLS edge and client trust for browsers and
  emulators
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 09:06'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.85
  - BGOW-001.83
  - BGOW-001.54
  - BGOW-001.09
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/architecture/deployment.md
  - docs/architecture/security-and-privacy.md
modified_files:
  - infra/platform
  - scripts/platform
parent_task_id: BGOW-001
type: task
ordinal: 86000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the demo composition resolves every synthetic host under bg-open-wallet.test through the pinned CoreDNS, terminates TLS 1.3 at the pinned nginx edge with the PKCS#11-held edge key, routes each declared host to its service or to an explicit typed not-yet-deployed response instead of a blanket 503, and installs and removes the run-scoped resolver and trust anchor on the host and the emulator.
requirement_ids: OPS-001; SRV-030; SEC-001; DAT-002
acceptance_ids: ACC-013; ACC-014; ACC-058
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 CoreDNS serves the run zone with addresses that route to the composition rather than the documentation address, and the nginx edge terminates TLS 1.3 with the synthetic root, proxies every declared host of the exact host allowlist and returns a typed NOT_DEPLOYED response for a declared host whose service is not yet packaged, distinguishable from a routing or TLS failure
- [ ] #2 Host and emulator resolver and trust-anchor installation is run-scoped, reversible and removed at teardown; state surviving teardown fails the drive, and egress stays deny-by-default outside the allowlist
- [ ] #3 A smoke drive resolves every declared host, completes a TLS 1.3 handshake and fetches one response per host; it is part of the declared verification and fails on an unresolved name, a handshake failure or an untyped error
- [ ] #4 A human executes name resolution and TLS termination for every declared host from a browser and from the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Replace the always-503 edge with a routed host map over the accepted locks and pinned images, give an undeployed host a typed response instead of a blanket 503, wire host and emulator resolution and trust, and prove every name with a resolve-handshake-fetch smoke drive. Demo-grade host exposure outside the repository stays out of scope.
<!-- SECTION:PLAN:END -->
