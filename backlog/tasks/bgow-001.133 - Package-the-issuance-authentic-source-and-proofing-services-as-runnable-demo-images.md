---
id: BGOW-001.133
title: >-
  Package the issuance, authentic-source and proofing services as runnable demo
  images
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-09 09:06'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.86
  - BGOW-001.130
  - BGOW-001.14
  - BGOW-001.16
  - BGOW-001.13
  - BGOW-001.12
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/architecture/deployment.md
  - docs/delivery/operations.md
modified_files:
  - services/pid-provider
  - services/attestation-provider
  - adapters/authentic-sources
  - adapters/identity-proofing
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 133000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-PID, SVC-ATTEST, ADP-REG and ADP-IDPROOF each run from a built image with an entry point, a health endpoint, database provisioning and a routed host in the demo composition, so wallet and portal surfaces call real issuance and proofing boundaries instead of in-process drives. This task packages and proves reachability; the live cross-service issuance drive runs once every required runtime exists, in the composition task.
requirement_ids: SRV-001; SRV-002; SRV-015; SRV-021; SRV-026; SRV-030; OPS-001
acceptance_ids: ACC-002; ACC-013; ACC-016; ACC-032; ACC-046; ACC-059
contract_ids: CTR-002; CTR-003; CTR-004; CTR-026; CTR-029; CTR-021
component_ids: SVC-PID; SVC-ATTEST; ADP-REG; ADP-IDPROOF
integration_ids: EXT-AUTH-SOURCE; EXT-IDPROOF
journey_ids: J-02
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each of the four components has a component-local image definition built from the sealed toolchain, a start command, a health endpoint and a routed host, and serves its declared CTR-002, CTR-003, CTR-004, CTR-026 and CTR-029 routes over HTTPS at its .test name; a compose declaration without a buildable image no longer counts as deployable
- [ ] #2 A smoke drive calls each service's health endpoint through the edge and exercises, per service, one route this task owns end to end against the running boundary - the authorization and nonce steps of the PID and attestation issuance branches, one authentic-source read and one proofing callback - and is part of the declared verification, failing on an unroutable host, an unhealthy service or an unowned route. It performs no cross-service issuance whose predecessors are not yet packaged: a complete live PID issuance and Proof-of-Age epoch need the trust, status and wallet-provider runtimes and are accepted in the composition task, which lists every required runtime as a dependency
- [ ] #3 Configuration comes from the composition with synthetic roots, run identifiers and provisioned databases only; no production endpoint, real root or secret is present, and the component profile gate stays green
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as PID issuance and Proof-of-Age issuance against these running services in the Android activation and issuance task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the missing Dockerfiles, entry points and health endpoints following the three components that already have them, route each through the edge, provision their databases from the composition, and prove reachability plus one owned route per service with a smoke drive. Do not drive a credential issuance whose trust, status or wallet-provider predecessor is not yet packaged; that drive belongs to the composition task.
<!-- SECTION:PLAN:END -->
