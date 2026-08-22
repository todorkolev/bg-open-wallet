---
id: BGOW-001.08
title: Implement binary release transparency and independent witnesses
status: In Progress
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-22 03:47'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.07
  - BGOW-001.22
  - BGOW-001.23
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/transparency.md
  - docs/components/svc-tlog.md
  - docs/components/svc-wit.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-008.md
  - docs/governance/decisions/DEC-017.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - services/transparency-service
  - services/witness-service
  - go.work
  - go.work.sum
parent_task_id: BGOW-001
type: task
ordinal: 9000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver SVC-TLOG and SVC-WIT for release-only Rekor-v2 transparency, exact C2SP checkpoint/cosignature binding, durable two-of-three witness quorum, archive and equivocation detection. Identity-adjacent event types remain executable-disabled.
requirement_ids: DAT-001; SRV-018; SRV-019; SUP-001
control_ids: DAT-001-C08
acceptance_ids: ACC-011–ACC-014; ACC-026; ACC-042–ACC-043; ACC-070
contract_ids: CTR-013–CTR-014
capability_ids: CAP-050; CAP-052
component_ids: SVC-TLOG; SVC-WIT
journey_ids: J-10; J-20
risk_ids: R-11–R-13; R-17; R-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each manifest is bound to exact Rekor v2 inclusion/checkpoint bytes and ordered distinct-domain external plus project witness signatures with all key/time/profile/run checks; a bundle retrieved from or stored under any manifest digest path other than its own is rejected
- [ ] #2 Current release head advances only after durable 2-of-3 quorum within 15 minutes; missing quorum, duplicate domain, key reuse, split view, bad time/order or mismatched note blocks release with no bypass; a crash injected at every publication boundary never leaves a current head whose manifest or transparency bundle is missing, recovering either the complete prior head or the complete new one
- [ ] #3 Gossip/archive and recovery detect forks and preserve immutable non-identity release history while operational/security journals follow 30/180-day retention
- [ ] #4 All CAP-050 identity-adjacent WUA, PID, QES and qseal event attempts reject before call, queue, retry, precomputation or stable identifier
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Go transparency and witness services around pinned Rekor v2/OmniWitness formats, project JWS bindings and typed key-broker operations. Add canonical C2SP parsing, durable quorum/CAS/recovery, equivocation/outage/rotation tests, archive replay and strict identity-event no-call probes.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-08-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
