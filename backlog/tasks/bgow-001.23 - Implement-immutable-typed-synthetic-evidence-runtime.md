---
id: BGOW-001.23
title: Implement immutable typed synthetic evidence runtime
status: To Do
assignee: []
created_date: '2026-07-22 09:07'
updated_date: '2026-07-23 14:01'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.07
  - BGOW-001.22
references:
  - docs/components/ops-evidence.md
  - docs/architecture/data-and-events.md
  - docs/architecture/security-and-privacy.md
  - docs/architecture/interfaces.md
  - docs/evidence/README.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/governance/risks.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
modified_files:
  - infra/evidence
  - integration/control-plane/observability-evidence
parent_task_id: BGOW-001
type: task
ordinal: 8500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-EVIDENCE as a digest-only typed evidence producer, immutable superseding batch store and validator without creating the later canonical INDEX artefacts.
requirement_ids: DAT-001; DAT-003; GOV-004; SRV-012; SRV-028; SRV-030; SRV-032; SRV-033
control_ids: DAT-001-C07; DAT-003-C01–C05; SRV-012-C01–C04; SRV-028-C01–C03; SRV-030-C03–C05; SRV-032-C01–C04; SRV-033-C01–C05
acceptance_ids: ACC-013; ACC-019; ACC-026; ACC-032; ACC-033; ACC-035; ACC-038; ACC-040–ACC-043; ACC-050; ACC-057–ACC-058; ACC-061–ACC-065; ACC-068–ACC-070
contract_ids: CTR-038; CTR-041–CTR-042
component_ids: OPS-EVIDENCE
journey_ids: J-20; J-22; J-26–J-27
risk_ids: R-11; R-18; R-21–R-28
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Evidence accepts only SHA-256 digests plus typed outcomes and rejects raw credentials, presentations, documents, tokens, identity indexes and secret material
- [ ] #2 Immutable signed batches support explicit supersession, lineage verification and 180-day synthetic retention with deletion/hold reconciliation and no backup
- [ ] #3 Producer and validator tooling detects missing, duplicate, stale, mutated, wrong-profile/run and unaccepted lineage without fabricating success
- [ ] #4 The runtime can later produce inputs for index, detached DSSE, release binding and final-review request, but this task writes none of the controlled derived canonical artefacts
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement typed evidence schemas, Kotlin producer/validator services, immutable superseding batches, retention/deletion/hold reconciliation and strict digest-only admission. Exercise leakage, mutation, stale-lineage, replay and no-backup/no-egress negatives in Docker; leave INDEX and FINAL files absent.
<!-- SECTION:PLAN:END -->
