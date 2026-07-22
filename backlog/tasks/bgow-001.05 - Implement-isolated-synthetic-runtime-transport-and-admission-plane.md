---
id: BGOW-001.05
title: 'Implement isolated synthetic runtime, transport and admission plane'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-07-22 08:57'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.04
references:
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/security-and-privacy.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/components/ops-platform.md
  - docs/integrations/ext-distribution.md
  - docs/integrations/ext-hsm-kms.md
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
modified_files:
  - infra/platform/local
  - scripts/platform
  - .github/workflows/synthetic-runtime.yml
parent_task_id: BGOW-001
type: task
ordinal: 6000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement manager-owned Docker Compose runtime, immutable run bootstrap/horizon, exact .test DNS/TLS edge, startup/teardown policy and fail-closed synthetic admission.
requirement_ids: OPS-001; SEC-001; SUP-001; SRV-030; SRV-033; DAT-001
control_ids: OPS-001-C01–C02; SEC-001-C01–C02; SRV-030-C01–C05; SRV-033-C01–C05; DAT-001-C01–C08
acceptance_ids: ACC-013; ACC-015; ACC-038; ACC-042; ACC-043; ACC-058; ACC-068; ACC-069
contract_ids: CTR-021; CTR-035–CTR-038; CTR-042
capability_ids: CAP-001; CAP-047; CAP-048; CAP-053
journey_ids: J-10; J-22; J-27
risk_ids: R-17; R-21; R-22; R-25; R-26
delivery_gate_ids: DOD-009; DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Docker Engine 29.6.2 Compose projects use isolated networks/volumes and no workload receives a Docker socket, host secret or undeclared egress
- [ ] #2 One-use bootstrap enforces generated_at < run_start < expires_at, duration over 24 hours and at most 30 days, all pre-start transitions, no override/backdating/extension and exact teardown behavior
- [ ] #3 CoreDNS and TLS edge implement the exact 24-name .test inventory, TLS 1.3/SNI/Host/SPIFFE rules, scoped trust installation and final static publication horizon
- [ ] #4 Real-data, production, external-provider, production-root, backup and fallback configuration is rejected and clean rebuild/reseed/regenerate recovery passes
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build digest-pinned Compose profiles for the runtime control plane, bootstrap validator, CoreDNS and TLS edge; use isolated secrets and health contracts; test pre-start, rotation, early shutdown, teardown+31d static mode, loss/rebuild and all production-admission negatives in Docker.
<!-- SECTION:PLAN:END -->
