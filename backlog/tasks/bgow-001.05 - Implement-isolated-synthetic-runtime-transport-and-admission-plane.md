---
id: BGOW-001.05
title: 'Implement isolated synthetic runtime, transport and admission plane'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-07-27 17:33'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.04
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/integrations/ext-hsm-kms.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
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
- [ ] #1 Docker Engine 29.6.2 Compose projects implement isolated networks/volumes and no workload receives a Docker socket, host secret or undeclared egress; infra/platform/local/locks/synthetic-run-transport-v1.lock.json validates against its indexed G1 path-specific schema and common envelope with owner BGOW-001.05 and ACCEPTED_TRANSPORT_INPUT, owns exact CoreDNS, Nginx/OpenSSL3 image and edge PKCS11-provider pins, binds immutable baseline digest and fails closed on missing/placeholder/mismatch without baseline mutation
- [ ] #2 The one-use bootstrap validator and transition state machine enforce generated_at < run_start < expires_at, duration over 24 hours and at most 30 days, all pre-start transitions, no override/backdating/extension and exact teardown behavior under G2 component fixtures
- [ ] #3 CoreDNS and TLS-edge code implements the exact 24-name .test inventory, TLS 1.3/SNI/Host/SPIFFE rules, scoped trust installation and final-static horizon as pre-activation substrate only; before OPS-KEYS exists, brokered issuance/upstream contracts use an isolated generated non-deployable G2 typed-broker fixture while the Nginx handshake path uses a separate generated non-deployable single-key SoftHSM fixture with read and TLS 1.3 CertificateVerify-only ACL, and neither fixture can enter active admission, release output or runtime fallback
- [ ] #4 Real-data, production, external-provider, production-root, backup and fallback configuration is rejected; fixture loss/rebuild and edge partition-escape tests pass, active admission fails closed without the real OPS-KEYS broker plus real edge token/PIN/ACL custody, and this task makes no operational key-custody or active-runtime READY claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the pinned Compose pre-activation substrate, bootstrap validator, CoreDNS and TLS edge. Resolve transport inputs only in the owner lock validated by its indexed G1 schema/common envelope with BGOW-001.05, ACCEPTED_TRANSPORT_INPUT and current baseline digest. Use separate non-deployable G2 broker and edge fixtures only for component tests, never admission. Expose no fallback and hard-gate key readiness until .22/.09. Test pre-start, rotation logic, early shutdown, teardown+31d, exact schema/lock drift, fixture loss, edge isolation and production negatives in Docker.
<!-- SECTION:PLAN:END -->
