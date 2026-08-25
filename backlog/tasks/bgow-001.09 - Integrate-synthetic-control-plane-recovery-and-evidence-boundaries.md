---
id: BGOW-001.09
title: 'Integrate synthetic control plane, recovery and evidence boundaries'
status: In Progress
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-25 16:54'
labels:
  - feature
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.07
  - BGOW-001.08
  - BGOW-001.22
  - BGOW-001.23
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/data-and-events.md
  - docs/architecture/deployment.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-evidence.md
  - docs/components/ops-iam.md
  - docs/components/ops-keys.md
  - docs/components/ops-obs.md
  - docs/components/ops-platform.md
  - docs/components/svc-tlog.md
  - docs/components/svc-wit.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - integration/control-plane
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 10000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: exercise IAM, keys, observability, evidence, transparency and platform boundaries as one isolated control plane with privileged-operation, failure, restore and no-production-admission matrices.
requirement_ids: GOV-001; GOV-003–GOV-004; DAT-001; DAT-003; SEC-001; SUP-001; OPS-001; SRV-012–SRV-015; SRV-018–SRV-019; SRV-028–SRV-030; SRV-032–SRV-033
acceptance_ids: ACC-011–ACC-015; ACC-019; ACC-026; ACC-033; ACC-035; ACC-038; ACC-040–ACC-043; ACC-057–ACC-058; ACC-062; ACC-065; ACC-068–ACC-070
contract_ids: CTR-013–CTR-014; CTR-034–CTR-038; CTR-042
component_ids: OPS-PLATFORM; OPS-IAM; OPS-KEYS; OPS-OBS; OPS-EVIDENCE; SVC-TLOG; SVC-WIT
journey_ids: J-10; J-20; J-22; J-27
risk_ids: R-08–R-13; R-16–R-18; R-21–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Privileged operations require exact scoped approvals, separate roles and immutable audit/evidence across service, key and witness administration
- [ ] #2 Injected key/token/IAM/database/telemetry/evidence/witness failures fail closed and clean synthetic rebuild/reseed/regenerate recovers without application/key backup
- [ ] #3 Retention, deletion, restore and teardown tests prove no resurrection, shadow copy, cross-region/processor path, hidden external egress or production HA/RTO/RPO claim
- [ ] #4 The complete active control plane proves the exact startup chain: manager seal-token initialization, OpenBao, OPS-KEYS bootstrap mode, one-use run/profile/audience-bound credential authorized only for spire-upstream-ca CA operations, SPIRE startup and first broker SVID, atomic credential destruction plus bootstrap-endpoint disablement, then realm/transport/run-bootstrap and every remaining typed operation over normal SPIFFE, followed by Keycloak, the exact Nginx/OpenSSL3 edge and all service READY checks; the direct-PKCS11 allowlist contains exactly the typed OPS-KEYS broker plus the seal boundary plus the single-key TLS 1.3 CertificateVerify edge exception, and no G2 fixture, other direct path, file/JWK/JKS fallback or workload Docker socket is admitted
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Compose the already implemented platform services without duplicating ownership. Prove the full active order from seal initialization through OpenBao and OPS-KEYS CA-only bootstrap mode, SPIRE startup/first broker SVID, atomic credential destruction and bootstrap-endpoint disablement, then all realm/transport/run-bootstrap and remaining broker operations over normal SPIFFE before Keycloak, the exact edge and complete control-plane readiness. Admit exactly three direct-PKCS11 boundary classes: the typed OPS-KEYS broker, the isolated edge read/TLS 1.3 CertificateVerify path and the separate seal boundary; reject every G2 fixture, any fourth direct path, direct active-SPIRE CA path and file/JWK/JKS/software fallback. Run role/key/failure-domain matrices and deterministic restore/teardown drills, validate immutable evidence and alert linkage, and prove every production, real-data, certified-custody and external-processor knob is absent or rejected.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-09-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
