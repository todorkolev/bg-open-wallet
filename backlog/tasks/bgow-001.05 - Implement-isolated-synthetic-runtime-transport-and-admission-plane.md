---
id: BGOW-001.05
title: 'Implement isolated synthetic runtime, transport and admission plane'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-08-03 09:43'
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
- [ ] #1 Docker Engine 29.6.2 Compose projects implement isolated networks/volumes and no workload receives a Docker socket, host secret or undeclared egress; the validator for infra/platform/local/locks/synthetic-run-transport-v1.lock.json enforces its indexed G1 path-specific schema and common envelope, requires owner BGOW-001.05 and status ACCEPTED_TRANSPORT_INPUT, binds the immutable baseline digest and fails closed on a missing/placeholder/mismatched instance without baseline mutation; no accepted instance is written at this gate and each unresolvable input is recorded with the task that produces it, including the transport root digests owned by BGOW-001.22 and the CoreDNS artifact field absent from the closed G1 schema, whose correction is BGOW-001.01 scope
- [ ] #2 The one-use bootstrap validator and transition state machine enforce generated_at < run_start < expires_at, duration over 24 hours and at most 30 days, all pre-start transitions, no override/backdating/extension and exact teardown behavior under G2 component fixtures
- [ ] #3 CoreDNS and TLS-edge code implements the exact 24-name .test inventory, TLS 1.3/SNI/Host/SPIFFE rules, scoped trust installation and final-static horizon as pre-activation substrate only; before OPS-KEYS exists, brokered issuance/upstream contracts use an isolated generated non-deployable G2 typed-broker fixture while the Nginx handshake path uses a separate generated non-deployable single-key SoftHSM fixture with read and TLS 1.3 CertificateVerify-only ACL, and neither fixture can enter active admission, release output or runtime fallback; the 24-name inventory is derived from the machine profile's declared HTTPS authority fields, never by text search, and a derivation not yielding exactly 24 distinct lowercase names is rejected as wrong by construction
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
Implement the isolated Compose transport and admission plane over Docker Engine 29.6.2, the G1 owner-lock validator, the one-use bootstrap state machine, and the CoreDNS plus TLS-edge substrate, with the non-deployable G2 broker and SoftHSM fixtures kept strictly out of active admission.

Decision recorded before dispatch: no accepted synthetic-run-transport-v1 instance is written at this gate. The schema is closed with twelve required fields and a pin_state const of RESOLVED, so the instance exists fully resolved or not at all, and its transport root digests are produced by BGOW-001.22, which depends on this task. Writing fixture digests under a RESOLVED status would be the fixture-as-fallback that AC#4 forbids. Precedent measured rather than recalled: seven owner schemas mandate an accepted status and exactly one accepted instance exists in the repository, scripts/build/toolchains.lock.json, written by the task that could resolve it. So this task delivers the validator, the negative fixtures and an honest record naming each producing task.

The CoreDNS artifact field is absent from the closed G1 schema although canon requires the digest to be pinned in this lock at baseline/test-profiles/onboarding-synthetic-v1.yaml:112 and docs/requirements/cross-cutting.md:109. Since no accepted instance is written here the missing field holds nothing and blocks nothing; it is recorded against BGOW-001.01, which owns the generator. Nginx and the PKCS11 provider are not missing: they are present as edge_image_manifest_sha256 and openssl_provider_module_sha256.

The 24-name authority inventory is derived from the machine profile's declared HTTPS authority fields. Canon asserts the count twice, at baseline/conformance-profile.md and at onboarding-synthetic-v1.yaml:4533, and enumerates it nowhere; two independent text scans return 17 and 25 depending only on greediness over multi-label names such as assisted.age-check.rp.bg-open-wallet.test. The count is therefore the oracle: a derivation not yielding exactly 24 distinct lowercase names is wrong by construction.

Gates outside the declared scope that shape the work: component_compose.py collects every tracked standard Compose basename repository-wide and requires exactly the 29 existing profiles, so a new one is rejected as a 30th and a nonstandard filename with docker compose -f is required; component_registry.py rejects an unregistered lock under infra/ and never validates owner-lock contents; make verify-workload cannot reach this code because the B10 container copies a fixed source set and receives no Docker socket; verify-security.sh reads only implementation.yml.

Proof standard: every negative fixture is refused for its own named reason, each control is proved by deleting exactly its own enforcement and requiring its own case to fail, and every expectation is read from the profile rather than from the implementation under test.
<!-- SECTION:PLAN:END -->
