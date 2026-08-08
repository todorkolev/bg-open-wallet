---
id: BGOW-001.22
title: Implement typed non-exporting key custody and lifecycle catalogue
status: To Do
assignee: []
created_date: '2026-07-22 09:07'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.57
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-keys.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-009.md
  - docs/governance/risks.md
  - docs/integrations/ext-hsm-kms.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 7500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-KEYS with separated SoftHSM2 domain tokens, an exhaustive typed key catalogue and a sole opaque-operation broker boundary; OpenBao remains wrapping/auto-unseal only.
requirement_ids: SEC-001; OPS-001; SRV-014; SRV-030
control_ids: SEC-001-C02; OPS-001-C02; SRV-030-C01–C02
acceptance_ids: ACC-015; ACC-033; ACC-035; ACC-038; ACC-040; ACC-043; ACC-058; ACC-063
contract_ids: CTR-035; CTR-036
component_ids: OPS-KEYS
integration_ids: EXT-HSM-KMS
journey_ids: J-22
risk_ids: R-08; R-09; R-16; R-18; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Separate domain tokens and the complete static/pattern catalogue, including supply-chain-tool-signer in the supply-chain-tooling domain and RELEASE_SUPPLY_CHAIN_TOOL_IMAGE binding, reject missing, duplicate, wrong-domain, cross-run, expired and unapproved key operations
- [ ] #2 Before active admission, infra/key-management/locks/synthetic-key-provider-v1.lock.json validates against its indexed G1 path-specific schema/common envelope with owner BGOW-001.22, ACCEPTED_KEY_PROVIDER_INPUT and exact OpenBao/SoftHSM2/PKCS11/plugin pins plus baseline digest; it consumes .05 transport lock read-only. Typed OPS-KEYS is sole general direct PKCS11 caller except exact edge CertificateVerify, provides realm/SPIRE/transport/run-bootstrap operations and real edge custody, and no PIN/private material or fallback escapes
- [ ] #3 OpenBao is limited to auto-unseal and non-seal PIN wrapping; only the exact seal initializer/plugin boundary and exact single-key edge handshake exception are admitted, while direct application/plugin general signing, direct active-SPIRE CA PKCS11, plaintext PIN/key, backup, fallback, G2 fixture admission and production admission fail under the resolved owner schemas/locks
- [ ] #4 The manager-issued one-use SPIRE bootstrap credential is bound to run/profile/audience and only spire-upstream-ca CA operations; after first broker SVID, destruction/endpoint disablement is atomic and replay-proof, subsequent access uses SPIFFE, and rotation/destruction/loss/reseed plus project/external transparency separation remain deterministic under broker, SoftHSM and Docker tests
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Validate and materialize the key-provider owner lock only against its indexed G1 schema/common envelope and current baseline; consume .05 transport lock read-only and block drift/fallback. Implement typed broker, tokens, catalogue and wrapping boundary, real realm/SPIRE/transport/run-bootstrap operations, isolated edge custody and one-use SPIRE transition. Include supply-chain signer. Add schema/pin/non-export/fixture/replay/partition/direct-PKCS11/role/rotation/destruction/loss/cross-domain tests; .09 owns integrated startup and .50 later retains the exact Android signer/context through release qualification.
<!-- SECTION:PLAN:END -->
