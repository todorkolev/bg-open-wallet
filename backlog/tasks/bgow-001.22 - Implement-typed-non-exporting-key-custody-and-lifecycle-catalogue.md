---
id: BGOW-001.22
title: Implement typed non-exporting key custody and lifecycle catalogue
status: To Do
assignee: []
created_date: '2026-07-22 09:07'
updated_date: '2026-07-23 13:38'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.06
references:
  - docs/components/ops-keys.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/security-and-privacy.md
  - docs/architecture/interfaces.md
  - docs/integrations/ext-hsm-kms.md
  - docs/governance/decisions/DEC-009.md
  - docs/delivery/operations.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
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
- [ ] #2 Only the typed OPS-KEYS broker directly calls PKCS#11 and provides the real realm-signing, SPIRE upstream-CA, transport/bootstrap TLS and other declared opaque operations; applications, wrappers and jobs receive no PIN, private handle or exported material
- [ ] #3 OpenBao is limited to auto-unseal and non-seal PIN wrapping; direct application/plugin signing, plaintext PIN/key, backup, fallback, G2 fixture admission and production admission all fail
- [ ] #4 The manager-issued one-use SPIRE bootstrap credential is run/profile/audience bound, destroyed immediately after the first broker SVID, and cannot be replayed; subsequent broker access uses normal SPIFFE SVIDs, while rotation, destruction, terminal loss/reseed and project/external transparency separation remain deterministic under broker, SoftHSM and Docker tests
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Kotlin typed key broker, SoftHSM token bootstrap, exact machine-profile static/pattern catalogue and OpenBao wrapping boundary. Provide the real opaque operations and public outputs required by Keycloak realm signing, SPIRE upstream CA, transport/bootstrap TLS and all declared consumers; implement the manager-issued one-use SPIRE bootstrap credential, first-SVID destruction and transition to normal SPIFFE identity. Include the dedicated supply-chain-tool-signer/domain/binding and permit only its later approved two-role OPS-PLATFORM flow. Add non-export, fixture rejection, bootstrap replay, role separation, rotation, destruction, loss/reseed, cross-domain and forbidden-plugin-route tests with pinned health checks; BGOW-001.09 owns cross-component startup wiring.
<!-- SECTION:PLAN:END -->
