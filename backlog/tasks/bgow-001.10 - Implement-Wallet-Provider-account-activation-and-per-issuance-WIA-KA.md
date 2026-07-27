---
id: BGOW-001.10
title: Implement Wallet Provider account activation and per-issuance WIA/KA
status: To Do
assignee: []
created_date: '2026-07-22 09:01'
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
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/svc-wp.md
  - docs/components/svc-wus.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-004.md
  - docs/governance/decisions/DEC-007.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/integrations/ext-device.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 11000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: implement SVC-WP pseudonymous holder account, independent WebAuthn bootstrap, Wallet Unit activation and exact issuer-nonce-driven WIA/KA production while SVC-WUS stays absent.
requirement_ids: WAL-001–WAL-002; SRV-004; SRV-020; SRV-023
control_ids: WAL-001-C01; SRV-023-C01–C02
acceptance_ids: ACC-001; ACC-038–ACC-039; ACC-041; ACC-055–ACC-056
contract_ids: CTR-001; CTR-025; CTR-043
capability_ids: CAP-002; CAP-004
component_ids: SVC-WP; SVC-WUS
integration_ids: EXT-DEVICE
journey_ids: J-01; J-09; J-21
risk_ids: R-14–R-17; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Opaque 128-bit account and independent phishing-resistant WebAuthn credential are idempotently enrolled before OPERATIONAL with RP/origin/UV/rate-limit/anti-enumeration controls
- [ ] #2 Activation verifies a separate keystore/user-control challenge and authorizes future attestation capability but emits no credential-flow WIA or KA
- [ ] #3 After exact target-issuer c_nonce, SVC-WP issues one 15-minute process WIA and fresh nonce/key-bound one-use KA values with exact algorithm/status/horizon checks and replay rejection
- [ ] #4 A second operational unit, WUS route, real assurance input or non-synthetic admission rejects before call or state and no WUS module/process/image/database is created
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Ktor-based Wallet Provider state machines and APIs over PostgreSQL, typed OPS-KEYS operations and G1 contracts. Add WebAuthn virtual-authenticator, activation, nonce/WIA/KA, idempotency, expiry/replay and WUS no-route tests plus component dossier, migration, Compose and verification assets.
<!-- SECTION:PLAN:END -->
