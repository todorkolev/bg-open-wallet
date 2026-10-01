---
id: BGOW-001.155
title: Deploy the holder/recovery Keycloak realm in the SVC-WP boundary
status: To Do
assignee: []
created_date: '2026-09-11 06:36'
updated_date: '2026-10-01 16:43'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.152
  - BGOW-001.130
  - BGOW-001.10
  - BGOW-001.11
  - BGOW-001.40
  - BGOW-001.154
references:
  - docs/architecture/implementation-technology-stack.md
  - docs/governance/decisions/DEC-029.md
  - docs/components/svc-wp.md
  - docs/components/app-selfcare.md
  - docs/components/ops-keys.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
modified_files:
  - services/wallet-provider
  - apps/selfcare-portal
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 86400
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: holder sign-in and recovery run in a derived holder/recovery Keycloak realm inside the SVC-WP boundary with a separate database, keys and administrators, signing through the OPS-KEYS provider, while the DEC-029 account and WebAuthn semantics stay exact.
requirement_ids: SRV-005; SRV-013; WAL-014; SEC-001
acceptance_ids: ACC-008; ACC-044; ACC-055
contract_ids: CTR-001; CTR-036
component_ids: SVC-WP; APP-SELFCARE; OPS-KEYS
journey_ids: J-07
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A derived holder/recovery Keycloak realm inside the SVC-WP boundary, with its own database, keys and administrators, signs through the BGOW-001.84 OPS-KEYS provider with the wallet-provider-realm-signer key and holds no database, JKS or file signing key. Its recovery domain is its own as well, and a database, key, administrator or recovery path shared with the BGOW-001.84 workforce or BGOW-001.154 issuer deployment is refused, each with its own test.
- [ ] #2 The DEC-029 semantics are preserved exactly: the opaque 128-bit account, the WebAuthn RP ID and origin, required user verification and a one-use challenge, a 30-minute lockout after 5 failed assertions within 15 minutes, and no PID or account graph. Every Run 1 self-care and account regression is retained. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #3 If DEC-029 exactness cannot hold through the Keycloak boundary, the task stops BLOCKED with evidence instead of changing the account or recovery contract.
- [ ] #4 A human executes holder sign-in and lost-unit recovery through the holder Keycloak realm with a WebAuthn credential in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #5 The pinned axe accessibility gate runs over the holder/recovery Keycloak sign-in, WebAuthn assertion and lost-unit recovery pages in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Derive the holder/recovery Keycloak realm in the SVC-WP boundary with a separate database, keys and administrators and the OPS-KEYS provider, and move holder and recovery authentication behind it while preserving every DEC-029 parameter and Run 1 regression. Stop BLOCKED with evidence if DEC-029 exactness cannot hold.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
