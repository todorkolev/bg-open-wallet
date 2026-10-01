---
id: BGOW-001.154
title: >-
  Deploy the issuer-authorization Keycloak with the hardened ABCA extension for
  SVC-PID/SVC-ATTEST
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
  - BGOW-001.14
  - BGOW-001.16
  - BGOW-001.75
  - BGOW-001.76
references:
  - docs/architecture/implementation-technology-stack.md
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/components/ops-keys.md
  - docs/delivery/work-packages.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
modified_files:
  - services/pid-provider
  - services/attestation-provider
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 86300
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-PID and SVC-ATTEST authorization runs in a derived issuer-authorization Keycloak with the hardened ABCA extension and the OPS-KEYS provider, while every CTR-002 and CTR-026 wire leg, including the padded Proof-of-Age bodies and their timing, stays byte-identical.
requirement_ids: SRV-001; SRV-002; SRV-013; SEC-001
acceptance_ids: ACC-002; ACC-016; ACC-046; ACC-058
contract_ids: CTR-002; CTR-026; CTR-036
component_ids: SVC-PID; SVC-ATTEST; OPS-KEYS
journey_ids: J-02
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The hardened ABCA extension is a fork of the upstream EUDI Keycloak client-attestation extension, built by the bounded JDK 21 / Kotlin 2.3.10 extension build with source, SBOM and provenance inputs (release family extension-abca-keycloak, artifact extension-abca-keycloak-jar). It performs attestation-based client authentication in a derived issuer-authorization Keycloak 26.6.2 image that signs through the BGOW-001.84 OPS-KEYS provider with the pid-provider-realm-signer key.
- [ ] #2 ABCA follows the canonical rules: the challenge is consumed by one atomic PostgreSQL DELETE ... RETURNING, the client_status association uses the broker MAC key pid-provider-abca-mac, and there is no status-URI fetch, no egress and no fail-open path.
- [ ] #3 The exact CTR-002 and CTR-026 wire contracts, including the WP-40 padded Proof-of-Age body sizes and timing, stay byte-identical at the edge, and every Run 1 regression is retained. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression. This task adds or changes no browser-rendered page: every page a holder sees during PID and Proof-of-Age authorization stays byte-identical to its accepted E2E page, which a test proves, and a page that cannot stay byte-identical blocks the task under AC4 instead of shipping without the pinned axe gate.
- [ ] #4 If any wire leg cannot be served byte-identically through the Keycloak boundary, the task stops BLOCKED naming the leg, with evidence, instead of changing a wire contract.
- [ ] #5 A human executes PID and Proof-of-Age issuance from the emulator wallet through the issuer-authorization Keycloak with attestation-based client authentication in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 The issuer-authorization Keycloak has its own database, keys, administrators and recovery domain on the same Keycloak 26.6.2 product line, separate from the BGOW-001.84 workforce deployment; a database, key, administrator or recovery path shared with it is refused, each with its own test.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Fork and harden the EUDI ABCA extension in the bounded extension build, derive the issuer-authorization Keycloak image with the OPS-KEYS provider, and move SVC-PID and SVC-ATTEST authorization behind it while keeping every CTR-002 and CTR-026 wire leg, padding and timing byte-identical. Stop BLOCKED naming the leg if byte identity cannot hold.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
