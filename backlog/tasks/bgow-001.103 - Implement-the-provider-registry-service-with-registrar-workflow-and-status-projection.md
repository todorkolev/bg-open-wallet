---
id: BGOW-001.103
title: >-
  Implement the provider registry service with registrar workflow and status
  projection
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.130
  - BGOW-001.131
  - BGOW-001.84
  - BGOW-001.134
  - BGOW-001.25
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-preg.md
  - docs/architecture/interfaces.md
  - docs/architecture/data-and-events.md
  - docs/components/svc-status.md
  - docs/components/ops-iam.md
modified_files:
  - services/provider-registry
  - services/status-service
  - infra/platform
  - integration/provider-registry-catalogue
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 103000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: SVC-PREG runs as a real service with isolated registrar, API, store, projection and outbox identities: versioned provider records with role, endpoints and authority, a four-eyes registrar workflow under REGISTRAR scope, a least-data authenticated CTR-040 discovery projection and provider-owned CTR-010 status, separating local-discovery admission from TS2 dispatch eligibility.
requirement_ids: SRV-010; SRV-013; SRV-015; SRV-024; SRV-025; GOV-002; GOV-003; DAT-001; SEC-001
acceptance_ids: ACC-032; ACC-033; ACC-035; ACC-040; ACC-041; ACC-042; ACC-043; ACC-052; ACC-053
contract_ids: CTR-040; CTR-010; CTR-031; CTR-035
component_ids: SVC-PREG; SVC-STATUS; OPS-IAM
journey_ids: J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The service builds in the sealed gate, starts in the demo composition with isolated registrar, API, store, projection and outbox identities, and serves the CTR-040 registrar workflow, record versioning and least-data discovery projection over workload mTLS with fail-closed OPS-IAM authorization; application, approval, submission, receipt and simulated publication are distinct states
- [ ] #2 Local-discovery admission and TS2 dispatch eligibility are separate decisions: the four TS2-eligible categories (WRP registrar, Wallet Provider/solution, PID Provider, RP Access-CA) are dispatch-eligible, the selected non-qualified synthetic demo issuer is admitted as a namespaced registry record for local discovery only and never enters the TS2 route, and a QTSP or QEAA record has no positive discovery route; each of those four outcomes has its own test
- [ ] #3 A single-role change, a stale or conflicting version, an ETag race, a withdrawn discovery entry and a purge past retention are each refused or applied exactly once; provider status is published only in the provider-owned namespace and no owner namespace is reused
- [ ] #4 Records, queue and receipts contain generated provider metadata only and no wallet subject, credential or presentation data; retention ends at teardown or at most 30 days, payload at 24 hours, purge within 24 hours, with no backup, each asserted by inspection after a run
- [ ] #5 The delivered SVC-PREG component carries its active-component dossier, its reviewed OpenAPI 3.1 interface artefact, its threat-model and data-disposition entries and its verification evidence. The generated CTR-040 profile is consumed as the accepted output of the contract producer: this task verifies those bytes and their FULL disposition and neither regenerates nor edits them, any further shared-root change needs its own producer handoff, and the no-route oracles are narrowed only to the routes that stay absent
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the provider registration flow driven from the operator portal in the operator provider registrar task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 Every provider lifecycle mutation carries two separate JWS approvals over the exact command, record version and digest, produced by distinct named MAKER and CHECKER principals with distinct keys. SVC-PREG verifies both signatures, roles, audiences, expiries and replay state before mutation; same-person, same-key, wrong-role, wrong-audience, changed-digest, expired or replayed approvals are refused, and the operator BFF has no signing authority.
- [ ] #8 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Execution unit: SVC-PREG runs as a profile of the canonical deduplicated registry-service execution-unit image shared with SVC-STATUS, SVC-RPREG and SVC-CATALOG under the BGOW-001.81 AC11 execution-unit rule, keeping its own Dockerfile and bounded Compose profile with its own process profile, identity, credentials and egress; a second image for the same unit or a per-component image row is refused.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the service over the generated CTR-040 suite and the patterns proven for the RP registry, with the registrar workflow, record versioning, discovery projection and provider status. Separate local-discovery admission from TS2 dispatch eligibility and prove all four category outcomes plus the concurrency, withdrawal and retention negatives. Deliver the component dossier and interface artefact.

Apply the same principal-key approval contract as the RP registrar to provider changes: verify two independently signed commands at SVC-PREG and prove every identity, key, binding, expiry and replay refusal before committing lifecycle state.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
