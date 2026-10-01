---
id: BGOW-001.104
title: Implement the common catalogue service with release-bound immutable snapshots
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.103
  - BGOW-001.131
  - BGOW-001.16
  - BGOW-001.14
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-catalog.md
  - docs/architecture/data-and-events.md
  - docs/components/svc-preg.md
  - docs/components/pkg-contracts.md
modified_files:
  - services/catalogue
  - infra/platform
  - integration/provider-registry-catalogue
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 104000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: SVC-CATALOG runs as a real service: a restricted-egress worker ingests allowlisted internal fixture bytes, an immutable namespaced store keeps definitions, states and history, and a read API serves the exact JCS bytes and SHA-256 digests bound by the existing signed release manifest, with a four-eyes local-overlay workflow and no new catalogue signer.
requirement_ids: SRV-002; SRV-015; SRV-024; SRV-025; SUP-001; GOV-003; DAT-001
acceptance_ids: ACC-014; ACC-024; ACC-030; ACC-032; ACC-033; ACC-041; ACC-043; ACC-052; ACC-053
contract_ids: CTR-031; CTR-040; CTR-018; CTR-019
component_ids: SVC-CATALOG; SVC-PREG; PKG-CONTRACTS
integration_ids: EXT-TS11
journey_ids: J-14; J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Definition, state and deployment bytes are exact RFC 8785 JCS with SHA-256 digests bound by the existing signed release manifest; consumers verify the release signature and the exact embedded digest before parsing, and there is no new catalogue or profile signer, no mutable unsigned approval and no new OPS-KEYS key role. A published snapshot that is not release-bound is refused
- [ ] #2 The ingestion worker is the only identity with source egress and reads only allowlisted internal fixture bytes; an unapproved issuer, schema or standard pin is refused as trusted input, and no admin, store, compatibility or read workload inherits the source credential
- [ ] #3 Supersession, withdrawal, rollback, conflict and staleness are explicit and checked before consumer use: a missing, expired, unknown, conflicting or rolled-back snapshot blocks the affected policy fail-closed and readers never fall back to direct source egress; each of those six outcomes has its own test
- [ ] #4 A namespaced overlay entry passes a four-eyes local workflow, never impersonates an authoritative entry and creates no authoritative TS11 claim; the G1 unsigned local manifest and its digest binding are unchanged so existing consumers keep working
- [ ] #5 Catalogue runtime data is bounded exactly as the dossier requires: run metadata and the compatibility cache expire at teardown and within at most 30 days, purge completes within 24 hours, there is no application-domain backup, and no credential value, subject identifier, shared operator datum or external egress enters the admin or read stores. Each bound is asserted by inspection after a run, and a store that outlives teardown or holds a prohibited field fails the drive
- [ ] #6 The delivered SVC-CATALOG component carries its active-component dossier, its reviewed OpenAPI 3.1 interface artefact, its threat-model and data-disposition entries and its verification evidence. The generated CTR-031 profile is consumed as the accepted output of the contract producer: this task verifies those bytes and their FULL disposition and neither regenerates nor edits them, any further shared-root change needs its own producer handoff, and the absent-catalogue oracles are narrowed only to what stays absent
- [ ] #7 This task delivers no surface of its own; its result becomes human-visible as the catalogue view an operator browses and the issuer picker a holder uses in the generic attestation UI task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #8 SVC-CATALOG consumes the current SVC-PREG CTR-040 projection only over the authenticated workload channel and commits it only after the projection version and provider lifecycle state validate. A missing, stale, withdrawn, rolled-back or role-conflicting projection prevents exposure with its typed reason; no provider record implies qualification, issuer authority or TS2 dispatch eligibility.
- [ ] #9 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Execution unit: the SVC-CATALOG store and read API run as a profile of the canonical deduplicated registry-service execution-unit image and its ingestion worker as the separate catalog-source-worker execution-unit image, each under the BGOW-001.81 AC11 execution-unit rule, keeping its own Dockerfile and bounded Compose profile with its own process profile, identity, credentials and egress; a second image for the same unit or a per-component image row is refused.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the catalogue over its generated CTR-031 contracts with the ingestion worker, immutable store, release-bound read API and four-eyes overlay workflow the dossier names. Bind every published byte to the existing signed release manifest instead of introducing a signer. Prove the six staleness and conflict outcomes, the retention, purge, no-backup and prohibited-data bounds, and keep the G1 embedded manifest untouched. Each consumer's admission of a verified snapshot is accepted in that consumer's own task.

Make the provider projection an authenticated, versioned catalogue input with explicit missing, stale, withdrawn, rollback and role-conflict refusals, while preserving the separation between discovery exposure, qualification and dispatch eligibility.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
