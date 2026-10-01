---
id: BGOW-001.105
title: Implement the provider notification adapter against the synthetic TS2 receiver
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
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/adp-provider-notif.md
  - docs/integrations/ext-ts2.md
  - docs/components/svc-preg.md
modified_files:
  - adapters/provider-notifications
  - services/provider-registry
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 105000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: ADP-PROVIDER-NOTIF builds exact pinned TS2 packages from approved provider records, submits them with ETag concurrency, four-eyes approval and idempotency to the isolated synthetic TS2 receiver, and reconciles submitted, accepted and published versions without ever reaching a Commission system or acquiring approval authority.
requirement_ids: SRV-024; SRV-015; SRV-030; GOV-002; DAT-001; SEC-001
acceptance_ids: ACC-032; ACC-041; ACC-042; ACC-052
contract_ids: CTR-030; CTR-040
component_ids: ADP-PROVIDER-NOTIF; SVC-PREG
integration_ids: EXT-TS2
journey_ids: J-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A positive dispatch runs for each of the four admitted categories - WRP registrar, Wallet Provider/solution, PID Provider and RP Access-CA - using the exact pinned TS2 schema wire values, and each produces a distinct submitted, accepted and simulated-published state
- [ ] #2 A PubEAA package is rejected before submission with its typed reason and its separate 2025/1569 Article 5 and Annex III promotion gate named, and QTSP, QEAA and non-qualified-EAA packages are rejected the same way; none of these four rejections reaches the receiver, and each has its own test
- [ ] #3 A stale ETag, an unapproved package, a duplicate submission, a receiver rejection, a timeout, a key rollover and a publication drift each have an explicit outcome, and reconciliation never overwrites a newer receiver version; the adapter cannot approve a provider or invent missing authority
- [ ] #4 The adapter runs with an isolated service identity, bounded outbox and reconciliation store and deny-by-default egress to its sole synthetic receiver; payload TTL is 24 hours, receipt and version metadata end at teardown or at most 30 days, purge within 24 hours and no backup exists, each asserted by inspection after a run
- [ ] #5 The delivered ADP-PROVIDER-NOTIF component carries its active-component dossier, its interface artefact, its threat-model and data-disposition entries and its verification evidence. The generated CTR-030 profile is consumed as the accepted output of the contract producer: this task verifies those bytes and their FULL disposition and neither regenerates nor edits them, any further shared-root change needs its own producer handoff, and the rejected, queued, accepted, superseded and withdrawn states stay distinct
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the TS2 receipt an operator sees after approving a provider in the operator provider registrar task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 For exactly these selected FULL controls - SRV-024-C03, SRV-024-C04 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.105/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #8 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Execution unit: ADP-PROVIDER-NOTIF runs as a profile of the canonical deduplicated adapter-worker execution-unit image under the BGOW-001.81 AC11 execution-unit rule, keeping its own Dockerfile and bounded Compose profile with its own process profile, identity, credentials and egress; a second image for the same unit or a per-component image row is refused.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the package builder, four-eyes submission client and reconciliation read model over the generated CTR-030 contracts against the isolated synthetic receiver. Drive one positive dispatch per admitted category and one rejection per ineligible category, and prove the concurrency, rollover and drift outcomes.

Execute the accepted BGOW-001.144 FULL controls for SRV-024-C03, SRV-024-C04 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
