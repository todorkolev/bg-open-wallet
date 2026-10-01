---
id: BGOW-001.127
title: Assemble and execute the Tier B end-to-end demo scenario
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.109
  - BGOW-001.112
  - BGOW-001.114
  - BGOW-001.116
  - BGOW-001.118
  - BGOW-001.120
  - BGOW-001.122
  - BGOW-001.126
  - BGOW-001.141
  - BGOW-001.146
  - BGOW-001.147
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
modified_files:
  - integration/demo
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 127000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the eight Tier B steps DEC-030 admits - second device, wallet-to-wallet, migration, generic attestation, browser and intermediary presentation, payment SCA, blocked cross-border issuance and the ZKP over-18 predicate - run in the same demo composition from the runbook by a human and by one automated smoke drive; J-25 and J-26 stay deferred with no route.
requirement_ids: WAL-014; WAL-036; OPS-001; SRV-030; DAT-001
acceptance_ids: ACC-013; ACC-029; ACC-042; ACC-043
contract_ids: CTR-021
component_ids: APP-AND; APP-VERIFIER; APP-SELFCARE; APP-OPERATOR; APP-IOS; OPS-PLATFORM; PKG-TESTKIT
journey_ids: J-09; J-11; J-12; J-14; J-15; J-17; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The runbook extends the Tier A scenario with the eight Tier B steps and their expected observations, and the same documented bring-up command serves both scenarios
- [ ] #2 A human executes all eight steps and the reviewer executes them independently in the demo environment; every observation matches the runbook
- [ ] #3 The automated smoke drive performs the eight steps end to end and is part of the declared verification; it fails when any expected outcome is missing
- [ ] #4 The deferred and disabled set still has no entry point: a no-entry-point negative runs for the qualified seal, qualified timestamp, qualified preservation, representation and pseudonym-selection capabilities, and for every other capability the FULL delta leaves disabled
- [ ] #5 A human executes all eight Tier B scenario steps from the runbook in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 The Tier B runbook includes execution of the accepted BGOW-001.147 FULL portable producer/consumer suite and its exact suite/profile/implementation evidence. The human and reviewer execute it in the demo environment; a missing, unexecuted, mismatched or unsuccessful applicable suite result blocks aggregate acceptance and cannot be replaced by the integration smoke drive.
- [ ] #7 The final Tier B drive materialises accepted content-addressed evidence for all six legacy online/proximity unlinkability qualification rows: repeated cross-session, two distinct RP/verifier and issuer-provider-collusion observations in each lane. It consumes the detailed BGOW-001.93 and BGOW-001.95 edge-observer regressions, binds the exact candidate and DAT-002-C02/C03/C05 results, records residual risk, and refuses a stable holder, device, credential, key, attestation or session correlator after subtracting permitted disclosures. No run-bound E2E receipt or copied parent PASS is used.
- [ ] #8 For exactly these selected FULL controls - DAT-002-C01, DAT-002-C02, DAT-002-C03, DAT-002-C04, DAT-002-C05, DAT-003-C01, DAT-003-C02, DAT-003-C03, DAT-003-C04, DAT-003-C05, SRV-001-C01, SRV-010-C01, SRV-010-C02, SRV-010-C03, SRV-010-C04, SRV-010-C05, SRV-010-C06, SRV-012-C01, SRV-012-C02, SRV-012-C03, SRV-012-C04, SRV-021-C07, SRV-022-C02, SRV-024-C02, SRV-025-C02, SRV-025-C03, SRV-029-C04, WAL-001-C01, WAL-006-C01, WAL-006-C02 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.127/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #9 Complete authority drive: with every owner task accepted, the unchanged BGOW-001.87 all-host smoke drive runs over all 37 SYNTHETIC_FULL_V1 authorities and each returns one live response from its owning unit over the edge-to-upstream SPIFFE mTLS hop, including membership.rp.bg-open-wallet.test from BGOW-001.139 and the BGOW-001.140 PSP page at payment.rp.bg-open-wallet.test; a typed not-deployed response, an unresolved name or a handshake failure fails the drive, and the drive is part of the declared verification.
- [ ] #10 FULL active-profile crash, restart and no-resurrection (ACC-043 and, for FULL, the ACC-015 replay and rebuild invariants). In the final Tier B drive, through the documented platform lifecycle command and without editing any service source, each stateful service of the active composition is killed and restarted one at a time. Observed only through the services' typed interfaces and published bytes: the same request replayed after the restart returns the same result with no duplicate dispatch, approval, receipt or status index; a projection rebuilt after the restart equals the pre-restart publication apart from fields its service contract defines as time-dependent; a deleted or withdrawn mapping does not reappear and an allocated status index stays invalid or tombstoned; key and audit chains verify across the restart. Each service class is shown after an unmutated control with a causal negative (a service whose journal replay or tombstone is removed fails the same check); a service that cannot be exercised through its typed interface blocks this task with the service named and is not edited here.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the demo composition and runbook with the eight admitted Tier B journeys, automate them, execute them as a human and as the reviewer, and run the no-entry-point negatives for the exact inactive set alongside the positive steps. Before aggregate Tier B acceptance, consume the exact accepted FULL portable-suite evidence from BGOW-001.147, keep it distinct from the demo smoke evidence and include the runbook command and truthful project-only verdict in the human/reviewer execution. No unexecuted, incomplete or wrong-profile suite result is reported as accepted.

Execute the accepted BGOW-001.144 FULL controls for DAT-002-C01, DAT-002-C02, DAT-002-C03, DAT-002-C04, DAT-002-C05, DAT-003-C01, DAT-003-C02, DAT-003-C03, DAT-003-C04, DAT-003-C05, SRV-001-C01, SRV-010-C01, SRV-010-C02, SRV-010-C03, SRV-010-C04, SRV-010-C05, SRV-010-C06, SRV-012-C01, SRV-012-C02, SRV-012-C03, SRV-012-C04, SRV-021-C07, SRV-022-C02, SRV-024-C02, SRV-025-C02, SRV-025-C03, SRV-029-C04, WAL-001-C01, WAL-006-C01, WAL-006-C02 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Add the FULL active-profile crash, restart and no-resurrection exercise of AC #10 to the same automated drive: restart each stateful service through the platform lifecycle command and observe the invariants only through the services' typed interfaces; this task edits no service source.
<!-- SECTION:PLAN:END -->
