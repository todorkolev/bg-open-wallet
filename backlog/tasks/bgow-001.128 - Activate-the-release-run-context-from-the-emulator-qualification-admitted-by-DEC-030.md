---
id: BGOW-001.128
title: >-
  Seal the FULL topology inventory and activate the emulator-derived release run
  context
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.142
  - BGOW-001.87
  - BGOW-001.85
  - BGOW-001.50
  - BGOW-001.44
  - BGOW-001.148
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/components/ops-keys.md
modified_files:
  - infra/platform
  - infra/key-management
  - scripts/release
  - scripts/platform
  - integration/control-plane/final-review
  - integration/control-plane/observability-evidence
  - integration/release/run-context
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 128000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the FULL runtime topology is sealed as a teardown inventory and controller closure that matches the completed 39-component composition, and the run-context lock that BGOW-001.50 left unwritable is written from the accepted emulator qualification and the produced transport and key-provider locks under the input class DEC-030 admits, so the release-tail signers resolve as CURRENT for the SYNTHETIC_FULL_V1 candidate.
requirement_ids: OPS-001; SUP-001; SEC-001; SRV-030; GOV-003
acceptance_ids: ACC-013; ACC-014; ACC-041; ACC-043; ACC-058
contract_ids: CTR-021; CTR-036
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The teardown inventory and controller closure are re-sealed over the completed FULL topology - every deployed service, adapter, portal, mailbox and emulator artefact of the 39-component composition - with the same run, context, controller and source binding rules the earlier seal used; an inventory that omits a deployed FULL element is refused, and the immutable seal receipt reads back. This task leaves integration/control-plane/synthetic-control-plane, whose replay tests back BGOW-001.156's accepted carrier records, byte-identical; a change needed there reopens BGOW-001.156 instead of being made here.
- [ ] #2 The owner-lock writer in integration/release/run-context writes a lock valid against BGOW-001.144's synthetic-release-run-context-full-v1 schema. It carries android_qualification_input_class ACCEPTED_SYNTHETIC_QUALIFICATION and binds the exact accepted BGOW-001.142 Android lock, BGOW-001.85 transport/key-provider locks and non-secret teardown evidence-store configuration. It has no final-reviewer trust set or external-handoff readiness; the E2E writer and schema bytes stay unchanged. A physical claim, qualification lock referencing a run context, removed member, or tampered/foreign input is refused.
- [ ] #3 With the FULL context written, the evidence-dsse-signer and release-provenance-signer versions are CURRENT, the finalization assessment has no RUN_CONTEXT/OWNER_LOCK_2 block, and the one-way CAS seal of the FULL teardown inventory emits TEARDOWN_INVENTORY_SEAL_RUN inside the run. This task commits infra/platform/release/synthetic-full-v1-ledger-dispositions.tsv as an exact 78-row bijection over the byte-identical release (29), client (12), Android (16), iOS (14) and IAM (7) unresolved ledgers. Release rows map .128 (RUN_CONTEXT, OWNER_LOCK_2, TEARDOWN seal), .85 (OWNER_LOCK_1/3 and NGINX/OPENBAO pulls), .142 (OWNER_LOCK_4 and Android diagnostics/upgrade), .84 (KEYCLOAK/GUACAMOLE pulls), .152 (SPIRE pull), .127 (six online/proximity unlinkability runs), .149 (OWNER_LOCK_7, three feed acquisitions and Trivy review), and five physical/iOS rows to cited NOT_APPLICABLE_UNDER_FULL. Client rows map RUN_CONTEXT to .128, emulator tools to .82 (its accepted toolchains-lock emulator and system-image rows), six resolution/trust lanes to .86, Android association to .142 (its final-APK re-execution supersedes the BGOW-001.98 evidence) and three iOS rows to cited not-applicable. Android rows map toolchain/SDK/verifier tools to .82 through the .142 lock, six emulator execution rows to .142 (final-APK re-execution superseding BGOW-001.98), SIGNER to .128, and six run/physical rows to cited not-applicable. All 14 iOS rows are cited not-applicable; all 7 IAM rows remain cited UNRESOLVED_UNDER_FULL limitations. Every row names evidence kind and exact producer/citation; accepted-task evidence binds the same transport digest as this context. Missing, duplicate, extra, uncited, zero-filled or cross-profile rows fail, and the E2E client admission path never accepts this FULL context. The evidence-dsse-signer and release-provenance-signer run signers are served by the running BGOW-001.151 key-broker over SPIFFE mTLS. For the Android SIGNER row this task emits inside the run one CURRENT_RUN_NONEXPORTABLE_ANDROID_APK_AND_EVIDENCE_DSSE_SIGNER_AVAILABILITY_RECEIPT signed by the FULL run receipt signer, proving that the android-synthetic-apk-signer and evidence-dsse-signer versions are CURRENT, non-exportable and served only by the BGOW-001.151 broker; BGOW-001.45 consumes that receipt and produces no disposition row it verifies.
- [ ] #4 The FULL release/index input set the assessment resolves is the applicable one the topology task defined - the six owner locks FULL can accept with their schemas, the component-manifest schema, the 39 component manifests and the recognized tracked native locks - and the Apple development-signing qualification stays an explicitly not-applicable-under-FULL input naming its missing input. It is never written, zero-filled, fabricated or reported as accepted, and its absence does not block this context or the release tail; a test proves the FULL branch resolves without it and the E2E branch still requires the inherited seven. At this candidate the release-trust lock remains an honest unresolved row naming BGOW-001.149 as producer.
- [ ] #5 The tests that asserted the run-context lock absent are inverted to assert it valid, and the finalization ledger row counts are re-derived to the FULL topology rather than retyped
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the release-candidate assessment reporting no RUN_CONTEXT block for the demo composition in the release-candidate task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 For FULL only, the teardown purge-surface inventory is derived from exactly the 35 active-component data-inventory.yaml files accepted by BGOW-001.148 and maps every declared logical surface ID and kind one-to-one to the actually deployed Compose resource and controller adapter; no canonical-doc fallback supplies a missing repository inventory. The inherited E2E derivation and sealed bytes remain unchanged. Because this candidate changes OPS-PLATFORM and OPS-KEYS, it refreshes those two dossiers and their referenced deployment, verification, threat-model and data-inventory artefacts in the same candidate, records task BGOW-001.128 rather than a commit SHA in their changelogs, and reruns the full gate. A missing, extra, duplicate or schema-invalid row, an active component without an inventory, an omitted deployed store, stale dossier reference or 34/35 inventory set fails.
- [ ] #8 For exactly these selected FULL controls - DAT-001-C01, DAT-001-C03, DAT-001-C04, DAT-001-C06, DAT-001-C07, OPS-001-C01, OPS-001-C02, SEC-001-C01, SEC-001-C02, SRV-033-C05 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.128/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Seal the FULL runtime topology inventory and controller closure over the completed composition, extend the closed lock writer with the emulator input class, produce the run-context lock from the real accepted inputs, and let the release assessment recompute its blocks. No unresolved row is zero-filled; whatever remains unresolved is listed as such.

Execute the accepted BGOW-001.144 FULL controls for DAT-001-C01, DAT-001-C03, DAT-001-C04, DAT-001-C06, DAT-001-C07, OPS-001-C01, OPS-001-C02, SEC-001-C01, SEC-001-C02, SRV-033-C05 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
