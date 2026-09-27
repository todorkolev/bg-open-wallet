---
id: BGOW-001.142
title: Refresh the Android qualification against the final application source bytes
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.127
  - BGOW-001.98
  - BGOW-001.148
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
modified_files:
  - integration/mobile/android-qualification
  - integration/accessibility
parent_task_id: BGOW-001
type: task
ordinal: 142000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the Android qualification source inputs, digests and executed results are regenerated against the final apps/android-wallet and apps/verifier bytes after the last Tier B change, so the accepted qualification lock and the accessibility evidence describe the artefacts the release candidate actually contains.
requirement_ids: WAL-036; SUP-001; OPS-001; SEC-001
acceptance_ids: ACC-013; ACC-014; ACC-029; ACC-043; ACC-066
contract_ids: CTR-021; CTR-043
component_ids: APP-AND; APP-VERIFIER; OPS-PLATFORM
journey_ids: J-01; J-03; J-04; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 This task produces evidence and writes no application source: it reads the final tracked apps/android-wallet and apps/verifier bytes and re-executes their built APKs. A finding that requires an application change reopens the owning Android task and this refresh is repeated afterwards; a repair made inside this candidate is a scope defect
- [ ] #2 The source-input table and digests for apps/android-wallet and apps/verifier equal the final tracked bytes at the candidate, and a stale digest fails the harness rather than being accepted
- [ ] #3 The install, upgrade, blocked and below-minimum rejection, allowlisted rollback and declared-journey results are re-executed on the emulator against the final APKs and replace the earlier evidence, together with split-DNS/Private-DNS-disabled, OS claimed-HTTPS/App Links and teardown-removal results. The upgrade proves transactional credential-data schema migration, crash-safe rollback after injection, no non-exportable key material export and prohibited-downgrade rejection. Physical-hardware rows stay unresolved.
- [ ] #4 The Android accessibility lane is re-executed against the final application so its retired deferral rows still reflect an executed lane
- [ ] #5 No later task may change apps/android-wallet or apps/verifier without reopening this refresh, and that ordering constraint is stated in the harness and asserted by a check that compares the indexed bytes with the working tree
- [ ] #6 A human executes one final install, upgrade, rollback and journey qualification pass on the final APKs in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 For exactly these selected FULL controls - SRV-021-C05, SRV-021-C06, WAL-005-C01, WAL-005-C02, WAL-005-C03, WAL-006-C03, WAL-009-C01, WAL-009-C02, WAL-009-C03, WAL-013-C01, WAL-013-C02, WAL-017-C01, WAL-024-C02, WAL-028-C01, WAL-028-C02, WAL-028-C03, WAL-028-C04, WAL-036-C01, WAL-036-C02, WAL-036-C03, WAL-036-C04, WAL-036-C05 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.142/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #8 This task is the sole writer of the accepted FULL Android qualification owner lock at integration/mobile/android-qualification/locks/android-qualification-v1.lock.json. It validates against BGOW-001.144's android-qualification-full-v1 schema; source-input digests equal the final wallet/verifier bytes; it records the exact SDK, build-tools, platform-tools, emulator and system-image revisions/digests and KVM state; and it binds the accepted toolchains lock. It has no run, run-context, signer or MobSF member, so BGOW-001.128 consumes it and it never references that context. It resolves OWNER_LOCK_4, ANDROID_DIAGNOSTICS_RUN and ANDROID_UPGRADE_ROLLBACK_RUN; a stale, physical-class, run-bound or invalid lock fails. The E2E Android ledger remains byte-identical and its 16 rows are interpreted only by the BGOW-001.128 combined FULL disposition contract.
- [ ] #9 This task hands the manager one BGOW-001.150 carrier record for IAM-10-emulator_keys_visibly_synthetic_test ("qualified Android device/key evidence"): the final emulator qualification evidence shows the emulator-held keys visibly labelled SYNTHETIC TEST with assurance_claim NONE. Before Demo Pending this record passes the BGOW-001.150 staged-engineering validator with result STAGED, and the manager records its exact bytes as an IAM deferral staging line in the append-only Demo Pending Final Summary; after the final walkthrough, the Done Final Summary preserves those bytes and appends the corresponding IAM deferral settlement line with result SETTLED, which passes simulated-Done validation; the physical-hardware key rows stay unresolved.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Re-run the qualification harness and the Android accessibility lane against the final application bytes after the last Tier B change, replace the executed receipts and digests, and add the check that makes a later change to the indexed roots fail until this refresh is repeated.

Execute the accepted BGOW-001.144 FULL controls for SRV-021-C05, SRV-021-C06, WAL-005-C01, WAL-005-C02, WAL-005-C03, WAL-006-C03, WAL-009-C01, WAL-009-C02, WAL-009-C03, WAL-013-C01, WAL-013-C02, WAL-017-C01, WAL-024-C02, WAL-028-C01, WAL-028-C02, WAL-028-C03, WAL-028-C04, WAL-036-C01, WAL-036-C02, WAL-036-C03, WAL-036-C04, WAL-036-C05 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

For SRV-021-C06, re-execute the accepted BGOW-001.133 terminal-cleanup behaviour through its real service and BGOW-001.134 authenticated immediate status lifecycle boundary at this task's own exact candidate; include expired/divergent/missed-slot fixed-terminal, run-failure, raw-response-deletion and committed-unclaimed INVALID/outbox observations in the existing C06 source slots and eleven-bound typed result. Consume the earlier exact-candidate service handoff as implementation lineage, never transfer its old-candidate result as this task's execution. Existing transitive dependencies already include .133/.134. Preserve AC7 final C06 ownership, AC1/source-scope limits and the frozen .144 AC8 allocation; any source repair returns to its actual owner.

Stage the emulator-key IAM carrier with result STAGED in the Demo Pending summary and validate it through staged-engineering mode. After the final walkthrough, preserve those exact bytes and append the SETTLED carrier in Done through simulated-Done validation; physical-hardware rows remain unresolved.
<!-- SECTION:PLAN:END -->
