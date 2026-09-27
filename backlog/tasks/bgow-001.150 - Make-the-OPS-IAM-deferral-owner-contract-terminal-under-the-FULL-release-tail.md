---
id: BGOW-001.150
title: Make the OPS-IAM deferral-owner contract terminal under the FULL release tail
status: To Do
assignee: []
created_date: '2026-09-11 04:34'
updated_date: '2026-09-27 10:59'
labels:
  - implementation
  - feature
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.101
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/components/ops-iam.md
  - docs/evidence/README.md
  - docs/delivery/quality-gates.md
  - docs/requirements/acceptance-criteria.md
modified_files:
  - infra/iam/fixture_contract
  - infra/iam/fixtures/materialized
  - infra/iam/scripts/iam
  - infra/iam/src/test/kotlin/bg/openwallet/infra/iam/OpsIamTest.kt
parent_task_id: BGOW-001
type: task
ordinal: 149000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the OPS-IAM deferred-condition contract has a valid terminal state: every one of the 456 OPEN rows is re-owned to the task that actually produces its evidence - BGOW-001.156 for 299 control-plane rows, BGOW-001.45 for 141 release-candidate rows, BGOW-001.142 for one Android emulator-key row and BGOW-001.47 for 9 threat-model rows - and settles only through one verbatim, non-circularly validated Final Summary carrier record per category, or is retained as one of six cited FULL limitations, without manufacturing any promotion-only actor, verifier, native-iOS or PAM result.
requirement_ids: GOV-003; OPS-001; SEC-001
acceptance_ids: ACC-014; ACC-035; ACC-058
contract_ids: CTR-021; CTR-035; CTR-038
component_ids: OPS-IAM; OPS-EVIDENCE
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The materialized OPS-IAM deferred-condition catalogue remains a closed exact 490-row set: the 24 SETTLED_BY_GOVERNANCE and 10 SETTLED_BY_UNRESOLVED_REFERENCE rows preserve their exact meaning and references, while every one of the 456 OPEN rows gains exactly one machine-checkable terminal rule for its declared owner and obligation. The 447 rows now owned by BGOW-001.45 are re-owned to their real producers: the 299 rows of the 16 control-plane categories quoted in the BGOW-001.156 description to BGOW-001.156, the 141 rows of the 7 release-candidate categories quoted in BGOW-001.45 AC11 to BGOW-001.45, IAM-10-emulator_keys_visibly_synthetic_test to BGOW-001.142, and the six rows named in AC4 to their cited FULL limitations; the 9 BGOW-001.47 threat-model rows stay with BGOW-001.47. The owner-scope registry gains exactly BGOW-001.156 and BGOW-001.142, and every exact count literal, including those in OpsIamTest, is re-derived from the fixture rather than retyped. No row is deleted, silently settled, duplicated or accepted from a generic marker file.
- [ ] #2 During Demo Pending, each owner may stage exactly one IAM deferral staging: urn:sha256:<hex> <single-line RFC 8785 JCS line per category in its append-only Demo Pending Final Summary with result STAGED; this is immutable technical handoff only and never owner-row SETTLED or human-demo PASS. After the final walkthrough, the Done Final Summary preserves those staging lines and appends exactly one IAM deferral settlement: urn:sha256:<hex> <single-line RFC 8785 JCS line per category with result SETTLED. Both records use exactly these JCS members: schema bgow.iam-deferral-settlement.v1; owner_task; reviewed_candidate, equal to the task's Reviewed candidate and an ancestor of HEAD; artefact_needed, the exact category string; conditions, sorted and unique, each OPEN, owned by owner_task and of that category; evidence, a non-empty array of kind/selector/digest entries whose kind is IN_TREE_TEST, CONTENT_ADDRESSED_REPORT or ACCEPTED_CONTROL_RESULT; and result, STAGED in the Demo Pending record or SETTLED in the Done record. The gate verifies canonical JCS and urn digest, candidate lineage, an exact partition covering each owner row once in settled mode, that each IN_TREE_TEST selector exists at HEAD and runs in the same gate, and that each ACCEPTED_CONTROL_RESULT equals a verbatim exact-candidate Demo Pending result only in staged mode or a Done-recorded result in settled mode; CONTENT_ADDRESSED_REPORT bytes are verified by the owner review and the gate checks only their binding. Mere task status, source path, bare marker, unverified URI, another row/category's evidence or missing, duplicate, extra or non-canonical lines fail. The task ships read-only staged-engineering and simulated-Done validators: staged mode requires Demo Pending, the exact Reviewed candidate and result STAGED and returns STAGED without writing; simulated-Done requires result SETTLED and verifies final owner settlement. BGOW-001.156, BGOW-001.142, BGOW-001.45 and BGOW-001.47 use the appropriate mode, and gates re-evaluate the exact bytes after each Demo Pending and Done checkpoint.
- [ ] #3 For all 9 OPEN rows owned by BGOW-001.47, its one AC2 carrier record admits owner completion only from its exact accepted final-review-request and real-teardown-observation bytes plus the matching procedural reviewer assessments and content-addressed roots recorded in its Done Final Summary. The final-review delta supplies no external institutional key or verdict envelope. Missing scope assessment, wrong candidate/request digest, absent root or reused release-candidate evidence fails.
- [ ] #4 IAM-10-simulator_keys_visibly_synthetic_test and IAM-10-no_ios_software_key_downgrade are NOT_APPLICABLE_UNDER_FULL with the exact no-native-iOS citations - the ios_delta of baseline/test-profiles/synthetic-full-v1.yaml and item 6 of DEC-030 - while their E2E meaning stays unchanged. IAM-6-reviewed_slo_rto_rpo and IAM-13-backup_dr_independently_testable (SRV-030-C05 in docs/requirements/services.md and the WP-10 row of docs/delivery/work-packages.md), IAM-6-encrypted_permitted_backups (the WP-10 rule of no application or key backup) and IAM-13-key_ceremony_independently_testable (docs/architecture/implementation-technology-stack.md: the formal key ceremony is Q-25 admission only) are named UNRESOLVED_UNDER_FULL limitations carrying those exact citations. This six-row limitation list is closed; adding a row requires a new reviewed plan. The seven infra/iam unresolved rows remain named UNRESOLVED_UNDER_FULL limitations: no Guacamole image pin, release artifact, task completion or final-review waiver resolves the PAM human-authority, break-glass or independent RFC6962-verifier obligations or permits a PASS, consumer or release-aggregation claim over them.
- [ ] #5 A terminal-state regression evaluates the complete 490-row catalogue in two modes: exact-candidate Demo Pending records with result STAGED pass only as engineering inputs and never as settled/PASS, then each owner's Done record with result SETTLED passes through the simulated-Done entry point. Removing or altering one carrier line, digest, owner, candidate, category, condition list, evidence entry, review binding, limitation citation or unresolved reference fails at the intended rule. The existing unowned, token-overlap, completed-owner-without-evidence and bare-marker refusals remain load-bearing, and OpsIamTest keeps every prior test name.
- [ ] #6 This task delivers no product surface of its own; its result becomes human-visible when a human follows representative IAM deferral rows through the final release assessment and confirms their exact settled or limitation state, and the reviewer repeats the trace. One automated smoke drive exercises the full terminal catalogue and all refusal classes as part of declared verification.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the existing OPS-IAM fixture contract with an exact terminal rule for every OPEN deferred condition. Re-own the rows to their real producers per the reviewed partition, add the carrier-record validator and its simulated-Done entry point, settle the six cited FULL limitations, preserve the governance and unresolved-reference rows and the seven infra/iam unresolved limitations, and prove the complete catalogue before and after every owner becomes Done. This task runs after BGOW-001.84 and BGOW-001.101 and before every row owner and BGOW-001.148, so the rule exists before the first owner's append-only Done commit.

Support exact Demo Pending carrier bytes as staged inputs for downstream engineering while preserving a distinct Done-only settlement mode. Re-evaluate staged bytes after the Demo Pending checkpoint and final settlement after Done; keep human-demo completion outside the staged result and keep every unresolved limitation unchanged.

Staged owner records use the exact IAM deferral staging: prefix and result STAGED; the later Done Final Summary appends the exact settlement record with result SETTLED. The validator must never mistake staged evidence for a settled owner row or human-demo PASS.
<!-- SECTION:PLAN:END -->
