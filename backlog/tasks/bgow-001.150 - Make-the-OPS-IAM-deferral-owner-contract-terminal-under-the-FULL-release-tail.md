---
id: BGOW-001.150
title: Make the OPS-IAM deferral-owner contract terminal under the FULL release tail
status: To Do
assignee: []
created_date: '2026-09-11 04:34'
updated_date: '2026-09-11 04:34'
labels:
  - implementation
  - feature
milestone: m-0
dependencies:
  - BGOW-001.84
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
parent_task_id: BGOW-001
type: task
ordinal: 149000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the OPS-IAM deferred-condition contract has a valid terminal state after the FULL release-candidate and final-review owners complete: every one of the 456 OPEN rows is bound to exact gate-observable settling evidence or retained as an honest FULL limitation, without manufacturing any promotion-only actor, verifier, native-iOS or PAM result.
requirement_ids: GOV-003; OPS-001; SEC-001
acceptance_ids: ACC-014; ACC-035; ACC-058
contract_ids: CTR-021; CTR-035; CTR-038
component_ids: OPS-IAM; OPS-EVIDENCE
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The materialized OPS-IAM deferred-condition catalogue remains a closed exact 490-row set: the 24 SETTLED_BY_GOVERNANCE and 10 SETTLED_BY_UNRESOLVED_REFERENCE rows preserve their exact meaning and references, while every one of the 456 OPEN rows gains exactly one machine-checkable terminal rule for its declared owner and obligation. No row is deleted, silently settled, duplicated or accepted from a generic marker file.
- [ ] #2 For all 447 OPEN rows owned by BGOW-001.45, owner completion is admitted only when that task's append-only Done Final Summary resolves its exact reviewed candidate and the category-specific content-addressed release, qualification, security, privacy or limitation evidence named by the row. Mere task Done status, pre-existing source path, bare marker, unverified URI or another row's evidence fails. The policy validates the digest and accepted-candidate lineage before settling the row.
- [ ] #3 For all 9 OPEN rows owned by BGOW-001.47, owner completion is admitted only from its exact accepted final-review-request and real-teardown-observation bytes plus the matching procedural reviewer assessments and content-addressed roots recorded in its Done Final Summary. The final-review delta supplies no external institutional key or verdict envelope. Missing scope assessment, wrong candidate/request digest, absent root or reused release-candidate evidence fails.
- [ ] #4 The iOS-simulator-only deferred condition IAM-10-simulator_keys_visibly_synthetic_test is NOT_APPLICABLE_UNDER_FULL with the exact DEC-030 no-native-iOS citation while its E2E meaning stays unchanged. The seven infra/iam unresolved rows remain named UNRESOLVED_UNDER_FULL limitations: no Guacamole image pin, release artifact, task completion or final-review waiver resolves the PAM human-authority, break-glass or independent RFC6962-verifier obligations or permits a PASS, consumer or release-aggregation claim over them.
- [ ] #5 A terminal-state regression evaluates the complete 490-row catalogue with BGOW-001.45 and BGOW-001.47 treated as Done: a complete valid evidence set passes, while removing or altering one settling artefact, digest, owner, candidate, review binding, limitation citation or unresolved reference fails at the intended rule. The existing unowned, token-overlap, completed-owner-without-evidence and bare-marker refusals remain load-bearing.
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
Extend the existing OPS-IAM fixture contract with an exact terminal rule for every OPEN deferred condition. Resolve only evidence named by the row through the accepted owner's append-only Done record, preserve governance and unresolved-reference rows, retain promotion-only IAM limits as fail-closed FULL limitations, and prove the complete catalogue both before and after the release-tail owners become Done.
<!-- SECTION:PLAN:END -->
