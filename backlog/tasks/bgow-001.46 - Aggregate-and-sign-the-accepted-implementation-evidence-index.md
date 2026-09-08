---
id: BGOW-001.46
title: Aggregate and sign the accepted implementation evidence index
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-09-08 15:06'
labels:
  - feature
  - controlled-change
  - security
milestone: m-0
dependencies:
  - BGOW-001.45
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/evidence/traceability.csv
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
modified_files:
  - docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json
  - >-
    docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.dsse.json
  - >-
    docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-release-binding.dsse.json
parent_task_id: BGOW-001
type: task
ordinal: 46000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none
Evidence gate: INDEX

Outcome: aggregate only prior accepted task, RC, artifact, transparency and witness results into the canonical unsigned index, detached index DSSE and release-binding DSSE.
requirement_ids: GOV-004; SUP-001
acceptance_ids: ACC-001–ACC-070
control_ids: all canonical atomic controls applicable to SYNTHETIC_E2E_V1
contract_ids: CTR-001–CTR-044
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The unsigned index maps every applicable canonical atomic control and ACC-001 through ACC-070 to exact accepted immutable evidence, canonical input-set version/digest/count and prior task lineage
- [ ] #2 The detached DSSE signs the exact unsigned index bytes and the release-binding DSSE binds exact source, release manifest, index and index-DSSE digests with verified manager identity
- [ ] #3 All three and only the three declared files change; stale, missing, duplicate, failed, wrong-profile/run/source or self-referential evidence is rejected and no result is fabricated
- [ ] #4 The accepted RC manifest/artifacts are neither rebuilt nor changed, and fresh exact-candidate review verifies schema, cryptography, coverage, lineage and release binding
- [ ] #5 Generate and sign all three evidence-index files strictly before the immutable BGOW-001.50 expires_at while evidence-dsse-signer and release-provenance-signer are CURRENT. Verify the accepted .45 candidate-cut record/proof, manifest/transparency/archive evidence and six-field identity. No post-teardown signing exception, retry or trusted-time refresh exists; missed horizon invalidates the run and reopens .50-dependent stages.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Before the immutable run horizon, use accepted evidence tooling and current run signers to validate all prior task/RC records, candidate-cut record/proof, external artifact/transparency/witness/archive evidence, then generate exactly the unsigned index and two DSSE siblings. Finish fresh review and Done before automatic teardown. Change no other file; any missed deadline or binding mismatch invalidates the run rather than enabling post-teardown signing.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Planning state (Run 2). Re-planned under DEC-030 after the SYNTHETIC_FULL_V1 canon batch; the Run 1 blocked-state analysis below is historical and its missing producers are addressed by the Run 2 tasks this task depends on.

Status: Blocked. Not attempted; blocked on inputs that cannot exist in this
sealed offline environment, verified rather than assumed.

AC#2 requires a detached DSSE over the exact unsigned index bytes and a
release-binding DSSE with verified manager identity. AC#5 requires all three
files to be generated and signed strictly before the immutable BGOW-001.50
expires_at while evidence-dsse-signer and release-provenance-signer are CURRENT.

Both signers exist in infra/key-management/catalogue.json as online_signer_p256,
but their current key version is derived from the accepted BGOW-001.50 release
run context lock at
infra/platform/local/locks/synthetic-release-run-context-v1.lock.json. That file
does not exist, and it is the RUN_CONTEXT row of BGOW-001.44's
unresolved-qualification ledger. It cannot be written here by design: BGOW-001.50
makes the lock unwritable without observed real qualification, which is what its
three rework rounds established, including closing the JVM route through
OwnerLockWriter.write$main. The qualification itself depends on BGOW-001.48 and
BGOW-001.49 physical device runs that this environment cannot perform.

AC#5 also requires verifying the accepted BGOW-001.45 candidate-cut record and
proof. BGOW-001.45 correctly produced none: the cut record is defined as external
and created after commit C exists, and cut_record.assert_absent_from_tree forbids
a committed instance.

AC#3 forbids fabricating any result, and the Implementation Plan states that a
missed deadline or binding mismatch invalidates the run rather than enabling
post-teardown signing. Emitting the two DSSE files without CURRENT signers would
be fabrication, so the honest state is Blocked.

Missing producers, exactly: the accepted BGOW-001.50 run context lock; a CURRENT
evidence-dsse-signer key version; a CURRENT release-provenance-signer key version;
an accepted BGOW-001.45 candidate-cut record and trusted-time proof.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
<!-- SECTION:FINAL_SUMMARY:END -->
