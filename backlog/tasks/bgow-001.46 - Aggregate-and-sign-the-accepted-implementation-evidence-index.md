---
id: BGOW-001.46
title: Aggregate and sign the accepted implementation evidence index
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-09-27 10:52'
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
  - docs/architecture/synthetic-full-v1.md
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

Outcome: aggregate only prior accepted task, RC, artifact, transparency and witness results of both overlays into the canonical unsigned index, its detached index DSSE and the release-binding DSSE, signed with the project run signers that the emulator-derived run context makes current.
requirement_ids: GOV-003; GOV-004; SUP-001; SEC-001; OPS-001; DAT-001
acceptance_ids: ACC-001-ACC-070
control_ids: all canonical atomic controls applicable to SYNTHETIC_E2E_V1 and SYNTHETIC_FULL_V1
contract_ids: CTR-001-CTR-044
component_ids: OPS-EVIDENCE; OPS-KEYS; OPS-PLATFORM
journey_ids: J-01-J-27
risk_ids: R-01-R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The unsigned index maps every applicable canonical atomic control and ACC-001 through ACC-070 to exact accepted immutable evidence, the canonical input-set version, digest and count and the prior task lineage of both overlays. Each row records the exact candidate, inputs, command and result of the accepted task that produced it, and a control whose only evidence is an unexecuted flow is recorded as unresolved with its honest missing input rather than as a pass. For the selected FULL overlay the index binds the frozen accepted FULL control-plan digest produced by BGOW-001.144 and the final accepted FULL contract-readiness digest regenerated after the last contract producer and verifies their canonical row/snapshot/profile bindings, immutable contract-test evidence and fresh exact-candidate PASS plus Done lineage. The canonical-control to control-plan to contract-readiness to result-index to immutable-evidence join is complete for the selected profile; an E2E instance or a merely generated candidate-READY row cannot stand in for effective FULL readiness.
- [ ] #2 The detached DSSE signs the exact unsigned index bytes and the release-binding DSSE binds the exact source, release manifest, index and index-DSSE digests with verified manager identity. Both signatures use the project evidence-dsse-signer and release-provenance-signer key versions that the accepted run context makes CURRENT; no external institutional keyholder is required, claimed or contacted.
- [ ] #3 All three and only the three declared files change; stale, missing, duplicate, failed, wrong-profile, wrong-run, wrong-source or self-referential evidence is rejected and no result is fabricated. The index states its selected profile and execution overlay explicitly and never presents a SYNTHETIC_E2E_V1 row as a SYNTHETIC_FULL_V1 result or the reverse.
- [ ] #4 The accepted RC manifest and artifacts are neither rebuilt nor changed, and a fresh exact-candidate review verifies the schema, the cryptography, the coverage, the lineage and the release binding.
- [ ] #5 Generate and sign all three evidence-index files strictly before the expires_at of the accepted FULL run context written by BGOW-001.128 while the run signers are CURRENT, and verify the accepted BGOW-001.45 candidate-cut record and proof, its manifest, transparency and archive evidence and its six-field identity. No post-teardown signing exception, retry or trusted-time refresh exists; a missed horizon invalidates the run and reopens the context-dependent stages. Under DEC-030 no MobSF result, DSSE qualification result, physical-device evidence or accepted Apple development-signing qualification lock is a prerequisite of this index: the index covers the FULL-applicable release input set, records the parent Apple qualification as an unresolved, not-applicable-under-FULL row naming its missing input, and never presents Run 1's BLOCKED SYNTHETIC_E2E_V1 closure over that qualification as resolved.
- [ ] #6 A human inspects the produced index in the demo environment, follows one control row back to the accepted task evidence and the exact candidate that produced it and confirms that an unresolved row names its missing input; the reviewer repeats that trace independently, and one automated smoke drive verifies both DSSE envelopes and the release binding offline as part of the declared verification.
- [ ] #7 For the selected FULL profile the index aggregates exactly one accepted immutable result for every one of the 136 control-plan rows: the 114 IMPLEMENT results from their declared accepted task candidates and the 22 absence results from BGOW-001.45. For each row it retrieves the exact result bytes from the producing task's append-only Final Summary at that task's Done-state commit, verifies the recorded urn:sha256 digest before parsing, then verifies the eleven bindings, selector, disposition, can-fail mutation proof and Done/review lineage against the frozen BGOW-001.144 plan and final readiness lineage. The index records the urn plus producing task and Done-commit locator. Missing, duplicate, altered, stale, failed or E2E-substituted evidence is unresolved and cannot be indexed as PASS.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Before the immutable run horizon, use the accepted evidence tooling and the current project run signers to validate every prior task and RC record of both overlays, the candidate-cut record and proof and the external artifact, transparency, witness and archive evidence, then generate exactly the unsigned index and its two DSSE siblings. Record each row against the exact accepted candidate, inputs, command and result, and record an unresolved control with its honest missing input instead of a fabricated pass. Trace one row back to its producing task as a human and let the reviewer repeat it. Finish the fresh review and Done before the automatic teardown. Change no other file; a missed deadline or binding mismatch invalidates the run rather than enabling post-teardown signing. No external keyholder, MobSF result or DSSE qualification result is a prerequisite. Consume and verify the frozen BGOW-001.144 FULL control plan and the final accepted FULL readiness instance, each with its exact producing-candidate, fresh-review and Done lineage, bind their digests in the selected-profile index and reject a missing, stale, cross-profile or incomplete join. Preserve the separate E2E lineage when indexing its historical evidence; produce no missing upstream readiness evidence in this task.

Use the accepted BGOW-001.144 FULL plan as the sole row set and join exactly one independently accepted result per row from the declared implementation owner or .45 absence execution. Validate all bindings, mutation proof and lineage before signing the index; never promote generated readiness or E2E evidence into a FULL result.

Do not dispatch or sign this index while any required upstream task remains Demo Pending: the one final campaign walkthrough first executes and closes pending upstream demos (including the exact RC Tier A/Tier B run), then this task generates and demonstrates the index, passes fresh review and reaches Done before the immutable horizon. The later .47 post-teardown observation is the terminal phase of that same walkthrough.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Planning state (Run 2). Re-planned under DEC-030 after the SYNTHETIC_FULL_V1 canon batch; the Run 1 blocked-state analysis below is historical and its missing producers are addressed by the Run 2 tasks this task depends on.

### Historical Run 1 SYNTHETIC_E2E_V1 analysis — superseded, not current acceptance

The block below is the Run 1 blocked-state analysis of this task, kept verbatim as history. Its BGOW-001.50 run-context, physical-device qualification and external-lock prerequisites are superseded for SYNTHETIC_FULL_V1 by DEC-030, BGOW-001.128 and BGOW-001.142; it is not current acceptance.

```text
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
```

P16 F7 consumer handoff: BGOW-001.129 produces the separate FULL instances and in-scope selection validators. This manager-owned three-file aggregation only consumes accepted exact digests and lineage; it cannot repair or manufacture upstream contract/control evidence. Existing scopes, run timing and signing constraints are unchanged.

P19 control-evidence handoff supersedes the P16 producer reference: BGOW-001.144 produces the selected FULL plan and execution contract; BGOW-001.129 remains historical contract-readiness provenance only.

P20 readiness handoff: the BGOW-001.144 control plan is frozen for all owner evidence; BGOW-001.137 regenerates the final FULL readiness after the last contract artefacts. INDEX verifies both exact accepted lineages and every allowlisted content-addressed result.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
<!-- SECTION:FINAL_SUMMARY:END -->
