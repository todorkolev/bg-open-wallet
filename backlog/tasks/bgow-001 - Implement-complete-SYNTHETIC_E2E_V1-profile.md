---
id: BGOW-001
title: Implement complete SYNTHETIC_E2E_V1 profile
status: In Progress
assignee: []
created_date: '2026-07-22 08:56'
updated_date: '2026-09-20 20:17'
labels:
  - campaign
milestone: m-0
dependencies: []
type: feature
ordinal: 1000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Deliver every active synthetic capability, every required disabled/no-route gate, the integrated release candidate, canonical evidence binding and final engineering review for SYNTHETIC_E2E_V1 (Run 1, closed BLOCKED on 2026-09-08), and every capability, UI surface, enabler and journey the SYNTHETIC_FULL_V1 superset overlay admits under DEC-030 (Run 2), demonstrable end to end by a human in the demo environment. Both runs are planned in the single milestone m-0, the only active milestone the ledger admits.

Blocking decisions: none
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every planned non-campaign task of both overlays is independently reviewed, verified, integrated and Done
- [ ] #2 The exact current documentation and baseline have zero unimplemented SYNTHETIC_FULL_V1 obligations, and every obligation DEC-030 defers (J-25, J-26, qualified seal, timestamp and preservation) is recorded as deferred with its promotion gate rather than as implemented. Run 1's SYNTHETIC_E2E_V1 result is separate and unchanged: it stays closed BLOCKED on its recorded unresolved external qualification, that record is neither reopened, reinterpreted nor counted as implemented, and no accepted Apple development-signing qualification is required to complete SYNTHETIC_FULL_V1
- [ ] #3 The integrated Docker end-to-end suite, the Tier A and Tier B demo scenarios executed by a human and by their automated smoke drives, the release evidence over the FULL-applicable input set and the internal final engineering review pass without production, certification or compliance overclaim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Manage the exact reviewed task graph serially. For each task, commit its activation checkpoint, implement one candidate in an isolated branch or worktree, verify it and obtain an independent exact-commit review, fast-forward only PASS candidates, record a task-only Done checkpoint and push the completed functionality. Run 1 (SYNTHETIC_E2E_V1) is closed BLOCKED in the m-0 Run 1 section. Run 2 (SYNTHETIC_FULL_V1) proceeds in the m-0 Run 2 section in the charter order: shared contract and topology admission, build and toolchain producers, platform enablers including the control-plane runtime (OPS-KEYS broker, SPIRE, IAM/evidence/operations units, issuer and holder Keycloak), runnable service boundaries, identity and operator portal, provider registry, catalogue and TS2 (the admitted FULL journey J-18, exercised in demo A), the Android and iOS surfaces, the deferred emulator lanes, demo A, the eight Tier B journeys, demo B, the OPS-IAM terminal deferral contract after the privileged-operation modules, then the release tail: integrated control-plane replay, final active-component dossiers and strict gate, final Android qualification refresh, FULL inventory seal and emulator-derived run context, fresh FULL vulnerability feeds and accepted release-trust lock, RC, INDEX, internal FINAL review, a fresh whole-system completion review and the repository completion gate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Coverage audit of ACC-001 to ACC-070 against the acceptance criteria of all tasks, not against declared identifiers. Declaring an identifier is traceability; only an acceptance criterion whose content carries the obligation is coverage. Six tasks declare the whole range as blanket traceability, so declaration counts are not evidence.

Every identifier is declared by at least one task. The gaps are in delivery.

Unowned, needing a home: none remain. This audit was re-verified against the
ledger as it now stands, and every item it once listed as unowned has an owning
criterion. ACC-021 is owned by the wallet-shell pair's Trust Mark prohibition,
ACC-027 by the verifier's disabled-route enumeration, and ACC-029 by the
dedicated bilingual accessibility suite task added since.

Partial when this audit was written; every item below now has an owning criterion, added after re-verification: ACC-044 and ACC-068 to the rights integration task, ACC-041 and ACC-063 to the topology task, ACC-066 to both wallet shells. Original ranking retained for provenance: ACC-044 the revocation notice adapter, whose component ADP-NOTIF is claimed by no implementation task; ACC-041 the GOV-003 repository dossiers for the active components, which also carries the missing abuse-case clause of ACC-035 and the TOE clause of ACC-026; ACC-068 rights and account closure routes; ACC-066 mobile OS boundary fixtures for default sync, platform indexing, notification content, crash and biometric invisibility; ACC-067 disclosure choice integrity including non-preselection, deny parity and policy-digest-only receipts; the shared mobile diagnostics absence clause of ACC-065 and ACC-042; ACC-028 history export re-authentication and user deletion; ACC-045 the Article 17 preview and deletion-request logging; ACC-018 local-history contract fields; ACC-038 iOS Secure Enclave device evidence, which one task defers to another that never picks it up; ACC-062 the synthetic processing manifest register; ACC-043 transactional schema migration on upgrade; ACC-039 the negative that presentation use of WIA or KA fails; ACC-024 embedded disclosure policy resolver absence; ACC-026 justified SBOM exceptions.

Settled, and the earlier entry was wrong rather than stale: ACC-010 and ACC-034
are owned. Canon does not leave the question open. `docs/delivery/work-packages.md`
requires for ACC-009/010/032/034/037/038/050/060/061 "only for selected domain
profiles and otherwise their disabled/gate results", so the profile owes an
absence proof rather than the positive matrix, and BGOW-001.39 AC#1, AC#2 and
AC#4 own that proof. The reading that absence might mean nothing was required is
not supported by canon.

Already closed: ACC-036 now has an owning task; ACC-063 remains unowned and is the observer-collusion matrix that SEC-001-C01 needs, which is why that control cannot be discharged at G2.

This audit is recorded here rather than repaired immediately because the campaign holds its head at the active checkpoint while a candidate is validated. Repair proceeds in batches between integrations, and completion cannot be reported while any item above is open.

## Terminal state of the campaign

Recorded here because BGOW-001.47, which would have carried the handoff, is
Blocked. This campaign does NOT report COMPLETE. AGENTS.md permits COMPLETE only
when every task, gate and independent review passes; two tasks are Blocked and one
declared gate fails.

### Delivered

77 of 79 leaf tasks are Done. Each was implemented on an isolated candidate branch,
independently reviewed in a fresh context on its exact candidate commit, and
integrated only after PASS. The sealed gate is green on the final commit:
`run-target.sh verify` BUILD SUCCESSFUL with 144/144 actionable tasks,
`make verify-build-foundation` with 335 foundation and 42 release tests,
`make verify-docs` over 134 documents, and `git diff --check` clean. The synthetic
finalization line reports SYNTHETIC_FINALIZATION_UNRESOLVED_ENFORCED:29.

### Blocked, with named missing producers

BGOW-001.46 cannot sign the evidence index: the accepted BGOW-001.50 run context
lock is absent, so no evidence-dsse-signer or release-provenance-signer key version
is CURRENT. The lock is unwritable here by design, and its absence is the
RUN_CONTEXT row of the BGOW-001.44 ledger.

BGOW-001.47 cannot produce a schema-valid final-review request: eight of the
fourteen fields required by final-review-request-v1.schema.json depend on
unresolved oracles, and the schema sets additionalProperties false, so no partial
or unresolved variant is representable. It also requires three external Ed25519
keyholder verdicts whose private keys must never be imported.

Both refusals are the designed behaviour of the qualification chain, not a
shortfall of implementation: no physical device qualification means no accepted
owner locks, no run context, no current signers, no signed index, no final
verdicts. BGOW-001.45 implements and executes that refusal against real inputs and
proves it conditional in both directions.

### Failing repository gate

`make verify-automation` reports 18 errors across 13 root defects. Every one is a
ledger-authoring defect by this manager, recorded in commits. None is repairable by
editing a file at HEAD: validate_done_history replays each Done task from its
recorded base and locates its Done state commit by history, so an edit now only
adds another touch. Rewriting history is excluded because it would invalidate the
SHAs recorded across the task files.

They ARE repairable by correctly composed re-runs, which was established by
execution rather than assumed. The replay fails at the recorded base's PARENT
(verify_candidate.py:201 loads the whole backlog at that ref), not deep in history:
_previous_attempt walks the full file history through the malformed commits without
raising, because it loads a single task snapshot rather than the whole backlog. So
a fresh attempt whose checkpoint parent is a valid backlog state replays cleanly,
and a fresh Done commit becomes the last touch on the file and satisfies the
Done-state check as well.

The cost, not the impossibility, is the obstacle, and the cost was then measured
rather than estimated. Reopening needs one extra commit, because Done is not a legal
predecessor for an active checkpoint: the task must go Done to To Do first, then be
checkpointed. That is why .39 is broken.

The blocking constraint is dependency closure. A Done task whose dependency is not
Done is an invalid backlog state, and the replay loads the whole backlog at the
checkpoint's parent. Setting BGOW-001.19 to To Do at HEAD was tried and immediately
invalidated the backlog through BGOW-001.20, so a repair cannot be composed for one
task alone: every Done dependent must be reopened at the same time. Taking the
transitive closure over the thirteen defective roots gives 28 tasks that would have
to be reopened together, each then needing its own genuine candidate, independent
review and full sealed gate.

There is no outstanding engineering work in most of those 28. So the repair as a
whole would mean manufacturing roughly two dozen candidate changes whose only
purpose is to satisfy a replay - the same defect family this campaign rejected in
every worker candidate, at campaign scale. That is why it was not executed. The
decision to accept the red gate, or to spend that, belongs to the owner.

The defect families are: a checkpoint commit that also changed acceptance criteria
or modified_files (.44 .48 .49 .50 .53 .54 .56); a later commit touching a Done
task's file (.19 .20 .40 .30 .78 .79); a reopen whose checkpoint predecessor was
Done (.39); a missing feature label at a base commit (.78); an attempt number not
derived from history (.52); and a status flip committed without Implementation
Notes (.45). The full inventory, with evidence and reproduction commands, was
handed to the owner separately.

This went unnoticed because the gate run on every task is the Docker build target
named verify, not `make verify`, and only the latter depends on verify-automation.
Green sealed gates carried no information about it.

### Not claimed

No certification, production approval, external independence, interoperability or
legal conformance is claimed. Reviewer PASS throughout was a procedural,
unauthenticated assessment.

## Run 1 closure — 2026-09-08

Run 1 (SYNTHETIC_E2E_V1, milestone m-0) is closed as BLOCKED at commit 6c24d247, the last accepted integration (BGOW-001.45 recorded Done on 29014633). Final counts over the 80 leaf tasks: 78 Done, 2 Blocked (BGOW-001.46 evidence index, BGOW-001.47 final engineering review), none To Do or In Progress. No archive or complete command was used; every task keeps its recorded evidence.

Why BLOCKED rather than COMPLETE. BGOW-001.46 cannot sign the evidence index: without an observed real qualification no accepted BGOW-001.50 run-context lock exists, so no evidence-dsse-signer or release-provenance-signer key version is CURRENT (the RUN_CONTEXT row of the BGOW-001.44 ledger). BGOW-001.47 cannot produce a schema-valid final-review request: eight of its fourteen required fields depend on unresolved oracles and the schema admits no partial variant, and it requires three external Ed25519 keyholder verdicts whose private keys must never be imported. Both refusals are the designed behaviour of the qualification chain, executed against real inputs and proved conditional in both directions by BGOW-001.45. The missing producers are external to this repository and cannot be supplied here without fabricating evidence.

Gate state at closure. The sealed gate is green on the final integrated candidate 29014633 (run-target.sh verify BUILD SUCCESSFUL, verify-build-foundation, verify-docs, git diff --check). make verify-automation is green at 6c24d247 with zero ledger errors: the replay errors described under "Failing repository gate" above were resolved by BGOW-001.80's verified correction record (automation/ledger-errata.tsv), which distinguishes recorded bookkeeping shapes from tampering without rewriting history, so that paragraph is historical.

Not claimed: certification, production approval, external independence, interoperability or legal conformance. Reviewer PASS remained a procedural, unauthenticated assessment throughout.

What follows. The owner has authorised planning, not implementation, of Run 2 (SYNTHETIC_FULL_V1, a superset synthetic overlay). It is planned under this same campaign task because the ledger validator admits exactly one campaign root and one RC/INDEX/FINAL release tail; implementation starts only on the owner's explicit go.

Recovery planning review at 13efc5e291181c5e70999160d6633841b15adc79: fresh Claude Opus 5 high full semantic review of all current docs/baseline and outstanding tasks found B1 support intake abuse limits, B2 pinned personas/capacity, B3 local-history records and B4 deletion controls. Owners are the additive BGOW-001.157, BGOW-001.158 and BGOW-001.159; current-P independent acceptance is still required before dispatch. Review evidence (container fa2385b377cb): /home/vscode/bgow-scratch/evidence/recovery/20260920-evening/bgow-recovery-full-plan-p13-opus5/{review.md,planning-correction.md}. Nonblocking dispositions: N1 generated-schema consumer scope/Plan handoffs corrected in .131/.137/.82; N2 ext-distribution reference added to .45; N3 DAT-005 and N4 CoreDNS zone-placement ambiguity remain canonical-owner issues; N5 historical component-ID attribution and N8 historical SRV-006 attribution are recorded without modifying Done records; N6 stale topology prose belongs to .128/.148; N7 accessibility-deferral attribution belongs to .142 while preserving honest deferrals; N9 entitlement-certification cadence remains promotion-only and is retained for final review; N10 journey marker hygiene remains a canonical-owner issue; N11 concurrency/burst targets are owned by .158, while production SLO remains promotion-gated. No findings discarded; the .81 scope-widening suggestion and incident-lifecycle gap were refuted by actual source/ledger inspection.
<!-- SECTION:NOTES:END -->
