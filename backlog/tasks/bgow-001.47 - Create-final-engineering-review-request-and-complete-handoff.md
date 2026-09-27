---
id: BGOW-001.47
title: Create final engineering review request and complete handoff
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-09-27 11:48'
labels:
  - feature
  - controlled-change
  - security
milestone: m-0
dependencies:
  - BGOW-001.46
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - docs/evidence/artifacts/synthetic-e2e-v1/real-teardown-observation.json
  - docs/evidence/artifacts/synthetic-e2e-v1/final-review-request.json
parent_task_id: BGOW-001
type: task
ordinal: 47000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-99
Blocking decisions: none
Release gate: FINAL

Outcome: observe and bind the immutable teardown of the accepted run after RC and index completion, create the exact FULL-profile final-review request over source, manifest, evidence-index artifacts and teardown observation, then obtain a procedural, unauthenticated internal engineering review of the exact final candidate from fresh native technical, security and privacy reviewer contexts before the engineering handoff.
requirement_ids: GOV-003; GOV-004; SUP-001; SEC-001; OPS-001; DAT-001
acceptance_ids: ACC-001-ACC-070
control_ids: all canonical atomic controls applicable to SYNTHETIC_E2E_V1 and SYNTHETIC_FULL_V1
contract_ids: CTR-001-CTR-044
component_ids: OPS-EVIDENCE; OPS-PLATFORM
journey_ids: J-01-J-27
risk_ids: R-01-R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Wait for the immutable automatic exact-expires_at cutover of the BGOW-001.128 FULL run context without delaying, backdating or extending it. From a fresh isolated observer with no run private key, workload mTLS, dynamic upstream or control-plane access, generate the static and GONE roots through the frozen public DNS/TLS static edge of the demo domain, retrieve by digest the self-contained purge and non-resurrection root exported by the sealed controller closure through its one-shot create-if-absent capability to the teardown evidence store bound by the BGOW-001.128 FULL context, with no external handoff store and verify it entirely offline against the sealed FULL candidate inventory and controller closure, and reverify the release archive fully offline from the caller anchor and the archive bytes. An archive object that is missing, rewritten, truncated, oversize, at a wrong archive path or unreferenced by the index is rejected, and an absent caller external anchor record returns INDETERMINATE rather than a verdict; an archive-supplied bootstrap pin is never substituted for it. Enforce the exact rows, order and cardinality and reuse no clone-fixture bytes.
- [ ] #2 Materialize the schema-valid FULL-profile real-teardown-observation bound to the exact run, source, context, manifest, index and final trust head and to the exact observed root digests, recording each root's immutable URI in that bound teardown evidence store and its digest with at least 180 days of retention. The observation uses the SYNTHETIC_FULL_V1 schema variant, which carries no external handoff store, no physical-IPA member and no reviewer trust set; the observer produces the roots assigned to it by AC#1, while the sealed controller closure produces the purge and non-resurrection root required by AC#1; every root is read back and reverified before it is recorded.
- [ ] #3 The final-review request binds the exact profile, execution overlay, run and source and the SHA-256 of the release manifest, the unsigned index, the index DSSE, the release-binding DSSE and the real-teardown observation, without a future candidate SHA and without a verdict. It uses the FULL-profile final-review-request schema variant, which has no final_reviewer_trust_set member. Exactly and only the two declared files change, both pass their generated schemas and binding checks, and no post-teardown runtime signature or trusted-time refresh is generated.
- [ ] #4 Under DEC-030 the FULL final review is internal and procedural: after committing the exact FINAL candidate, hand the committed request digest and the exact candidate SHA to three fresh native reviewer contexts holding no project state, one per ordered TECHNICAL, SECURITY and PRIVACY scope. Each returns a written assessment that names the exact candidate SHA and request digest it reviewed, its scope and its outcome, labelled synthetic engineering only. No reviewer-held signing key, run-local scope key, FINAL_REVIEW_VERDICT_DSSE_V1 envelope, caller-pinned trust set or external institutional keyholder is generated, imported, required or claimed; a reviewer assessment that does not name the exact candidate SHA, or that reviews a different candidate, is rejected and the review is repeated.
- [ ] #5 The observation, the request, the controller purge export and its capability-destruction receipt, the observer capability-destruction receipt and the three internal scope assessments together cover every applicable control and ACC of both overlays, preserve the exact evidence lineage and label the result synthetic engineering only. Only after all three assessments pass and a fresh exact-candidate review passes may FINAL become Done. Reviewer PASS is a procedural, unauthenticated engineering assessment: no compliance, certification, qualification or production approval is claimed, and the plus-31-day destruction schedule is evidenced by its immutable schedule plus accelerated disposable-clone evidence rather than by waiting for it. Final acceptance verifies the complete selected-profile bijective join from current canonical atomic controls through the accepted FULL control plan and contract readiness to the result index and immutable evidence, including each readiness producer's actual exact-candidate review and Done lineage. A missing or mismatched instance, E2E substitution, incomplete join or self-declared effective READY blocks completion and returns the missing item to its producer.
- [ ] #6 The one owner-run final campaign walkthrough covers every Demo Pending task and each exact pending human-demo AC, with task, candidate, selected profile, run/environment, command and observation in one chronological evidence matrix. It begins after all implementation and RC candidates, automated smoke drives and independent reviews are ready; before INDEX it executes Tier A, Tier B, RC and the task-specific pending demonstrations, recording each task-only Demo Pending-to-Done evidence checkpoint as that demonstration closes. It demonstrates the produced BGOW-001.46 evidence index and completes .46 Done before the immutable horizon. After automatic cutover, the human confirms the actual accepted static/GONE roots, controller purge evidence and offline archive against their recorded digests; the fresh independent reviewer repeats the required demonstrations, including that actual post-teardown observation. No clone fixture substitutes for accepted-run roots, no flow is called PASS before execution, and no intermediate human demo is required. One automated smoke drive reverifies the archive and both committed artifacts fully offline as part of declared verification; it complements but does not replace the human observation or independent reviewer repeat.
- [ ] #7 The SECURITY assessment explicitly reviews the accepted OPS-IAM THREAT_MODEL.md and the applicable negative-security report at the exact final candidate. For the 9 IAM-6 threat-model rows BGOW-001.150 assigns here ("reviewed OPS-IAM threat model and applicable negative-security report"), the manager records one BGOW-001.150 IAM deferral staging: record with result STAGED that binds that assessment, the final-review request and the teardown observation; it passes staged-engineering validation before Demo Pending. After the final walkthrough, the Done Final Summary preserves it and appends the corresponding IAM deferral settlement: record with result SETTLED, which passes simulated-Done validation. It adds no file to the two-file FINAL candidate.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
After BGOW-001.46 is accepted and before the horizon, prepare only non-mutating observation inputs and recheck the preflight receipts and the BGOW-001.128 teardown evidence-store binding. Let the automatic exact-horizon cutover run. From a fresh public client generate the static and GONE roots only through the frozen edge of the demo domain. Retrieve by digest, from the BGOW-001.128-bound teardown evidence store, the purge root the sealed controller closure exported, verify it offline against the candidate controller closure, the sealed FULL inventory, the complete receipts, the deadlines, non-resurrection and destroyed internal access, and reverify the archive fully offline. Never reuse clone fixture bytes. Read back and reverify every observer-produced root, destroy the upload capability and record its receipt, and record the immutable URI and digest of every root. Commit exactly the FULL-profile real-teardown observation plus the FULL-profile final-review request bound to those digests and to the accepted RC and index digests. Then hand the committed request digest and the exact candidate SHA to three fresh native reviewer contexts for the ordered TECHNICAL, SECURITY and PRIVACY scopes and record their written assessments, each naming the exact candidate SHA it reviewed and labelled synthetic engineering only. Generate no reviewer key, no verdict envelope and no post-teardown runtime signature or trusted-time refresh. An unavailable teardown evidence store, a missed or partial teardown, an inventory or controller mismatch, an undestroyed capability, a purge failure or an assessment bound to a different candidate returns Rework or a new run. In the final exact-candidate assessment reverify the complete canonical-control/control-plan/contract-readiness/result-index/immutable-evidence join for the selected FULL profile using the frozen accepted .144 FULL control-plan instance, the final accepted FULL readiness lineage and .46 bindings, including actual independent review and Done lineage. Record missing or misbound upstream evidence as an unresolved producer item; do not create it in the two-file final candidate.

This is the terminal phase of the same final campaign walkthrough: after .46 is Done and the exact horizon cutover completes, the human confirms the actual fresh-observer static/GONE roots, controller purge export and offline archive against the recorded digests; the independent reviewer repeats the observation. Until that phase closes this task stays Demo Pending, and no clone fixture substitutes for actual accepted-run roots.

The .47 OPS-IAM carrier is staged with result STAGED in the Demo Pending summary, then the Done checkpoint after the post-teardown final-demo phase appends its SETTLED form without changing the two-file candidate or actual-root evidence.

Run one automated smoke drive to reverify the archive and both committed artifacts fully offline; it is declared verification and does not replace the human observation or independent reviewer repeat.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Planning state (Run 2). Re-planned under DEC-030 after the SYNTHETIC_FULL_V1 canon batch; the Run 1 blocked-state analysis below is historical and its missing producers are addressed by the Run 2 tasks this task depends on.

### Historical Run 1 SYNTHETIC_E2E_V1 analysis — superseded, not current acceptance

The block below is the Run 1 blocked-state analysis of this task, kept verbatim as history. Its three-external-keyholder, verdict-envelope, external handoff-store and BGOW-001.50 requirements are superseded for SYNTHETIC_FULL_V1 by the final_review_delta of baseline/test-profiles/synthetic-full-v1.yaml (lines 101-108: fresh native reviewer contexts, external_institutional_keyholders NOT_REQUIRED) and DEC-030; it is not current acceptance.

```text
Status: Blocked. Not attempted; blocked on inputs that cannot exist in this
sealed offline environment, verified against the committed G1 schema rather than
assumed.

AC#2 requires the final-review request to pass its G1 schema. That schema,
packages/contracts/generated/evidence/final-review-request-v1.schema.json,
declares additionalProperties: false and requires fourteen fields. Eight of them
cannot be produced here:

  run_id                            accepted BGOW-001.50 run context (absent)
  source_commit                     accepted release identity
  release_manifest_digest           an externally built release manifest
  evidence_index_payload_digest     BGOW-001.46 (Blocked)
  evidence_index_dsse_digest        BGOW-001.46 (Blocked)
  release_binding_dsse_digest       BGOW-001.46 (Blocked)
  real_teardown_observation_digest  a real teardown observation
  final_reviewer_trust_set_sha256   the caller-pinned external trust set

Because additionalProperties is false, there is no representable unresolved or
partial variant of this artefact: a schema-valid request cannot exist without
those digests, and inventing them would be fabrication.

AC#1 additionally requires waiting for the immutable BGOW-001.50 exact-expires_at
cutover and observing it from a fresh isolated observer through a frozen public
DNS/TLS static edge, plus an external handoff store. No such cutover, edge or
store exists here.

AC#3 requires exactly one FINAL_REVIEW_VERDICT_DSSE_V1 per ordered PRIVACY,
SECURITY and TECHNICAL scope, each carrying an Ed25519 signature whose keyid,
SPKI and reviewer institutional role resolve through the caller-pinned trust set.
The Implementation Plan states reviewer private keys must never be imported.
These are signatures by three external parties; they cannot be produced by this
project at all, and manufacturing them would be forging review verdicts.

Missing producers, exactly: everything BGOW-001.46 lacks; a real BGOW-001.50
horizon cutover and its controller-exported purge root; a frozen public static
edge and external handoff store; and three external keyholders able to issue
PRIVACY, SECURITY and TECHNICAL verdict envelopes.
```

P16 F7 final-consumer handoff: verify the canonical final-completion join over accepted FULL readiness/control-plan evidence and .46 index bindings. The final candidate remains exactly its two declared observation/request files, with no upstream evidence fabrication or new external keyholder requirement.

P19 final-consumer handoff supersedes the P16 control-plan producer reference: verify the accepted BGOW-001.144 FULL control-plan and execution evidence through the BGOW-001.46 index.

P20 final join verifies the frozen BGOW-001.144 control plan and the final BGOW-001.137 readiness lineage through the exact BGOW-001.46 index bindings.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
<!-- SECTION:FINAL_SUMMARY:END -->
