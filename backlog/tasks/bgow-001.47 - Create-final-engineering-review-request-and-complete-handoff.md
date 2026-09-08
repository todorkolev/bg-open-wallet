---
id: BGOW-001.47
title: Create final engineering review request and complete handoff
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

Outcome: observe and bind the immutable real-run teardown after accepted RC/index completion, create the exact final-review request over source, manifest, evidence-index artifacts and teardown observation, then obtain distinct external privacy, security and technical verdicts before final engineering handoff.
requirement_ids: GOV-004; SUP-001
acceptance_ids: ACC-001–ACC-070
control_ids: all canonical atomic controls applicable to SYNTHETIC_E2E_V1
contract_ids: CTR-001–CTR-044
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Wait for the immutable automatic BGOW-001.50 exact-expires_at cutover without delaying, backdating or extending it. From a fresh isolated observer, generate only the static and GONE roots through the frozen public DNS/TLS static edge with no run private key, workload mTLS, dynamic upstream or control plane; obtain the BGOW-001.50 controller-exported self-contained purge/non-resurrection root from the external handoff store and verify it entirely offline against the sealed candidate inventory/controller closure; reverify the release archive fully offline from caller anchor and archive bytes, rejecting any archive object that is missing, rewritten, truncated, oversize, at a wrong archive path or unreferenced by the index, and returning INDETERMINATE rather than a verdict when the caller external anchor record is absent, never substituting an archive-supplied bootstrap pin for it. Enforce exact rows/order/cardinality and no clone-fixture reuse. Export the three observer-produced roots through a separate create-if-absent type/digest-bounded capability, read back and reverify them, destroy that capability, record all immutable root URI+digests with minimum 180-day retention, then materialize schema-valid real-teardown-observation.json bound to exact run/source/context/manifest/index/final trust head and all four exact root digests.
- [ ] #2 The final-review request binds exact profile/overlay/run/source and SHA-256 of release manifest, unsigned index, index DSSE, release-binding DSSE, real-teardown observation and the accepted final-reviewer trust set from the context/caller pin, without future candidate SHA or verdict. Exactly and only the two declared files change, both pass their G1 schemas and binding checks, and no post-teardown runtime signature or trusted-time refresh is generated.
- [ ] #3 Under DEC-030 the final review of the SYNTHETIC_FULL_V1 overlay is internal: the trust set pinned out of band by the manager holds exactly three run-local synthetic scope keys (PRIVACY, SECURITY, TECHNICAL), each generated for this run outside Git, Compose, the manager runtime, OPS-KEYS and run history, and each held by one fresh native reviewer context that reviews the exact FINAL candidate. After committing the exact FINAL candidate, hand the exact request digest/candidate to the three reviewer contexts and obtain exactly one current FINAL_REVIEW_VERDICT_DSSE_V1 per ordered PRIVACY, SECURITY and TECHNICAL scope, each with one Ed25519 signature whose keyid/SPKI/scope resolves only through the matching row of the pinned trust set and whose payload binds exact request, candidate, run, scope and outcome, labelled synthetic engineering only. Runtime/run/OPS-KEYS/evidence-dsse-signer keys, shared or cross-scope keys, missing/extra/duplicate/stale/superseded/wrong-interval/wrong-pin/different-candidate envelopes and FAIL reject; no external institutional keyholder is claimed or required.
- [ ] #4 The observation, request, pinned trust set, controller purge export and upload-capability destruction receipt, observer upload-capability destruction receipt, three internal specialist verdicts and task-local handoff cover every applicable control/ACC of both overlays, preserve exact evidence lineage and label the result synthetic engineering only. Current means the latest non-superseded valid envelope for the exact request/scope/candidate under that trust set, not a runtime time refresh. Real plus-31-day destruction is not a completion wait: immutable schedule plus accelerated disposable-clone evidence is required. Only after all PASS and a fresh exact-candidate review may FINAL become Done; no compliance/certification/production approval is claimed.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
After .46 is accepted and before the horizon, prepare only non-mutating real-observation inputs, a separate three-object write-once external-handoff capability and recheck the manager-pinned run-local trust-set bytes plus preflight receipts/handoff readiness. Let the automatic exact-horizon cutover run. From a fresh public client generate static/GONE roots only through the frozen edge of the demo domain. Retrieve and digest-check the self-contained BGOW-001.50 controller purge root, then verify it offline against the candidate controller closure, sealed inventory, complete receipts, deadlines, nonresurrection and destroyed internal access. Reverify the archive fully offline. Never reuse clone fixture bytes. Canonicalize and create-if-absent the three observer roots at their digest paths, read them back through the untrusted GET path, reverify, destroy the upload capability and record its receipt; record immutable URI+digest for all four roots. Commit exactly real-teardown-observation.json plus the final-review request bound to those four digests, accepted RC/index digests and trust-set digest. Then hand the committed request/candidate to three fresh native reviewer contexts (PRIVACY, SECURITY, TECHNICAL) holding the run-local synthetic scope keys DEC-030 admits, offline-verify one scope-specific FINAL_REVIEW_VERDICT_DSSE_V1 each against the pin, record immutable verdict evidence URIs/digests and complete handoff labelled synthetic engineering only. Never import reviewer private keys into the run or use a post-teardown run key/trusted-time endpoint; unavailable handoff, missed/partial teardown, inventory/controller mismatch, undestroyed capability or purge failure returns Rework/new run.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Planning state (Run 2). Re-planned under DEC-030 after the SYNTHETIC_FULL_V1 canon batch; the Run 1 blocked-state analysis below is historical and its missing producers are addressed by the Run 2 tasks this task depends on.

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
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
<!-- SECTION:FINAL_SUMMARY:END -->
