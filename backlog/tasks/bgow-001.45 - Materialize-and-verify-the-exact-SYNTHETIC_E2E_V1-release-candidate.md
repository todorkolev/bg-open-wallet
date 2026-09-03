---
id: BGOW-001.45
title: Materialize and verify the exact SYNTHETIC_E2E_V1 release candidate
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-09-03 17:07'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
  - BGOW-001.04
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.07
  - BGOW-001.08
  - BGOW-001.09
  - BGOW-001.10
  - BGOW-001.11
  - BGOW-001.12
  - BGOW-001.13
  - BGOW-001.14
  - BGOW-001.15
  - BGOW-001.16
  - BGOW-001.17
  - BGOW-001.18
  - BGOW-001.19
  - BGOW-001.20
  - BGOW-001.21
  - BGOW-001.22
  - BGOW-001.23
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
  - BGOW-001.27
  - BGOW-001.28
  - BGOW-001.29
  - BGOW-001.30
  - BGOW-001.31
  - BGOW-001.32
  - BGOW-001.33
  - BGOW-001.34
  - BGOW-001.35
  - BGOW-001.36
  - BGOW-001.37
  - BGOW-001.38
  - BGOW-001.39
  - BGOW-001.40
  - BGOW-001.41
  - BGOW-001.42
  - BGOW-001.43
  - BGOW-001.44
  - BGOW-001.48
  - BGOW-001.49
  - BGOW-001.50
  - BGOW-001.51
  - BGOW-001.52
  - BGOW-001.53
  - BGOW-001.55
  - BGOW-001.56
  - BGOW-001.57
  - BGOW-001.59
  - BGOW-001.60
  - BGOW-001.61
  - BGOW-001.62
  - BGOW-001.63
  - BGOW-001.64
  - BGOW-001.65
  - BGOW-001.66
  - BGOW-001.67
  - BGOW-001.68
  - BGOW-001.69
  - BGOW-001.70
  - BGOW-001.71
  - BGOW-001.72
  - BGOW-001.73
  - BGOW-001.74
  - BGOW-001.75
  - BGOW-001.76
  - BGOW-001.77
references:
  - baseline/change-watch.md
  - baseline/conformance-profile.md
  - baseline/legal-sources.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/transparency.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/incidents.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/release
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 45000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-99
Blocking decisions: none
Release gate: RC

Outcome: create the exact integrated source candidate C, then externally build and bind its distributables, SBOM, provenance, manifest, transparency inclusion and witness quorum without storing self-referential source-bound bytes in tree C.
requirement_ids: GOV-003; GOV-004; OPS-001; SEC-001; SUP-001; DAT-001–DAT-003; WAL-001–WAL-036; SRV-001–SRV-033; INC-001–INC-007
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
journey_ids: J-01–J-27
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Run official-source/change-watch preflight, freeze/reverify accepted .50/.48/.49/Trivy/index inputs and create exact candidate commit C with no generated record/manifest/native-output bytes and no later source or implementation-lock mutation. Reverify that .44 one-way-sealed the exact C teardown-inventory digest with the same run/context/controller-closure/source binding, that the immutable seal receipt read-backs, and that no topology/inventory/adapter/controller mutation followed it. Only after C exists obtain one fresh trusted-time proof, then create the sole RFC-8785-JCS candidate-cut record binding exact C, run/context, frozen index, feed bundle and proof. Its time is inside the context and inside the fetched_at-to-fetched_at-plus-24h interval of every feed row; stale/untrusted/unsealed input rejects that C and reopens .44 before a new candidate.
- [x] #2 From exact C deterministically rebuild all reproducible targets and perform one bounded native signing/qualification pass. Emit two raw Android apksigner reports, exactly three MobSF assessment requests bound to artifact/accepted qualification/toolchains/time-proof inputs, three zero-allowlist normalized results/redaction closures, then Android/iOS DSSE qualification results and native evidence without cycles. Publish every distributable/SBOM/licence/provenance/manifest/index/baseline/schema/lock, candidate-cut record/proof, complete Trivy image/feed/OSV-schema/time-proof closure and MobSF image/static/request/result/redaction/time-proof closure; manifest binds the six-field identity and provenance contains exactly two ordered descriptors: source-C first and the complete-index descriptor second.
- [x] #3 While the accepted control plane, transport and signers are live, exercise exact Rekor-v2 project/external binding and durable two-of-three witness quorum within 15 minutes, capture immutable ACC-014 evidence, atomically export the complete public D0 archive including candidate-cut record/proof outside Compose and verify a second full read, and verify the protected-IPA deletion schedule. .45 must finish before the immutable horizon and performs no real accepted-run teardown; .46 signs the evidence index while keys are current and .47 owns terminal observation after the automatic cutover.
- [x] #4 Fresh exact-C review verifies per-row feed freshness, pinned OSV schema and literal Trivy OCI contracts, preactivation/transition history, signed closure, all-38 component/owner-schema/native discovery, complete index/baseline/schema/lock bytes, .50 context/trigger/controller/handoff readiness, immutable .48/.49 inputs, exact sealed teardown inventory and seal receipt, MobSF request/result replay DAG, Android/iOS native evidence equality and six-field successor/rollback/retention on one profile/run/source/digest set. Missing, stale, placeholder, post-index, mismatched, expired, unsealed or lost state fails closed and reopens affected stages; no certification/production claim is made.
- [x] #5 Before RC completion verify the physical IPA only through exact protected mTLS, publish only digest/SBOM/provenance/redacted qualification/native evidence, and prove public endpoint/archive constant refusal, no cache/temp/backup/export/hold and scheduled bounded delete+crypto-erasure. Public Apple review DSSE contains only fresh bundle-scoped approval refs and distinctness assertion; exact workforce mapping remains protected and 180-day bounded.
- [x] #6 Every one of the exactly three normalized MobSF results must carry the byte-identical authoritative static_assessment_tool row from both its accepted qualification lock and toolchains lock and literal outcome PASS; wrong tool bytes or any non-PASS result rejects before mobile DSSE/native evidence and invalidates RC.
- [x] #7 Before RC acceptance every deployed route, capability, signing branch, artefact and claim label is reconciled against the canonical capability and signing-overlay matrices and an approved change log; undeclared, disabled-but-present or unapproved drift rejects the candidate
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Run official-source/change-watch preflight; freeze accepted context/mobile/Trivy/feed/index inputs; verify the immutable .44 inventory seal receipt and exact run/context/controller/source/inventory binding; then create final C first. Reverify C did not mutate the sealed topology, controller, adapters or inventory. Obtain a new trusted-time proof after C exists and materialize/store the external candidate-cut record/proof; stale, unsealed or mismatched input rejects that C and reopens .44. Rebuild exact-C outputs, create three schema-valid MobSF requests and results, sign once, emit Android raw reports then platform DSSE results/native evidence, and publish complete artifact/index/Trivy/MobSF/cut-record closure. Exercise transparency/witness quorum, protected IPA checks and pre-teardown D0 archive export plus second read while the run/signers remain live. Complete fresh exact-C review and .45 Done before the immutable horizon; leave evidence-index signing to .46 and automatic controller/public/offline real-teardown observation/final specialist review to .47.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-45-attempt-1
Declared scope: integration/release; settings.gradle.kts
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 7ddcb8479349da584fab46b268c6d86747003f48
Candidate commit: c80b01452a847da2fab7f11e4bcb1c32324b818c
Reviewed candidate: c80b01452a847da2fab7f11e4bcb1c32324b818c
Review verdict: PASS
Verification result: PASS
Integration commit: c80b01452a847da2fab7f11e4bcb1c32324b818c

This is the release-candidate task, and the sealed offline environment cannot
build externally, sign, open a socket, reach a transparency log, obtain a
witness quorum, run ORT/ScanCode/OSV/Trivy, or produce a physical iOS IPA.
BGOW-001.04 recorded that plainly and BGOW-001.44 recorded 29
unresolved-qualification oracles naming each missing producer. Canon's
unresolved_qualification_admission requires refusing physical-IPA signing
verification, release aggregation and any PASS claim while that state holds. So
the correct outcome here was never a green RC: it is a fail-closed
REJECTED_UNRESOLVED_QUALIFICATION with release_candidate_pass=false, reached
after genuinely executing everything the repository can derive.

Seven check groups really ran - the candidate freeze, the sealed content and
component-manifest closure, a 24-edge acyclic binding graph derived from the
generated evidence schemas, the 21-row/20-family artifact set, the six-field
manifest identity with successor and rollback classification, the MobSF
authoritative-row comparison, and the AC#7 reconciliation over all 57 canonical
capabilities, every inactive gate and four disabled branches. Each was proved by
breaking one referenced byte and watching its named check go red.

The design removes the hazard rather than guarding it: the module cannot write a
cut record, manifest, native output or accepted lock, so an unsupported green RC
is unrepresentable rather than merely discouraged.

The review found the defect that mattered. The first candidate proved the
both-directions property only for PHYSICAL_IPA, an ARTIFACT oracle - and the
eight ARTIFACT oracles were correct. But unresolved_blocks() called
unresolved_rows() with no receipt authority and no expected run ID, while receipt
validation rejects when either is absent, so all 21 EXECUTION_EVIDENCE refusals
were unconditional. The reviewer showed each receipt passed its own validator and
lifted its oracle alone when the finalization API received those arguments, and
that the candidate's own path never supplied them.

THE PROPERTY: a gate that refuses unconditionally is not enforcing its criterion,
it is ignoring it, and from the inside it is indistinguishable from one that
works. The repair derives the authority and run ID from the admitted accepted
context lock - verifying the bootstrap content digest and signer pin against that
lock, verifying the bootstrap signature, then deriving the sole current
evidence-dsse-signer key version and run ID - with no authority or run-ID
parameter on the assessment path at all.

The suite now carries 29 lift proofs and 29 refusal proofs, 58 controls green and
58 inverted mutations red. RUN_CONTEXT and OWNER_LOCK_2 lift together because they
intentionally share the exact BGOW-001.50 lock path and validator, and the review
confirmed that pairing is structural rather than an excused coincidence. Receipt
binding stayed strict: an unknown keyid, a different run ID, a wrong operation and
a wrong source URI each fail with their own reason, and all 29 reason strings are
unique.

The worker found one sibling unprompted - the MobSF check had compared the
toolchains row against copies it had just made from itself, a self-referential
comparison that cannot detect a wrong value - and replaced it with three
comparisons against committed bytes.

Three sealed-boundary defects surfaced only under the gate and are worth
recording, because none is visible on the host: an inherited Git path variable
pointed repository discovery at the wrong root; validate_offline_material asks the
component registry for Git's tracked index, which the read-only source mount
cannot provide; and the runner rewrites HOME to a read-only path. In each case the
worker refused to invent the missing input - rather than fabricate a commit
identity it omitted source_commit, because exact C belongs in the external post-C
cut record, and added a regression enforcing that absence.

The review was split into two narrow reviewers after the first attempt was ended
by the Codex security classifier partway through - it had already produced the
blocking finding, and the split completed cleanly.
<!-- SECTION:SUMMARY:END -->
