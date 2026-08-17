---
id: BGOW-001.23
title: Implement immutable typed synthetic evidence runtime
status: To Do
assignee: []
created_date: '2026-07-22 09:07'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.07
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/data-and-events.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-evidence.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/evidence
  - integration/control-plane/observability-evidence
parent_task_id: BGOW-001
type: task
ordinal: 8500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-EVIDENCE as a typed public digest-evidence producer, exactly two narrow encrypted protected-object classes, immutable superseding batch store and pre-RC validator for both run evidence and external final-review verdicts, without creating the later canonical INDEX artefacts.
requirement_ids: DAT-001; DAT-003; GOV-004; SRV-012; SRV-028; SRV-030; SRV-032; SRV-033
control_ids: DAT-001-C07; DAT-003-C01–C05; SRV-012-C01–C04; SRV-028-C01–C03; SRV-030-C03–C05; SRV-032-C01–C04; SRV-033-C01–C05
acceptance_ids: ACC-013–ACC-014; ACC-019; ACC-026; ACC-032–ACC-033; ACC-035; ACC-038; ACC-040–ACC-043; ACC-050; ACC-057–ACC-058; ACC-061–ACC-065; ACC-068–ACC-070
contract_ids: CTR-038; CTR-041–CTR-042
component_ids: OPS-EVIDENCE
journey_ids: J-20; J-22; J-26–J-27
risk_ids: R-11; R-18; R-21–R-28
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->

- [ ] #1 Public evidence accepts only schema-allowed SHA-256 digests, typed outcomes and non-identity metadata and rejects raw credentials, presentations, documents, tokens, identity indexes and secrets. A separate protected namespace accepts exactly two classes: the physical iOS IPA and the Apple trust-review workforce identity mapping; every other raw or identity-bearing class rejects.
- [ ] #2 Each protected object uses a fresh AES-256-GCM DEK wrapped through typed OPS-KEYS custody, exact run/digest/purpose-bound runner or reviewer SPIFFE mTLS, constant public not-found behavior and private,no-store responses. Plaintext/private values never enter logs, public object paths, archive, cache, temp, backup, export or hold, and restart/restore cannot recreate them.
- [ ] #3 Physical IPA deletion plus crypto-erasure occurs at the exact later of teardown+31d and last manifest expiry; the reviewer mapping expires and crypto-erases at 180 days. Immutable receipts prove object/ciphertext/wrapped-DEK deletion without retaining the protected value, and early/late/partial deletion, stale capability, cross-purpose access and recovery all fail closed.
- [ ] #4 Generic evidence batches retain exact signature, supersession, lineage and retention rules. Separately, pre-RC tooling validates the G1 final-reviewer-trust-set and FINAL_REVIEW_VERDICT_DSSE_V1 schemas: exactly three scope-specific pairwise-distinct caller-pinned out-of-run Ed25519 identities/keys, exactly one signature per envelope, exact request/candidate/scope binding and no runtime, run, OPS-KEYS or evidence-dsse-signer use.
- [ ] #5 Producer and validator tooling detects missing, extra, duplicate, stale, superseded, mutated, wrong-profile/run/candidate/scope/key/interval/pin and unaccepted lineage without fabricating success. It can later supply inputs for INDEX, release binding and FINAL handoff but writes none of the controlled derived canonical artefacts.
- [ ] #6 Implement the final-review-keyholder-challenge-proof-v1 offline verifier used by .50: verify the duplicate-free exact JCS signed projection with distinct reserved_run_start, reserved_expires_at and five-minute proof expires_at; require the reserved horizon to equal the later bootstrap/context, caller-pinned trust-set/run/scope/reviewer/key binding, matching-row direct Ed25519 signature, 32-byte one-use nonce, proof interval wholly inside row validity, exactly three ordered PASS proofs and verification, bootstrap signing, immutable trigger installation, atomic nonce consumption, activation and context-lock write strictly before every proof expires_at. Reject replay, changed horizon, stale/superseded proof, shared/cross-scope/runtime/run/OPS-KEYS key, wrong pin/identity/interval/order/outcome and private-key import.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->


## Manager assessment before dispatch: this task must be split

BGOW-001.23 as written carries six acceptance criteria spanning at least four
independent deliverables. Dispatching it whole would repeat the pattern that made
BGOW-001.25 cost eleven attempts: a scope large enough that each review finds a
new class in newly written code, with no attempt ever converging.

The separable pieces, in dependency order:

**A. The evidence runtime proper — AC #1, #2, #3.** Public and protected
namespaces with typed digests and rejection of raw or identity-bearing classes;
per-object AES-256-GCM DEKs wrapped through typed OPS-KEYS custody with
run/digest/purpose-bound SPIFFE mTLS, constant not-found behaviour and
no-store responses; and the deletion plus crypto-erasure schedule with immutable
receipts. These three are one coherent component and share one threat model.

**B. Generic evidence batch rules — AC #4, first half.** Signature, supersession,
lineage and retention for generic batches. Adjacent to A but a distinct contract.

**C. Pre-RC schema tooling — AC #4 second half, and AC #5.** Validation of the G1
final-reviewer-trust-set and `FINAL_REVIEW_VERDICT_DSSE_V1` schemas, and the
producer/validator tooling that detects missing, extra, duplicate, stale,
superseded, mutated and wrong-binding inputs without fabricating success. This is
offline tooling with no runtime, no run scope and no OPS-KEYS use — explicitly the
opposite of A's requirements, which is a strong signal it does not belong in the
same task.

**D. The `final-review-keyholder-challenge-proof-v1` offline verifier — AC #6.**
Canon itself frames this as "used by BGOW-001.50", so it is a dependency of
another task rather than part of this component. It is also the densest single
criterion here: three ordered PASS proofs, caller-pinned trust-set binding,
32-byte one-use nonces, interval containment, atomic nonce consumption and
ordering constraints against proof expiry.

**Recommended:** keep BGOW-001.23 as **A** only, and create three sibling tasks
for **B**, **C** and **D**, with **D** declared a dependency of BGOW-001.50. Each
new task needs its own `modified_files`, and any new component needs
`settings.gradle.kts` plus the pinned Gradle entries — the omission already found
on BGOW-001.16 and BGOW-001.25. The release-candidate gate task must gain each new
ID as a dependency, as BGOW-001.64 did.

This split is a ledger change and has not been made. It should be executed
deliberately, not folded into an implementation attempt.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement typed public-evidence schemas and Kotlin producer/validator services, immutable superseding batches and retention reconciliation. Add the isolated two-class protected store with per-object authenticated encryption, typed wrapping, purpose-bound mTLS, constant no-oracle public behavior, exact deletion/crypto-erasure receipts and restart/restore/leakage negatives. Implement offline final-review trust-set, exact one-use keyholder-challenge proof and FINAL_REVIEW_VERDICT_DSSE_V1 verification over caller-pinned external Ed25519 keys, exact run/candidate/request/scope lineage, validity and supersession; treat reserved_run_start and reserved_expires_at as signed horizon fields distinct from proof expires_at, require equality to bootstrap/context and require the complete activation transaction before all proof expiries. Explicitly reject every run/runtime signer. Exercise mutation, changed-horizon, stale-lineage, replay, cross-class, cache/temp/backup/export/hold and key-reuse negatives in Docker; leave INDEX and FINAL files absent.
<!-- SECTION:PLAN:END -->
