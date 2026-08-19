---
id: BGOW-001.23
title: Implement immutable typed synthetic evidence runtime
status: In Progress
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

Outcome: deliver OPS-EVIDENCE as a typed public digest-evidence producer, exactly two narrow encrypted protected-object classes and an immutable superseding batch store with exact signature, supersession, lineage and retention rules, without creating the later canonical INDEX artefacts. Offline final-review verification tooling is BGOW-001.66.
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
- [ ] #4 Generic evidence batches retain exact signature, supersession, lineage and retention rules
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->


## Manager decision: this task was split, and how

BGOW-001.23 as written carried six acceptance criteria spanning independent
deliverables. Dispatching it whole risked repeating BGOW-001.25, which took eleven
attempts because each review found a new class in newly written code.

**Executed 2026-08-18: two tasks, not four.** An earlier note here recommended a
four-way split (runtime / batch rules / schema tooling / keyholder verifier). That
was revised on two findings:

- **`docs/delivery/work-packages.md` names `.23` by ID**, twice (`:161`, `:203`).
  Every deliverable moved to a new ID makes a canon sentence false, so the number
  of new IDs is not free. The `:203` sentence is corrected in the same commit that
  created BGOW-001.66; `:161` still correctly describes the per-object protected
  store, which stays here.
- **The generic batch rules are not separable in practice.** They operate on the
  same store, the same component and the same threat model as the runtime;
  splitting them off would produce a task that cannot be verified without standing
  up this runtime first.

**The seam that was used:** this task has keys, state and run scope; BGOW-001.66
has none of the three. Canon states it directly — the criteria moved there require
"no runtime, run, OPS-KEYS or evidence-dsse-signer use", the literal opposite of
this component's requirements.

**What moved to BGOW-001.66:** the second half of the original AC #4 (G1
final-reviewer-trust-set and `FINAL_REVIEW_VERDICT_DSSE_V1` schema validation), the
original AC #5 (producer/validator detection tooling) and the original AC #6 (the
`final-review-keyholder-challenge-proof-v1` offline verifier). BGOW-001.66 is a
declared dependency of BGOW-001.50, which consumes that verifier, and of the
release-candidate gate.

**What stayed here:** AC #1–#3 unchanged, and AC #4 narrowed to the generic
evidence batch rules alone.

Any new component still needs `settings.gradle.kts` plus the pinned Gradle
entries — the omission already found on BGOW-001.16 and BGOW-001.25.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement typed public-evidence schemas and Kotlin producer/validator services, immutable superseding batches and retention reconciliation. Add the isolated two-class protected store with per-object authenticated encryption, typed wrapping, purpose-bound mTLS, constant no-oracle public behavior, exact deletion/crypto-erasure receipts and restart/restore/leakage negatives. Retain exact signature, supersession, lineage and retention rules for generic evidence batches. Exercise mutation, stale-lineage, cross-class, cache/temp/backup/export/hold and key-reuse negatives in Docker; leave INDEX and FINAL files absent. The offline final-review trust-set, FINAL_REVIEW_VERDICT_DSSE_V1 and keyholder-challenge verification tooling is not implemented here; it is BGOW-001.66.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-23-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
