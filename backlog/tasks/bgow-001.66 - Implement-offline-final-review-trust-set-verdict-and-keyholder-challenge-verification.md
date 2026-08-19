---
id: BGOW-001.66
title: >-
  Implement offline final-review trust-set, verdict and keyholder-challenge
  verification
status: In Progress
assignee: []
created_date: '2026-08-18 23:23'
labels:
  - feature
  - implementation
  - security
dependencies:
  - BGOW-001.05
  - BGOW-001.07
  - BGOW-001.22
milestone: m-0
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/components/ops-evidence.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/governance/decisions/DEC-017.md
  - docs/requirements/cross-cutting.md
modified_files:
  - integration/final-review
  - settings.gradle.kts
type: task
parent_task_id: BGOW-001
ordinal: 66000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver the offline pre-RC verification tooling for external final review — trust-set and verdict schema validation, producer/validator detection without fabricated success, and the keyholder-challenge-proof verifier consumed by BGOW-001.50 — with no runtime, no run scope and no OPS-KEYS use.
requirement_ids: GOV-004; SRV-012
acceptance_ids: ACC-026; ACC-033; ACC-041
component_ids: OPS-EVIDENCE
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Pre-RC tooling validates the G1 final-reviewer-trust-set and FINAL_REVIEW_VERDICT_DSSE_V1 schemas: exactly three scope-specific pairwise-distinct caller-pinned out-of-run Ed25519 identities/keys, exactly one signature per envelope, exact request/candidate/scope binding and no runtime, run, OPS-KEYS or evidence-dsse-signer use
- [ ] #2 Producer and validator tooling detects missing, extra, duplicate, stale, superseded, mutated, wrong-profile/run/candidate/scope/key/interval/pin and unaccepted lineage without fabricating success. It can later supply inputs for INDEX, release binding and FINAL handoff but writes none of the controlled derived canonical artefacts
- [ ] #3 Implement the final-review-keyholder-challenge-proof-v1 offline verifier used by .50: verify the duplicate-free exact JCS signed projection with distinct reserved_run_start, reserved_expires_at and five-minute proof expires_at; require the reserved horizon to equal the later bootstrap/context, caller-pinned trust-set/run/scope/reviewer/key binding, matching-row direct Ed25519 signature, 32-byte one-use nonce, proof interval wholly inside row validity, exactly three ordered PASS proofs and verification, bootstrap signing, immutable trigger installation, atomic nonce consumption, activation and context-lock write strictly before every proof expires_at. Reject replay, changed horizon, stale/superseded proof, shared/cross-scope/runtime/run/OPS-KEYS key, wrong pin/identity/interval/order/outcome and private-key import
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Pre-dispatch correction: `settings.gradle.kts` is declared

BGOW-001.23 attempt 1 proved by control/mutant that no file under a component
directory can execute without a `settings.gradle.kts` registration: adding the
minimum possible module, `plugins { base }`, failed the gate at
`settings.gradle.kts` line 131 with `Unregistered Gradle project directories`.
`scripts/build/container-entrypoint.sh`'s `stage_gradle_projects` is the sole route
by which anything under a component directory reaches the sealed build, and it is
driven exclusively by the `include(...)` lines there.

This task declared only `integration/final-review`, the same omission. Fixed before
dispatch rather than after a wasted attempt.

`gradle/libs.versions.toml` and `gradle/verification-metadata.xml` should not be
needed: `infra/evidence` and `infra/key-management` both compile against the build
image's own kotlin-stdlib with zero external coordinates, and Ed25519, SHA-256 and
RFC 8785 JCS are JDK-only. If they turn out to be required, stop and report rather
than widening scope.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement offline verification tooling with no runtime, no run scope and no OPS-KEYS use, so it is testable entirely from committed inputs. Validate the G1 final-reviewer-trust-set and FINAL_REVIEW_VERDICT_DSSE_V1 schemas over caller-pinned external Ed25519 keys, requiring exactly three scope-specific pairwise-distinct identities, exactly one signature per envelope and exact request/candidate/scope binding, and reject every runtime, run, OPS-KEYS or evidence-dsse-signer key. Implement the final-review-keyholder-challenge-proof-v1 verifier over the duplicate-free exact JCS signed projection, treating reserved_run_start and reserved_expires_at as signed horizon fields distinct from proof expires_at, requiring equality to the later bootstrap/context and requiring the complete activation transaction before every proof expiry. Detect missing, extra, duplicate, stale, superseded, mutated and wrong-profile/run/candidate/scope/key/interval/pin inputs and unaccepted lineage without fabricating success, and write none of the controlled derived canonical artefacts. Exercise replay, changed-horizon, stale-lineage, cross-scope, wrong-order and private-key-import negatives.
<!-- SECTION:PLAN:END -->

## Why this task is separate from BGOW-001.23

BGOW-001.23 as written carried six acceptance criteria spanning independent
deliverables. Dispatching it whole risked repeating BGOW-001.25, which took eleven
attempts because each review found a new class in newly written code.

The seam is not arbitrary: **BGOW-001.23 has keys, state and run scope; this task
has none of the three.** Canon says so itself — the criteria moved here require
"no runtime, run, OPS-KEYS or evidence-dsse-signer use", the literal opposite of
the evidence runtime's requirements. Two deliverables whose requirements are
opposites are the natural cut.

The generic evidence batch rules stay with BGOW-001.23 rather than moving here,
because they operate on the same store, the same component and the same threat
model as the runtime; splitting them off would produce a task that cannot be
verified without standing up that runtime first.

`docs/delivery/work-packages.md` is corrected in the same commit to name this task
as the implementer of the caller-pinned external reviewer trust-set and
`FINAL_REVIEW_VERDICT_DSSE_V1` verifier, so canon and the ledger agree.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-66-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
