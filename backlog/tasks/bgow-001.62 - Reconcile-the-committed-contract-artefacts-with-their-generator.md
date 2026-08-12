---
id: BGOW-001.62
title: Reconcile the committed contract artefacts with their generator
status: Done
assignee: []
updated_date: '2026-08-12 17:58'
created_date: '2026-08-12 00:59'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.61
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/delivery/quality-gates.md
modified_files:
  - packages/contracts
  - packages/policy-model
  - scripts/contracts
  - packages/testkit/onboarding
parent_task_id: BGOW-001
type: task
ordinal: 62000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make a fresh generation reproduce the committed contract tree exactly, so the repository is a clean generated closure and no later task discovers the divergence mid-attempt.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-CONTRACTS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A fresh run of the contract generator over the committed authored sources reproduces every committed generated artefact byte-for-byte, with no file left differing
- [x] #2 For each of the nineteen files that currently differ, the cause is established and stated: whether the committed artefact was hand-edited away from its source, or the authored source changed without regeneration, because the remedy differs
- [x] #3 Where a committed artefact carries a value canon requires and the generator does not produce, the authored source is corrected rather than the artefact, so the value survives the next regeneration
- [x] #4 Every pin covering a changed artefact is recomputed in dependency order to a fixed point, and a second full recomputation proposes no further change
- [x] #5 A drift check fails by name when any committed generated artefact differs from what the generator produces, and passes when they agree
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Establish, for each committed generated artefact that a fresh generation rewrites, whether the artefact was hand-edited away from its source or the source changed without regeneration, and record the answer per file because the remedy differs. Correct the authored source wherever canon requires a value the generator does not produce, so the value survives regeneration rather than being reapplied by hand. Then regenerate, recompute every covering pin in dependency order to a fixed point, and add a drift check that fails by name whenever a committed artefact differs from what the generator produces.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-62-attempt-2
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Scope correction after attempt 1

Attempt 1 completed the whole reconciliation, obtained every required proof, and
then correctly refused to commit because the fix needs `packages/policy-model`,
which the scope I declared did not include. Scope is widened by that one path.

**The diagnosis, which is the deliverable that mattered.**

- The CTR-004 `assurance_claim` was a hand edit to the generated package. Canon
  requires it: `SRV-026-C03` at `docs/requirements/services.md:47` states that an
  active `synthetic-proofing-v1` returns a deterministic normalised outcome with
  `assurance_claim: SYNTHETIC_ONLY`. So the remedy is to add the field to
  `scripts/contracts/domain_specs.py`, **not** to remove it from the artefacts.
- The eight policy files were left stale by `618f2248`, BGOW-001.61's own
  integration: it changed holder-selfcare and wallet-provider source and schema
  material while leaving the policy consumers pinned to the old digests.
- Six downstream consumers are stale in consequence: the invariant ledger, the
  readiness set, both testkit manifests and both reference traces.
- **Two further stale consumers exist beyond the nineteen this task was written
  around** — `active-local-profile-reference-resource-set-v1.json` and
  `active-local-profile-reference-v1.json`. The count of nineteen was an estimate
  from BGOW-001.61's measurement, not a cap; the criterion is that a fresh
  generation reproduces the committed tree, whatever the file count turns out to
  be.

**Proofs already obtained on the uncommitted reconciliation**, to be reproduced on
the candidate rather than redone from scratch: two complete recomputations giving
the identical closure checksum `bf2435ebd109…` with the second proposing nothing;
`foundation.py check` reporting `validated 540 deterministic foundation files`;
altering CTR-004's committed schema failing by exact name with
`generated output drift: packages/contracts/identity-proofing-result/v1/contract.schema.json`;
restoration passing; and the declared command passing.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 6ceda612c0179713ac57faf7a46905876dfc9aa2
Candidate commit: f05592ec8c52310732e250782d08e429551e6d95
Reviewed candidate: f05592ec8c52310732e250782d08e429551e6d95
Review verdict: PASS
Verification result: PASS
Integration commit: f05592ec8c52310732e250782d08e429551e6d95
<!-- SECTION:SUMMARY:END -->
