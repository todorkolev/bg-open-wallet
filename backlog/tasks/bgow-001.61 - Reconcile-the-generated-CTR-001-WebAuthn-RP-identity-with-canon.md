---
id: BGOW-001.61
title: Reconcile the generated CTR-001 WebAuthn RP identity with canon
status: Done
assignee: []
updated_date: '2026-08-11 23:45'
created_date: '2026-08-11 18:14'
labels:
  - feature
  - implementation
  - contracts
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/components/app-selfcare.md
  - docs/components/svc-wp.md
  - docs/governance/decisions/DEC-029.md
modified_files:
  - packages/contracts
  - scripts/contracts
  - packages/testkit/onboarding
parent_task_id: BGOW-001
type: task
ordinal: 61000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: make the generated CTR-001 wallet-provider contract state the WebAuthn RP identity canon actually fixes, so a task required to observe schema-fixed values against canonical literals can proceed.
requirement_ids: SRV-001
acceptance_ids: ACC-003
contract_ids: CTR-001
component_ids: PKG-CONTRACTS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The generated CTR-001 wallet-provider contract fixes the WebAuthn RP identity to the value canon states, and every artefact derived from it agrees: model, wire schema, fragment digests, fixtures and examples
- [x] #2 The reconciliation is derived from canon rather than asserted: the accepted value is traced to its canonical statements, and CTR-024, which covers the same holder authentication against the same component, continues to state the identical identity
- [x] #3 Every other CTR-001 field, digest and consumer artefact is unchanged, shown by a diff limited to the WebAuthn identity and the digests that necessarily follow from it
- [x] #4 Changing the accepted value away from canon makes contract verification fail by name, and restoring it makes it pass
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Trace the WebAuthn RP identity to its canonical statements, then correct the CTR-001 wallet-provider contract model and regenerate every artefact derived from it so model, wire schema, fragment digests, fixtures and examples agree. Keep the change confined to that identity and the digests that necessarily follow, and prove the accepted value is load-bearing by changing it away from canon, requiring contract verification to fail by name, and restoring it.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 6
Worker branch: codex/bgow-001-61-attempt-6
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Scope correction after attempt 1

Attempt 1 confirmed the canon reading and then refused, correctly, because the
fix cannot be made within the scope I first declared. The wrong literal is not
authored in the generated package at all:

- `scripts/contracts/domain_specs.py:80` is the generator's model source and
  hard-codes `("webauthn_rp_id", "enum:wallet.bg-open-wallet.test")` on the
  `activate_unit` message.
- `scripts/contracts/foundation.py:3768` builds the fixture payload with
  `webauthn_origin = "https://wallet.bg-open-wallet.test/webauthn"`.
- `scripts/contracts/foundation.py:6760` semantically requires the old RP ID and
  origin.
- `scripts/contracts/foundation.py:29749` rejects a package-only correction as
  generated output drift, so editing the generated files alone cannot pass.

Scope is therefore widened by `scripts/contracts`. This is the same shape as the
three earlier widenings — a Done foundational task owning an artefact a later
task must change — and BGOW-001.02 recorded that remedy in its own plan.

Canon confirmed at attempt 1: `DEC-029.md:69` gives RP ID
`selfcare.bg-open-wallet.test` with the single origin
`https://selfcare.bg-open-wallet.test`; the profile repeats both at
`holder_account.webauthn`; `app-selfcare.md:86` repeats them again;
`docs/components/svc-wp.md` states no WebAuthn RP identity of its own; and
CTR-024 already fixes this identity in both its schema and its fixture.

## Second scope correction, after attempt 2

Attempt 2 produced a correct candidate and could not pass the declared gate. The
committed-input integrity check reports `digest-corrupt` for
`contract-fixtures.json` and `contract-model.json`, because their published pins
live outside the scope it had:
`packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json`,
`packages/testkit/onboarding/manifests/contract-schema-set-v1.json`,
`packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json`,
`packages/testkit/onboarding/reference-traces/contract-readiness-candidate-results-v1.json`
and `packages/contracts/readiness/synthetic-e2e-v1.json`.

A G1 contract cannot change without its G2 published pins changing, so scope is
widened by `packages/contracts/readiness` and `packages/testkit/onboarding`.
Update only the pins that correspond to the CTR-001 artefacts this task changes.

**Separate finding, not for this task.** A full regeneration also rewrites
CTR-004 and policy outputs that are clean at this base, so the committed
generated artefacts and the current generator already disagree for contracts this
task does not touch. That drift is pre-existing and must be recorded and owned
separately rather than absorbed here — accepting it would make this diff
something other than a CTR-001 correction.

Attempt 2's load-bearing proof is accepted and need not be redone: the named test
`Ctr001WebAuthnIdentityTests.test_ctr001_webauthn_identity_matches_canon_and_ctr024`
passed on the candidate, failed by name reporting mutated `wallet…` against
canonical `selfcare…` when the single authored RP-ID constant was changed and all
540 outputs regenerated, and passed again on restore.

## Faults from review 1, and the final scope

Review confirmed the central reading: canon fixes RP ID
`selfcare.bg-open-wallet.test` and sole origin
`https://selfcare.bg-open-wallet.test`, no canonical statement gives activation
another RP, **the original `wallet…` literal was wrong and the corrected
`selfcare…` value is right**. Three faults remain.

**1. BLOCKING — the origin contradicts canon, and the test cannot detect it.**
`domain_specs.py:13` invents a `/webauthn` path, producing
`https://selfcare.bg-open-wallet.test/webauthn`, and that path appears nowhere in
`docs/` or `baseline/`. A WebAuthn origin is scheme, host and port; canon names
exactly `https://selfcare.bg-open-wallet.test`. Worse, `test_foundation.py:2738`
compares canon to `SYNTHETIC_WEBAUTHN_ORIGIN` but compares the generated output
to `SYNTHETIC_WEBAUTHN_CEREMONY_URL`, so it never proves the output origin equals
canon and the wrong committed state passes. **That is the answer-channel defect
inside the very test meant to prove the fix** — the twenty-third occurrence. The
test must compare generated output to canon directly. CTR-024 carries the same
unsupported path, so the shared constant fixes both.

**2. BLOCKING — the generated closure was not fully regenerated.**
`contract-readiness-vectors-v1.json` retains parent hashes for all 13 changed
activation cases — `ctr-001-message-activate-unit` still reads `4ebe9d…` while the
committed fixture bytes hash to `5c9461…` — so
`contract-readiness-candidate-results-v1.json` records a stale
`case_results_sha256=5e2d06…` against a regenerated `a68e20…`. Full regeneration
also rewrites five CTR-001 rows and proofs in
`packages/contracts/meta/v1/invariant-ledger.json`, which was outside scope.

**3. BLOCKING — the generator digest is false.**
`foundation-reproducibility-v1.json` pins `generator_sha256=098580…` while the
committed authored sources compose to `5f41f5…`. The other 27 direct CTR-001 file
pins recomputed correctly.

**Final scope.** Correcting one G1 literal ripples through the whole generated
closure, and widening it one directory per attempt has now cost three. Scope is
`packages/contracts`, `scripts/contracts` and `packages/testkit/onboarding`. The
diff must still remain a CTR-001 and CTR-024 identity correction in content:
CTR-004 and the policy outputs stay byte-identical, and the pre-existing
generator drift there stays unabsorbed and separately owned.

## Fault from review 2

**BLOCKING — a readiness row mixes two CTR-004 versions.**
`packages/contracts/readiness/synthetic-e2e-v1.json` records
`artifact_sha256=ef0fc093…` and `compatibility_evidence_sha256=c698e496…`, which
are the freshly generated CTR-004 values, while the candidate restored the parent
CTR-004 tree and set the rest of that row from the restored version. The
committed `contract-profile.json` hashes to `dee6217c…` and `compatibility.json`
to `1d38007a…`. Every pin must digest the committed bytes, so those two must take
the restored values.

**The question this attempt was asked, answered.** Fresh generation does **not**
reproduce the committed tree globally: it changes 19 files — five CTR-004
outputs, eight policy outputs and six downstream closure and consumer files. The
CTR-001 and CTR-024 outputs are generator-exact, but the repository is not a
clean global generated closure. That is the pre-existing drift already recorded
as a separate finding, now measured. It is not this task's to absorb, and the
remedy here is only to make the row consistent with the bytes actually committed.

What review 2 confirmed: both CTR-001 and CTR-024 use RP ID
`selfcare.bg-open-wallet.test` and the exact origin
`https://selfcare.bg-open-wallet.test` with no path; **the test now derives its
expected values directly from the canonical profile**, and mutating the canonical
origin assertion failed by name, adding `/webauthn` to the generator failed by
name, and restoration passed; all 13 changed activation case hashes and
`case_results_sha256` recompute correctly; the generator composite recomputes to
the pinned value; all 539 direct reproducibility-manifest output pins match the
committed bytes; CTR-024 changed only its origin and consequential digests;
CTR-004 and policy tree IDs equal the parent's; and the declared command and
`make verify` both pass.

## Fault from review 3

**BLOCKING — the same mixed-version defect, one edge downstream.**
`packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json` records
`35a6c0a7…` for `packages/contracts/readiness/synthetic-e2e-v1.json`, while the
committed bytes hash to `42704c5e…`. The pin describes freshly generated
readiness state rather than the state actually committed. Of all 539
reproducibility output pins it is the only mismatch, and review found it by
recomputing rather than by reading the candidate's audit.

**Root cause, so this stops recurring.** Generating in full and then restoring
CTR-004 and policy leaves every pin that transitively covers a restored artefact
describing the generated version instead. Fixing named pins one at a time walks
the defect one edge further down the digest graph each round — three rounds so
far. Recompute the **transitive closure** of pins in dependency order from the
committed bytes: leaves first, then every pin that covers them, until no pin
describes anything other than what is committed.

What review 3 confirmed: all 308 readiness digest fields recompute, with the
corrected CTR-004 pins at `dee6217c…` and `1d38007a…`; the generator composite,
both scenario pins, the 13 activation cases and `case_results_sha256=d25a47dd…`
all recompute; CTR-001 and CTR-024 carry the exact canonical RP ID and origin
with no path, and are byte-exact generator output; **the named regression passes
unmodified, fails by name when the canonical comparison is changed, fails by name
when the generated origin is changed, and passes on restore, comparing generated
values directly with parsed canon**; CTR-004 tree `ea79d363…` and policy tree
`e014e2af…` are identical to the parent; the known 19-file drift was correctly
not raised; and the declared command and `make verify` both pass.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 6
Assigned base: e40ef9f5ac78278d2151a05feeb415879a1d081f
Candidate commit: 618f224858f2206bb9e7c19d68f55af1d35f4973
Reviewed candidate: 618f224858f2206bb9e7c19d68f55af1d35f4973
Review verdict: PASS
Verification result: PASS
Integration commit: 618f224858f2206bb9e7c19d68f55af1d35f4973
<!-- SECTION:SUMMARY:END -->
