---
id: BGOW-001.23
title: Implement immutable typed synthetic evidence runtime
status: Done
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
  - settings.gradle.kts
  - integration/control-plane/observability-evidence
parent_task_id: BGOW-001
type: task
ordinal: 8500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-EVIDENCE as a typed public digest-evidence producer and an immutable superseding batch store with exact signature, supersession, lineage and retention rules, without creating the later canonical INDEX artefacts. The two encrypted protected-object classes are BGOW-001.70; offline final-review verification tooling is BGOW-001.66.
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

- [x] #1 Public evidence accepts only schema-allowed SHA-256 digests, typed outcomes and non-identity metadata and rejects raw credentials, presentations, documents, tokens, identity indexes and secrets
- [x] #2 Generic evidence batches retain exact signature, supersession, lineage and retention rules
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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

## Attempt 1 returned BLOCKED, and it was right on both counts

Attempt 1 wrote no code. It reported two scope insufficiencies and proved the
first empirically with a control/mutant pair rather than arguing it.

**Blocker 1 — nothing under `infra/evidence` can execute without
`settings.gradle.kts`.** Control: `run-target.sh dependency-probe` at base, exit 0.
Mutant: add the minimum possible module, `plugins { base }` at
`infra/evidence/build.gradle.kts`, nothing else — exit 1 with
`Settings file … line: 131 → Unregistered Gradle project directories:
infra/evidence`. That is the registration guard BGOW-001.16 built, working exactly
as intended.

`scripts/build/container-entrypoint.sh`'s `stage_gradle_projects` is the sole
route by which anything under a component directory reaches the sealed build, and
it is driven exclusively by `include(...)` lines in `settings.gradle.kts`. The
other ecosystems are worse: npm workspaces are an explicit list in `package.json`,
and `run_go` only runs in `build-logic/go-foundation`. Canon pins the language
anyway — `docs/architecture/implementation-technology-stack.md:77` specifies a
Kotlin evidence service.

Every one of the ten peer tasks that created a Gradle module declared
`settings.gradle.kts`; the two nearest neighbours, BGOW-001.07 and BGOW-001.22,
declared exactly component-dir plus `settings.gradle.kts`. This task's own split
note said the same at line 108. It simply never reached `modified_files` — my
omission. **Fixed: `settings.gradle.kts` is now declared.**

`gradle/libs.versions.toml` and `gradle/verification-metadata.xml` are *not*
needed: `infra/key-management/build.gradle.kts` shows the established pattern of
compiling against the build image's own `kotlin-stdlib` with zero external
coordinates, and SHA-256, AES-256-GCM, ES256 and RFC 8785 JCS are all JDK-only.

**Blocker 2 — AC #2's wrapping custody does not exist.** Canon is exact:
`baseline/test-profiles/onboarding-synthetic-v1.yaml:6452` requires one random
256-bit DEK per object, AES-256-GCM, wrapped **only** by typed OPS-KEYS, and
`docs/components/ops-keys.md:362` names the key `syn-evidence-object-{object}`.
Verified in `infra/key-management`: that entry is a *pattern* key in
`symmetric_and_ephemeral_catalog`, so `provisionStaticCatalogue()` never
materialises it and `authorised()` refuses every pattern ID; the broker's public
surface is `sign`, `mac`, `revoke`, `destroy`, `status`; `OpaqueOperation` declares
`ENCRYPT`/`DECRYPT` with **no method implementing either**, and there is no
wrap/unwrap at all.

Building per-object key custody inside `infra/evidence` would be the hand-built
peer this campaign forbids, and would contradict canon's rule that the typed
OPS-KEYS broker is the sole general cryptographic caller. **Resolved by moving
AC #2 and AC #3 to BGOW-001.70**, which owns `infra/key-management` and delivers
the broker capability together with its only consumer.

## Two dispatch claims I made that were wrong

Recorded because both were load-bearing for a "use these, do not rebuild them"
instruction, and both were checked and refuted by the worker:

- I said the OPS-OBS audit batch path via CTR-036/037/038 was available from
  BGOW-001.07. It is not: `infra/observability/README.md` states "All 84
  obligations are deferred and none is observed" and that no runtime path produces
  or accepts audit DSSE or CTR-038 evidence. Its deferrals are owned by
  BGOW-001.09 and BGOW-001.44.
- I said SPIFFE identity was available from BGOW-001.05/.06 with `infra/iam/`
  built. `infra/iam/` is a Python fixture-contract package with no
  `build.gradle.kts`, absent from `settings.gradle.kts`. The JVM-consumable SPIFFE
  primitive is `WorkloadSvidIssuer`/`WorkloadSvid` in `infra/key-management`.

Both errors came from checking that a path *existed* rather than that the thing
was *consumable*. A pre-dispatch counterpart check must name the consuming symbol,
not the directory.

## Correction before attempt 3: AC #1's protected-namespace sentence moves to BGOW-001.70

Attempt 2 implemented AC #1's first sentence completely and refused its second,
which read: *"A separate protected namespace accepts exactly two classes: the
physical iOS IPA and the Apple trust-review workforce identity mapping; every
other raw or identity-bearing class rejects."*

The refusal was correct. Those are exactly the two objects whose per-object
custody moved to BGOW-001.70, and
`baseline/test-profiles/onboarding-synthetic-v1.yaml:6452` requires every
protected object to be AES-256-GCM encrypted under a per-object DEK wrapped only
by typed OPS-KEYS. A plaintext protected namespace would be non-conforming, so the
admission half cannot ship without the custody half.

**This was my error when narrowing the task.** I removed AC #2 and AC #3 and left
AC #1 whole, without noticing its second sentence belonged to the same deliverable
I had just moved. The sentence now lives in BGOW-001.70 and AC #1 here is the
public-evidence surface alone.

Attempt 3 changes no code. Attempt 2's candidate `30b9c873` is re-committed on the
corrected base so the accepted commit is recorded against criteria it actually
discharges, rather than against criteria edited afterwards to match it.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement typed public-evidence schemas and Kotlin producer/validator services, immutable superseding batches and retention reconciliation. Add the isolated two-class protected store with per-object authenticated encryption, typed wrapping, purpose-bound mTLS, constant no-oracle public behavior, exact deletion/crypto-erasure receipts and restart/restore/leakage negatives. Retain exact signature, supersession, lineage and retention rules for generic evidence batches. Exercise mutation, stale-lineage, cross-class, cache/temp/backup/export/hold and key-reuse negatives in Docker; leave INDEX and FINAL files absent. The offline final-review trust-set, FINAL_REVIEW_VERDICT_DSSE_V1 and keyholder-challenge verification tooling is not implemented here; it is BGOW-001.66.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-23-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: e84108b6a70f2385547291bae25a301b947401be
Candidate commit: 16345e6117d58723b2ac916220c28b65df51c703
Reviewed candidate: 16345e6117d58723b2ac916220c28b65df51c703
Review verdict: PASS
Verification result: PASS
Integration commit: 16345e6117d58723b2ac916220c28b65df51c703
<!-- SECTION:SUMMARY:END -->
