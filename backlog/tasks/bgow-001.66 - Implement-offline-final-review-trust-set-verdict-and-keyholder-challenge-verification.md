---
id: BGOW-001.66
title: >-
  Implement offline final-review trust-set, verdict and keyholder-challenge
  verification
status: Done
assignee: []
created_date: '2026-08-18 23:23'
updated_date: '2026-08-20 12:21'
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
  - integration/control-plane/final-review
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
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
- [x] #1 Pre-RC tooling validates the G1 final-reviewer-trust-set and FINAL_REVIEW_VERDICT_DSSE_V1 schemas: exactly three scope-specific pairwise-distinct caller-pinned out-of-run Ed25519 identities/keys, exactly one signature per envelope, exact request/candidate/scope binding and no runtime, run, OPS-KEYS or evidence-dsse-signer use
- [x] #2 Producer and validator tooling detects missing, extra, duplicate, stale, superseded, mutated, wrong-profile/run/candidate/scope/key/interval/pin and unaccepted lineage without fabricating success. It can later supply inputs for INDEX, release binding and FINAL handoff but writes none of the controlled derived canonical artefacts
- [x] #3 Implement the final-review-keyholder-challenge-proof-v1 offline verifier used by .50: verify the duplicate-free exact JCS signed projection with distinct reserved_run_start, reserved_expires_at and five-minute proof expires_at; require the reserved horizon to equal the later bootstrap/context, caller-pinned trust-set/run/scope/reviewer/key binding, matching-row direct Ed25519 signature, 32-byte one-use nonce, proof interval wholly inside row validity, exactly three ordered PASS proofs and verification, bootstrap signing, immutable trigger installation, atomic nonce consumption, activation and context-lock write strictly before every proof expires_at. Reject replay, changed horizon, stale/superseded proof, shared/cross-scope/runtime/run/OPS-KEYS key, wrong pin/identity/interval/order/outcome and private-key import
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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

## Attempt 1 is parked behind BGOW-001.71, not abandoned

Attempt 1 produced candidate `3cb9396a71b8b5c4e75dbfec6ba492d486aaa238` on parent
`9fc3a74b`, kept on branch `codex/bgow-001-66-attempt-1`. Its own work is complete:
`:final-review:compileKotlin`, `:compileTestKotlin`, `:finalReviewTest` and
`:check` all ran **inside the sealed build**, 17 tests and the obligation-coverage
check passed, and no `Unregistered Gradle project directories` error appeared — so
the `settings.gradle.kts` registration added before dispatch is correct.

It cannot demonstrate a green declared verification, because the gate aborts
earlier at `:ops-keys:opsKeysTest` on a defect this task did not cause and cannot
reach: four deferrals in `infra/key-management` were orphaned when BGOW-001.23
completed. The worker proved the failure is not its own by re-running `:ops-keys`
with its candidate removed — module directory masked, base `settings.gradle.kts`
mounted over — and obtaining the identical assertion and exit code.

BGOW-001.71 repairs that. This task returns to `To Do` only because the campaign
runs serially and cannot hold two active implementation tasks; the candidate is
preserved. Attempt 2 re-commits the same tree on the post-repair base and runs the
gate that can then reach completion.

**Carry into attempt 2** — attempt 1's own findings, which are not lost:

- Five `internal` factories skipped all validation and were reachable from every
  main source and, through `-Xfriend-paths`, from the tests. Fixed: every result
  type now has a private constructor and one factory starting from raw octets, and
  `StructureTest` fails if an `internal constructor` or `internal companion
  object` reappears. This is the second entry point BGOW-001.23's reviewer
  punctured, found here by the same check.
- A mutation that did not fail: breaking the nonce-reuse check still produced a
  refusal because the scope-slot check masked it with the same reason. Split into
  `NONCE_REPLAYED` and `CHALLENGE_SLOT_ALREADY_CONSUMED`; both now fail
  independently.
- 40 of 44 rejection reasons are provoked by tests; the other four are declared
  unreachable with their construction, and a control fails the suite if an
  unprovokable reason is added.

## Canon gap found by attempt 1, for the manager to close

`integration/final-review` appears nowhere in `docs/`, `baseline/` or `packages/`.
`docs/delivery/work-packages.md` names this task as the implementer under WP-90,
but WP-90's ownership column lists exactly one `integration/` root,
`integration/control-plane/`.

The worker implemented at the declared path, which is correct — a candidate
outside its declared paths is rejected outright. It judged this a coverage gap
rather than a contradiction, on the evidence that the ownership column is
demonstrably not an exhaustive path registry: `infra/platform/release/` is named
in three canon documents and appears in no WP ownership column. That reasoning
holds. Either name `integration/final-review` in canon, or re-home the module to
`integration/control-plane/final-review` before attempt 2.

## Manager decision on the canon gap: re-home, do not edit canon

Attempt 1 asked for a ruling and stated the two options exactly. **The module
moves to `integration/control-plane/final-review`.** Canon is not edited.

The reasoning attempt 1 gave — that WP-90's ownership column is not an exhaustive
path registry, since `infra/platform/release/` is named in canon yet appears in no
ownership column — is accepted as far as it goes. It establishes that implementing
at `integration/final-review` was not a *violation*. It does not establish that the
path is *preferable*, and two facts settle that the other way:

- `integration/final-review` appears nowhere in `docs/`, `baseline/` or
  `packages/`, while `integration/control-plane/` is named directly in WP-90's
  ownership column, and canon assigns this task to WP-90 by ID.
- `integration/control-plane/observability-evidence/` already exists, so a
  component living as a named subdirectory of the control plane is the established
  layout rather than a new convention.

Cost decides the rest. Re-homing is a directory move plus two string edits.
Naming a new path in canon changes the whole-set canonical descriptor and forces
the regeneration and consumer-pin cascade across every derived artefact, for a
purely cosmetic gain.

## What attempt 2 must change, and nothing else

The candidate `3cb9396a` is complete work and its content is not in question.
Attempt 2 re-commits that tree at the new home on the post-BGOW-001.71 base:

1. Move `integration/final-review/` to `integration/control-plane/final-review/`,
   preserving history with `git mv`. The Kotlin package stays
   `bg.openwallet.integration.finalreview`; a package need not mirror its
   directory, and renaming it would touch all 4462 lines for no benefit.
2. In `settings.gradle.kts`, change the registered project directory to
   `integration/control-plane/final-review`. Keep the project name `:final-review`.
3. Update the literal string asserted at
   `src/test/kotlin/bg/openwallet/integration/finalreview/StructureTest.kt:144`,
   which pins the exact `settings.gradle.kts` registration line and will otherwise
   fail against the old path. This is the only in-module reference to the module's
   own location; `build.gradle.kts` uses `projectDir` and `Canon.kt` resolves
   `/workspace`, so both are unaffected by the move.

Nothing in `src/main` requires a change. If anything else turns out to need one,
report it rather than widening the change.

The registration guard verifies the move rather than merely tolerating it: the
walk in `settings.gradle.kts` descends `integration/` into `control-plane/` and
finds the relocated `build.gradle.kts`, so a move without a matching registration
edit fails the build with `Unregistered Gradle project directories`.

## Attempt 2 review: REWORK — fix the property, not the three escapes

Candidate `20fde3e6` passed the declared gate (`rc=0`, `BUILD SUCCESSFUL in 21m 36s`,
re-run independently by the reviewer), and its oracle independence, guard
load-bearingness and reason coverage were all confirmed by execution. The
relocation itself is a pure rename. Two blocking findings stand.

### B1 — a validated object can be broken after validation, through a collection kept by reference

`ChallengeProof.kt:288` — `ActivationTimeline(private val instants: Map<...>)`
validates in `init` and retains **the caller's map**. `:437-441`/`:485` —
`PreactivationTransaction.of` validates the caller's `List<KeyholderChallengeProof>`
and stores **that same reference**. `:383-429` — `ActivatedRunContext.of` re-checks
only horizon equality, two ordering bounds and the expiry bound; it never re-checks
the per-proof trust-set pin, the per-proof reserved horizon, the scope set and
order, or the timeline's step ordering.

Kotlin's `List` and `Map` are **read-only views, not immutable values**. A caller
that passes a `MutableList`/`MutableMap` keeps a live handle to the validated
state. The reviewer demonstrated three escapes, each against a control that was
correctly refused when presented up front:

| probe | presented up front | mutated after validation |
|---|---|---|
| foreign trust set | `REFUSED CALLER_PIN_MISMATCH` | **ACCEPTED** |
| changed horizon | `REFUSED RESERVED_HORIZON_MISMATCH` | **ACCEPTED** |
| broken step order | `REFUSED ACTIVATION_ORDER` | **ACCEPTED** |

`ChallengeProof.kt:357` calls `ActivatedRunContext` "the whole 'cannot fabricate
success' property of criterion #3", and `:359-363` claims *"no caller — inside this
module or outside it — can produce one without every proof, ordering and nonce rule
having held."* As committed that claim is false, which is why this blocks: AC #3
requires caller-pinned trust-set/run/scope/reviewer/key binding and rejection of a
changed horizon.

**Fix the property, not the three named escapes.** This is the third puncture in
this repository of the same class — a surface yielding a trusted object without its
validation — and each time it arrived by a *new* mechanism. Fixing only the three
sites above leaves the class open. Required:

1. No externally-supplied collection or array is retained by reference anywhere in
   the module. Take a defensive immutable snapshot at every construction boundary.
   Sweep for the property; do not fix only the cited lines. `Primitives.kt:131`
   (`ReviewerPublicKey.spkiDer` exposed by reference, so `spkiDer[0]++` desynchronises
   `keyId` from `sha256(spkiDer)`) is the same class and is in scope.
2. **Repair the control that failed to catch this.** `StructureTest.kt:95` scans
   `^class ([A-Za-z]+)`, so `data class`, `enum class` and `object` are invisible to
   it, and it matches the *strings* `internal constructor` / `internal companion
   object` — a mechanism-specific test, not a property check. Six of the nine
   `withoutTrustClaim` exemptions are `data class`es the regex never matched, so the
   exemption list is partly vestigial. A structural check that a new mechanism walks
   straight past is why this reached review. Make it a property check that would
   fail on a retained mutable reference, and prove it by introducing one.
3. `StructureTest.kt:101-104` exempts `ActivationTimeline` because it is "the
   timeline whose `init` block is itself the validation". `init` validation does not
   bind later state; the exemption's stated justification is false and must go.

### B2 — an enforced AC #3 clause has no test that can fail

`ChallengeProof.kt:137-141` enforces that the proof `expires_at` is distinct from
`reserved_run_start`/`reserved_expires_at`. The rule **works**: a proof with
`issued_at = run_start - 300s` is `REFUSED PROOF_INTERVAL`. But replacing the
condition with `true` leaves the whole suite green, obligation-coverage included.
`ChallengeTest.kt:98-101` is a positive assertion on a fixture built to satisfy the
rule, so it survives the rule's deletion. Under obligation
`O-AC3-02-reserved-horizon-is-distinct-from-and-equal-to-the-bootstrap-horizon` the
*equal-to* half is genuinely covered; the *distinct* half is not. One
`expectRejection` case closes it. Evidence debt, not a logic defect.

### Non-blocking, fix while you are here

- `Canon.kt:22,25` — `opsEvidence` and `qualityGates` are declared, never read, and
  being `by lazy` never open their files, yet the README claims values are derived
  from `docs/delivery/quality-gates.md` and `docs/components/ops-evidence.md`. Either
  derive from them or stop claiming it.
- README overstates "exactly one factory, and that factory starts from raw octets":
  `ReviewerRow.of` takes a parsed `JsonObject` and `ActivatedRunContext.of` takes a
  transaction. Both still validate fully; correct the claim to what is true.
- `Verdict.kt:147` `signatures.values.single()` — with the cardinality check at
  `:142-146` relaxed this throws an unnamed `IllegalArgumentException` instead of a
  named refusal. Ordering-dependent and not live, but a named refusal is cheap.
- Module README should state that replay rejection is scoped to the caller-supplied
  `NonceLedger`: replaying the same three proofs with a fresh ledger is accepted.
  That follows from "no runtime, no I/O", but BGOW-001.50 inherits an otherwise
  unstated persistence obligation.

`SUPERSEDED_VERDICT` remains **UNPROVEN** and is accepted as such: the reviewer
could not provoke it, and the candidate's unreachability argument at
`FinalReviewTest.kt:146-150` is sound — emptying `live` needs a fixed-point-free
permutation, i.e. a cycle, and `supersedes_digest` sits inside the signed payload
whose SHA-256 is the envelope digest.

### Manager note, deliberately out of scope here

Canon's `installed_at_rule` requires trigger installation *strictly before* run
activation, while `ActivationTimeline` requires only a non-decreasing sequence, so
`TEARDOWN_TRIGGER_INSTALLED == RUN_ACTIVATED` is accepted. AC #3 does not ask for
strictness and BGOW-001.36/.50 own the trigger. Recorded as a seam for those tasks,
not a defect in this one. Do not tighten it here.

## Attempt 3 review: REWORK — validate the snapshot, not the input

Attempt 3 did the sweep properly: 20 retained-mutable-reference sites against the
4 the review had cited, `frozenList/Set/Map` copy-then-wrap
(`Collections.unmodifiableList(ArrayList(values))`, a real copy), both array
properties deleted, deep immutability confirmed by the reviewer
(`fields=2468 collections=55 violations=0`, every leaf a `String`, `Long`,
`Boolean`, `Instant`, enum constant or JDK `PublicKey`). The three demonstrated
escapes are genuinely closed, the structural control was rebuilt as a value walk,
and every attempt-2 item was re-established by execution. The declared gate passes
(`rc=0`, `BUILD SUCCESSFUL in 21m 49s`, re-run independently).

One blocking finding remains, **in the same area as attempt 2's B1**.

### B1-repeat — the snapshot is taken after validation, so it is not a snapshot of what was validated

`ChallengeProof.kt` — `PreactivationTransaction.Companion.of` (`:497-521`)
validates **the caller's list**, then passes that same list to the constructor
whose property initialiser copies it (`:475`):

```kotlin
proofs.map { it.scope } == ReviewScope.entries.toList()   // pass 1 - caller's list
proofs.forEach { proof -> ... pin, horizon ... }          // pass 2 - caller's list
return PreactivationTransaction(trustSet, horizon, proofs) // pass 3 - copies it
```

A caller whose `List` returns different elements on a later read has its substitute
copied in **after every per-proof check has already passed**. The reviewer ran it
with a read-counting list that swaps on read #10 and obtained an
`ActivatedRunContext` whose `proofSha256ByScope[PRIVACY]` was never verified
against the caller-pinned trust set — attempt 2's escape #1 and #2 outcomes,
reached by a new mechanism.

The comment at `:470-474` describes this exact hazard — *"a caller that presented a
`MutableList` would otherwise keep a live handle to the validated set and could
swap in a proof ... after every per-proof check had passed"* — and then the factory
implements the ordering that permits it. The claim at `:359-363` that *"no caller —
inside this module or outside it — can produce one without every proof, ordering
and nonce rule having held"* is still false as committed.

**The module already contains the correct pattern.** `ActivationTimeline` (`:296`)
initialises `instants = frozenMap(sourceInstants)` **before** its `init` block
validates, so it validates the copy. The reviewer attacked it the same way and it
is immune.

### The rule, stated exactly this time

The attempt-2 instruction said "take a defensive immutable snapshot at every
construction boundary" and did not say *when*. That under-specification is the
manager's, and the reviewer was right to say so. The rule is:

> **Copy first, validate the copy, retain that same copy.** No externally-supplied
> collection, map or array is ever read twice: it is snapshotted on first contact,
> and every subsequent read — validation included — goes to the snapshot.

Apply it as a property across the module, not to the one cited factory. Where a
type validates in `init`, initialise the frozen property before `init` runs, as
`ActivationTimeline` does. Where a companion `of` validates, freeze at the top of
`of` and validate the frozen value.

### Also required — the control that would have caught this

**A true copy, not a view.** `StructureTest.kt:209-218` accepts any
`java.util.Collections$Unmodifiable*` as immutable, which is also what
`Collections.unmodifiableMap(callerMap)` returns — a live view over the caller's
map. The reviewer changed `JsonObject.members` to exactly that, with an inferred
type so the source rule's regex missed it, and the **whole suite stayed green with
`violations=0`**. `frozenList/Set/Map` are correct today; nothing stops the next
edit from dropping the copy. Make the control reject a wrapper it cannot prove is
detached — using the JDK's genuinely immutable `List.copyOf`/`Set.copyOf`/`Map.copyOf`
results, which always copy, is one way — and prove the control fails on a bare
`Collections.unmodifiableMap(callerMap)`.

**Nested types are invisible to the declaration scan.** The scan is `^`-anchored,
so a nested `class` with a public constructor inside an `object` passes
(`declarations=35`, `constructible=22` unchanged, suite green). The mutable-state
property is unaffected — the walk catches nested types when reachable and the
source rule when not — only the private-constructor half has the hole. The module
has no nested types today; close it before it does.

### Non-blocking, fix in the same commit

- `Json.kt:111` duplicate-member rejection: deleting it changes nothing, because
  re-canonicalisation refuses the same input as `NOT_EXACT_JCS`. Unlike attempt 2's
  B2 this does not admit a bad input, so it is evidence debt on a redundant layer —
  but AC #3's "duplicate-free" clause has no negative case anywhere. Add one.
- `ChallengeProof.kt:64-69` challenge-path `WRONG_OUTCOME` is masked by the
  schema's `const: "PASS"` and is unprovoked, yet is not in
  `unreachableByConstruction` because the same *reason* is provoked on the verdict
  path. `reasons=40/44` therefore overstates branch coverage for one AC #3 clause.
  Either declare it or provoke it.
- `ChallengeProof.kt:116` `takeIf { it.size == NONCE_OCTETS }` is dead: 43
  base64url characters always decode to 32 octets. Same shape — declare or remove.
- `CanonOracleTest.kt:126-131` binds DOD-007 by containment, not equality: deleting
  `reserved_expires_at` from the DOD-007 clause in
  `docs/delivery/quality-gates.md` left canon-oracle **passing**. Bind it by
  equality, as the neighbouring checks do.

`SUPERSEDED_VERDICT` remains **UNPROVEN** and accepted as such; neither reviewer
provoked it and the unreachability argument at `FinalReviewTest.kt:146-150` is
sound.

## Attempt 4 review: REWORK — every exemption must carry a checked justification

Attempt 4 closed both earlier defect classes, confirmed independently. The reviewer
attacked every reachable construction boundary with substituting `List`/`Map`
implementations (`external=9 aliases=3 private_module_derived=4`) and found all of
them traverse once and retain what was validated, so attempt 2's retained references
and attempt 3's validate-before-copy defect are **closed**. AC #1 and AC #2 pass.
Oracle independence, guard load-bearingness and reason accounting (`40/44`, four
declared unreachable, three schema-masked branches) all re-confirmed by mutation.
Declared gate `rc=0`.

Both of attempt 4's corrections to the manager's assessment are **confirmed correct**:
`RunKeyRegister` had a real, consequential AC #1 gap (a blind classification table
accepted the forbidden reviewer key), and `Json.kt:111` is load-bearing — removing it
made the duplicated `key_catalog` catalogue accepted.

Two blocking findings remain.

### B1 — AC #3's "atomic nonce consumption" is not atomic

`ChallengeProof.kt:364` performs **unsynchronized check-then-add** over two
`LinkedHashSet`s at `:382-397`. The reviewer ran one transaction, one ledger, the
same three proofs, and eight threads released by a single barrier:

```
[independent-nonce-concurrency] the same nonce batch was consumed successfully
by two simultaneous callers in round 1
```

Two callers activated. AC #3 requires atomic nonce consumption in terms, so this is
a criterion failure, not a hardening request. `ChallengeTest.kt:198` covers
sequential replay and failure residue and **cannot fail** for simultaneous
consumption.

This is a new logic defect, not a recurrence.

Make consumption atomic and prove it with a committed concurrency regression: N
threads on a barrier against one ledger, asserting exactly one caller activates and
the losers are refused with their named reason. The test must fail if the
synchronisation is removed — show that.

### B2 — the exemption is granted by name, so it stops being true without anything failing

**Third consecutive attempt in which the structural control is the defect.** The
mechanism changes each time; the shape does not.

`StructureTest.kt:337` skips `NonceLedger.consumedNonces` and `consumedSlots` purely
by qualified name. `:497` verifies only that the exempt names still *exist*. `:530`
accepts an empty mutable initialiser without checking privacy or accessor exposure.
The reviewer changed only those two fields from `private val` to public `val`:

```
entire suite + boundary sweep: rc=0, BUILD SUCCESSFUL, violations=0
PROOF nonce exemption public_handles=2 replay=accepted consumed=3
```

A caller then clears the sets and replays the identical proofs. The fields are
private today; **the control does not preserve that property**, which is the whole
point of a regression control.

**The rule for attempt 5 — apply it to every exemption in the module, not just this
one.** An exemption must be earned by a machine-checked justification, never by
appearing on a list:

> For each field exempted from the immutability property, the control must verify by
> execution that it is private, that no accessor or getter exposes it, that no other
> field or returned value aliases it, and that it is module-constructed. If any of
> those stops holding, the named control must fail.

The same standard applies to the `declared unreachable` and `schema-masked branch`
lists: those two are currently honest — the reviewer confirmed both fail when
disturbed — so use them as the model for what a checked justification looks like.

Prove B2 closed by making exactly the reviewer's change: flip both fields to public
`val` and show the named control fails.

## Attempt 5 review: REWORK — make every exemption self-defending, and enumerate them yourself

Attempt 5 closed both of its findings for real. Removing only `@Synchronized` made the
committed barrier fail in round 4 with two simultaneous activations while the
unmodified control passed (64 activations, 960 named `NONCE_REPLAYED`); a separate
probe showed slot consumption is atomic too; no other admission-relevant shared
mutable state exists. Attempts 2, 3 and 4's defects — retained references,
validate-before-copy, live unmodifiable views, nested public constructors, nonce
atomicity, public ledger fields — all remain closed. Declared gate `rc=0`,
`BUILD SUCCESSFUL in 21m 35s`.

The reviewer then broke the justification behind every exemption in the module. Five
hold. Four do not. **That table is the specification for attempt 6.**

| Mechanism | Verdict |
|---|---|
| Two ledger fields | **Self-defending.** Making them public fails `no-retained-mutable-state`, naming `getConsumedNonces`/`getConsumedSlots` |
| Empty mutable initialisers | **Self-defending.** Pre-populating `consumedNonces` fails: two fresh owners not empty/distinct |
| Detached collection allowance | **Self-defending.** Bare `Collections.unmodifiableMap(source)` fails with `frozenMap aliases its source` |
| Three schema-masked branches | **Self-defending.** Relaxing outcome, nonce length and signature length each fails named obligation coverage |
| Nested public-constructor detection | **Self-defending.** A nested public class fails `structural-isolation` |
| Constructible-type reachability | **FAILS — B1** |
| Constructor no-claim set | **FAILS — B2** |
| Four unreachable reasons | **FAILS — B3** |
| Test-catch allowance | **FAILS — B4** |

### B1 — "unreachable constructible types: zero" can be achieved by narrowing what counts as constructible

`StructureTest.kt:54` recognises declarations by source pattern. The reviewer
reformatted `Json.kt:64` as *legal multiline Kotlin* and removed the two explicit
`StrictJson` roots. The named `no-retained-mutable-state` control still passed
`rc=0`, reporting `fields=2390 collections=36 walked_classes=33 violations=0`,
`unreachable=0`.

So the zero is not evidence: it is what the scanner chose to look at. A type can drop
out of the walk through a reformat that changes no behaviour. Direct recurrence of the
class. Do not fix this by adding the missed spelling — a source-pattern scanner will
always have another spelling. Derive the constructible set from something that cannot
be reformatted away, and prove it by reformatting a declaration and showing the
control still sees the type.

### B2 — the constructor no-claim exemption never checks "no claim"

`StructureTest.kt:175` exempts types from the private-constructor rule on the stated
ground that they make no authorization claim. The reviewer added
`fun activationAuthorized(): Boolean = true` to the exempt `NonceLedger` — an explicit
authorization claim, constructor untouched. Both `structural-isolation` and obligation
coverage passed, still reporting eight exemptions. Make the "no claim" predicate
machine-checked, and prove it by adding exactly that method.

### B3 — all four declared-unreachable reasons can become reachable silently

`FinalReviewTest.kt:65` declares `WRONG_PROFILE`, `WRONG_OVERLAY`, `WRONG_SCOPE_SET`
and `SUPERSEDED_VERDICT` unreachable; `:182-199` check only observed/unobserved **set
equality**. Four separate mutations each made one of them genuinely reachable —
relaxing `profile_id`, relaxing `execution_overlay`, adding another valid
`review_scope`, and making `SUPERSEDED_VERDICT` reachable for an all-zero source
commit at `Verdict.kt:448`. Every run still reported `reasons=40/44`, `unreachable=4`.

Set equality proves the declaration is *consistent with what ran*, not that the reason
is unreachable. Give each of the four a checked justification that fails when the
reason becomes reachable. The three schema-masked branches already do this correctly —
use them as the model.

### B4 — the test-catch allowance checks the exception type, not the refusal reason

`FinalReviewTest.kt:56` approves catch clauses by exception type. The reviewer weakened
`Harness.kt:55` from exact refusal-reason matching, and nothing failed. A helper can
therefore stop enforcing the named reason — the property the whole suite depends on —
without the allowance noticing.

### The requirement, stated as a property

> **Every exemption, allowance and declared-unreachable claim in this module is
> self-defending: breaking its stated justification makes a named control fail.**

Do not fix only the four rows above. **Enumerate every such mechanism yourself**,
including any not in the reviewer's table, and prove each one by breaking its
justification with the passing control alongside. Report the enumeration. This is the
fourth consecutive attempt in which the structural control was the defect; the way out
is to stop treating the list as given.

### Non-blocking

- `NonceLedger.consumedCount` reads outside the synchronised method. Diagnostic and
  test-only, not part of admission, so not a correctness failure — but tidy it.
- The committed barrier covers identical nonce batches only. The different-nonce,
  same-slot shape passed when probed separately; add it to the regression.

## Attempt 6 review, and the manager's decision to split

Review 6 returned REWORK with seven blocking findings. **All seven are in the
structural control; none shows the module violating anything today.** The reviewer
stated it directly: *"The cryptographic and AC #3 logic remains sound; the exemption
system is still not self-defending."*

What the same review established positively, by execution:

- **AC #3 passes clause by clause** — exact duplicate-free signed projection and direct
  Ed25519 verification, horizon distinctness and five-minute bound and equality with the
  reserved horizon, trust/run/scope/reviewer/key/row-interval bindings, atomic 32-byte
  one-use nonce consumption, exactly three ordered PASS proofs before expiry, and
  private-key use unrepresentable — each with enforcing code and a mutation-tested
  failing test.
- **AC #1 and AC #2 pass.**
- Attempts 2-4's defects — retained references, validate-before-copy, live unmodifiable
  views, nested public constructors, public ledger fields, nonce atomicity — **do not
  recur**.
- Declared gate `rc=0`: 20 tests, 749 assertions, `40/44` reasons.

### Why this is split rather than attempted a seventh time

The decision rule was written down **before** this verdict was read, to avoid deciding
under fatigue:

> If a review returns REWORK on a logic defect, keep iterating. If a **third
> consecutive** review finds new mechanisms nobody had enumerated, the enumeration
> approach itself is not working and the task should be split rather than attempted
> again. Splitting is legitimate; redefining "done" downward is not.

That threshold is met. Attempt 6 enumerated twelve mechanisms and gave a breaking proof
for each; review 6 then found seven bypasses — several of mechanisms absent from that
enumeration (Kotlin file facades, companion factories, fully-qualified I/O), plus subtler
defeats of three the attempt had just fixed (overload collapse, upstream filter, harness
wrapper wiring). The set of ways a control can stop checking is not closable by listing
them, which is precisely why **BGOW-001.73 AC #3 requires the checked set to be derived
mechanically rather than maintained by hand.**

### What is deferred, and to whom

**BGOW-001.73** owns harness self-defence and carries all seven findings with their
observed mutation output. It is `To Do`, it declares
`integration/control-plane/final-review`, and the release candidate depends on it, so the
debt is tracked and cannot be lost — the failure mode BGOW-001.71 and BGOW-001.72 exist
to prevent.

This is a relocation of real debt to a named open owner, **not a waiver**. The findings
are genuine: a control that would not catch a future violation is exactly this
repository's dominant defect class. What it is not, is evidence that this module is
presently wrong.

### Scope of the final review for this task

The remaining review judges the implementation against AC #1, AC #2 and AC #3, plus scope,
hygiene and the declared gate. Structural-control self-defence is **out of scope here and
owned by BGOW-001.73**; a finding of that class is not blocking for BGOW-001.66 and should
be recorded against BGOW-001.73 instead.

## Attempt 7 review: REWORK — base64 is malleable, and the narrowing was right to surface it

The narrowed review did exactly what it was for. Told that structural-harness weakness
was out of scope, the reviewer attacked the **committed API directly** — and found a real
implementation defect that six prior reviews, all focused on the harness, had missed.

### B1 — `Base64Standard.decodeOrNull()` accepts non-canonical encodings

`Primitives.kt:161` delegates to Java's permissive decoder and never verifies padding
or round-trips the decoded bytes back to their unique canonical representation. Starting
from a **valid three-PASS acceptance**, all three of these were accepted:

- removing the `=` padding from `envelope.payload`;
- removing the `==` padding from `signature.sig`;
- setting the signature's unused padding bits to non-zero while preserving the decoded
  signature bytes.

So several distinct byte strings encode the same accepted envelope. That violates AC #1's
exact `FINAL_REVIEW_VERDICT_DSSE_V1` encoding requirement and AC #2's requirement to
detect mutated input without fabricating success. It also undermines content addressing:
a digest over the envelope is no longer a digest over a unique representation.

The reviewer's own classification, which I accept: *"an implementation parsing defect, not
a structural self-verification-harness weakness, so it is in scope and is not deferred to
BGOW-001.73."*

**Fix it as a property, not as three cases.** Decoding must accept exactly the canonical
encoding of the bytes it returns. Re-encoding the decoded octets and requiring byte
equality with the input is one way to get all three cases and every variant at once;
enumerating "reject missing padding, reject non-zero trailing bits" invites the next
spelling. Apply it at **every** base64 decode site in the module, not only the one cited —
this repository's most repeated defect is a fix applied to the named instance while its
siblings stay broken.

### Everything else the reviewer exercised directly held

- **AC #1** rejected missing trust rows, shared keys, caller-pin mismatch, wrong run,
  non-public and private-key input, forbidden runtime/run/OPS/evidence signer provenance,
  and cross-scope signatures.
- **AC #2** rejected missing, duplicate, extra, stale, superseded, wrong-key, FAIL-outcome,
  orphan-lineage and payload-signature mutations, and the committed implementation
  contains no artefact-writing path.
- **AC #3** accepted the conforming proof and rejected duplicate-member and non-JCS proofs,
  shortened projections, horizon mismatch, invalid intervals, cross-scope signers, and
  wrong scope, order and outcome.
- Scope and hygiene passed; declared verification `rc=0`, `BUILD SUCCESSFUL in 21m 46s`,
  20 tests, 749 assertions.
- No new BGOW-001.73 observations; the seven recorded bypasses were correctly treated as
  out of scope and did not influence the verdict.

### Note on the split

The split stands, and this verdict is evidence for it rather than against it: refocusing
the review on implementation behaviour is what surfaced this defect. But it also corrects
the manager's assumption that all three acceptance criteria already held — they did not,
and the reviewer was right not to defer to that framing.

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
Attempt: 8
Worker branch: codex/bgow-001-66-attempt-8
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 8
Assigned base: ca503edac47f4f7ee690ad93200bbf9bd8fb1dbf
Candidate commit: a3397ed2bec5d185857a532d4b06bcfee5469799
Reviewed candidate: a3397ed2bec5d185857a532d4b06bcfee5469799
Review verdict: PASS
Verification result: PASS
Integration commit: a3397ed2bec5d185857a532d4b06bcfee5469799
<!-- SECTION:SUMMARY:END -->
