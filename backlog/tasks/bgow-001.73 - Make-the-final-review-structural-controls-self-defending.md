---
id: BGOW-001.73
title: Make the final-review structural controls self-defending
status: In Progress
assignee: []
created_date: '2026-08-20 09:58'
updated_date: '2026-08-21 05:39'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.66
references:
  - docs/delivery/quality-gates.md
  - docs/requirements/cross-cutting.md
modified_files:
  - integration/control-plane/final-review
parent_task_id: BGOW-001
ordinal: 73000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: every exemption, allowance and declared-unreachable claim in the final-review module becomes self-defending, so breaking a stated justification makes a named control fail rather than passing silently.
requirement_ids: GOV-004; SRV-012
component_ids: OPS-EVIDENCE
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every exemption, allowance, filter and declared-unreachable claim in the module is self-defending: breaking its stated justification makes a named control fail, shown by execution with the passing control alongside
- [ ] #2 The seven mechanisms demonstrated as bypassable in BGOW-001.66 attempt 6 each fail their named control when the demonstrated bypass is reapplied
- [ ] #3 The set of such mechanisms is derived mechanically from the module rather than from a maintained list, so a mechanism nobody enumerated cannot silently escape the check
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists — the enumeration approach did not converge

BGOW-001.66 ran six attempts and five independent reviews. **In four consecutive
reviews the blocking defect was the structural control, never the cryptographic
logic.** Attempt 6 enumerated twelve exemption mechanisms and supplied a breaking
proof for each; its review then found seven bypasses, several of mechanisms absent
from that enumeration, plus subtler defeats of three the attempt had just fixed.

That is the signal this task exists to act on: *the set of ways a control can stop
checking is not enumerable by listing them.* AC #3 therefore requires the checked set
to be derived mechanically from the module, not maintained by hand.

BGOW-001.66 was closed on its acceptance criteria, which its reviews confirmed by
direct execution: AC #1, AC #2 and AC #3 all pass, every AC #3 clause has enforcing
code and a mutation-tested failing test, and none of the seven findings shows the
module violating anything **today**. Each shows a control that would not catch a
*future* violation. That is genuine debt, recorded here rather than waived.

## The seven demonstrated bypasses, each with its observed output

1. **Fully-qualified I/O bypasses structural isolation** (`StructureTest.kt:162`).
   The AC #2 no-write control accepts code with working filesystem-write capability:
   `MUTATION_IO_WRITE_SUCCEEDED`, `structural-isolation` passed, `IO_BYPASS_RC=0`.
2. **Compiler-derived topology omits Kotlin file facades** (`StructureTest.kt:54`).
   An inferred top-level mutable list, reached through its file-facade static field,
   was mutated: `MUTATION_FILE_FACADE_MUTABLE_SIZE=2`, `no-retained-mutable-state`
   passed, `FILE_FACADE_RC=0`. Absent from the enumeration and contradicting the
   "every static field of every compiler-discovered type" claim.
3. **Trusted companion factories are not inventoried** (`StructureTest.kt:205`).
   Adding `ReservedRunHorizon.unchecked(...)` minted an invalid horizon with a
   malformed run ID and equal endpoints: `MUTATION_UNCHECKED_FACTORY_FORGED=invalid:true`,
   controls passed, `UNCHECKED_FACTORY_RC=0`. Violates the module's
   exactly-one-validating-factory claim.
4. **The "exact eight public APIs" comparison collapses overloads**
   (`StructureTest.kt:131`): `MUTATION_NO_CLAIM_OVERLOAD_ACCEPTED=true`,
   `NO_CLAIM_OVERLOAD_RC=0`. Recurrence of attempt 5's B2 area.
5. **The narrowed enum-cache exemption is not self-defending**
   (`StructureTest.kt:391`): `MUTATION_SYNTHETIC_MUTABLE_SIZE=2`,
   `ENUM_BLANKET_PROBE_RC=0`. The attempt-6 code is correct but its justification
   does not break when weakened.
6. **The refusal self-test does not exercise the production test wrapper**
   (`Harness.kt:65`). Substituting the expected reason when production returned the
   wrong one left `refusal-harness-contract` passing:
   `MUTATION_WRONG_REASON_ACCEPTED=true`, `HARNESS_WIRING_RC=0`. **Every refusal test
   can become vacuous without the named control failing.** Recurrence of attempt 5's
   B4 area.
7. **`SUPERSEDED_VERDICT` unreachability is bound only to the final predicate**
   (`FinalReviewTest.kt:187`, upstream `Verdict.kt:423`). An upstream filter emptied
   `live` while preserving the checked line: `MUTATION_SUPERSEDED_REACHABLE=SUPERSEDED_VERDICT`,
   `UNREACHABLE_FILTER_RC=0`. Recurrence of attempt 5's B3 area.

## What already holds — do not undo it

These were verified self-defending by execution and must stay so: the named
nested-type exclusion, the two owned ledger fields, empty owned mutable initialisers,
the detached collection helpers, immutable external leaves, and the three
schema-masked branches. Nonce consumption is atomic — removing `@Synchronized` makes
the committed barrier fail.

## Guidance carried from BGOW-001.66

- A name-based, comment-based or list-based claim is not a control.
- Derive the checked set from something a behaviour-preserving edit cannot change;
  reformatting, renaming, moving between files, overloading, nesting or adding a
  factory must not drop a type or API out of the check.
- **Prefer deleting an exemption to justifying one.** Attempt 6 removed blanket
  synthetic-field skipping and that was the right move.
- A green declared gate proved nothing here: it passed on every BGOW-001.66 attempt,
  including ones with demonstrated forgery paths.

## Attempt 1 review: REWORK — a filter is a mechanism

Attempt 1 did the structural work well. It enumerated sixteen mechanisms rather than the seven
supplied, replaced source-pattern and hand-maintained lists with an emitted-type census, and
**deleted six exemptions rather than justifying them**. The reviewer confirmed by execution
that the intended controls catch the straightforward mutations: fully-qualified I/O,
file-facade regular and synthetic mutable fields together, companion mutable state, an added
`unchecked` factory, real overloads on all eight public-constructor types, a wrong production
refusal reason, both owned fields public simultaneously, both owned initialisers pre-populated
simultaneously, all three freeze helpers weakened together, a mutable `Date`, a simple named
nested type, all three schema-masked mechanisms relaxed together, and all unreachable-reason
schema assertions relaxed together — each against a passing control.

**The `SUPERSEDED_VERDICT` deletion is cleared, by execution rather than by argument.** The
reviewer forced the zero-live state on both base and candidate: base A rejected with
`SUPERSEDED_VERDICT`, and the candidate did not admit a previously declined input. The
53-class inventory genuinely includes file facades, synthetic members, companions and nested
classes, and a declaration-only reformat preserved the same 53-class / 34-concrete-type census.

### The blocking class: six load-bearing filters were never treated as mechanisms

The sixteen mechanisms are defended. **The filters they use to decide what gets checked are
not** — `$` name normalisation, caller-set deduplication, static-final nested-type
classification, and three more. Each bypass below was demonstrated with a passing control:

1. `StructureTest.kt:182` — a distinct `$shadow` public method added to **all eight**
   public-constructor types simultaneously: `structural-isolation` still passed.
2. `StructureTest.kt:238` — a factory containing both a validating and an unchecked direct
   constructor branch: the full 20-test suite passed at `rc=0`, and the unchecked branch mints
   objects.
3. `StructureTest.kt:310` — a named nested, publicly constructible claim type held in a
   static-final field: suite passed, **reporting zero nested declarations**.
4. `FinalReviewTest.kt:295` — a catch-all generated by `try/finally` used to swallow a refusal,
   with one stale-verdict assertion removed: suite passed. Untyped JVM catch-all handlers are
   invisible to the catch-site rule.
5. `StructureTest.kt:368` — the gating-task defence is comment-bypassable: commenting out both
   real environment assignments in `build.gradle.kts:76` left the control satisfied.
6. `StructureTest.kt:659` — **the emitted-type census is a sample-value census.** Making
   `JsonObject` conditionally retain a caller-supplied mutable map for one valid input shape
   the committed samples leave null went undetected; after caller mutation the value's output
   changes.

### The property for attempt 2

> **Anything that decides what gets checked is itself a mechanism and must be self-defending.**
> Name normalisation, deduplication, classification, sampling, filtering and skipping are
> exemptions wearing different clothes. Breaking any of their stated justifications must make a
> NAMED control fail.

Finding 6 is the sharpest and needs a design answer, not a patch: **a census over sample
values inspects only the state those samples happen to reach.** Derive the checked set from the
types themselves — fields, their declared types and their possible states — rather than from
whatever the committed fixtures instantiate. If some state genuinely cannot be inspected
without an instance, say so explicitly and defend the gap; do not let sampling silently define
the boundary.

Enumerate the filters yourself. The six above are a cross-check, not the universe — that
mistake has now been made at every level of this control.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Start by reproducing all seven demonstrated bypasses against the integrated module and capturing their outputs, so each has a failing baseline before anything changes. Then replace the hand-maintained notion of what is checked with a mechanically derived one: enumerate constructible types, public APIs, static fields and factories from the compiled artefacts including Kotlin file facades, so a reformat, rename, overload, nesting or added factory cannot remove something from the checked set. Bind each declared-unreachable reason to the whole path that makes it unreachable rather than to a single predicate line, and make the refusal harness self-test exercise the production wrapper so a substituted reason fails. Extend structural isolation to reject fully-qualified I/O as well as imported I/O, and inventory companion factories so any second construction path fails the exactly-one-validating-factory claim. Prove each mechanism self-defending by reapplying its demonstrated bypass and showing the named control fails with its passing control alongside, then run the declared verification to completion and report its exit code.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-73-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
