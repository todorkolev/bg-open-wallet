---
id: BGOW-001.73
title: Make the final-review structural controls self-defending
status: Done
assignee: []
created_date: '2026-08-20 09:58'
updated_date: '2026-08-21 23:19'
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
- [x] #1 Every exemption, allowance, filter and declared-unreachable claim in the module is self-defending: breaking its stated justification makes a named control fail, shown by execution with the passing control alongside
- [x] #2 The seven mechanisms demonstrated as bypassable in BGOW-001.66 attempt 6 each fail their named control when the demonstrated bypass is reapplied
- [x] #3 The set of such mechanisms is derived mechanically from the module rather than from a maintained list, so a mechanism nobody enumerated cannot silently escape the check
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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

## Attempt 2 review: REWORK — manager triage, and the authority was already available

Attempt 2 deleted all seven filter families and closed all six supplied bypasses; each now
fails its named control at `rc=1` after a passing control. Cryptography, digest and signature
handling, JCS canonicalisation, trust anchoring, nonce concurrency and acceptance/refusal
behaviour all passed unchanged. No non-blocking defects. Declared gate `rc=0`.

Two blocking findings remain, and the reviewer escalated rather than deciding:
*"Both findings repeat attempt 1's blocking filter/classification/sampling area. This is not a
new requirement area; it requires manager triage under the review procedure."*

### B1 — the declared instance-only residue is not irreducible

`README.md:167` declares three properties checkable only from instances. All three were
bypassed:

- **Conditional freeze helpers** returned live `Collections.unmodifiable*` views for an input
  absent from the committed sample; caller mutations then appear in the result.
- **Both ledger sets** were conditionally pre-populated on a named thread; execution confirmed
  size 1 there while the two ordinary sampled instances stayed empty.
- **A synthetic static-final enum array** matched the constants during census, was accepted as
  a cache, and was mutated immediately afterwards.

The reviewer states plainly these are derivable: *"exact helper implementations, constructor
control flow/allocation provenance, and exact compiler-cache fields/write sites"* — that is,
from emitted bytecode rather than from sampled instances.

### B2 — construction discovery omits abstract claim-bearing types

`StructureTest.kt:64`. Adding `internal abstract class AbstractValidatedClaim(val authorized: Boolean)`
left `structural-isolation` passing at `rc=0`, reporting 36 declarations but still only 34
checked concrete types. The emitted constructor is JVM-public and friend-module code can
subclass it.

### Manager triage: finish the move to bytecode; do not split again

This is the third review of this task finding the same class — mechanisms, then filters, now
the residue those filters left. The temptation is to split again, but this task **is** the
split from BGOW-001.66, and splitting a second time would defer the problem rather than solve
it.

There is a convergent answer, and it costs nothing new. **The bytecode authority is already
available in the exact place this module already reads from:**

- `integration/control-plane/final-review/build.gradle.kts:16-17` already builds its compiler
  classpath as `fileTree(gradle.gradleHomeDir.resolve("lib")) { include("*.jar") }`.
- That directory contains **`asm-9.9.jar`, `asm-commons-9.9.jar` and `asm-tree-9.9.jar`**.
- **`javap` is present** in the build image JDK.

So the module can read emitted bytecode using the same mechanism by which it already obtains
`kotlin-stdlib`, with **no new pinned coordinate and no change under `gradle/`**.

This is the same discovery that ended BGOW-001.72's five-attempt loop: a conforming authority
was already present and a manager-imposed assumption had kept it out of reach. **Derive the
checked set from emitted bytecode — helper implementations, constructor control flow and
allocation provenance, compiler-cache fields and their write sites, and the full declaration
set including abstract types — rather than from sampled instances.**

If some property genuinely cannot be derived even from bytecode, say so and defend the gap by
execution. A declared gap is a claim, and this review has now shown that the previous one was
not irreducible.

## Attempt 3 review: REWORK — two tractable findings, and the work is converging

The bytecode derivation works. **All ten supplied bypasses failed after passing unmodified
controls**: conditional live freeze view, ledger prepopulation on a named thread, extra enum
array and caller-map retention all caught by `no-retained-mutable-state`; abstract claim,
eight `$shadow` methods, dual-branch factory and static-final nested claim all caught by
`structural-isolation`. No non-blocking defects. Declared gate `rc=0`, ASM wired from
`gradleLib` with nothing under `gradle/` touched.

Two blocking findings remain. Unlike the earlier rounds, both are narrow and have a clear
answer.

### B1 — the `PublicKey` allowance is broader than the gap it exists for

`StructureTest.kt:926`. The declared gap is legitimate: the JDK provider's opaque
`PublicKey` internals genuinely cannot be derived from this module's bytecode. But the
**allowance** is not confined to a key the module generated. It requires only *a*
`generatePublic` invocation somewhere in the constructor and rejects parameters declared as
`PublicKey` subtypes — so a mutation retained a caller-supplied key:

```
MUTATION_CALLER_PUBLIC_KEY_RETAINED=true   entire 20-test gate rc=0
```

Switching the caller's mutable `EdECPublicKey` delegate then changed later verification
behaviour. **Tie the field write structurally to the exact `generatePublic` result** —
allocation provenance, not the presence of a call somewhere in the method.

### B2 — reflection obtains capability without an emitted reference

`ClassfileInventory.kt:69`. A mutation used `Class.forName("java.lang.Runtime")` and
`Method.invoke` to execute `/usr/bin/touch`. The write really happened, while
`structural-isolation` passed:

```
MUTATION_REFLECTIVE_IO_WRITE_SUCCEEDED=true
prohibited_references=0   prohibited_invocations=0   control rc=0
```

**This is a limitation of reference-based isolation, not an oversight.** Reflection converts
a class reference into a *string*, so no emitted reference to a prohibited class exists. Any
check built on bytecode references alone can be defeated this way, and the AC #2 no-write
property is exactly what it defeats — the module can obtain working I/O and process
capability.

The answer is to treat reflective capability acquisition as prohibited in **main** sources:
`Class.forName`, `ClassLoader.loadClass`, `Method.invoke`, `MethodHandles`, `Lookup`,
`Constructor.newInstance` and equivalents. Note the module's own **test** sources legitimately
use reflection for the walk, so the prohibition must distinguish main from test rather than
banning reflection outright — and that distinction must itself be derived, not asserted.

### Trajectory — this is converging, unlike its predecessor

Attempt 1: sixteen mechanisms defended, six filters undefended. Attempt 2: seven filter
families deleted, three declared-residue properties bypassed. Attempt 3: ten bypasses closed,
two findings left. Each round the surface shrinks and the findings get more specific. That is
different from BGOW-001.66, where every round opened new territory, and it does not warrant a
further split.

## Attempt 4 review: REWORK — two indirect-invocation routes still reach capability

The reflection denylist is nearly complete. A named-construct checklist of fifteen routes
found **thirteen rejected**, and every one of the six structural checks passed:

- **A — PublicKey confinement holds.** Retaining a caller-supplied key fails
  `[no-retained-mutable-state]`; the field is no longer recognised as an exact generated-key
  write.
- **B — the main/test boundary is genuinely derived.** Copying one actual main-emitted class
  into the test output failed `[structural-isolation]` because the derived inventories
  overlapped. It is not a path-name convention or a maintained list.
- **C — no over-rejection.** The unmodified 20-test suite passes; facades, companions,
  bridges, synthetic members, real nested types and real catch handlers are not falsely
  rejected.
- **D — all ten earlier bypasses remain closed.**
- **E — cryptography, digests, signatures, JCS canonicalisation, trust anchoring, nonce
  behaviour and reachable acceptance/refusal behaviour unchanged.**
- **F — declared verification passes.**

Test-source reflection still works: the combined test batch passed with main reflection
inventory at zero and test reflection inventory rising from 134 to 149.

### B1 — `LambdaMetafactory.metafactory` is accepted and working

From main sources it produced a `CallSite`; invoking the resulting lambda **wrote to the
filesystem**.

### B2 — `InitialContext.lookup` is accepted and working

From main sources a configured naming provider was dynamically loaded, returned a
`Runnable`, and main code executed it — yielding class-loading and filesystem capability.

### The property, stated generally

Both escapes share a shape the denylist does not yet model: **a construct that yields an
invokable handle, or that resolves and loads a class by name at run time, without naming the
target class in the emitted constant pool.** `LambdaMetafactory` is an `invokedynamic`
bootstrap; JNDI is a name-directed loader. Blocking these two by name would leave the class
open.

Consider at least these further members of the same family, and enumerate the rest yourself:
other `invokedynamic` bootstraps (`ConstantBootstraps`, `StringConcatFactory`),
`MethodHandleProxies`, `VarHandle` lookups, `Introspector`/`PropertyDescriptor` read methods,
and any provider-lookup API that resolves an implementation from a string.

**Not a defect, for the record:** `::class.java` is accepted but **inert** — it yields no
capability. An accepted-but-inert construct is an observation; only accepted-and-working is a
defect. Do not over-tighten it and break legitimate Kotlin class references.

### Trajectory

Sixteen mechanisms, then six filters, then three residue properties, then ten bypasses
closed, then two findings, now two named constructs within one family. The surface keeps
shrinking and the findings keep getting more specific. This is converging.

## Attempt 5 review: REWORK — invert the model, allowlist instead of denylist

Attempt 5's family model works for what it names. Verified rejected from main sources:
`URLStreamHandlerFactory` and custom handlers, property-configured `LogManager`, `ImageIO`
SPI lookup, `ResourceBundle.getBundle` with a custom `Control`, and all thirteen constructs
from the previous pass — `Class.forName`, `MethodHandles.lookup`, `findVirtual`, `findStatic`,
`System.loadLibrary`, `System.load`, `ClassLoader`, `Method`, `Constructor`,
`Proxy`/`InvocationHandler`, `ServiceLoader`, `ObjectInputStream`, `Runtime`. Each mutation
compiled and then failed `structural-isolation` for the claimed emitted boundary, and no
previously rejected construct reopened.

Correctly **not** defects: `::class.java` is accepted and returns the exact class identity but
is inert; a Kotlin `object : Runnable` passed to a `Runnable`-accepting function executes but
yields no capability.

### B1 — locale service providers reach capability

`java.text.NumberFormat.getInstance` with a custom `NumberFormatProvider` is **ACCEPTED and
working**. The main source contained only:

```kotlin
NumberFormat.getInstance(Locale.of("zz", ...))
```

No suspicious reference appears in main at all — the JDK resolves the provider through SPI on
the caller's behalf.

### This is the sixth time a named family has missed a member

Mechanisms, then filters, then residue, then two indirect routes, then two families, now a
family member. Attempt 5 enumerated beans, JNDI, JAXP, scripting, JDBC, filesystem providers,
`ServiceLoader`, `ResourceBundle` and security providers — and locale/text SPI was not among
them. Adding it leaves `java.util.spi`, `java.nio.charset.spi`, and every future JDK provider
registry still open.

**A denylist over the JDK cannot converge.** The surface is the whole platform, it grows with
each release, and the escape needs no suspicious token in main sources.

### The manager's steer: invert it

> **Main sources should carry an allowlist of permitted JDK APIs, not a denylist of forbidden
> ones.**

The module's main code is a small, closed verification component. Its legitimate JDK surface
— `java.lang` basics, `java.util` collections, `java.security` and `java.nio.charset` for the
specific operations it performs, `kotlin.*` — is enumerable and *provably complete*, because
anything outside it fails. A denylist is complete only if the platform is fully enumerated,
which it never is.

This mirrors what has already worked repeatedly here: derive from an authority rather than
enumerate cases (BGOW-001.72's conforming YAML parser); delete an exemption rather than
justify it; take the checked set from emitted bytecode rather than sampled instances. An
allowlist is the same move applied to the capability boundary.

**Report the allowlist you derive, and show that adding any API outside it — including one
that looks harmless, such as `NumberFormat.getInstance` — fails a named control.** If the
allowlist must be large enough to be unenumerable, say so and explain why; that would be
evidence the inversion does not fit, and is worth knowing.

### Unverified this round, carry into the next review

The classifier terminated the run before items 1, 2, 3, 9 and 10 were reported: the two
previously-working escapes (`LambdaMetafactory.metafactory`, `InitialContext.lookup`) now
claimed blocked, `Charset.forName` with a custom provider, `Lookup.defineHiddenClass`, and
directly constructed `CallSite` subclasses. **Re-run those in the next review.**

## Attempt 6 review: REWORK — the allowlist works; one over-rejection to fix

**The inversion succeeded.** Every ordinary API outside the allowlist is refused from main
sources, with the unmodified candidate passing at `rc=0`:

| main-source item | result |
|---|---|
| `NumberFormat.getInstance(Locale.US).format(42)` | refused `rc=1` |
| `DateTimeFormatter.ISO_INSTANT.format(Instant.EPOCH)` | refused `rc=1` |
| `UUID.randomUUID().toString()` | refused `rc=1` |
| `Random().nextInt()` | refused `rc=1` |
| `Pattern.compile("a").matcher("a").matches()` | refused `rc=1` |
| `BigDecimal("1.0").scale()` | refused `rc=1` |
| `CRC32().value` | refused `rc=1` |
| `Base64.getMimeDecoder()` | refused `rc=1` |
| `System.getenv("PATH")` | refused `rc=1` |
| `System.nanoTime()` | refused `rc=1` |
| main `::class.java`, executed and identity-checked | **permitted** `rc=0` |

No non-blocking findings.

### B1 — a main-source `object : Runnable` is falsely refused

The reviewer added a non-capturing `object : Runnable { override fun run() {} }` to main.
Membership correctly failed first because `TYPE java/lang/Runnable` was absent; after adding
that single derived row the allowlist passed at 275 rows, but `structural-isolation` still
failed:

```
the compiled module contains named nested types, which are prohibited:
[bg.openwallet.integration.finalreview.MainRunnableProbeKt$mainRunnableProbe$1]
```

The **compiler-generated anonymous class** is being classified as an author-written named
nested declaration. The nested-type prohibition was added in an earlier round to close the
static-final nested-claim bypass, and it now catches ordinary Kotlin object expressions.

**This is an over-rejection, and it violates an explicitly carried requirement** — attempt 5's
review recorded the main-source `object : Runnable` as accepted and working, and every
dispatch since has said it must keep working. It is not a repeat of an earlier blocking
finding.

### The fix has an authority — derive the distinction, do not name it

An anonymous class is distinguishable from a named nested type in the class file itself: the
`InnerClasses` attribute carries a **null `inner_name`** for anonymous classes, and Kotlin
metadata marks object expressions. Derive the classification from that, exactly as the rest of
this control now derives from emitted bytecode.

**Do not special-case the `$method$N` name pattern.** A name-shape rule is precisely the class
of filter this task has spent five rounds removing, and it would break on any compiler that
mangles differently.

**Prove both directions:** an author-written named nested type must still be refused, and an
ordinary Kotlin object expression in main must be permitted. Show each with its control.

### Direction of travel

This is the first round whose only finding is the boundary being **too tight** rather than too
loose. That is the safe direction and a much narrower fix than any previous round.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Start by reproducing all seven demonstrated bypasses against the integrated module and capturing their outputs, so each has a failing baseline before anything changes. Then replace the hand-maintained notion of what is checked with a mechanically derived one: enumerate constructible types, public APIs, static fields and factories from the compiled artefacts including Kotlin file facades, so a reformat, rename, overload, nesting or added factory cannot remove something from the checked set. Bind each declared-unreachable reason to the whole path that makes it unreachable rather than to a single predicate line, and make the refusal harness self-test exercise the production wrapper so a substituted reason fails. Extend structural isolation to reject fully-qualified I/O as well as imported I/O, and inventory companion factories so any second construction path fails the exactly-one-validating-factory claim. Prove each mechanism self-defending by reapplying its demonstrated bypass and showing the named control fails with its passing control alongside, then run the declared verification to completion and report its exit code.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 7
Worker branch: codex/bgow-001-73-attempt-7
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 7
Assigned base: 87dec450e5ecdefd0a34120a57b20618adc09a6d
Candidate commit: c494816853fc64e9040ed3c2c5a217242ebb078b
Reviewed candidate: c494816853fc64e9040ed3c2c5a217242ebb078b
Review verdict: PASS
Verification result: PASS
Integration commit: c494816853fc64e9040ed3c2c5a217242ebb078b
<!-- SECTION:SUMMARY:END -->
