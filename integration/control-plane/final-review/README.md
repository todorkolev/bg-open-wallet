# Offline final-review verification tooling

Pre-RC tooling for the external final engineering review: the G1
`final-reviewer-trust-set-v1` and `FINAL_REVIEW_VERDICT_DSSE_V1` validators, the
producer/validator detection surface, and the
`final-review-keyholder-challenge-proof-v1` offline verifier that BGOW-001.50
consumes before it may bootstrap-sign or activate a run.

## The defining constraint

No runtime, no run scope, no `OPS-KEYS` use.

That is a property of the build graph and emitted main classfiles, not a convention:

- `build.gradle.kts` declares no project dependency at all. The compile
  classpath is exactly the build image's own `kotlin-stdlib`, so `:ops-keys`,
  `:ops-evidence` and every other component are absent from it.
- The module performs no I/O. Every input is caller-supplied octets and every
  output is a value. The structural control reads the emitted classfiles with
  ASM 9.9 from the build image's existing Gradle `lib` directory and rejects
  every reference to file, channel,
  stream, socket, process, environment or other-component capability. Imports,
  fully-qualified calls and Kotlin extensions therefore have the same result.
  None of the controlled derived canonical artefacts — the completion-evidence
  index, either detached DSSE, the release manifest, the teardown observation
  or the request file — can be written from here.
- The only key material that has a representation is a 44-octet RFC 8410
  Ed25519 `SubjectPublicKeyInfo` resolved from the caller-pinned trust set. A
  48-octet PKCS#8 private key fits no parameter, field or factory.

`src/test/.../StructureTest.kt` pins all three and fails when any is broken.

## Trust anchoring

Canon is explicit that neither the trust-set file, the release run context, the
request, the archive nor a verdict may self-assert the trust anchor. Every
entry point therefore takes the caller's out-of-band SHA-256 as a required
parameter with no default, and refuses when it does not match.

The exhaustive enumeration of run and `OPS-KEYS` keys is a `RunKeyRegister`
built from the exact canonical `infra/key-management/catalogue.json` octets
under a caller pin. It must declare a row for every catalogue key before it is
usable, so an empty or partial register is a named refusal rather than a silent
pass.

## Construction discipline

Every type that carries a "this verified" claim — `FinalReviewerTrustSet`,
`ReviewerRow`, `FinalReviewRequest`, `KeyholderChallengeProof`,
`PreactivationTransaction`, `ActivationTimeline`, `ActivatedRunContext`,
`VerifiedVerdict` and `FinalReviewAcceptance` — has a private constructor and
exactly one factory, and construction runs the full validation. For most of them
the factory is where the rules live. For `PreactivationTransaction` and
`ActivationTimeline` the rules live in an `init` block below the frozen property
instead, so that the rules cannot run against anything but the retained
snapshot; their factories carry no rule of their own and exist only to keep the
constructor private. There is
deliberately no factory anywhere that accepts already-computed field values:
such a factory would be a second entry point, visible to every other source in
this module and to the tests, from which an unverified instance could be minted.

Most of those factories start from the exact stored octets. Two start from a
value that is itself unforgeable for the same reason, which is deliberate rather
than a gap:

- `ReviewerRow.of` takes one already-parsed member of a trust set whose octets
  `FinalReviewerTrustSet.accept` has already required to be exact RFC 8785 JCS
  against its committed schema. It is `internal` and has no other caller.
- `ActivatedRunContext.of` takes a `PreactivationTransaction`, together with the
  nonce ledger, the timeline and the bootstrap horizon.

`StructureTest` derives the construction topology from every emitted classfile,
not from the spelling or line layout of source declarations. It fails if a type
loses its private constructor, if any real private constructor acquires a second
bytecode construction instruction, and equally if a public-constructor type is
not one of eight exact reflected value APIs. Constructor sites are an ordered
instruction inventory, not a set of callers: a validating and an unchecked
branch in one factory count twice. Method equality uses the raw JVM name and
descriptor with no `$` normalisation, so a `$shadow` method and an overload are
both additional APIs. Abstract classes are construction-bearing declarations
too: their emitted constructors are checked even though the class itself cannot
be instantiated, because friend-module code can subclass a JVM-public or
protected constructor. Those APIs are
the five scalar/container JSON values, `SchemaViolation`,
`FinalReviewRejection` and `NonceLedger`; adding any public field or method,
including a synthetic one, invalidates the no-claim justification. The ledger's
two mutable fields have a separate executable justification described below
rather than inheriting an exemption from that type-level classification.

Synthetic default-constructor bridges are not omitted from this topology. Each
must end in `DefaultConstructorMarker` and delegate to exactly one emitted real
constructor. For every Kotlin-metadata type with an enclosing class, the type's
own `InnerClasses` row supplies the distinction: a null `inner_name` is an
anonymous object expression, while a non-null value is a named declaration.
The generated binary name is never inspected. A named nested declaration is
accepted only when its complete classfile topology is the Kotlin companion
shape: no real public constructor, one static-final field of that exact nested
type on its enclosing class, and one construction instruction in that enclosing
class's `<clinit>`. A public nested claim stored in a static-final field therefore
cannot masquerade as a companion. The main-source positive probe executes a
non-capturing `object : Runnable`, returns its exact runtime class and requires
that class to carry the anonymous classfile classification and no captured
fields.

The former `SUPERSEDED_VERDICT` backstop was a redundant unreachable branch.
Within one accepted scope group, unique signed digest edges cannot supersede
every finite vertex without a SHA-256 cycle; bad lineage is refused before
selection. The branch and enum member are removed, while the following exact
`live.size == 1` check remains fail-closed. There is therefore no upstream path
whose change can make a supposedly unreachable special reason reachable.

## Copy first, validate the copy, retain that same copy

Kotlin's `List`, `Set` and `Map` are read-only *views*, not immutable values, and
they are *interfaces*. A caller keeps a live handle to any `MutableList` it hands
over, and can equally implement `List` itself and return different elements on a
later read. Two mechanisms have breached this module through that gap:

- *Mutation.* Three inputs it refuses when presented up front — a proof bound to
  a foreign trust set, a proof binding a changed reserved horizon, and a
  decreasing activation sequence — were accepted when the same caller kept its
  collection and swapped the contents after the checks had passed.
- *Substitution.* Freezing the collection did not close that, because the freeze
  came after the checks. A `List` returning the honest proofs while every
  per-proof rule ran, and a substitute once the copy was finally taken, produced
  an `ActivatedRunContext` binding a proof that had never been checked against
  the caller-pinned trust set.

The rule the module holds to is therefore an ordering, not a wrapper: **no
externally supplied collection, map or array is read twice.** It is snapshotted
on first contact by `frozenList`, `frozenSet`, `frozenMap` or `snapshotOf`, and
every later read — the validation included — goes to that snapshot. Where a type
validates in `init`, the frozen property is declared above the `init` block, so
Kotlin's initialisation order makes "what was checked is what is kept" true by
construction rather than by the discipline of whoever edits the factory next.
Where a digest is retained it is taken from the snapshot before any rule reads
it, so a type's digest is always the digest of the octets it inspected. No type
has an array-typed property at all, because an array has no immutable form:
`ReviewerPublicKey` consumes the `SubjectPublicKeyInfo` octets and keeps only the
digest it derived from them.

This is a removed hazard, not a detected one. There is no second read to poison,
so a substituting collection is a no-op rather than an attack to notice.

The freezing helpers use `List.copyOf`, `Set.copyOf` and `Map.copyOf` rather than
`Collections.unmodifiable*`. `Collections.unmodifiableMap(callerMap)` is a live
view: read-only through the wrapper and fully alive behind it. The JDK `copyOf`
factories detach their result. The price is that a frozen `Set` or `Map` has an
unspecified iteration order, so nothing depends on one; RFC 8785 member order is
produced by sorting in `Jcs`.

The retained-state census is derived from types, not fixture values. It visits
every declared field of every emitted main classfile — including file facades,
companions, synthetic members and enum caches — and classifies the field's
declared type before any instance exists. Arrays are forbidden. Every field
whose declared type admits a `Map` or `Collection` is final and has exactly one
classfile write whose immediate producer must be an emitted module helper. The
write is also proved to have no jump, switch or exception-handler entry between
that helper call and the `putfield`/`putstatic`, so a conditional raw-reference
path cannot merge after the helper and borrow its linear predecessor. The
helper itself must be straight-line and handler-free, pass its sole argument to
the matching JDK `List.copyOf`, `Set.copyOf` or `Map.copyOf`, and return that
exact result. It may not reload the argument, read a field, allocate a wrapper
or contain a branch. Thus every state admitted by the field type, including a
caller-supplied map shape absent from all fixtures, goes through a detached-copy
boundary. The three helpers are also executed against
mutable callers, while all three `Collections.unmodifiable*` live-view forms
are simultaneous negative probes.

Module-declared field types are final values or sealed hierarchies whose every
permitted subtype is emitted in this module, so their fields recursively remain
inside the same census. External leaves use an exact immutable-type allowlist;
the mutable opaque `Date` is its negative probe. `PublicKey` is the one opaque
JDK interface retained: its field has one constructor write, no constructor can
accept a caller key, and the field is written from the exact
`KeyFactory.generatePublic(KeySpec):PublicKey` result. The only intervening
instructions are Kotlin's exact stack-preserving `DUP`, diagnostic string and
non-null check; there is no local/argument load or branch, switch or handler
entry between the call and `putfield`, so a caller-supplied key cannot borrow
an unrelated factory call as its justification. The JDK
provider object's private internals cannot be enumerated without breaking
module encapsulation; this is the only state not inspectable from module
bytecode. Its exact write provenance is derived structurally and the provider
behavior is exercised by the Ed25519 verification tests. No production field
coverage, field discovery, allocation, write site or admitted input state
depends on a sample instance.

Main sources carry an allowlist, not a JDK denylist. `ClassfileInventory` walks
every emitted main class and derives canonical sorted rows for every external
type reference, exact method owner/name/descriptor, field opcode/descriptor,
embedded handle and dynamic bootstrap. The derived set must equal
`src/test/resources/main-api-allowlist.txt`; an added API, an overload, a field
write, a handle substitution or a new bootstrap shape therefore fails the
named `structural-isolation` control. The file is generated from the emitted
authority rather than transcribed from source tokens, and its sorted/unique/
newline-canonical form is checked before comparison.

The current complete surface is 275 enumerable rows: 78 types, 155 methods,
5 field operations, 1 handle and 36 dynamic shapes, with SHA-256
`c72cab3bc61edeaad90e59ddd74426064a71a4c0a83302063b320873f7b00c4f`.
It is printed in full by the passing control. This permits only the exact
`java.*`/`javax.*`/`kotlin.*` APIs the component already emits. `NumberFormat`,
locale or charset SPI, JNDI, reflection, class definition, direct `CallSite`
construction, native loading and future JDK registries are outside the set by
default; none needs to be anticipated or named as forbidden.

The allowance for the control walk is not a source-directory claim: the main
and test roots are derived from the runtime code-source locations of an emitted
implementation anchor and an emitted control anchor. Their complete classfile
inventories must be disjoint and each anchor must occur only in its own output.
The test inventory is deliberately outside the main allowlist and must retain
and execute working counterparts for
`LambdaMetafactory`, `ConstantBootstraps`, direct `StringConcatFactory`,
`MethodHandleProxies`, var-handle lookup, bean read-method invocation, JNDI
provider lookup, JAXP provider discovery, locale and charset SPI,
`Lookup.defineHiddenClass`, and direct `ConstantCallSite`, `MutableCallSite` and
`VolatileCallSite` construction. A harmless `NumberFormat.getInstance`, a
Kotlin `::class.java` literal and an `object : Runnable` are also executed in
test sources; the class literal remains inert, and the runnable carries only its
supplied behavior. Main sources independently execute a non-capturing
`object : Runnable` as the positive classfile-classification control above.

Concrete mutable collection fields derive their own classification; no ledger
field name or owner list decides the boundary. Their bytecode must show one
argument-free owner constructor with no branch or handler, one distinct no-arg
allocation immediately written to each private-final field, and no other call
or field access. That proves fresh empty, unaliased initial state for every
thread and input. Every enum must likewise expose exactly one synthetic values
array and one entries cache, with the exact compiler builder, `<clinit>` writes
and getter reads. An extra synthetic array or any post-write array mutation
therefore changes the derived topology and fails before a live value is sampled.
`ChallengeTest.testPostValidationMutation` runs both mutation and substitution
as six probes, against the transaction, the run-key register and the timeline,
each with the control that refuses the same input presented up front.

The gating `finalReviewTest` task always clears the diagnostic test filter and
forces non-mutation mode. A separate `finalReviewMutationTest` task enables one
named control for load-bearingness proofs; the program rejects a filter outside
that mode, so an inherited environment variable cannot turn the repository gate
into a partial run.

The emitted test classfiles must contain exactly one exception handler: the
exact production `HarnessKt.captureRejection(Function0):CapturedRefusal` wrapper
catching `FinalReviewRejection`. Untyped JVM catch-all handlers are inventoried
too. Test executors use daemon threads and explicit successful-path shutdown,
so compiler cleanup does not create a broader `Throwable` allowance that an
unrelated refusal test could hide behind.

## Self-defending filter inventory

The controls treat discovery and classification as mechanisms in their own
right:

- **Discovery.** Inventory inputs must be regular, non-symlink `.class` files;
  each path must equal the classfile's declared internal name, names must be
  unique, and the inventory must contain a fixed module anchor. Kotlin metadata
  may separate real declarations from helpers only after every omitted class is
  shown to be either a metadata-bearing static facade with no real public
  constructor, or the one raw-name-pinned inlined JCS comparator with no fields,
  a sole no-argument constructor and only `Comparator.compare` methods.
- **Source-set boundary.** Main and test inventories come from two emitted
  anchors' code-source roots, must be disjoint, and must contain only their own
  anchor. Only the derived main inventory is compared with the external-API
  allowlist; the test inventory is required to retain its reflective walk and
  active capability fixtures.
- **Normalisation and deduplication.** Public API names remain raw JVM names.
  Constructor calls remain instruction lists. Obligation and test declarations
  begin as row lists whose keys must be unique before conversion to lookup maps.
  The only sets used for coverage encode existential membership, not a count of
  mechanisms.
- **Classification.** Public constructors use exact type-to-API rows, including
  constructors on abstract classes; synthetic
  bridges use exact marker-and-delegation topology; a Kotlin metadata-bearing
  nested class is anonymous only when its own `InnerClasses.inner_name` is null,
  while every named declaration uses the exact companion topology; module field
  types must be final or closed sealed
  hierarchies; external leaves use exact types and `PublicKey` proves its
  construction provenance.
- **Sampling.** The production retained-state census has no fixture-root or
  sample-value boundary. It is the full emitted-field/type/write/control-flow
  census above. Helper execution is a redundant positive/negative behavior
  check; it decides no production field, input state or allowance.
- **Skipping and filtering.** The only field skips are the two exact ledger
  fields discovered by concrete-type allocation provenance and exact compiler
  enum caches after their field/write/read proof. Exception handlers are not
  filtered by caught type. Build
  and settings scans strip comments, and the gate program independently requires
  the unfiltered/non-mutation environment, so commenting out Gradle assignments
  fails `gating-task-environment`. A filter is accepted only by the separate
  mutation task in explicit mutation mode.

## Replay rejection is scoped to the caller's ledger

`NonceLedger` is an in-memory value with no I/O. That follows from "no runtime,
no I/O", but it has a consequence a consumer must plan for: replaying the same
three proofs against a *fresh* ledger is accepted. This module can prove that a
nonce was not reused within a ledger; it cannot prove that a ledger is the only
one that ever existed. BGOW-001.50 owns that persistence obligation.

Within one ledger, the complete duplicate/replay/slot check and both set updates
run under the ledger monitor. `testChallengeNonceOneUse` releases 16 callers from
one barrier against one ledger for 64 identical-nonce rounds and requires exactly
one activation plus 15 named `NONCE_REPLAYED` refusals in every round. A second
barrier gives the callers two disjoint nonce batches for the same slots and
requires exactly one activation per round, with every other caller receiving the
exact replay or consumed-slot refusal appropriate to its batch.

The two owned mutable fields are the only exceptions to the immutable-value walk,
and their exception is earned before the walk may skip them. The control derives
them from every emitted concrete collection field and verifies that the backing
field is private/final, no method can return a reference, no other field can
alias it, and the sole argument-free owner constructor performs only the two
distinct exact empty `LinkedHashSet` allocations and immediate writes. Changing either Kotlin property from
`private val` to public `val` creates a getter and fails the named
`no-retained-mutable-state` control.

## Canon

Expected values are derived from canon by the test oracle in `Canon.kt`, never
from the implementation constants they judge:
`baseline/conformance-profile.md`, `baseline/test-profiles/onboarding-synthetic-v1.yaml`,
`docs/delivery/quality-gates.md` (DOD-007, which fixes the three run-horizon
members the signed projection carries apart from the proof's own `expires_at`;
the oracle binds them to `RUN_HORIZON_BINDING_FIELDS` by equality, because under
containment the gate could lose a member with the oracle still green),
`docs/evidence/README.md`, `docs/components/ops-evidence.md` (which fixes the
three trust-set row scopes), `docs/components/ops-platform.md` and the committed
schemas under `packages/contracts/generated/evidence/`.

RFC 8785 conformance is judged against octets this module did not produce: all
38 committed `COMPONENT.yaml` files, which canon requires to be exact JCS and
which `scripts/build/component_registry.py` validates independently.
