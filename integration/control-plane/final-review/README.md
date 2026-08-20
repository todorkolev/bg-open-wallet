# Offline final-review verification tooling

Pre-RC tooling for the external final engineering review: the G1
`final-reviewer-trust-set-v1` and `FINAL_REVIEW_VERDICT_DSSE_V1` validators, the
producer/validator detection surface, and the
`final-review-keyholder-challenge-proof-v1` offline verifier that BGOW-001.50
consumes before it may bootstrap-sign or activate a run.

## The defining constraint

No runtime, no run scope, no `OPS-KEYS` use.

That is a property of the build graph and of the source, not a convention:

- `build.gradle.kts` declares no project dependency at all. The compile
  classpath is exactly the build image's own `kotlin-stdlib`, so `:ops-keys`,
  `:ops-evidence` and every other component are absent from it.
- The module performs no I/O. Every input is caller-supplied octets and every
  output is a value. There is no file, stream, socket, process or environment
  access anywhere in `src/main`, so none of the controlled derived canonical
  artefacts — the completion-evidence index, either detached DSSE, the release
  manifest, the teardown observation or the request file — can be written from
  here.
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

`StructureTest` derives the constructible set from the compiler's class files,
not from the spelling or line layout of source declarations. It fails if a type
loses its private constructor, and equally if a public-constructor type is not
one of eight exact reflected value APIs. Those APIs are the five
scalar/container JSON values, `SchemaViolation`, `FinalReviewRejection` and
`NonceLedger`; adding any public field or method invalidates the no-claim
justification. The ledger's two mutable fields have a separate executable
justification described below rather than inheriting an exemption from that
type-level classification.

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
`Collections.unmodifiable*`, and that difference is what makes the property
checkable. `Collections.unmodifiableMap(callerMap)` is a live view: read-only
through the wrapper and fully alive behind it. The JDK `copyOf` factories always
copy and always return a distinct `java.util.ImmutableCollections` type, so
`StructureTest` can decide from the *value* whether a collection is detached
instead of trusting that the line which produced it still contains a copy. The
price is that a frozen `Set` or `Map` has an unspecified iteration order, so
nothing depends on one; RFC 8785 member order is produced by sorting in `Jcs`.

`StructureTest` states the property in three independent forms: a reflective deep
walk over every field of every object the module can produce and every static
field of every compiler-discovered type; a source rule over property
declarations; and a compiler-derived requirement that the module declares no
named nested type. The constructible census comes from emitted Kotlin type
metadata, so legal reformatting cannot narrow it. Fixture roots, reflectively
constructed transient values and compiler-discoverable object/enum instances
then have to reach every concrete top-level type; there is no name-based
reachability exemption. The walk accepts only the exact detached JDK collection
implementations and exact immutable scalar/external leaf types it observes, and
has negative probes for live unmodifiable views and a mutable opaque `Date`.
`ChallengeTest.testPostValidationMutation` runs both mutation and substitution
as six probes, against the transaction, the run-key register and the timeline,
each with the control that refuses the same input presented up front.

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
and their exception is earned before the walk may skip them. The control constructs
two ledgers and verifies for each field that its backing field is private/final,
that no method can return a reference, that no other owner field aliases it, and
that the sole argument-free owner constructor creates a distinct exact empty
`LinkedHashSet`. The source rule accepts an empty mutable initializer only for
those exact fields after those checks pass. Changing either Kotlin property from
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
