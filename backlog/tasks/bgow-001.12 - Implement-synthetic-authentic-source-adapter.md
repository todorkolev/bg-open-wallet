---
id: BGOW-001.12
title: Implement synthetic authentic-source adapter
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-08 13:18'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/adp-reg.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-005.md
  - docs/governance/decisions/DEC-014.md
  - docs/governance/risks.md
  - docs/integrations/ext-auth-source.md
  - docs/integrations/ext-ts11.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - adapters/authentic-sources
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 13000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement ADP-REG generated canonical PID snapshots with exact source, purpose, transaction, audience, provenance and freshness bindings and no real-data route.
requirement_ids: SRV-001; SRV-021; SRV-025
control_ids: SRV-001-C01; SRV-025-C01
acceptance_ids: ACC-002; ACC-016; ACC-041–ACC-042; ACC-046; ACC-053
contract_ids: CTR-003; CTR-031
capability_ids: CAP-008
component_ids: ADP-REG
integration_ids: EXT-AUTH-SOURCE; EXT-TS11
journey_ids: J-02; J-18
risk_ids: R-05; R-17; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Only generated reserved SYN-* records are accepted and every normalized result binds exact version, authority, purpose, audience, issuance transaction, source time and provenance
- [x] #2 Partial, ambiguous, stale, wrong-authority, wrong-schema or wrong-binding source results fail closed without operator free-text override
- [x] #3 No real endpoint, credential, PII-derived fixture, external egress or production source fallback exists
- [x] #4 TS11/catalogue invocation rejects before fetch or state and the adapter produces reproducible contract evidence and deletion behavior
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the Kotlin adapter with a signed/versioned deterministic synthetic registry, strict normalized result schema and bounded persistence. Add positive, mismatch, ambiguity, freshness, purpose, deletion and no-egress/no-TS11 tests plus component dossier and Compose profile.

## Pinned obligation counts

245 obligations, pinned as ledger data before implementation begins. A count
that falls means a dropped obligation; one that rises means an invented or
redundant one. A wrong count is mine to correct, reported by name with the row —
never adjusted by the implementation, and never adjusted to match one.

| Block | Subject | Conditions |
|---|---|---:|
| T | acceptance boundary stated by the task | 25 |
| S | canonical snapshot, claims, provenance and binding | 57 |
| F | fail-closed and non-disclosure behaviour | 23 |
| B | synthetic-only boundary, retention, evidence and TS11 | 73 |
| G | governance, journey and work-package conditions | 67 |
| **Total** | | **245** |

**Why these numbers and not the first extraction's.** An initial extraction
reported 247. An independent adversarial re-derivation of all five blocks
reported 245 — a net difference of two that conceals the real result. G fell
from 103 to 67 and B rose from 52 to 73; S rose from 39 to 57 and F fell from
28 to 23. The near-identical total was under-counting by merged conditions
cancelling over-counting by out-of-scope rows.

The G reduction is almost entirely obligations belonging to other tasks, each
named with its owner: release and profile governance to BGOW-001.04, RP
registry to BGOW-001.25, evidence inventory to BGOW-001.23, presentation
unlinkability to BGOW-001.34, dual-format issuance to BGOW-001.14, generic and
PoA attestation routes to BGOW-001.16 and BGOW-001.20, proofing to
BGOW-001.13, cross-component activation to BGOW-001.17. I verified those owner
tasks exist with those titles and that the cited canon lines say what is
claimed. The S and B increases are single rows that stated several
independently violable conditions.

**Report a count you believe wrong by name with the row and the reading that
makes it wrong, and leave that part failing.** Two derivations disagreeing by
36 rows in one block is exactly the situation where a third reader finds more.

## How a condition qualifies as observed

This rule cost BGOW-001.06 sixteen attempts and eleven reviews. It is settled;
do not re-derive it.

> **Observed** — a value read at a path fixed by a schema this task cannot
> choose, compared to a literal in immutable canon at a cited, verified anchor.
> **Deferred** — everything else, by name, with the artefact that would settle
> it and an open task that could produce it.

Both sides must sit outside the implementation. A test is a tautology when the
implementation picks both sides and sound when it picks neither. The question
is never who *refuses* a fact; it is who *chooses the expected value*.

**A real parser is not a schema.** JSON, YAML and CBOR fix encoding only, so a
project-invented document parsed by `json.loads` leaves every member name ours.
BGOW-001.06 lost 73 observations to exactly that. Ask only: **can this task
choose where the value sits?**

**Never add a field the harness reads about its own evidence.** Every mechanism
defeated on BGOW-001.06 was one: a canon phrase that was verbatim but wrongly
anchored, a specification citation swapped for an unrelated RFC, a truthy
`authority` string, and a seedable record of an external execution. Presence is
mechanically checkable; aboutness never is.

**A check with no negative proof is not a check**, and every condition needs an
isolated failing case that violates only itself.

## Three freedoms removed, after attempt 4

Attempt 4 reproduced the BGOW-001.06 defect family on its first review, although
my dispatch listed every one of these forms as prohibited. Listing forbidden
locations does not work; removing the freedom does. These are not guidance.

**1. There is no expected refusal string.** `condition_harness.py` built the
expected reason as `f"{identifier.replace('-','_')}_CONDITION_VIOLATED"` and
compared it against a reason produced the same way — the expected side generated
from the condition's own identifier spelling, on both sides. Delete it. A
condition is proved by exactly this and nothing else: the control artefact is
accepted; the artefact with only that fact violated is refused; disabling only
that condition's enforcement makes the same artefact accepted; restoring it
makes it refused again. Ownership is established by the disable step, never by
matching a string. If a refusal carries a reason at all, no test may assert a
reason derived from an identifier.

**2. No test may enumerate the observed set.** `test_conditions.py` asserted
`set(OBSERVED_SOURCES) == {"S-01", ...}` — an exact-values table keyed by
condition. The observed set is whatever rows carry observed status in the
catalogue; the only assertion permitted about it is that observed plus deferred
equals the pinned per-block totals, read from the Plan.

**3. Deferral owners are checked by capability, not membership.**
`test_conditions.py` constrained owners with a hand-written whitelist and
`deferral_errors` never checked capability at all, so a wrong-but-open owner
survives. Replace both: for each deferral, read the owner task's file, require
its status to be open, and require the path named in `artefact_needed` to fall
within that task's declared `modified_files`. A deferral whose artefact no
declared scope could produce is an error, and that check needs its own negative
proof — point one row at an open task that could not produce its artefact and
require exactly that row to fail.

### A fourth freedom, after attempt 5

The owner-capability check I required was satisfied circularly.
`condition_catalog.py:69` derived each row's `artefact_needed` from the proposed
owner's own `modified_files[0]`, so containment always held and a wrong owner
manufactured its own passing path. A check whose expected value is computed from
the thing under test proves nothing — the same defect as the identifier-derived
refusal string, one level up.

**`artefact_needed` is a property of the condition, not of the owner.** State,
for each deferral, the artefact that would settle *that* obligation, chosen
before any owner is considered and never computed from one. Then the capability
check means something: the named path must fall within the owner's declared
`modified_files`. Its negative proof must move an owner while leaving the
artefact fixed, and require exactly that row to fail.

Three further requirements from the same review:

- **Observe the emitted snapshot, not the stored registry.** The S-03 conditions
  govern the snapshot the adapter emits; the harness read the registry fixture
  instead, so they graded the wrong artefact.
- **A regression proof must fail for its own reason.** The mutation harness
  combined a Kotlin compile marker with Python execution output, so a Python
  syntax or import failure could count as proof. Each case must show the mutated
  code built and then that its own named test failed for its own reason.
- **Seven conditions are over-deferred.** They read immutable CTR-003 paths with
  canon literals available. Observe them or state, per condition, why the path or
  the literal is not what it appears to be.

### The capability check is withdrawn, after attempt 6

I required a deferral's owner to be capable of producing its artefact, and
attempt 5 satisfied it circularly by deriving the path from the owner. I then
required the path to be a property of the condition, and attempt 6 satisfied
that too: `artefact_scope` became a separate field whose values still reproduce
the selected owner's declared scope in 236 of 236 rows. The mechanism was
independent; the data was co-authored.

That is four relocations on this task and the same lesson as the previous one.
**Any per-condition datum this project writes can be co-authored to satisfy a
check over it.** A fifth phrasing would be satisfied a fifth way. So the
requirement goes rather than being guarded again.

**What a deferral must carry**: the condition, a named owner, and prose saying
what would settle it. **What is machine-checked**: that the owner names a task
file that exists, that its status is open, and that it is not this task. Those
are read from `backlog/tasks/` — files this task cannot write — so none of them
is co-authorable.

**Capability is not machine-checked.** Whether an owner could really produce
what a deferral needs is a judgement, and it belongs to me and to review, where
it has in fact been exercised: reviews of this task have twice checked owner
capability by reading task scopes, and that is the right place for it. Delete
`artefact_scope`, the containment check and its negative proof. Do not replace
them with another field.

Also fix, as an ordinary defect: `external_mutation_proof.py:29` and `:201`
accept any assertion from the selected Kotlin test, so an unrelated failure
counts as proof. A mutation must fail for its own behaviour.

### The own-reason check is withdrawn, after attempt 7

Review returned `BLOCKED` and asked me to decide rather than request a sixth
formulation. It is right, and the reasoning is the one that withdrew the
capability check one round earlier.

I required a mutation to fail "for its own behaviour". Attempt 7 implemented
that with a marker token, and an unrelated assertion tagged `"partial-guard"`
was accepted as proof: the assertion chooses its own marker, so the expected
side sits in a label this project writes. Every marker scheme is co-authorable,
so a sixth phrasing would be satisfied a sixth way.

**Withdraw it.** Delete the marker requirement and any token vocabulary. What
already establishes ownership without a co-authorable datum is the four-step
proof: the control artefact is accepted; the mutated artefact is refused; the
same artefact is accepted when **only that enforcement** is disabled; and it is
refused again on restore. The disable step names an enforcement in the source,
which this project cannot fake by labelling, and that is precisely why it
survived every review while five labelling schemes did not.

A mutation campaign may therefore require compilation and that the named test
fails. It may not require, or read, any marker, token or reason string.

### The Gradle registration is single-module, and that must be recorded

Review found that `settings.gradle.kts` consumes the one reusable writable
project directory, so a second component following the same pattern is rejected
by Gradle for duplicate project directories. That is a real limitation and it
cannot be fixed inside this task's scope: unique writable project directories
need runner or entrypoint support, which belongs to `scripts/build/` under
BGOW-001.02.

Keep the arrangement — it builds, and it removed the prohibited copy — but
`adapters/authentic-sources/README.md` must state plainly that it supports
exactly one component, that a second component will fail on duplicate project
directories, and that the prerequisite fix is entrypoint support for per-module
writable project directories under BGOW-001.02. A later component task must find
that written down rather than rediscover it.

## Artefact formats, chosen before any predicate

The format list is a design decision and belongs here, not in the
implementation. For this task the admissible path authorities are:

- **The generated CTR-003 contract schema**,
  `packages/contracts/authentic-source/v1/contract.schema.json`. It is
  canon-derived, owned by BGOW-001.01, and this task's `modified_files` is
  `adapters/authentic-sources` only — so this task cannot choose its field
  names. Both payloads are `additionalProperties: false`. This is the decisive
  difference from BGOW-001.06's self-authored fixtures.
- **RFC 8785 JCS**, which canon names directly at profile line 2449
  (`serialization: RFC8785_JCS_UTF8`). Canonicalisation is externally checkable:
  re-canonicalise and compare bytes.
- **Compose**, validated by `docker compose config`.
- **X.509 and RFC 7515**, if and only if a signature carrier is adopted below.

Anything whose member names this task invents is not an observation surface.

## The Kotlin component must actually build — scope widened by one path

Attempt 1 delivered 356 lines of Kotlin that were never compiled, beside 1491
lines of Python that the tests actually exercised. That is two implementations
of one behaviour with only one tested, and the untested one is the declared
deliverable. It is the module-level form of the two-representations defect: one
representation masks failures in the other.

The cause was scope, not judgement. `settings.gradle.kts` registers first-party
modules and belongs to BGOW-001.02, which is Done, so no later task could add
itself to the build. BGOW-001.02 anticipated exactly this and recorded the
remedy in its own plan: a later task that cannot register itself without
editing a file outside its declared scope should have "that task's scope
widened by that one path in its own plan commit before dispatch rather than
discovering it as a red gate". This is that commit, and `settings.gradle.kts`
is that one path.

This is not optional work. `scripts/build/component_registry.py:71` already
declares `Component("ADP-REG", "adapters/authentic-sources/COMPONENT.yaml",
True, (GRADLE_LOCK,))` — BGOW-001.02 pre-registered this component as active
and expecting a Gradle lock. The component is required to build.

There is no JVM in the manager devcontainer; `java` is absent. The toolchain
lives in the build image, which carries Temurin 25.0.3.9, and workloads run
through `./scripts/build/run-target.sh`. Compile and test the Kotlin there.
Register only this module in `settings.gradle.kts` and touch nothing else in
it.

**Registration must not copy the module.** Attempt 2 built successfully, but
its `settings.gradle.kts` hardcodes `/workspace/adapters/authentic-sources` and
performs a recursive copy during settings evaluation, because Gradle wants a
writable project directory and `scripts/build/run-target.sh` mounts the
repository read-only at `/workspace` under a `--read-only` container.

That works and is the wrong precedent: it bakes an environment-specific absolute
path and a configuration-time side effect into a foundational file that roughly
twenty further component tasks must each edit. Twenty copies of this would be
twenty copies of a workaround.

The runner already supplies writable space — `--tmpfs /work:rw,exec` and a
`/cache` volume — so the intended shape is read-only sources with writable
scratch. Keep `settings.gradle.kts` to a plain `include` and `projectDir`, and
put the writability where Gradle expects it: a project cache directory and build
directory under `/work` or `/cache`, set from this module's own
`build.gradle.kts` and the declared command, both of which are in scope. Check
what `/opt/bgow/bin/build-entrypoint` already does before adding anything.

If no in-scope arrangement works, say so with the exact commands and errors and
leave the minimal workaround in place with a comment naming what would fix it
properly — but report it rather than letting it stand silently as the pattern
every later component copies.

**The Kotlin is the deliverable and must be exercised by the tests.** If a
Python model remains, it may only be an oracle the Kotlin is checked against,
never a parallel implementation carrying behaviour of its own. If the component
cannot be made to build, remove the Kotlin rather than shipping it unverified,
and defer it by name with the artefact and owning task — an unverifiable
artefact is a claim without evidence, which is what every rejected attempt on
the previous task had in common.

## Two decisions canon leaves open

Canon declines to choose here, so I choose, and record it rather than letting
the implementation decide silently.

**Provenance carrier.** `docs/components/adp-reg.md:56` says "a signed **or
otherwise verifiable** provenance result". That is a deliberate freedom, not a
gap. **Decision: verifiable by recomputation, not signature.** The snapshot is
RFC 8785 JCS bytes with a lowercase-hex SHA-256 digest, per profile line 2478
(`digest: SHA256_CANONICAL_JSON_LOWERCASE_HEX`); verification re-canonicalises
and recomputes. No signing key exists at this gate, and inventing one would be
the fixture-as-fallback that AC#3 forbids. `bgow-project-wire-v1` is not
inherited: `services.md:8-14` names SRV-002/008/009/014/025/030 and not CTR-003.

**Implementation-evidence schema.** AC#4 requires "reproducible contract
evidence" and canon defines no ADP-REG evidence instance format.
**Decision: reproducibility is proved by byte-identical re-derivation of the
JCS snapshot and its digest from the same inputs**, not by a project-invented
evidence document. If a fact needs an evidence file this task would design, it
is deferred instead.

## Ambiguities already resolved — do not re-litigate

Nine of fifteen reported ambiguities were not ambiguous. Resolved against canon:

- **CTR-003 carries no audience, nonce, Wallet Unit or target key, and must
  not.** `services.md:22` binds the snapshot to those "**чрез opaque
  references**"; `interfaces.md:641-643` names exactly three envelope groups —
  purpose, authorization, opaque issuance-transaction binding — which map onto
  `purpose`, `authorization_digest`, `transaction_id` and
  `issuance_binding_digest`. The closed schema is correct. Do not add fields.
- **`SYN-` scope.** DEC-005:77-79 scopes the rule by "не следват
  структура/контролна сума на ЕГН/ЛНЧ", so it governs person and source
  identifiers, not `transaction_id`, `request_id`, `run_id` or `message_id`.
- **Portrait is mandatory** (DEC-005:46-48); DEC-005:79-80 governs its value.
- **Duplicate subject is an ambiguous match** — `CAP-ADP-REG-004` fixes the four
  categories and DEC-005:84-85 makes partial/ambiguous a hard failure.
- **Egress.** AC#3 forbids *external* egress; profile line 295
  `SYNTHETIC_ENDPOINT_ALLOWLIST_ONLY` permits allowlisted synthetic endpoints.
  No route to a real authentic source; not zero network.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 8
Worker branch: codex/bgow-001-12-attempt-8
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 8
Assigned base: ab1e19f4469ca47ae94d602062f46013fae763c3
Candidate commit: b3141111eadc57e8d419bcc4029b0ca81f120f4a
Reviewed candidate: b3141111eadc57e8d419bcc4029b0ca81f120f4a
Review verdict: PASS
Verification result: PASS
Integration commit: b3141111eadc57e8d419bcc4029b0ca81f120f4a
<!-- SECTION:SUMMARY:END -->
