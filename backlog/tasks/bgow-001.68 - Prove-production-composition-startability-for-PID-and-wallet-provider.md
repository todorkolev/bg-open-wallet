---
id: BGOW-001.68
title: Prove production composition startability for PID and wallet provider
status: Done
assignee: []
created_date: '2026-08-19 02:25'
labels:
  - feature
  - implementation
  - security
dependencies:
  - BGOW-001.14
  - BGOW-001.67
milestone: m-0
references:
  - docs/components/svc-pid.md
  - docs/components/svc-wp.md
  - docs/requirements/services.md
modified_files:
  - services/pid-provider
  - services/wallet-provider
type: task
parent_task_id: BGOW-001
ordinal: 68000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: make the PID and wallet provider production compositions provably startable, and remove an evidence string that names a composition the test does not use.
requirement_ids: SRV-012
component_ids: SVC-PID; SVC-WP
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every proof line naming a deployed composition is emitted only by a test that actually starts that composition; no evidence string names a class the test merely instantiates or does not use
- [x] #2 The PID provider production composition is started by at least one test over HTTP, and a reproduction shows that test failing when a production bean producer is removed
- [x] #3 The wallet provider production entrypoint is proven startable from its own main with inputs supplied only by production configuration
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

BGOW-001.67's reviewer, having just proven the RP registry's production entrypoint
startable, observed that `services/pid-provider` shows the same structural pattern
one level down. Verified directly:

**The concrete defect — an evidence string that is not true.**
`services/pid-provider/src/test/kotlin/bg/openwallet/pidprovider/PidProviderTest.kt:2436`
emits:

```
deployed_composition=PidProviderApplication true_grant=http-16384 no_dob_or_exact_age=true
```

But the HTTP harness (`HttpContractHarness.kt:80`) boots
`SpringApplicationBuilder(ContractHttpConfiguration::class.java)` and hand-registers
five singletons — `pidController`, `pidFailureAdvice`, `harnessFailureController`,
`bodyPublisherFailureFilter`, `canonicalEndpointHeaderFilter`. It never starts
`PidProviderApplication`. The only reference to that class in the whole test source
is `PidProviderApplication().composePidIssuanceService(...)` at `:375`, which
instantiates it to call one method.

So the proof line names the production composition while the exercised composition
is hand-built. That is this campaign's dominant defect class — a control asserting
more than it exercises — in its most direct form: **the evidence claims the very
property it does not test.** It survived every review of BGOW-001.14 and
BGOW-001.15 because the string was plausible and nobody checked what the harness
booted.

**The distinction that matters.** BGOW-001.67 added a repository-wide bean-closure
check, and it confirms pid-provider's production bean parameter types all have
producers. That is the *closure* property. It is not the *startability* property,
which is what BGOW-001.25 was actually missing. Closure holding does not prove the
context starts.

**Scope of the sweep.** `services/attestation-provider` is clean and is the model:
its tests genuinely call `AttestationApplication.start(...)`, so its
`composition=AttestationApplication` proof line is true. `services/rp-registry` is
now the strongest case, launching a separate JVM on main classes only.
`services/wallet-provider` has a plain `main()` reading every input from the
environment — the right shape — but no test was found starting it, so its
startability is unproven rather than known-broken.

## Order of work

**Reproduce first.** Before changing anything, demonstrate that no current test
starts `PidProviderApplication` over HTTP: remove or rename a production `@Bean`
in it and show the existing HTTP suite still passes. That failure to fail is the
before-state.

Then either start the real composition in the HTTP harness, or — if canon or the
harness design makes that genuinely impossible — **delete the false claim from the
proof line** and say plainly what the harness does exercise. A truthful narrower
claim is worth more than a broad false one. Do not keep the string and add a
caveat.

For the wallet provider, prove the production entrypoint starts from its own
`main()` with inputs supplied only by production configuration, following
`services/attestation-provider/.../Main.kt` and the rp-registry entrypoint test as
models.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Demonstrate first that removing a production bean producer from PidProviderApplication leaves the existing HTTP suite passing, proving no test starts that composition. Then start the real production composition in the PID HTTP path so the deployed-composition claim becomes true, or remove the claim and state exactly what the harness exercises; keep whichever proof line remains truthful and specific. Add a startability test for the wallet provider that launches its production entrypoint with inputs supplied only by production configuration, following the attestation provider entrypoint and the rp-registry production entrypoint test as models. Audit every remaining proof line in both components for claims about composition, transport or oracle provenance that the emitting test does not exercise, and correct each to what is actually run. Prove each new startability test load-bearing by removing a production producer and showing the named test fails.
<!-- SECTION:PLAN:END -->

## Faults from review 1

Review 1 verified a great deal that holds and must not regress: the before-state
is real and worse than reported (deleting `@Bean fun clock()`, which every other
production bean depends on, still left all 41 tests green at exit 0); the
composition tokens are genuinely context-derived with no literal fallback;
AC #3 is met and load-bearing across three distinct mutations; `readyz=503` is
non-vacuous and attributable to the database; and the proof-line audit's claims
spot-checked accurate, including real third-party CBOR/COSE decoding. Declared
verification reproduced at exit 0.

One blocking fault.

**1. BLOCKING — `PidProviderApplication` cannot start at all, and the reason is
not the one the candidate gave.** Running the repository's own production run path
(`services/pid-provider/build.gradle.kts:80-85`, `mainClass =
bg.openwallet.pidprovider.MainKt`, main classes only):

```text
BeanDefinitionParsingException: Configuration problem: @Configuration class
'PidProviderApplication' may not be final. Remove the final modifier to continue.
  at ConfigurationClassPostProcessor.processConfigBeanDefinitions(...:453)
  at AbstractApplicationContext.refresh(...:603)
  at bg.openwallet.pidprovider.MainKt.main(Main.kt:194)
```

This aborts at **bean-definition parsing** — before any bean is instantiated,
before Flyway, before any environment variable is read, with no database or
network involved. Opening the class moves the failure one step:
`@Bean method 'clock' must not be private or final`. Kotlin classes and methods
are final by default and no `allopen`/`kotlin-spring` plugin is applied to any
first-party module.

So `services/pid-provider` has never been startable **on any machine**, with or
without PostgreSQL.

**The candidate's impossibility argument therefore fails.** It claimed the real
composition could not be started because Flyway migrates against PostgreSQL at
context refresh and the sealed workload runs `--network none`. Execution never
reaches Flyway. The conclusion survived by accident; the stated cause was wrong,
and the two accounts imply opposite remedies — an embedded database engine needing
new pinned coordinates (outside `modified_files`) versus opening a class inside
`services/pid-provider` (squarely inside them). The scope-based impossibility
collapses.

**Manager note on my own verification.** I checked the Flyway claim against the
source, found `@Bean(initMethod = "migrate")` at `Main.kt:34-36`, and called the
argument sound. That verified the *cited mechanism*, not the *claim*. The claim
was "this composition cannot be started"; the honest test was to try starting it,
which the reviewer did and I did not. This is the same rule I impose on every
worker — attack the guard, do not read it — applied to an impossibility argument
instead of a control. The Flyway blocker remains **unproven**: nobody has reached
it.

**Required fix, and it is small.** `services/rp-registry` is provably startable
and shows why: `RpRegistryConfiguration` is annotated
`@Configuration(proxyBeanMethods = false)`. In that lite mode Spring does no CGLIB
subclassing, so final Kotlin classes and final `@Bean` methods are fine.
`PidProviderApplication` uses bare `@SpringBootApplication`, which defaults to
`proxyBeanMethods = true` and requires a non-final class.

Prefer matching the component that works — `proxyBeanMethods = false` — over
adding an `allopen`/`kotlin-spring` plugin, which would be a new build-wide
dependency. **But check first:** in lite mode an inter-bean method call is a plain
call, not a proxied singleton lookup, so if any `@Bean` method in `Main.kt` calls
another `@Bean` method directly it would create a second instance. Audit for that
before choosing, and if any such call exists, say so and open the class and its
methods instead.

**Then do what AC #2 asks.** Start the real composition and prove it. If, once it
can be parsed, Flyway or the absent database genuinely blocks a start inside the
sealed gate, that is a legitimate finding — but it must be reported as a
**demonstrated attempt with its output**, not as a code reading. Note the
reviewer's observation that `migrations` is declared before `pidStateStore`,
`pidIssuanceService` and `jwks`, so a child-process probe asserting only "fails at
the database" would not detect removal of a production bean producer and would
itself be a proof line asserting more than it exercises.

## Also fix, from the non-blocking findings

- **`production_spring_context` tracks bean presence, not composition start**
  (`PidProviderTest.kt:2461`). Registering `PidProviderApplication()` as a plain
  singleton — no `@Bean` processing, composition not started — flips the token to
  `started`. Derive it from something only a started composition can produce.
- **The seam guard is a substring match over source text**
  (`PidProviderTest.kt:2414-2418`). A behaviour-preserving
  `val composed = …; return composed` refactor fails it, while re-adding only a
  *comment* containing `return composePidIssuanceService(` makes identical code
  pass. Make it behavioural or drop it; a guard that a comment satisfies is worse
  than none.

## Recorded, no change required

- `oracle=canonical-profile-values-and-test-recomputed-rfc8785-sha256` is an
  improvement but `Jcs` lives in `src/main`, so service and test canonicalize with
  the same implementation. Defensible as written; do not claim independence.
- `ephemeralPort()` may return the same port twice; the asserted outcome is
  unchanged either way.
- The three previously reported gaps are confirmed and non-blocking:
  `SPECIAL_TESTS` are unreachable by the gate, two wallet-provider probe tasks are
  not wired into `check`, and wallet-provider has no obligation file covering its
  non-lifecycle map at all — so the earlier framing of the third was slightly off.
  `production-entrypoint` does execute in the gate.

## Manager decision on the obligation rename

`BGOW001.15_DEPLOYED_COMPOSITION_TRUE_GRANT` was renamed to
`..._DEPLOYED_ISSUANCE_COMPOSITION_TRUE_GRANT`. Given fault 1, that retires a
BGOW-001.15 obligation by renaming rather than satisfying it. **Keep the rename**
— the narrower name is accurate about what the harness exercises — but attempt 2
must add a separate obligation covering the started production composition, so the
original obligation is satisfied rather than dropped.

## Triage note, not attempt 2's work

This task declares `requirement_ids: SRV-012`, which maps to operational-logging
field allowlists (`docs/requirements/services.md:33`) and has no bearing on
composition startability. The ID list is inaccurate; it did not change what the
candidate owed. Correct it when the task next reaches a planning state.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-68-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 8645da4ce59cdb709fdd8328cf1c9556a7f00729
Candidate commit: 523b4b7a1f0b47776eb9248d95b94885734e0810
Reviewed candidate: 523b4b7a1f0b47776eb9248d95b94885734e0810
Review verdict: PASS
Verification result: PASS
Integration commit: 523b4b7a1f0b47776eb9248d95b94885734e0810
<!-- SECTION:SUMMARY:END -->
