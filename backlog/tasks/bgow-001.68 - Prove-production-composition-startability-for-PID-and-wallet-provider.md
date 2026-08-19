---
id: BGOW-001.68
title: Prove production composition startability for PID and wallet provider
status: In Progress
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
- [ ] #1 Every proof line naming a deployed composition is emitted only by a test that actually starts that composition; no evidence string names a class the test merely instantiates or does not use
- [ ] #2 The PID provider production composition is started by at least one test over HTTP, and a reproduction shows that test failing when a production bean producer is removed
- [ ] #3 The wallet provider production entrypoint is proven startable from its own main with inputs supplied only by production configuration
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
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

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-68-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
