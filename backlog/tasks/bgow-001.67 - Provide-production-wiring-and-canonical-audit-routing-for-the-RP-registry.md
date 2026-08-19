---
id: BGOW-001.67
title: Provide production wiring and canonical audit routing for the RP registry
status: Done
assignee: []
created_date: '2026-08-18 23:28'
labels:
  - feature
  - implementation
  - security
dependencies:
  - BGOW-001.07
  - BGOW-001.25
milestone: m-0
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-keys.md
  - docs/components/svc-rpreg.md
  - docs/requirements/services.md
modified_files:
  - services/rp-registry
type: task
parent_task_id: BGOW-001
ordinal: 67000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: make the RP registry runnable as a deployed service rather than only inside its own test harness, and route its privileged-action audit through the canonical OPS-OBS batch instead of a component-local keyed digest.
requirement_ids: SRV-012; SRV-030
contract_ids: CTR-036–CTR-038
component_ids: SVC-RPREG; OPS-OBS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The rp-registry application starts from its own main entrypoint with every runtime input supplied by production configuration, proven by a controlled reproduction that fails before the change and succeeds after
- [x] #2 No type required by a production bean is constructed only in src/test; a repository-wide check enumerates every component's production bean parameter types and fails when any lacks a producer outside the test source set
- [x] #3 Privileged lifecycle and policy actions emit audit through the canonical OPS-OBS batch path rather than a component-local keyed digest, and fail closed when that counterpart is unavailable instead of self-acknowledging
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

BGOW-001.25 is `Done` at attempt 11 after nine reviews. A repository-wide sweep
afterwards found that the component it delivered cannot start outside its own test
harness.

### The defect, found by static analysis and to be proven by execution

`services/rp-registry/.../Main.kt:17` declares `RegistryRuntimeInputs`, holding the
component's entire dependency graph: `RunContext`, `ProjectionSigner`,
`RegistryAuthorities`, `accessArtifacts`, `RegistryPersistence`,
`ProtectedSecurityAuditStore`, `AuditDigestKey`, `Clock`.

Two production `@Bean` methods consume it — `Main.kt:36` and `:41` — and **nothing
in any main source set produces it**. The only producer in the repository is
`src/test/kotlin/.../TestSupport.kt:163`. Every member type independently has zero
production `@Bean`s. `main()` (`Main.kt:74`) is a bare
`runApplication<RpRegistryApplication>`, so the deployed process asks Spring for a
bean only the test source set defines.

Consequently every BGOW-001.25 claim proved "over HTTP against the deployed
composition" — the standard this campaign imposes precisely to rule out hand-built
fixtures — ran against a context whose whole dependency graph *was* the fixture.
It is the campaign's dominant defect class lifted to the composition level, which
is why nine reviews of individual controls never saw it.

Scope checked at the time: `services/pid-provider`, `services/wallet-provider` and
`services/attestation-provider` were all clean; only rp-registry has it.

### The audit key is not a missing OPS-KEYS row

An earlier note recorded "no OPS-KEYS row for the RP-registry audit HMAC" as a
canon gap and recommended adding a catalogue row. **That was wrong and must not be
done.** Canon already provides the path and it is already implemented:

- `docs/components/ops-keys.md:244` — `audit-dsse-signer` is the protected
  operational/security audit *batch* key, owned by OPS-OBS, domain/token
  `operations-audit`.
- **BGOW-001.07 is `Done`**, and its acceptance criterion #3 requires that
  operational audit DSSE batches close only by invoking the real OPS-KEYS
  `audit-dsse-signer` through `CTR-036`, enter OPS-OBS through `CTR-037` and hand
  digest-only evidence through `CTR-038` — explicitly rejecting *fixture* closure.
- `docs/components/svc-rpreg.md:122` requires immutable audit for privileged
  lifecycle and policy actions but grants the registry no key of its own.

Minting `rp-registry-audit-mac` would have created a second audit path outside the
immutable batch — "a guard another route walks around". The tell that was missed
for weeks: `artefact_key_bindings` has 53 entries and exactly one `MAC` operation.

### Why a new task rather than reopening BGOW-001.25

Reopening was attempted for the sibling defect BGOW-001.65 and reverted. A `Done`
task cannot be amended: its Done state must be exactly one non-merge commit
directly on its candidate that changes only the task file, so any later edit
breaks it — and dependents that are already `Done` become tasks with an unfinished
dependency. BGOW-001.25's own acceptance criteria are unaffected by this defect, so
retroactively un-Done-ing it would misstate the ledger.

## Order of work

**Reproduce first.** Before changing production code, demonstrate that the
application fails to start without the test classpath — the expected failure is
`NoSuchBeanDefinitionException` for `RegistryRuntimeInputs`. Record that output. A
fix without a demonstrated before-state is unproven, and this defect was found by
reading rather than by any test.

Then supply real production configuration for every runtime input, following
`services/attestation-provider`'s entrypoint as the model: it reads each dependency
from the environment, builds real key material and validates before serving.

For the audit specifically, route privileged lifecycle and policy actions through
CTR-036/037/038 into the OPS-OBS batch. If that counterpart is not consumable from
this component, define the verifiable artefact required from it and fail closed
without it — never self-acknowledge, and do not reintroduce a local audit key.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Demonstrate the missing production wiring first by starting the application without the test source set and recording the NoSuchBeanDefinitionException for RegistryRuntimeInputs. Then supply production configuration for every runtime input — run context, projection signer, registry authorities, access artefacts, persistence, protected audit store and clock — reading each from the environment and validating it before serving, following the attestation provider entrypoint as the model. Remove the component-local audit digest key and route privileged lifecycle and policy actions through CTR-036 to the real OPS-KEYS audit-dsse-signer, into OPS-OBS through CTR-037, handing digest-only evidence through CTR-038, failing closed when that counterpart is unavailable rather than self-acknowledging. Add a repository-wide check that enumerates every component's production bean parameter types and fails when any type has no producer outside the test source set, so this class cannot recur silently. Prove the fix by restarting the application from its own entrypoint and by mutation of the new check.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-67-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: e8c66dcc8b32560dbfa7a7fdf58b6ffe684ddca5
Candidate commit: a4de018c0989f9e4e49756bd9b7360f2e1962178
Reviewed candidate: a4de018c0989f9e4e49756bd9b7360f2e1962178
Review verdict: PASS
Verification result: PASS
Integration commit: a4de018c0989f9e4e49756bd9b7360f2e1962178
<!-- SECTION:SUMMARY:END -->
