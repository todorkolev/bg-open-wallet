---
id: BGOW-001.69
title: Make database-backed verification reachable by the declared gate
status: To Do
assignee: []
created_date: '2026-08-19 07:51'
labels:
  - feature
  - implementation
  - security
dependencies:
  - BGOW-001.02
  - BGOW-001.68
milestone: m-0
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/requirements/services.md
modified_files:
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
  - scripts/build
  - services/pid-provider
type: task
parent_task_id: BGOW-001
ordinal: 69000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: close the verification hole where database-backed tests exist but the declared gate can never execute them, and complete the composition proof BGOW-001.68 could only partly establish.
requirement_ids: SRV-030
component_ids: SVC-PID
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The declared gate executes the database-backed tests currently held in SPECIAL_TESTS, so no class of verification is unreachable by make verify
- [ ] #2 The PID production composition is started and served over HTTP from production configuration, completing BGOW-001.68 AC #2, without disabling any production wiring
- [ ] #3 Every composition token on a proof line derives from something only a started composition can produce, not just the one token previously named
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

BGOW-001.68 proved the PID production composition is *built* end-to-end from
production configuration, but could not serve it over HTTP. Review 2 established
the blocker is threefold, by inspection of the pinned set rather than by argument:

- Of 193 pinned components the only database-adjacent hit is
  `org.testcontainers:testcontainers-bom`, **`.pom` only, zero jars**. The
  `org.postgresql` entries are drivers and `flyway-database-postgresql` is a
  dialect. **No embeddable engine is pinned anywhere.**
- `scripts/build/container-entrypoint.sh:19-20` refuses a Docker socket, and the
  workload runs `--network none`.
- SVC-PID runs `Flyway.migrate()` during context refresh, before Spring binds the
  reactive port in `finishRefresh`, so the server never starts without a database.

The same absence has a second and larger consequence that predates BGOW-001.68:
the repository's database-backed tests sit in `SPECIAL_TESTS`, unreachable by
`check`. **An entire class of verification never runs in the declared gate.** Both
symptoms are the same missing capability, so one task carries them.

## Rejected approaches — do not take these

Review 2 enumerated the cheap routes and each is worse than the honest gap:

- A hand-written PostgreSQL wire-protocol server in test code. Strictly in scope,
  and rejected because its green would attest to the emulator, not to the service.
- `@Lazy` or `@Profile` on `migrations`, `spring.main.lazy-initialization`, or a
  context initializer stripping the bean. Each disables production wiring, so the
  resulting proof would be of a doctored composition. Lazy initialisation would
  additionally destroy the probe's power to detect a removed producer — the exact
  hazard review 1 of BGOW-001.68 warned about.

A proof obtained by disabling part of the production wiring is worth less than the
honest partial result already recorded.

## Fold in: the sibling tokens

`services/pid-provider/src/test/kotlin/bg/openwallet/pidprovider/HttpContractHarness.kt:93-110`
— `bootedCompositionRoot` and `bootedApplicationClasses` derive from
`getBeanNamesForAnnotation` and `getBeanNamesForType`, both of which enumerate
manually registered singletons, so a one-line
`registerSingleton(PidProviderApplication())` still flips them. Observed in review
2's experiment E3. The shipped evidence is true, which is why it did not block.

BGOW-001.68 applied the correct rule — derive the token from something only a
started composition can produce — to the one token that had been named, and not to
its siblings on the same line. **This is the third occurrence of that pattern in
this campaign**, after BGOW-001.16's key 0 validated but not keys 1-29, and its
proof-of-age status URL bound but not the WIA and KA URLs. Write the requirement
as *every token on the line*, never as the token named.

Also: `ProductionCompositionTest.kt:115` prints `production_beans_built` from the
`PRODUCTION_BEANS` constant rather than the observed `created` list. The preceding
check makes it true; printing `created` makes it derived rather than restated.

## Decision required before dispatch

This is recorded here rather than in the `Blocking decisions` field, which the
ledger restricts to `none` or `Q-##` identifiers and which has no entry covering
build-environment provisioning.

Admitting a database engine into the hermetic build is an environment change of
the same weight as provisioning an Android SDK for BGOW-001.28. It must be pinned
and offline-resolvable like every other dependency — see the sealed-build
principle that no gate may depend on a warm cache or a network fetch. The owner
should choose between a pinned embedded engine and a controlled relaxation of the
workload's network posture before this is dispatched.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Settle first how a database engine may enter the hermetic build, then pin it in gradle/libs.versions.toml and gradle/verification-metadata.xml so it resolves offline like every other dependency. Wire the database-backed tests currently held in SPECIAL_TESTS into the declared gate so no class of verification is unreachable by make verify, and confirm each one fails when its guard is removed. Complete the BGOW-001.68 composition proof by starting the PID production composition and serving it over HTTP from production configuration, without lazy initialisation, profiles, stripped beans or any other change that disables production wiring; prove it load-bearing by removing a production bean producer and showing the named test fails. Derive every composition token on the affected proof line from something only a started composition can produce, not just the token previously corrected, and print observed values rather than constants.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
