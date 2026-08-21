---
id: BGOW-001.69
title: Make database-backed verification reachable by the declared gate
status: Done
assignee: []
created_date: '2026-08-19 07:51'
updated_date: '2026-08-21 05:37'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.68
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/requirements/services.md
modified_files:
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
  - scripts/build
  - services/pid-provider
parent_task_id: BGOW-001
type: task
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
- [x] #1 The declared gate executes the database-backed tests currently held in SPECIAL_TESTS, so no class of verification is unreachable by make verify
- [x] #2 The PID production composition is started and served over HTTP from production configuration, completing BGOW-001.68 AC #2, without disabling any production wiring
- [x] #3 Every composition token on a proof line derives from something only a started composition can produce, not just the one token previously named
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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

## Provisioning decision: settled by execution, no rule change needed

The owner authorised provisioning and asked whether the hermeticity rules needed
amending for a real database. **They do not.** A real PostgreSQL **18.4** server runs
inside the sealed build image unchanged, as an ordinary pinned Maven artefact.

Verified by execution on 2026-08-20, not by reading:

- `io.zonky.test.postgres:embedded-postgres-binaries-linux-amd64:18.4.0` is present on
  Maven Central (15 MB jar containing `postgres-linux-x86_64.txz`); the Java driver is
  `io.zonky.test:embedded-postgres`. Neither is pinned today — see below.
- The extracted binary reports `postgres (PostgreSQL) 18.4`, matching
  `baseline/versions.lock:402`.
- **Inside `bgow-build-foundation` (Ubuntu 24.04, glibc 2.39) under `--network none`,
  as uid 1000:** `postgres --version` exit 0; `initdb -D /data/db -U bgow --auth=trust
  -E UTF8 --locale=C` succeeded; `pg_ctl -w start` reported "server started"; a real
  client connection from inside the same container (`exec 3<>/dev/tcp/127.0.0.1/5433`)
  succeeded, and after `pg_ctl stop` the identical connect was **refused**. The
  negative control matters: it proves the success came from the server rather than
  anything else holding the port.

**No image package change is needed.** `readelf -d` lists 11 NEEDED libraries with
`RUNPATH=$ORIGIN/../lib`, and the distribution bundles every non-glibc one —
`libxml2.so.2`, `libssl.so.1.1`, `libcrypto.so.1.1`, `libz.so.1`, `libicui18n.so.60`,
`libicuuc.so.60`. Only core glibc comes from the image. An earlier manager note
claiming `libicuuc.so.74` was missing was wrong: that is a different build; this
distribution needs ICU **60** and ships it.

**Traps worth knowing before you start:**

- The distribution ships only `initdb`, `pg_ctl` and `postgres`. There is **no `psql`
  and no `pg_isready`** — tests must connect over JDBC.
- Resolve pinned artefacts by **group**, not filename. `postgresql-12.11.0.jar` is
  `org.flywaydb:flyway-database-postgresql` (a dialect; 12.11.0 is Flyway's version).
  The database-adjacent pins are that dialect, `org.postgresql:postgresql:42.7.8` and
  `org.postgresql:r2dbc-postgresql` (drivers), and `org.testcontainers:testcontainers-bom`
  (BOM, no jars). The task's claim that no embeddable engine is pinned is correct.
- The artefact must still be pinned in `gradle/libs.versions.toml` and
  `gradle/verification-metadata.xml` like every other dependency. Both are already in
  this task's declared paths.
- **Prove the binary starts in the sealed image before building anything on it.**

Note on the Flyway framing above: it remains accurate. BGOW-001.68 landed
`@SpringBootApplication(proxyBeanMethods = false)` and moved the
`@Bean(initMethod = "migrate")` **last**, but an `initMethod` bean still runs during
context refresh and Spring binds the reactive port in `finishRefresh`, after every
singleton is instantiated. What .68 changed is the **diagnostic** — the whole
composition is now built before Flyway runs, so a probe can distinguish "composition
built, database unreachable" from "construction stopped early".

## Extraction constraint — verified by execution, eliminates the obvious shortcut

The binaries jar ships `postgres-linux-x86_64.txz`, so the tempting minimal approach is to
pin that one artefact and extract it with `tar`. **That does not work in the sealed image:**

```
$ docker run --rm --network none bgow-build-foundation sh -c 'tar -xJf postgres-linux-x86_64.txz ./bin/postgres'
tar (child): xz: Cannot exec: No such file or directory
tar (child): Error is not recoverable: exiting now
```

`tar` is present and its help text mentions xz, but the **`xz` binary is absent** and GNU
tar's `-J` shells out to it. An earlier manager probe did extract the archive successfully
— **on the host devcontainer, not in the build image.** Do not repeat that conflation; it
is the same error that has already cost this campaign two wrong conclusions.

Getting the bytes out inside the sealed image therefore needs an in-JVM xz decoder.

### Two viable dependency shapes — choose one and justify it in the plan

**(a) Minimal, hand-driven.** Pin
`io.zonky.test.postgres:embedded-postgres-binaries-linux-amd64:18.4.0` plus an xz decoder
(`org.tukaani:xz`). Tar parsing can be hand-rolled — the format is simple and this
repository already parses stricter formats — or use `org.apache.commons:commons-compress`.
Drive `initdb` and `pg_ctl` through `ProcessBuilder`. Fewest pinned artefacts, more
first-party code.

**(b) The wrapper.** Pin `io.zonky.test:embedded-postgres`. Convenient, but its POM pulls
commons-io, commons-lang3, commons-compress, commons-codec, slf4j-api, xz **and all four
platform binary jars** — windows-amd64, darwin-amd64, linux-amd64 and linux-amd64-alpine.
Three of the four are dead weight at roughly 15 MB each, in a build that must pin and
checksum every one.

Prefer (a) unless you can show (b) is needed.

### The provisioning mechanism, confirmed

`scripts/build/provision_dependencies.py` reads coordinates from `gradle/libs.versions.toml`
`[libraries]` — exact versions only, no ranges, no duplicate coordinates — and artefacts
from `gradle/verification-metadata.xml` `<components>`. **An entry present in one half and
missing from the other fails.** Both files are already in this task's declared paths.

### Standing instruction

Prove extraction **and** startup inside the sealed image before building anything on top of
them, and show the output. Two plausible approaches have already been eliminated here by
running them rather than reasoning about them.

## The unreachable verification class, located exactly

`services/pid-provider/src/test/kotlin/bg/openwallet/pidprovider/PidProviderTest.kt:2828`
declares four database-backed tests:

```kotlin
private val SPECIAL_TESTS: Map<String, () -> Unit> = mapOf(
    "durability-seed" to ::testDurabilitySeed,
    "durability-verify" to ::testDurabilityVerify,
    "persistence-outcome-equivalence-r2dbc" to ::testR2dbcPersistenceOutcomeEquivalence,
    "teardown-r2dbc-readback" to ::testTeardownR2dbcReadback,
)
```

The selection logic at `:2851-2854` is the mechanism that strands them:

```kotlin
args.isEmpty() -> TESTS
else -> linkedMapOf(args.single() to ((TESTS + SPECIAL_TESTS)[args.single()] ?: error(...)))
```

The declared gate invokes the suite with **no arguments**, so it selects `TESTS` only.
`SPECIAL_TESTS` is reachable exclusively by explicit name, and nothing passes one. These
four are the "entire class of verification that never runs" this task exists to close —
AC #1 is satisfied only when all four execute under `make verify`.

Note two of them are a **pair**: `durability-seed` then `durability-verify`. Whatever
wiring you choose must preserve their ordering and the state handed between them, or
`durability-verify` will pass vacuously against state it seeded itself. Show that it fails
when the seed step is skipped.

## Attempt 1 review: REWORK — the sibling tokens still accept decoys

Almost everything passed, by execution:

- **AC #1 met at the gate.** The unmodified no-argument workload ran all four formerly
  stranded tests in order and reported `PID_PROVIDER_TESTS passed=46`. A forced
  `durability-seed` failure failed the whole sealed workload, so the gate genuinely depends
  on them.
- **The seed/verify pair is honest.** Skipping the seed produced exit 1; the control ran
  `durability-seed` and `durability-verify` in distinct child JVMs with `fresh_jvm=true` and
  a durable database read-back.
- **AC #2 met.** Main-only separate JVM, environment-only configuration, a real `migrations`
  bean, HTTP server and metadata response at HTTP 200 — and removing the migrations producer
  fails the named test.
- **Hermeticity intact.** Both coordinates exactly pinned in the catalogue and the
  verification metadata; offline verification passed from the read-only Maven volume; the
  workload ran `--network none`.
- **Extraction is safe.** Absolute-path, `..`-traversal and outward-symlink entries each
  **threw and failed** rather than being skipped.
- **No regressions.** The previous 42 PID tests kept their named proofs; nothing disabled or
  skipped; PostgreSQL, JVM and Netty scratch state stays under the Gradle build area, not
  `/tmp`.

### B1 — AC #3 is met for the root token but not for its siblings

`ProductionCompositionTest.kt:104` and its neighbours. The attempt's own decoy registered
`PidProviderApplication()` and was correctly caught. The reviewer registered **that plus
manual `clock`, `jwks` and `PidFailureAdvice` instances under their exact production
names**, ran the affected PoA test in the sealed no-argument task, and got:

```
REVIEW_FOCUSED_affected_poa_line_exact_decoys_rc=0
http_composition_root=pidProviderApplication
http_composition=pidController+pidFailureAdvice
production_spring_context=started[..., clock, jwks, pidFailureAdvice, ...]
http_status=200
PASS poa-age-derivation-and-deployed-issuance-composition
```

Manually registered exact-name singletons still satisfy several composition tokens, so AC #3
is not met. The literal `production_configuration=unaltered` at `:122` is a restated constant
rather than an observed value.

**This is the fifth occurrence of this pattern on this campaign** — after BGOW-001.16's key 0
versus keys 1-29, its status URL versus the WIA and KA URLs, BGOW-001.68's one composition
token versus its siblings, and a manager dispatch that named two literals where seven
existed. The dispatch for this attempt warned about it in terms and it recurred anyway,
because the attempt's mutation exercised **one** decoy while the criterion covers **every
token on the line**.

**The requirement, as a property:** every token printed on that proof line derives from
something a manually registered singleton cannot produce, and every printed value is observed
rather than restated. **Prove it with all decoys registered simultaneously** — the reviewer's
exact mutation — not one at a time, and keep the passing control alongside. A mutation that
registers a single decoy cannot distinguish a derived token from a coincidentally-correct one.

## Attempt 2 review: REWORK — audit EVERY proof line, and mutate every token at once

Attempt 2 fixed what it was asked to fix. `ALL_DECOYS` now returns `rc=1`, rejecting exactly
`[pidProviderApplication, clock, jwks, pidFailureAdvice]` after the independent production
child had served HTTP 200, so attempt 1's singleton-decoy escape does **not** recur. All four
database tests ran in distinct children, each individual forced failure failed the
no-argument gate, the seed-skipped `durability-verify` exited 1 against a passing seeded
control, and removing `migrations` failed at `ProductionCompositionTest.kt:115` for the
intended missing-bean reason.

The reviewer then enumerated the proof lines independently — rather than checking the
author's table — and found the same class in a place neither the finding nor the fix had
looked.

### B1 — five startup-line tokens are restated or parent-supplied

`ProductionCompositionTest.kt:128` hardcodes:

- `process=separate-jvm`
- `classpath=main-only-no-test-classes`
- `inputs=environment-only`
- `bean_definition_parsing=passed`

and prints `database=postgresql-${database.port}` from the parent-owned fixture rather than
from child output. A mutation replacing all five with false decoys — `parent-process`,
`test-classes-present`, `defaults`, `failed`, `not-postgresql` — **still passed**
`production-composition-startup`.

### B2 — one PoA-line token is parent-supplied

`PidProviderTest.kt:2419` obtains `issuance_instant` from the parent. Replacing only that
printed expression with `Instant.EPOCH` passed the named test and the build at `rc=0`,
emitting `issuance_instant=1970-01-01T00:00:00Z`.

### The reviewer's independent enumeration

- **Startup line, observed:** `entrypoint`, `configuration_root`, `context_state`,
  `production_beans_built`, `database_bean`, `http_server_started`, `http_status`.
- **Startup line, not observed:** the five in B1.
- **PoA line, observed:** `boundary_results`, `grant_after_birthday`, `source_lookups`,
  `issuance_composition`, `http_composition_root`, `http_composition`,
  `production_spring_context`, and the rest of the table.
- **PoA line, not observed:** `issuance_instant`.

### This is the sixth occurrence, and the manager's wording contributed

Attempt 1's dispatch said "derive every composition token on **the affected proof line**" —
singular. There are **two** proof lines in these tests, and attempt 2 audited the one named.
The requirement is not "every token on the line"; it is:

> **Every token printed by any proof line in these tests is observed from the running
> production child — its log output, its HTTP responses, its decoded artefacts or a deployed
> fixture read. No token is a literal, a parent-process value, or anything true by
> construction.**

**The proof method matters as much as the property.** A mutation that replaces one token, or
one line's tokens, cannot distinguish a derived value from a coincidentally-correct one.
Replace **every token on every proof line simultaneously** with false decoys and show each
named test fails, with the unmodified control passing alongside. Then enumerate the lines
yourself — the reviewer's enumeration above is a cross-check, not the specification.

If a token cannot be derived from the child, delete it. A token that is true by construction
proves nothing regardless of its label.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Settle first how a database engine may enter the hermetic build, then pin it in gradle/libs.versions.toml and gradle/verification-metadata.xml so it resolves offline like every other dependency. Wire the database-backed tests currently held in SPECIAL_TESTS into the declared gate so no class of verification is unreachable by make verify, and confirm each one fails when its guard is removed. Complete the BGOW-001.68 composition proof by starting the PID production composition and serving it over HTTP from production configuration, without lazy initialisation, profiles, stripped beans or any other change that disables production wiring; prove it load-bearing by removing a production bean producer and showing the named test fails. Derive every composition token on the affected proof line from something only a started composition can produce, not just the token previously corrected, and print observed values rather than constants.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-69-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 69e0b00fffde3b8396fa6fab1747ebdd080aee22
Candidate commit: a61a03006d84467026f724da72adfbd7ae926fb1
Reviewed candidate: a61a03006d84467026f724da72adfbd7ae926fb1
Review verdict: PASS
Verification result: PASS
Integration commit: a61a03006d84467026f724da72adfbd7ae926fb1
<!-- SECTION:SUMMARY:END -->
