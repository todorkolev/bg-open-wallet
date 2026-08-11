---
id: BGOW-001.60
title: Pin the manager runtime closure so a rebuild reproduces it
status: Done
assignee: []
updated_date: '2026-08-11 18:00'
created_date: '2026-08-11 04:02'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
modified_files:
  - .devcontainer
  - scripts/build
parent_task_id: BGOW-001
type: task
ordinal: 60000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make the manager runtime closure a repository-owned pin that a devcontainer rebuild reproduces, so the gate stops depending on whatever happened to be installed on one machine.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-BUILD
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Buildx, Compose, containerd and runc are pinned where the devcontainer installs them, so a rebuild reproduces the exact closure the repository requires; the Docker engine version stays exactly as canon states it
- [x] #2 check-manager-runtime.sh takes its expectation from a repository-tracked pin rather than literals copied from an installed machine, and records which part of the closure canon fixes and which part the project fixes for itself
- [x] #3 A drifted component is refused by its own name, one component at a time, reporting what was expected and what was observed rather than one combined message
- [x] #4 Changing exactly one pinned value makes exactly the matching check fail, and restoring it makes it pass
- [x] #5 make verify-devcontainer and .devcontainer/scripts/check-config.py still pass, and no existing devcontainer capability is removed or degraded
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Record the runtime closure as a repository-tracked pin and install exactly that closure from the devcontainer, so a rebuild reproduces it instead of rolling the unpinned components forward. Canon fixes only the Docker engine version; Buildx, Compose, containerd and runc are project choices and must be recorded as such rather than copied from an installed machine. Then make the runtime check read that pin, refuse each drifted component by its own name with expected and observed values, and prove each check load-bearing by changing exactly one pinned value and requiring exactly its own case to fail. Leave every existing devcontainer capability intact.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 7
Worker branch: codex/bgow-001-60-attempt-7
Verification commands: ./scripts/build/verify-foundation.sh && make verify-devcontainer && git diff --check
<!-- SECTION:NOTES:END -->

## Faults from review 1

Five blocking faults, each reproduced independently against the candidate.

**1. A malformed or incomplete pin exits successfully.**
`check-manager-runtime.sh:45` assigns `pin_value` through `readonly`, which
masks the command substitution's failure status. Removing
`BGOW-Containerd-Version` printed an error and then `Manager runtime OK` with
exit 0; removing `BGOW-Ubuntu-Compose-Package-Version` exited 0; setting an APT
`Pin-Priority` to `banana` exited 0. `provision-manager-runtime.sh:27` therefore
treats a malformed pin as already satisfied and provisions nothing. A pin that
cannot be read must refuse, never pass.

**2. The pinned containerd version is never checked.**
`check-manager-runtime.sh:63` observes only the commit and line 70 compares only
the commit, so changing `BGOW-Containerd-Version: 2.2.6` to `2.2.9` exited 0 and
reported `containerd 2.2.9` as OK against an installed 2.2.6.

**3. Docker client and server have no independent refusals.** Line 55 combines
both observations and line 67 emits a single `Docker client/server` name, so a
client-commit mutation and a server-commit mutation fail under the same message.
Criteria 3 and 4 require each component named on its own.

**4. The pin is not one source.** Debian coordinates are duplicated between the
metadata at `manager-runtime.pref:28` and the APT stanzas at line 38, and the
engine version is independently literal in `devcontainer.json:23` and
`doctor.sh:108`. A Dockerfile rebuild runs the installer without first running
the consistency parser, so a one-copy edit reaches different consumers.

**5. The installation guard cannot establish its claimed property.**
`check-config.py:388` compares textual substrings only. Replacing the real
package installation at `install-manager-runtime.sh:51` with `true`, and
commenting out the Dockerfile installer `RUN` at `Dockerfile:22`, both still
returned success.

What review confirmed is right: canon fixes Docker Engine 29.6.2 and contains
none of the other four literals, so the design's central distinction holds and
its anchors are accurate; Buildx 0.35.0 from the official package is present with
a running default builder; Compose 5.3.1 works; the DinD Docker and containerd
named volumes remain mounted; the Feature keeps its privileged lifecycle,
entrypoint and volumes, and skips its own installation because Docker is already
present; and every pinned Debian and Ubuntu coordinate is currently available
upstream, with an explicit APT install that fails rather than falling back. A
fresh rebuild remains unproven because rebuilding was prohibited.

## Fault from review 2, and the manager triage it asked for

**BLOCKING — the install guard is still bypassable by reachability.** Inserting
an early `exit 0` before the APT block leaves `check-config.py` reporting
`Dev container contract OK`, so a rebuild's Dockerfile `RUN` would succeed
without installing the pinned closure. The regression at
`test-manager-runtime-pin.sh:116` tests replacement and comment removal but not
reachability. This is the third round on the same guard.

**Triage: stop proving reachability by reading the script.** No textual check
over a shell script can establish that a block is reached — an early exit, a
guarded branch or a redefined function defeats substring matching, and each
round has only taught the guard one more spelling. A control that cannot
establish its property is worse than no control, which is the standard this
campaign applies to candidates and must apply to its own tooling.

The property is about the installed result, so check the result. Add a separate
Dockerfile `RUN` **after** the installer that compares the actually installed
package versions against the pin and fails the build on mismatch. An early
`exit 0` inside the installer then leaves the wrong versions in place and that
layer fails, so the escape closes by observing reality rather than text. Reduce
`check-config.py` to asserting that this verification layer is present, and state
in the code that deliberately removing it is the disable step of the proof, not a
defect it must survive.

`check-manager-runtime.sh` remains the backstop either way: it compares the
installed closure against the pin and runs twice inside `verify-foundation.sh`,
so a devcontainer that installs the wrong versions fails every gate.

**This is the last attempt on this point.** If the reachability escape survives a
build-time result check, record the residual honestly and close the task on the
four criteria that hold, rather than iterating further on a guard whose value is
already secondary.

What review 2 confirmed is closed: missing, unparsable, empty, absent, duplicate
and empty-value pins all refuse in both the checker and the provisioner; all 17
metadata keys are load-bearing; all seven component mutations produce exactly
their own named mismatch with expected and observed values; both directions of
APT/metadata divergence and Feature-engine divergence are refused; no
`readonly`/`local` command-substitution masking pattern remains; the guard
rejects `true`, `:`, a wrong package, a missing version and a commented-out
Dockerfile line; three damaged regression cases each fail for their intended
reason; Buildx has a running default builder, Compose 5.3.1 works and the
privileged `docker-init` lifecycle with both named volumes is intact; the
declared command passes; and `make verify` passes, ending with
`Reproducibility OK`.

## Review 3: one fault accepted, one rejected

**ACCEPTED — a removed package still satisfies the installed-result check.**
`verify-manager-runtime-packages.sh:42` and the installer's equivalent at
`install-manager-runtime.sh:73` query only `${Version}`. dpkg reports a version
for a package in `rc` state — removed but retaining config files — so a state
with `Package: docker-ce`, `Status: deinstall ok config-files` and the pinned
version, plus the other four correctly installed, made the layer exit 0 and
print `Manager runtime packages match the repository pin.` Docker CE keeps
conffiles, so an install followed by an ordinary removal produces exactly that
state. This is a real defect on a realistic path: query the install status as
well and require `install ok installed`, for every package, in both scripts.

**REJECTED — `SHELL ["/bin/true", "-c"]` before the verification layer.** It is
true that this leaves the required `RUN` text intact while making shell-form
instructions return success, and that `check-config.py` and the regression suite
both pass. It is not a defect of this control. The mutation does not disable
*this* enforcement; it disables every shell-form `RUN` after it, including the
Feature's own installation, so its effect is strictly broader than removing the
verification layer — which the triage already designated as the legitimate
disable step. By the four-step rule this campaign uses everywhere, ownership is
established by disabling exactly the enforcement under test; a mutation that
stops the build from executing anything is not a targeted bypass but a decision
to build nothing. The consequence is also caught: an image built that way
installs nothing, and `check-manager-runtime.sh` then fails at every gate,
because it compares the installed closure against the pin twice inside
`verify-foundation.sh`. No further work is owed on this point.

The reviewer correctly declined to make that call itself and referred it here.

What review 3 confirmed: all seven component mutations produce exactly one
correctly named expected/observed mismatch and pass after restoration; all 17 pin
keys are load-bearing; missing key, unparsable value, empty file, absent file,
duplicate key and empty value refuse in both the checker and the provisioner;
both directions of metadata/APT and metadata/Feature divergence refuse and
`doctor.sh` retains no engine literal; four isolated regression mutations fail
only their intended case; injection syntax is rejected without execution,
versions are quoted, comparisons are whole-value and missing-command paths fail
closed; Buildx has a running default builder, Compose 5.3.1 works, PID 1 is
`docker-init` and both DinD named volumes are mounted, with the Feature retaining
privileged mode, entrypoint and volumes; the coordinates are exact and an
absent pinned version fails APT rather than falling back; and the declared
command, `make verify` and `git diff --check` all pass, ending
`Reproducibility OK`.

## Fault from review 4

**BLOCKING — a foreign-architecture package satisfies the installed-result
predicate.** `verify-manager-runtime-packages.sh:42` and
`install-manager-runtime.sh:73` query status and version but not architecture.
In an isolated dpkg database, a record carrying the pinned version,
`Status: install ok installed` and `Architecture: arm64`, with the native
`amd64` record absent, made verification print `Manager runtime packages match
the repository pin.` Reproduced for all five packages. A foreign package can
therefore stand in for the native closure a rebuild installs.

This is the third round in which one more under-specified field of the same
query has been found — first the install status, now the architecture. Close the
class rather than the instance: state the complete identity a pinned package
must have — name, architecture, install status and version — and query and
compare exactly that tuple, in both scripts, for every package.

What review 4 confirmed: every removed, partial, not-installed and absent state
refuses for each package by name with its observed state; the clean closure
passes; the new regression is load-bearing and fails exactly at `removed
installed package passed installed-package verification`; the seven-component,
six-case malformed-pin, 17-key load-bearing, single-source, injection,
missing-command, quoting and whole-value matrices all pass; Buildx's default
builder runs, Compose works and the privileged Feature lifecycle, entrypoint and
both DinD volumes are intact; the declared command and `make verify` pass, ending
`Reproducibility OK`.

## Fault from review 5

**BLOCKING — the installer derives package identity through PATH.**
`install-manager-runtime.sh:38` resolves `dpkg` through `PATH` to derive the
expected architecture, and lines 84-106 resolve `dpkg-query` the same way.
Prepending a scratch executable named `dpkg` made `dpkg --print-architecture`
report `arm64` on this native `amd64` machine while `/usr/bin/dpkg` still
reported `amd64`. That caller-controlled value then selects the APT repository
architecture at line 56 and becomes the expected package architecture at lines
83-101. `verify-manager-runtime-packages.sh:23` already uses absolute package
tools and gets this right, so the two scripts enforcing the same identity
disagree on how they establish it.

Close it the same way as before, by class rather than by instance: **every
external command invoked on the privileged installation and verification path
must resolve absolutely, or through a PATH the script sets itself, and must fail
closed when the tool is absent** — not only `dpkg` and `dpkg-query`. This is the
last attempt on this axis.

What review 5 confirmed: the verifier's package-identity class is closed, with
name, native architecture, status fields and the full version including epoch
compared exactly; foreign and native records, `Architecture: all`, partial,
removed and absent states, epoch differences, a virtual provider and dpkg's own
name normalisation all behave correctly, with a `DOCKER-CE` record returned
canonically as `docker-ce`; all seven component ownership cases, six malformed-pin
cases in both entry points, all 17 pin keys, four regression mutations,
single-source divergence, injection, missing-command, quoting and whole-value
comparisons pass; Buildx's default builder, Compose, the privileged Feature
lifecycle and entrypoint and both DinD volumes remain intact, and the Feature's
configured options prevent Buildx or Compose replacement; an exact-version APT
install fails rather than falling back if a pinned version disappears upstream;
and the declared command and `make verify` both pass, ending `Reproducibility OK`.

## Fault from review 6, and the hard stop

**BLOCKING — `BASH_ENV` functions shadow the hardened commands.** Both scripts
set a fixed `PATH`, but non-interactive Bash sources `BASH_ENV` **before** those
assignments execute, and a function defined there takes precedence over any
`PATH` entry. The `command -v` preflights at `install-manager-runtime.sh:36` and
`verify-manager-runtime-packages.sh:26` accept functions, so they confirm a
shadow rather than the tool. With `BASH_ENV` defining fake `dpkg` and
`dpkg-query`, an empty scratch dpkg database that correctly failed with
`docker-ce ... observed not present` instead exited 0 and printed `Manager
runtime packages match the repository pin`, and the installer's derived
architecture changed from `amd64` to `arm64`. `check-config.py:264` accepts a
Dockerfile carrying an earlier `ENV BASH_ENV=...` with the verification `RUN`
still enabled, and `test-manager-runtime-pin.sh:42` covers the literal `PATH`
rule and caller-`PATH` shadows but not Bash startup state or function lookup.

**The remedy is mechanical and complete, not another increment.** A shell
function, an alias and a `PATH` entry can all intercept a bare command name;
none of them can intercept an absolute path. Invoke every external tool on this
path by its absolute path directly, drop the `command -v` preflight in favour of
testing the absolute path is executable, and neutralise the inherited startup
state — `BASH_ENV` and anything equivalent — before doing anything else.

**This is the hard stop for BGOW-001.60.** If anything in this family survives an
absolute-path invocation, the task closes on a documented residual rather than a
further attempt. Seven attempts is already more than a build pin should cost; the
justification for this one is that the fix is provably complete for the class
rather than one more field.

What review 6 confirmed: every package identity, state, architecture and version
case refuses in both predicates and dpkg normalisation is handled; the seven
component ownership checks, six malformed-pin cases in both entry points, all 17
keys, both single-source directions, injection rejection, exact comparisons and
five isolated sensitivity mutations pass; the trusted-`PATH` regression is itself
load-bearing; the runtime retains a working default Buildx builder, Compose
5.3.1, `docker-init` and both DinD volumes; the Debian and Ubuntu coordinates are
exact, installation precedes the Feature, holds and disabled downloaders prevent
replacement, and a missing pinned version fails APT rather than falling back; and
the declared command and `make verify` both pass, ending `Reproducibility OK`.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 7
Assigned base: e671db604d46bc04f145426792c9ab416f48dd63
Candidate commit: 6eca78231cd13832c3f37822f4263bce79a0d93c
Reviewed candidate: 6eca78231cd13832c3f37822f4263bce79a0d93c
Review verdict: PASS
Verification result: PASS
Integration commit: 6eca78231cd13832c3f37822f4263bce79a0d93c
<!-- SECTION:SUMMARY:END -->
