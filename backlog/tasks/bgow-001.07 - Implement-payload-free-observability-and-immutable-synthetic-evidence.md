---
id: BGOW-001.07
title: Implement payload-free observability and deterministic detection
status: Done
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-09 20:26'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/data-and-events.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-keys.md
  - docs/components/ops-obs.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/observability
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 8000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-OBS with allowlisted payload-free telemetry, immutable audit/detection streams, deterministic alerts and exact retention/deletion reconciliation.
requirement_ids: DAT-001; DAT-003; GOV-004; SRV-012; SRV-028; SRV-030; SRV-032; SRV-033
control_ids: DAT-001-C07; DAT-003-C01–C05; SRV-012-C01–C04; SRV-028-C01–C03; SRV-030-C03–C05; SRV-032-C01–C04; SRV-033-C01–C05
acceptance_ids: ACC-013; ACC-017; ACC-019; ACC-026; ACC-032; ACC-033; ACC-035; ACC-038; ACC-040–ACC-043; ACC-050; ACC-057–ACC-058; ACC-061–ACC-065; ACC-068–ACC-070
contract_ids: CTR-034; CTR-036–CTR-038
component_ids: OPS-OBS
journey_ids: J-20; J-22; J-26–J-27
risk_ids: R-11; R-18; R-21–R-28
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every telemetry field is allowlisted, classified and retention-bound; tests prove absence of tokens, attributes, documents, disclosure payloads, stable identity/device/install IDs and cross-RP join keys
- [x] #2 OTel, Prometheus, Alertmanager, Jaeger, Fluent Bit, OpenSearch and Grafana use pinned OSS configurations with deterministic alerts and no external telemetry egress
- [x] #3 Audit, alert, retention, legal-hold and deletion/rebuild paths are deterministic and immutable where required; operational audit DSSE batches close only by invoking the real OPS-KEYS audit-dsse-signer through CTR-036, enter OPS-OBS through CTR-037 and hand digest-only evidence through CTR-038, while unsigned/fixture/wrong-key/wrong-direction closure and malformed, leakage, expiry or fail-open behavior reject
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the pinned observability pipeline, strict schemas and field allowlists, immutable security/audit streams, retention and deletion reconciliation, deterministic alerts and no-egress enforcement. Use CTR-036 for the typed audit-dsse-signer operation, CTR-037 for telemetry/audit ingestion and CTR-038 for digest-only evidence handoff; reject unsigned, fixture, wrong-profile/run/key, wrong-direction or direct-key fallback. Run canary, leakage, mutation, stale-lineage and expiry tests in Docker.

## Pinned obligation counts

**84 obligations**, pinned as ledger data before implementation begins. This was 87 until review 9; see the correction below.

Two extractions ran blind and returned 98 and 77; reconciliation adjudicated
them to 87, with B ten rows away and A eleven. That convergence is itself
evidence: on the previous task the same method returned 989 and 1719 against a
true 763, and the difference is an instruction added since — **do not decompose
a compound value into a row per token**, and do not count the same rule again at
each canon layer.

The largest single correction was scope: `SRV-030-C03` mixes an OPS-OBS
allowlist and test slice with key, backup/DR, release and universal-admin
obligations owned by other control-plane tasks, and only the OPS-OBS slice
belongs here. Each exclusion names its owner.

**Report a count you believe wrong by name, with the row and the reading that
makes it wrong, and leave that part failing.** Three readings produced 98, 77 and
87; a fourth may find more. Never adjust an implementation to reach a count, and
never adjust a count to match an implementation.

### Anchor correction, after attempt 1

Attempt 1 left the gate failing rather than adjusting to a wrong pin, which is
what the standing instruction asks for. It was right: the reconciliation anchors
`R-TASK-001`, `R-TASK-002` and `R-TASK-003` to task line 60, which is acceptance
criterion #2 on pinned OSS configurations, while the literal those three rows
quote — "Audit, alert, retention, legal-hold and deletion/rebuild paths are
deterministic and immutable where required" — is criterion #3 at line **61**.

**Those three rows anchor to line 61.** The total stays 87 and no row is added,
removed or reclassified; only the citation moves. A wrong anchor is mine to
correct and never the implementation's to accommodate, and this is the second
time the discipline has paid — a predecessor's reviewer found nine
verbatim-but-wrongly-anchored rows the same way.

### Two faults from review 2

**The test validates the ledger with the ledger's own values.**
`OpsObservabilityTest.kt:13-50` and `:55-76` assert candidate-controlled
identifiers, counts and literal tokens against the candidate-controlled ledger,
so both sides of every comparison belong to this project. That is the
eighteenth distinct location of the same defect across five tasks.

Delete it. A test may assert that the ledger's totals equal the **pinned counts
read from this Plan**, which this task cannot write, and that each row's stored
canon phrase byte-matches its cited file and line range in `docs/` or
`baseline/`, which this task also cannot write. It may not assert an identifier,
a count or a token that the ledger itself supplies.

**An anchor must span its whole obligation.** Three rows cite a single line where
the obligation continues: `R-EVT-001` cites canon line 154 and ends "in one"
while the transaction and outbox-or-audit atomicity runs to 157; `R-EVT-002`
cites 188 ending "schema and" while freshness, rebuild cursor, fail-closed
behaviour and non-authoritative reconciliation run to 193; `R-EVT-003` cites 222
ending "indexes," while the copy inventory and separately approved append-only
basis run to 226.

This is the "quote to the terminating punctuation" rule applied to line ranges
rather than sentences. Correct these three, then re-audit every row for a
citation that stops before its obligation does — a truncated anchor is verbatim
and wrong, which no mechanical check can see.

### The self-owner check must not be relocatable, after review 3

Review 3 executed six escapes. Four failed correctly against immutable sides —
the Plan-pinned total, the Plan-pinned distinct count, the Plan's named
identifiers, and the live canon bytes when an anchor was truncated. Two exited 0,
and they are not equally serious.

**Real, and blocking: the self-deferral bypass.** Relocating the current-task
constant together with a self-deferral exits 0, so "the owner is not this task"
can be defeated by moving the constant the check reads. A check that a candidate
can disarm by moving its own input is not a check. Derive this task's identity
from something the candidate cannot relocate — the task file path or id under
`backlog/tasks/` that the harness already reads for existence — and prove it:
attempt the same relocation and require exactly the self-owned row to fail.

**Not a defect: renaming an identifier the Plan does not mention.** Review found
`R-DAT-001` can be renamed to `R-FAKE-999` with exit 0. An identifier is a label
this project chooses and has no canon counterpart to compare against; a rename
that preserves the row's canon anchor, its stored phrase and the totals changes
no obligation. The immutable checks that matter — Plan-pinned counts and live
canon bytes at each anchor — still hold across it. **Do not add a check for
this.** Inventing an identifier registry to close a hole that costs nothing would
be a new project-authored surface, which is the defect this campaign rejects.

If you disagree after examining it, say so with the obligation that would be lost
by a rename, and leave it failing rather than adjusting.

### The task source must not be injectable, after review 4

The relocation defect moved from a constant to a parameter. `Ledger.kt:80`
accepts an arbitrary task directory and derives repository identity, the owner-ID
set and the Plan pins from it, while `OpsObservabilityTest.kt:10` supplies that
directory from candidate-authored source. Candidate files can therefore provide
all three inputs, so a self-deferral still passes. My previous instruction was
satisfied literally — identity no longer comes from a constant — and defeated in
substance, which is this campaign's oldest pattern.

**The task source is not a parameter.** Resolve it structurally and
unconditionally: locate the repository root from the harness's own location and
read `backlog/tasks/` beneath it, with no argument, environment variable,
property or default that can point elsewhere. If a seam is needed for testing,
there is no seam — this is precisely the input a candidate must not choose.

**And the regression must fail for the right reason.** My earlier repair made the
relocation escape fail through a neighbouring Plan-count check, which proves the
Plan pin, not the self-owner rule. Removing only the self-owner check must fail
only the self-owned row, and the relocation attempt must be refused by that rule
rather than by a bystander. A proof that fails for a neighbour's reason is the
hollow-mutation defect a predecessor task had to correct twice.

### The in-candidate self-owner check is withdrawn, after review 5

Four recurrences settle this. A relocatable constant became an injected
parameter, became a zero-argument API rooted in the compiled code-source
location — and an in-scope build configuration can relocate that output beneath
a forged repository, redirecting the Plan, the identity, the owner set and canon
together. Each repair satisfied my instruction and was defeated in substance.

**The cause is structural, not a coding error.** This task owns its
`build.gradle.kts`. Any mechanism by which the harness locates itself is rooted
in an artefact the candidate can move, so no in-candidate check can establish a
trust root the candidate does not control. A fifth phrasing would fail a fifth
way, exactly as tier 2 did on BGOW-001.06 and the capability check did on
BGOW-001.12.

**So remove it.** Delete the self-owner check, the derived-identity mechanism and
every Plan-pin read that depends on it. Do not replace them. The harness keeps
only what compares against bytes it cannot forge *from outside its own trust
root*: each row's stored canon phrase against `docs/` and `baseline/` at its
cited anchor, resolved by a path this task does not compute.

**Where the property is actually enforced.** "No deferral names this task" is a
ledger-integrity property, and the manager and independent review check it by
reading `deferred-conditions` against the task file — outside the candidate's
control, which is the only place it can be checked soundly. It has been checked
that way on every task in this campaign, and this review found the ledger correct
at 87 rows, 0 observed, 67 to BGOW-001.09 and 20 to BGOW-001.44.

Recording a property as manager-verified rather than machine-verified is an
honest outcome. A machine check the candidate can point at its own forged inputs
is not evidence, and keeping one would be worse than not having it.

### Constrain the canon path — this one is repairable, after review 6

Review 6 found the surviving canon comparison redirectable: `obligation.source`
is candidate-controlled and `Ledger.kt:35` accepts it unrestricted, so traversal,
an absolute path, a candidate-owned location or a symlink all resolve. The
README's claim that sources sit beneath `/workspace` is therefore false, and a
false claim in a README is worse than an absent one.

**This is not the identity case, and it is not withdrawn.** Identity was
unfixable because its *root* was movable: the candidate owns `build.gradle.kts`,
so every self-location mechanism sat on ground it could shift. Here the root is
the build runner's read-only `/workspace` mount, established by
`scripts/build/run-target.sh`, which this task may not modify. The root is
immovable and only the path within it is unconstrained, so containment is a real
property that can be checked.

**Constrain it:** reject an absolute source, reject any path that escapes after
normalisation, resolve symlinks before checking, and require the resolved real
path to lie beneath the mount. Then prove each refusal separately — an absolute
path, a `..` traversal, a symlink pointing outside, and a candidate-owned copy
inside the module must each be refused by that check and not by a neighbour.

**And correct the README** so it states what is actually enforced. It currently
asserts containment that the code does not implement. If after attempting this
you find containment cannot be enforced from inside the candidate either, say so
with what you tried, and I will withdraw the canon comparison as machine evidence
exactly as I withdrew identity — an honest absence beats a false claim.

### The symlink fixture must be created at run time

Attempt 7's containment rule is correct, but its symlink case was committed as a
tracked Git symlink object, `infra/observability/src/test/fixtures/outside-workspace`
with mode 120000. The candidate gate refuses symlink and gitlink modes without a
separate controlled workflow, so the candidate cannot be accepted in that form.

The logic is sound and only the fixture's storage is wrong. **Create the symlink
during the test**, under the scratch directory or a temporary path, exercise the
refusal, and remove it — committing no symlink object. The other three refusals
already use ordinary files and stay as they are.

This is a repository-workflow constraint rather than an evidence defect: a
symlink in the tree is a mode the release tooling will not carry, and finding it
at the gate rather than at release is the gate working as intended.

### No anchor may point into `backlog/`, after closing broke three

Closing this task flipped its acceptance checkboxes from `- [ ] #3` to
`- [x] #3`, and `R-TASK-001`, `R-TASK-002` and `R-TASK-003` store the unchecked
bytes of that very line. Their live-anchor comparison now fails, and because the
declared runner builds every module, it blocks BGOW-001.10 and every task after
it. BGOW-001.10 attempt 1 found it.

This is mine twice over: I let the reconciliation anchor three rows at a task
file, then edited that file. It is also the fourth occurrence of one family —
deferrals naming their own closing task on BGOW-001.06, a catalogue embedding its
own checkbox text on BGOW-001.12, a status assertion on BGOW-001.13, and now
this — every one a proof bound to state that moves.

**An anchor cites `docs/` or `baseline/` only.** Those are canon, immutable to
every task. `backlog/` is the manager's working ledger: statuses, attempts and
checkboxes change constantly by design, so nothing there can serve as an
immutable comparand.

Re-anchor those three rows to the canon that actually states their obligation —
deterministic and immutable audit, alert, retention, legal-hold and
deletion/rebuild paths — under `docs/requirements/` or `baseline/`. **If no canon
line states it**, the row is a restatement of a task criterion rather than a canon
obligation: say so and report it, and I will correct the pinned count rather than
have you invent an anchor. The total of 87 is otherwise unchanged; only citations
move.

Add a check that no row's source path begins with `backlog/`, with its own
negative proof.

### The pinned count is corrected to 84 — three rows were not canon

Three rows have now been anchored three times: to task line 60, to task line 61,
and finally to canon lines about timeline, audit, retention and deletion. Review 9
read those ranges and found they do **not** state what the rows claim — there is
no canon for ordered CTR-036/037/038 closure, for the four isolated closure
refusals, or for malformed, expiry and fail-open rejection. The bytes matched;
the obligation did not.

I said I would correct the count rather than accept a manufactured citation, and
that is the honest outcome here. `R-TASK-001`, `R-TASK-002` and `R-TASK-003`
restate acceptance criterion #3 of this task, which is a task criterion rather
than a canon obligation. **Remove all three. The pinned total becomes 84.**

Nothing is lost by this. The criterion still governs the task and is graded by
review; what changes is that the ledger no longer claims canon states it. A
ledger row asserting a canon obligation that canon does not contain is worse than
an absent row, because every later reader trusts the ledger to mean what it says.

Correct `README.md:42` too: it currently calls those anchors "complete canonical
lines", which is false.

**Why this took three attempts to see.** Each earlier fix answered the question I
asked — is the citation the right line, does it point outside `backlog/` — and
none asked whether canon states the obligation at all. Mechanical anchor checks
cannot answer that; only a reader can. That is why anchor adequacy is now a named
review duty rather than a checksum.

## How a condition qualifies as observed

Settled across BGOW-001.06, .12, .13 and .22. Do not re-derive it.

> **Observed** — a value read at a path fixed by a schema this task cannot
> choose, compared to a literal in immutable canon at a cited, verified anchor.
> **Deferred** — everything else, by name, with the artefact that would settle
> it and an open task that could produce it.

A test is a tautology when the implementation picks both sides and sound when it
picks neither. **A real parser is not a schema**: JSON and YAML fix encoding
only. **Never add a field the harness reads about its own evidence** — citation,
authority, tier, marker, token, reason string, or a path derived from an owner.
Seventeen such mechanisms have been defeated across four tasks.

**Ownership comes only from the four-step proof**: control accepted; the artefact
with only that fact violated refused; the same artefact accepted when **only that
enforcement** is disabled; refused again on restore. No expected refusal string,
marker or reason may be asserted anywhere.

**Deferral checks are exactly two**, read from `backlog/tasks/` which this task
cannot write: the owner task file exists, and it is not this task. Do not check
owner status — that rule was withdrawn as unsound, because every owner eventually
closes. Do not check owner capability — that was satisfied circularly twice.

**Expect most of the 87 to be deferred.** Nothing runs at this gate: there is no
composed runtime, no collector, no detection pipeline and no downstream service.
The reconciliation marks nearly every row runtime-settleable only.

**Two standards from the last two tasks.** A concurrency proof must be
deterministic — place the rendezvous where the race is and measure the mutant
kill rate over at least 100 runs. And a mutation must fail for the check it
names: if removing a guard still fails through a neighbouring catch-all, say so
and describe the guard as redundant rather than claiming a kill it does not make.

**A check placed at one path is a check at one path.** On BGOW-001.22 a
placeholder rejection was closed at materialisation and reappeared at admission,
then at a downstream indexer. Enumerate every path within this task's scope that
can produce or accept the artefact under test, give each its own case, and report
paths outside the scope rather than reaching into them.

## Build registration

BGOW-001.57 made this simple: one plain `include` and one relative `projectDir`.
There is no JVM in this devcontainer — the toolchain is Temurin 25 inside the
build image via `./scripts/build/run-target.sh`. Any Kotlin is the deliverable and
its tests must exercise compiled Kotlin, never a Python re-implementation.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 10
Worker branch: codex/bgow-001-07-attempt-10
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 10
Assigned base: 9ed6be2372c5a3e1b9e674f4d00f627bcba4f49e
Candidate commit: 7a3582a0242dda56b17ed108c552992ad6323524
Reviewed candidate: 7a3582a0242dda56b17ed108c552992ad6323524
Review verdict: PASS
Verification result: PASS
Integration commit: 7a3582a0242dda56b17ed108c552992ad6323524
<!-- SECTION:SUMMARY:END -->
