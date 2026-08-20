---
id: BGOW-001.72
title: Give the OPS-KEYS deferral-owner invariant a terminal state
status: Done
assignee: []
created_date: '2026-08-19 23:29'
updated_date: '2026-08-20 22:34'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.22
references:
  - docs/components/ops-keys.md
  - docs/requirements/services.md
modified_files:
  - infra/key-management
parent_task_id: BGOW-001
ordinal: 69500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the OPS-KEYS deferral ledger can reach a green state once its owner tasks complete, without weakening the control that catches an obligation abandoned by a completed owner.
requirement_ids: SRV-030
component_ids: OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The deferral invariant admits a row whose owner has completed, on gate-observable evidence that the settling artefact exists, and never on a candidate-authored marker, reason or boolean that the candidate could simply assert
- [x] #2 Every row of infra/key-management/deferrals.tsv satisfies the invariant, and the assertion still fails when a row names a nonexistent owner, names its own task, or names a completed owner whose settling artefact is absent; each of the three refusals is shown load-bearing by removing it and showing the named test fails
- [x] #3 The terminal state is demonstrated by execution: with every one of the seven owner tasks treated as completed, the ops-keys component test passes when their artefacts are present and fails when one is absent
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

`infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/OpsKeysTest.kt:274`
asserts that every deferral row names an owner whose status is neither `Done` nor
`Cancelled`:

```kotlin
checkThat(status !in setOf("Done", "Cancelled"), "deferral owner is open: $owner")
```

**This invariant has no terminal state, and the campaign cannot finish while it
stands.** Three facts, each verified against the current tree:

1. All 763 rows are owned by exactly seven tasks, every one still open:
   `BGOW-001.44` (476 rows), `.09` (220), `.52` (33), `.08` (18), `.56` (6),
   `.47` (6), `.70` (4). Every one must reach `Done` for the campaign to
   complete, and each completion reddens the whole declared gate.
2. **Only `BGOW-001.70` declares `infra/key-management` in `modified_files`.**
   The other six owners cannot repoint or settle their own rows without
   violating the worker path rule in `AGENTS.md`. Once `.70` is `Done`, no task
   in the ledger can edit this file at all.
3. `BGOW-001.71` already paid this cost once: `.23` completed, four rows
   orphaned, and the entire declared gate went red until a dedicated task
   repointed them. Repointing is not available a second time, because at the end
   there is no open task left to point at.

Rows cannot simply be deleted as they settle. `OpsKeysTest.kt:242` pins
`condition-ledger.tsv` at 763 unique obligations with a per-source count map, and
`:263` pins `deferrals.tsv` at 763 with an ID set **identical** to the ledger's.
Settlement therefore has to be expressible in place.

## The constraint that makes this non-trivial

`infra/key-management/README.md:51` states the rule that must survive:

> The 36 G1 schema mutation checks are regression tests, not settlement evidence;
> no candidate-authored evidence marker or reason is used to promote a row.

So a `settled` boolean, a free-text reason, or any column the candidate simply
fills in is exactly what this ledger was built to refuse. Settlement must be
**observed at the gate**, not declared. A row whose owner is `Done` and whose
settling artefact genuinely exists is a correct end state; a row whose owner is
`Done` and whose artefact is absent is the orphan the current check is really
aiming at, and that is the distinction the current check cannot draw.

One workable shape, offered as a starting point and not a mandate: name the
settling artefact's repository path in the row, and have the assertion require both
that the path exists **and** that it is declared in the `modified_files` of the row's
owner task. The second half is what resists self-assertion — a candidate cannot claim
settlement through a path its owner never declared — and both halves read data the
test already loads. Any design that keeps observation on the gate side is acceptable.
Settle the design in the implementation plan before writing code.

**Two facts established before dispatch, so no attempt is spent rediscovering them:**

- **No repository-level deferral aggregator exists.** The only `scripts/` and
  `automation/` matches for "deferred" are an unrelated domain concept (OpenID4VCI
  deferred credential issuance). The mechanism must therefore be self-contained in
  `infra/key-management` and cannot lean on a repo-wide checker, which would be
  `controlled-change` work outside this task.
- **That is not a constraint in practice, because the test already reads the whole
  repository.** `OpsKeysTest.kt:20` resolves `repositoryRoot` as `/workspace`, and the
  suite already reads `baseline/`, `packages/contracts/generated/`,
  `packages/testkit/` and every file in `backlog/tasks/`. The sealed container mounts
  the repository read-only, so any repository path is observable at this gate.

## The constraint that rules out most designs — settle this before writing code

Six of the seven owner tasks **cannot edit `infra/key-management` at all**, and they
hold 759 of the 763 rows:

| owner | rows | declares `infra/key-management` |
|---|---|---|
| BGOW-001.44 | 476 | no |
| BGOW-001.09 | 220 | no |
| BGOW-001.52 | 33 | no |
| BGOW-001.08 | 18 | no |
| BGOW-001.56 | 6 | no |
| BGOW-001.47 | 6 | no |
| BGOW-001.70 | 4 | **yes** |

Under `AGENTS.md` a worker changes only the paths its committed task declares, so when
BGOW-001.44 reaches `Done` it **cannot** mark its 476 rows settled. AC #3 requires the
terminal state to hold with all seven treated as completed, so **any design that needs
a ledger edit at the moment an owner completes cannot satisfy this task.**

That eliminates: a `settled` column written on completion, a per-row locator added by
the owner, and repointing to another open owner (at the end there is none).

What survives is a check evaluated **at gate time from data that already exists**:

> the row passes when its owner is open, **or** when the owner has completed and the
> settling evidence for that owner is observable in the tree.

One derivation worth considering, since it needs no guess about where a future artefact
will live: the owner task's own `modified_files`. Workers never edit `backlog/`, so that
field is manager-controlled and not candidate-authored — which is exactly the property
`README.md:51` demands. Whether "the owner's declared paths exist and carry content" is
strong enough evidence of settlement is the judgement call to make in the plan, and to
state honestly if it is weaker than ideal.

Do not populate 763 locators by guessing where artefacts that do not yet exist will
live. A wrong guess fails closed at the worst moment — when an owner completes and
nobody can edit the file.

## What is deliberately not in scope

The other three deferral ledgers are **conformant and must not be changed**.
`services/wallet-provider/deferrals.tsv`,
`adapters/authentic-sources/condition-catalog.json` and
`adapters/identity-proofing/condition-catalog.json` declare a different, weaker
predicate — the JSON rows carry it literally as
`"predicate": "deferred; owner must name an existing non-self backlog task"` —
and their checkers implement exactly that predicate, with no status rule. Rows
there naming completed owners satisfy their stated contract. Widening those
ledgers is separate work and is not authorised here.

Do not weaken `OpsKeysTest.kt:274` by deleting the status rule outright. That
would restore the exact hole `BGOW-001.71` was created to close: an obligation
whose owner completed without producing the artefact would again pass unnoticed.

## Attempt 1 review: REWORK — the manager's suggested design is the defect, and is withdrawn

Attempt 1 implemented the shape this task file suggested: a completed owner's row is
admitted when the owner's declared `modified_files` paths exist and carry content. **That
suggestion was wrong, and the worker was right to flag its own evidence as "deliberately
coarse".** It is worse than coarse — it is candidate-controllable, which AC #1 forbids in
terms.

### B1 — a candidate can promote rows by writing arbitrary content

`OpsKeysTest.kt:295` and `:304`. Demonstrated twice:

- BGOW-001.70 treated as `Done` while its wrap/unwrap and crypto-erasure implementation
  was entirely absent: its already-populated directories plus **one unrelated two-byte
  file** promoted its rows.
- BGOW-001.47 treated as `Done` with both declared evidence JSON files containing only
  `x\n`: **all six final-review deferrals passed, rc=0** — no schemas, no bindings, no
  observations.

AC #1 requires admission "never on a candidate-authored marker, reason or boolean that the
candidate could simply assert". A file the candidate writes at a path its own task declares
is precisely such an assertion, with an extra step.

**The sharpened constraint for attempt 2.** A candidate under review can create any file at
any path its task declares. Therefore **existence or non-emptiness of anything at a
candidate-writable path is disqualified as settlement evidence**, however the check is
dressed up. What remains available:

- things only the manager writes — `backlog/tasks/` is never edited by a worker, so its
  content is outside candidate control;
- content that must match an **independent canonical source** under `docs/` or `baseline/`,
  so the candidate cannot satisfy it by writing whatever it likes.

Settle which of these the design uses, and say honestly what it does and does not prove. If
the honest answer is that a manager-recorded discharge is an assertion rather than an
observation, say so — an accurate weak control is worth more than a strong-sounding one
that a two-byte file defeats.

### B2 — duplicate `modified_files` fails open

`OpsKeysTest.kt:275` takes only the first occurrence. A front matter carrying two
`modified_files` keys — the first listing an existing README, the second a missing path —
was admitted. Ambiguous front matter must fail closed.

### B3 — a symlinked parent escapes the repository

`OpsKeysTest.kt:293` does a **lexical** containment check before resolution, so
`infra/key-management/build/.../parent-link/nonempty` with `parent-link` pointing outside
`/workspace` returned `carriesContent=true`. Absolute paths, `..` traversal and direct
symlinks are already rejected; resolve the real path and re-check containment after
resolution.

### What already holds — keep it

- The three refusals are load-bearing: control rc=0; removing the nonexistent-owner check
  gives `nonexistent owner accepted` rc=1; the self-owner check `self owner accepted` rc=1;
  the completed/absent check `completed owner without artefact accepted` rc=1.
- **The hand-written front-matter parser fails CLOSED** on folded scalars (treated as the
  literal `>-`), flow sequences, empty lists and a missing key. Quoted scalars and CRLF are
  admitted correctly. So a folded path emitted by the Backlog tooling reddens the gate
  rather than opening it — the safe direction, and the specific hazard this review was asked
  to probe.
- AC #3's mechanical terminal state works: all seven owners `Done` with declared paths
  present passes rc=0; removing one BGOW-001.44 path fails rc=1 naming that task.
- Both ledgers remain at 763 unique identifiers with equal identifier sets, and the full
  OPS-KEYS suite passes with its named refusal reasons.

## Attempt 2 review: REWORK — one narrow fail-open, everything else confirmed

The redesign is sound and attempt 1's defect **does not recur**. The predicate now reads
only manager-controlled `backlog/tasks/` records and performs no `modified_files` or
settling-artefact path resolution at all. Both of attempt 1's attacks were declined with
passing controls: BGOW-001.47 `Done` with evidence files containing only `x\n`, and
BGOW-001.70 `Done` with its implementation absent plus one unrelated two-byte file — each
failed with the expected missing-discharge reason. AC #2 and AC #3 are load-bearing, both
ledgers remain at 763 rows with identical identifier sets, and the declared gate is `rc=0`.

Every malformed shape probed failed closed **except one**.

### B1 — YAML-equivalent duplicate keys fail open

Front matter containing

```yaml
status: Done
'status': Cancelled
```

was accepted by the committed suite at `rc=0` when combined with otherwise valid
completion metadata. Quoted and unquoted `status` are **the same key in YAML**, so this
record is malformed and duplicated — but the parser matches the literal prefix
`status: `, never sees `'status':`, and consumes `Done`.

The attempt-2 uniqueness guard compares literal spellings, so it does not fire. This is
the same class as attempt 1's B2 (duplicate `modified_files` failing open) reached
through a different spelling — which is exactly why the fix must be a property rather
than another special case.

**State the property:** the front matter must be **unambiguous under YAML key
equivalence**, not merely under literal string equality. Any front matter this parser
cannot resolve to exactly one value per logical key must fail closed. Consider what else
is YAML-equivalent and therefore in scope: double-quoted keys, single-quoted keys, keys
with trailing whitespace before the colon, and any other spelling that YAML resolves to
the same key.

Prove it with the reviewer's exact input, plus at least two further equivalent spellings
you identify yourself, each declined with a named reason and a passing control alongside.

### Confirmed and to be preserved

- The design is honest about its scope: it proves a manager-recorded
  completion/review/verification/integration protocol, not semantic observation of the
  individual obligation. Absent a per-obligation oracle the reviewer accepted this as the
  strongest available evidence — keep the honest statement in the README.
- Missing and duplicate summary fields, missing or malformed SHAs, uppercase hex, failed
  verdicts, SHA mismatches, and unchecked or empty AC/DoD sections all fail closed.
- No discharge-related repository-path resolution remains, so attempt 1's symlinked-parent
  escape is inapplicable by construction rather than by patch.

## Attempt 3 review: REWORK — one misread, found by differential comparison

The canonical-key rule works. All four duplicate-key regressions and their controls passed,
attempt 2's YAML-equivalent fail-open does not recur, both of attempt 1's
candidate-controlled-evidence attacks are declined with passing controls, the three AC #2
refusals and AC #3's terminal state are all load-bearing, both ledgers hold 763 rows with
equal identifier sets, and the declared gate is `rc=0`. The reviewer also judged
independently that the completion record satisfies AC #1.

This review was run as a **differential against a reference reader** rather than as an
attempt to invent hostile input: every one of the 74 real `backlog/tasks/` files was read
by both the component's parser and PyYAML 6.0.3, and the results compared field by field.
That is what found the defect — it is in legitimate existing data, not in anything a
hostile-input exercise would have produced.

### B1 — folded scalars in `modified_files` are accepted but misread

`OpsKeysTest.kt:307`. The block reader takes every indented line after `modified_files:`,
and if any non-blank line does not start with `  - ` it returns `emptyList()`.

`backlog/tasks/bgow-001.46` declares three paths, two of them as YAML folded scalars:

```yaml
modified_files:
  - docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json
  - >-
    docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.dsse.json
  - >-
    docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-release-binding.dsse.json
```

The continuation lines begin with four spaces, so the guard fires:

- PyYAML resolves all three declared paths.
- The component reader resolves `[]`.
- **Declined files: 0 of 74. Other disagreements: none.**

So the file is not declined — it is **silently misread as having no declared scope**. The
specification for this reader is that declining is safe and misreading is not; this is the
unsafe direction. The regression at `OpsKeysTest.kt:474` checks something weaker and does
not catch it.

**The fix must parse folded scalars, not decline them.** Declining would redden the gate on
a file that legitimately exists today, which is itself blocking. Match what the Backlog.md
tooling actually emits: `  - >-` followed by one or more further-indented continuation
lines, folded into a single scalar. Any shape the reader still cannot resolve must decline
rather than return a wrong value.

**Prove it by differential, not by example.** Re-run the comparison across all 74 files and
show the component reader and PyYAML agree on `id`, `status`, `modified_files` and every
Final Summary field, with zero disagreements and zero declines. Then show the check is
load-bearing: reintroduce the `emptyList()` behaviour and show the named test fails.

Note the reviewer had to create `.venv` inside its disposable copy using the repository's
pinned PyYAML 6.0.3 hash, because the worktree lacks one. Do the same rather than adding a
dependency.

## Attempt 4 review: REWORK — same property, now in scalar values

The folded-scalar fix is correct and proven: the differential across all 74 files and 740
fields shows **zero declines and zero disagreements in the current corpus**, BGOW-001.46
resolves all three folded paths, and restoring the empty-list behaviour fails the named
test while the control passes. Every earlier control still holds — both
candidate-controlled-evidence attacks declined, all four duplicate-key spellings declined,
the three AC #2 refusals and AC #3's terminal state load-bearing, both ledgers unchanged at
763 rows with equal identifier sets, all 19 named ops-keys tests passing, declared gate
`rc=0`. No non-blocking observations.

### B1 — ordinary YAML scalar values are accepted but resolved differently

`OpsKeysTest.kt:338`. Measured against pinned PyYAML 6.0.3:

| input | component reader | conforming reader |
|---|---|---|
| `'candidate/output'` (control) | `candidate/output` | `candidate/output` |
| `"candidate/\x6futput"` | literal `candidate/\x6futput` | `candidate/output` |
| `candidate/output # manager comment` | includes the comment | `candidate/output` |
| `null` | the string `"null"` | YAML null |

Consequence at `OpsKeysTest.kt:263`: `["null"]` is treated as a declared path.

**This is not a live defect** — the current corpus has zero disagreements. It is latent, and
it fires the first time a task file carries a trailing comment, an escape, or a null. A
trailing comment on a `modified_files` entry is something a manager could plausibly write.

### Stop fixing one layer at a time

Attempt 3 fixed YAML **keys**. Attempt 4 fixed **folded scalars**. This finds **plain scalar
values**. Each round has closed one syntactic layer and left the next exposed, which is the
same pattern that cost BGOW-001.66 eight attempts.

**State and apply the property uniformly:**

> Wherever this reader interprets YAML syntax — keys, sequence entries, scalar values,
> block indicators, comments, null and quoting — it must resolve exactly what a conforming
> YAML reader resolves, or decline. It may never resolve a value differently and continue.

Enumerate **every** point where the reader interprets syntax, not just the three rows above,
and apply the rule at each. Report the enumeration.

Declining remains the safe direction and is explicitly permitted for unusual-but-legal
input — **but nothing in the current 74 files may be declined**, since that would redden the
gate on data that legitimately exists.

**Prove it by differential, extended.** Re-run the 74-file comparison and show zero declines
and zero disagreements, then extend it with a corpus of synthetic front matter that exercises
each syntax point you enumerated, and show the component either agrees with PyYAML or
declines — never a third outcome. Show the new handling load-bearing by reverting each check
and failing its named test.

## Attempt 5 review: REWORK — and the manager withdraws the no-dependency constraint

Three of the four verified items passed. The 74-file differential shows zero declines and
zero disagreements, BGOW-001.46 resolves all three folded paths, declines are real declines
(the enclosing test fails `rc=1` rather than admitting the row), and the declared gate is
`rc=0`.

### B1 — YAML special floats resolve differently rather than declining

| input | component reader | conforming reader | verdict |
|---|---|---|---|
| `.inf` | resolves string `".inf"` and continues | float `inf` | **different value — defect** |
| `-.inf` | declines: "plain scalar has a supported prefix" | float `-inf` | safe decline |
| `.nan` | resolves string `".nan"` and continues | float `nan` | **different value — defect** |

Affects both `modified_files` entries and `status`. The asymmetry is the tell: the guard is
prefix-based, so it caught the negative form and missed the positive ones.

### The manager's constraint was wrong, and is withdrawn

**This is the fifth consecutive review to find this same class through a construct the
previous fix did not anticipate** — keys, folded scalars, plain scalars, and now special
floats. Enumeration is not converging, and a sixth hand-written patch would invite a
seventh.

Attempt 5 considered using a conforming parser and rejected it, correctly citing the
no-dependency constraint. **That constraint was mine, and I wrote it before establishing the
facts.** Having since verified them:

- **`org.yaml:snakeyaml:2.6` is already pinned** in `gradle/verification-metadata.xml`, and
  `scripts/build/provision_dependencies.py` drives its fetch from that XML
  (`load_metadata` → `fetch_all`). The artefact is already present in the provisioned
  offline repository. Using it adds nothing to the repository.
- **No control asserts the zero-external-coordinate property.** The only reference is the
  comment at `scripts/build/container-entrypoint.sh:56`: *"An absent volume remains valid
  for targets whose modules declare no external coordinate."* So the property buys the
  ability to build without the `/dependencies/maven` mount — which the declared gate always
  provides, because it runs `make provision-jvm-dependencies` first.
- **Consuming coordinates is ordinary here**: `services/pid-provider` declares 10 dependency
  lines, `services/rp-registry` 4, `infra/evidence` 1.
- `infra/key-management/build.gradle.kts` is inside this task's declared paths.

The acceptance bar requires the reader to agree with a conforming YAML reader or decline. A
conforming reader satisfies that by construction rather than by enumeration.

**To be explicit about the reasoning, because the distinction matters:** the constraint is
relaxed because the evidence shows it was mistaken, **not** to make a failing attempt pass.
Attempt 5's work is good — its nine-point enumeration and differential harness are what
exposed the tenth point and should be retained as the regression that proves the new reader
behaves.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Reproduce the terminal failure first, before changing anything: in a scratch copy set all seven owner tasks to Done and run the ops-keys component test, capturing the assertion and exit code, so the defect is demonstrated rather than argued. Then choose a settlement representation that keeps observation on the gate side, recording the choice and the rejected alternatives in this plan, and add it to deferrals.tsv without changing the 763-row count or the identifier set that OpsKeysTest pins at lines 242 and 263. Extend the deferral assertion so a row passes when its owner is open, or when its owner has completed and the gate can observe the named settling artefact, and fails when the owner is absent, names this task, or has completed with the artefact missing. Populate the settlement locator for every row whose artefact already exists, leaving rows whose owner is still open unchanged. Prove each of the three refusals load-bearing by removing it individually and showing the named test fails, then restoring. Finally re-run the scratch all-owners-Done experiment and show the test now passes, and that deleting one named artefact turns it red again. Run the declared verification to completion and report its exit code.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 6
Worker branch: codex/bgow-001-72-attempt-6
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 6
Assigned base: 560e5b8c734dfaf4f6c3d64c6bcd2e7d0cb6908b
Candidate commit: 82c12b1c30294e80bb93b66e1ae4f056143ff549
Reviewed candidate: 82c12b1c30294e80bb93b66e1ae4f056143ff549
Review verdict: PASS
Verification result: PASS
Integration commit: 82c12b1c30294e80bb93b66e1ae4f056143ff549
<!-- SECTION:SUMMARY:END -->
