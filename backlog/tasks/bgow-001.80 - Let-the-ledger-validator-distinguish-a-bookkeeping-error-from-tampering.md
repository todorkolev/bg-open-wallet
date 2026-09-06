---
id: BGOW-001.80
title: Let the ledger validator distinguish a bookkeeping error from tampering
status: Done
assignee:
  - '@claude-manager'
created_date: '2026-09-03 20:05'
updated_date: '2026-09-06 03:33'
labels:
  - controlled-change
  - automation
  - quality
milestone: m-0
dependencies:
  - BGOW-001.51
references:
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
modified_files:
  - automation/validate.py
  - automation/verify_candidate.py
  - automation/backlog_state.py
  - automation/ledger-errata.tsv
  - automation/ledger_errata.py
  - automation/tests
  - automation/README.md
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 80000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: give the ledger validator a verified, append-only correction record so that a
recorded bookkeeping mistake is distinguishable from an attempt to forge evidence,
without weakening any substantive evidence check.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Suppressibility is opt-in at the raise site and an allowlist by construction: only a check that explicitly carries a bookkeeping reason code can ever be answered by a correction record, every other failure stays fatal, and a newly added check is non-suppressible unless its author opts in
- [x] #2 A correction record is honoured only when the validator independently reproduces the exact coded defect at the exact commit the record names; a record naming a defect that is not present, a different commit, or a different code is rejected rather than ignored
- [x] #3 Every substantive evidence check still runs and still fails closed with no correction record available: reviewed candidate not equal to the recorded candidate, integration commit not equal to the reviewed candidate, missing or duplicated evidence fields, a candidate that is not exactly one non-merge commit on its assigned base, a candidate with no changes, forbidden or out-of-scope candidate paths, and unsupported Git object modes
- [x] #4 The record is append-only and exact: one record answers at most one failure, a duplicate or unused record is an error rather than a tolerated leftover, and each record names the task, the commit, the reason code and a human rationale
- [x] #5 Applying the correction records for the thirteen known bookkeeping defects makes make verify-automation pass, and deleting any single record makes it fail again naming that exact task and code
- [x] #6 A correction record cannot launder a substantive defect: for each protected check in criterion 3 a test writes a record naming it and proves the record is refused and the check still fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
The ledger validator replays every Done task from history and proves that what the ledger states actually happened. That strictness is the point and it stays. What it lacks is any way to say that a specific recorded commit carried a bookkeeping mistake, so a mistyped attempt number is indistinguishable from forged evidence and both are permanent. Eighteen such failures accumulated across thirteen roots, and the only repair the current design admits is reopening a twenty-six task dependency closure and manufacturing roughly twenty candidate changes whose sole purpose is to satisfy the replay. That would degrade the evidence chain in order to make it pass.

Outcome 1 - suppressibility is a property of the check, not of a list. A check becomes answerable by a correction record only by carrying an explicit bookkeeping reason code at its raise site. Everything without a code is fatal, so the boundary is an allowlist by construction and a check added later is protected by default rather than by remembering to exclude it.

Outcome 2 - a correction record is verified, not asserted. The validator re-derives the named defect at the named commit and requires the exact code to reproduce. A record for a defect that is not there, or that names the wrong commit or code, is itself an error. Fabricating a record therefore fails rather than succeeding quietly.

Outcome 3 - the substantive chain is untouched. Candidate identity, reviewer binding, integration binding, evidence completeness, commit shape, scope and object modes all keep failing closed with no record able to answer them, and each is proved by a test that writes a record against it and observes refusal.

Outcome 4 - records are exact and append-only. One record answers one failure; a duplicate, a stale record or one that matches nothing is an error, so records cannot accumulate as ambient permission.

Excluded: no change to baseline, canonical requirements or governance documents, backlog tasks or milestones; no relaxation of any existing check; no new external dependency coordinate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-80-attempt-3
Verification commands: make verify-automation && make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 2dee74322bc0e3a30ea14d4243a6c6c4fd7c3d43
Candidate commit: 11e9c2de5b397db0f1923a1fb6f4878a22716dab
Reviewed candidate: 11e9c2de5b397db0f1923a1fb6f4878a22716dab
Review verdict: PASS
Verification result: PASS
Integration commit: 11e9c2de5b397db0f1923a1fb6f4878a22716dab

The ledger validator replays every Done task from history and proves that the
recorded evidence really happened. That strictness stays. What it lacked was any
way to say that a specific commit carried a bookkeeping mistake, so a mistyped
attempt number was indistinguishable from forged evidence and both were
permanent. Eighteen such failures had accumulated across thirteen roots, every one
a ledger-authoring mistake by the manager, and the only repair the old design
admitted was reopening a twenty-six task dependency closure and manufacturing
roughly twenty candidate changes whose sole purpose was to satisfy the replay.

A correction record is not an exemption. An exemption removes a check; a record
says "this exact commit carried this exact bookkeeping defect, of this exact
shape, and here is why", and it is honoured only because the validator raised
that coded failure at that commit, the failure fits the code's shape predicate,
and every other check still ran. Four properties make that machine-enforced:
suppressibility is opt-in at the raise site, so anything that binds a candidate,
a reviewer or an integration commit to its evidence carries no code and is
unanswerable; every code has a shape predicate, so a criterion must have been
appended to rather than rewritten, scope widened rather than narrowed, a label
added rather than changed; a record answers one task, commit and code together;
and a record that answers nothing is itself an error, so a fabricated record
fails rather than sitting as ambient permission.

The first review returned FAIL on all five items, and each was right. Six codes
covered content, not shape; a record could answer repeatedly; an answered replay
error executed a continue that skipped every later check for that task; the
records concealed further defects and one rationale was incomplete; and the new
module was outside the declared scope. The repair changed the design rather than
patching it: an answered failure became an observation rather than an exit, so
control returns to the caller and the checks after it run; every code gained a
predicate; identity became exact with repeat observations of the same facts
treated as the same defect re-observed and different facts refused; and the
scope was widened in a planning commit before the checkpoint.

Continuation is what made the previous concealment visible. With every check
running, the record grew from seventeen rows to sixty-one, because the defects
the answered failures had been hiding now surface: BGOW-001.30's reopen from
Done, BGOW-001.44's appended criterion beside its widened scope, BGOW-001.79's
corrected reference, and the missing feature label at every ref where
BGOW-001.78 and .79 lacked it. Twelve rows record the one designed action the
validator could not express, reopening .30 on evidence while six Done
dependents stayed Done; their predicate verifies that .30 is Done again and that
no dependent's candidate touched .30's scope, and the summary says plainly that
the ordering itself is not cured.

The second review resolved three of the five and returned two remaining escapes,
both correct. The scope predicate had skipped the worker-forbidden scopes for a
controlled change instead of enforcing the controlled-change allowlist, so a
widening into docs/requirements/ was accepted; it now delegates to the same
invalid_candidate_scopes the candidate-scope check uses. And "Done at HEAD plus
disjoint paths" was close to vacuous for a reopened dependency, proving neither
that the dependency was Done when the dependent ran nor that the reopened defect
could not have invalidated it; the predicate now requires a chronological
revalidation proof - a later Done task whose recorded PASS candidate descends
from both the dependency's final integration and the dependent's integration,
which, because every gate runs the whole repository, re-executed the dependent
after the dependency changed. All twelve such rows carry that proof.

The same review read all sixty-one rows against the Git history and found five
rationales untrue and one code too weak. The four duplicated-attempt rows for
BGOW-001.30 had the strict and narrative values the wrong way round. And the
commit I had called a duplicate-line correction was in fact the attempt-4 Done
record written late over the attempt-3 record - a replacement of evidence that a
shape code must never be able to answer. The shape predicate now requires the
recorded evidence to be identical across the later touch, and a separate code,
DONE_RECORD_SUPERSEDED, covers a late record only under a chronological proof:
the superseded candidate is integrated and precedes the superseding base, the
attempt is exactly the next one, and the superseding evidence is what HEAD
records and the replay verifies.

The same verdict named three residuals as admitted by construction - an
arbitrary clause appended to a criterion, an unrelated existing reference
substituted for a dangling one, and unchecked sibling-file content in a sweep -
and all three were closed the same way: content is quoted, never assumed. The
record gained a detail column that a content-bearing code must fill exactly (the
appended clauses in order, the added paths, the replaced pair) and the predicate
compares byte for byte; a reference correction is one dangling reference
replaced by one existing sibling file; and a sweep now checks every file in the
commit, allowing a sibling only when its change is checkbox marks, the feature
label, or that sibling's own Done record. Nine of the sixty-one rows carry
quoted content.

The third review confirmed every attack was refused and found the last two gaps:
a supersession whose prior record was itself unbound still fitted, and the
graph-site form of the feature-label code carried no transition facts. Both
records in a supersession must now be internally bound before chronology is
considered, and the label predicate derives the labels at the defect commit from
the file itself when the failure carries none, requiring HEAD to differ from
them by exactly the feature label.

The fourth review confirmed every attack refused and left one boundary finding:
the raise site coded every labels-only change and let the predicate narrow it.
Opt-in at the raise site means the site itself must name only the exact shape,
so the code is now assigned only when the change is exactly the addition of the
feature label; any other label change carries no code at all.

The fifth review found two more, both about what "unchanged" means: the evidence
comparison had left out the review verdict and verification result, so a later
touch could turn FAIL into PASS unseen, and the label-only check for sweeps was
blind to where a feature line sat. Both verdict fields are now compared, a
superseding record must carry PASS on both sides, and a label-only touch is one
feature line inside the labels block over a byte-identical body, and a tick-only
touch normalises checkbox marks inside the acceptance and definition-of-done
sections alone - a box toggled in a plan or a note is content.

The same review also held the summary to criterion 5's exact words: a deleted
record must fail naming that task and code. An unanswered coded failure now
carries the code and commit it needed in its own message.

The seventh review found the last three, each a case of deriving a fact from
the wrong place: labels read by a regex that did not know YAML flow style,
checkbox spans located by marker comment rather than by section heading, and a
reference's existence checked at HEAD rather than at the commit whose defect the
record describes. Front matter is now parsed by the ledger's own strict loader,
criteria sections are found by their heading, and the dangling reference is
proved dangling at the defect commit itself.

It also showed that "append-only" had been a word rather than a check: a
committed rationale could be rewritten to something false and nothing noticed.
The validator now walks the record's own history and requires every version to
carry every row of the one before, byte for byte, and checks the working tree
against HEAD the same way. A committed row is immutable; its truth is what the
row-by-row review establishes before it is committed.

The eighth found the same blindness one layer down: a criteria heading inside a
fenced code block opened a section. Headings and checkboxes are now read on the
ledger's own fence-masked text, the way its section parser reads them.
It also found the evidence reader bound to a marker the ledger does not require:
a Final Summary delimited by its heading alone read as empty on both sides of a
later touch, so a verdict rewrite of such a file was routed to the shape code and
answered. Evidence is now read through the ledger's own parser, split so that it
parses without validating - a defective file at a defect commit must stay
legible, and whether the defect is answerable is decided elsewhere - and the
shape code refuses evidence that is empty on either side.

The ninth review ran as two independent reviewers, and each found what the
other missed. The evidence reader had taken the first match of each field, so a
contradictory duplicate could be removed under the shape code; a field stated
twice is now unreadable, and only the attempt field tolerates a narrative line
beside one strict value. A supersession now replays the superseded candidate on
its own base before it is believed. A blank line in a criteria block had been a
prefix of anything, so a criterion could be planted where it stood; only a
numbered checkbox line may be appended to, and never with another criterion. An
anchored reference read as dangling to the object store, so a reference
correction now covers plain repository paths only. And the append-only error
names task, commit and code in full rather than a truncated row.

The tenth review ran twice again, and found the supersession still trusting a
number its own author had written. The superseded candidate was replayed, but
the attempt that replay derived was thrown away, so a first attempt could claim
to have been the third and any earlier integrated candidate could be dressed as
the predecessor of a fabricated next one. The replay now reports the attempt it
proves and the record is refused unless the claim matches; the superseding side
was already bound, because every Done task's recorded attempt is compared with
the attempt its own replay derives. The same review showed the tests could not
see a swapped ref or the removal of the replay call, so the stubs now answer
differently at the defect commit and at HEAD, a real repository with two
consecutive attempts proves the number is read from the checkpoint chain, and
every negative assertion runs through a helper that fails as an assertion
instead of raising on None. An end-to-end test now answers a commit-shape defect
and asserts the Done transition still reports a rewritten plan, and the sweep
cases cover a label addition combined with a body edit and with another
front-matter change.

The tenth review's second reviewer returned PASS and named one residue and two
test-coverage families. The residue was that a commit-shape record still covered a
later touch that rewrote only the narrative prose around the binding fields; the
whole point of the design is that content is quoted rather than assumed, so a shape
record now requires the recorded summary to be byte-identical, narrative included,
and a rewritten story carries no code at all. The coverage families are closed the
same way the rest were: the stubs answer per ref, a sweep refusal is asserted by its
own message rather than a word both refusals share, a worker task widening into a
controlled-change scope is refused, a Done sibling is exempt only when the commit is
that sibling's own record, and the candidate's own shape, scope and object-mode
checks are each proved to fail closed while a sink answers everything.

The eleventh and twelfth reviews found four more escapes, and the last of them
is the one that matters most. The narrative comparison had read the parser's
masked view, so a rewrite inside a fenced block compared equal; it now reads the
section's raw bytes. The sweep's sibling exemption trusted the sibling's state at
HEAD rather than asking whether this commit is the one the sibling's own Done
transition validates, so a foreign plan planted in a sibling and restored later
was invisible; the exemption now requires the commit to be that sibling's last
touch. A reference correction accepted a directory as the replacement document,
because existence was asked with a question that a tree also answers; it now
requires a regular file's object mode. And the repair that binds historical
reads to their own commit had no test that failed when it was removed, so it now
has one built from a real two-attempt history.

The last finding generalised all of them. Every Done-history check decided from
two points, the state commit and its parent, while the Done transition compared
the candidate with the final state alone. That was sound only while exactly one
commit after the candidate was permitted, because then the endpoint was the whole
history. A correction record is precisely what makes a second commit legal, so
the guarantee that a Done task's file was reviewed at every point between its
candidate and HEAD had quietly become an assumption: a plan planted in the Done
record and restored by the later touch was validated by nobody. The transition is
now checked at every commit that touched the task file after the candidate. That
range check immediately surfaced four real historical defects that had been
hidden by the same blindness - unticked boxes in three Done commits and the
duplicated attempt line at BGOW-001.30's attempt-4 record - and the record grew
to sixty-five rows to carry them.

The thirteenth review found the same shape one level deeper, twice. A label
declaration that is not a list - a scalar, a null, a mapping - had been read as
no labels at all, so repairing such a declaration to the feature label read as
adding exactly that label, at both sites that ask the question; an unreadable
declaration is now unreadable rather than empty. And the choice between the two
Done-history codes was still made from the last two states, so one further
commit that left the summary alone relabelled a replaced record as a mere
commit-shape defect and skipped every chronological proof. That choice is now
made over the whole range: the evidence is read at every touch, any change
between consecutive touches is a supersession, the narrative must be identical
at every one of them, and the sweep question is asked at each touch too.

After six consecutive rounds whose finding was of one shape - a claim about a
range of history derived from facts at two points - the search itself was
changed. Every guard in the module is now neutralised mechanically, one at a
time, to find the ones no test kills: of eighty guards, none survives. The same
sweep over the validator's Done-history path is what replaced the second
reviewer. Reading the twelve predicates' inputs by hand against that question
found two more before any reviewer did: the sequence metadata comparison had the
same silent coercion the label reader had, now refused; and "one non-merge
commit" was checked only for the last touch, while a record makes a chain of
them legal, so every commit in the chain is now asked.

The last round ran three ways against one frozen commit instead of one after
another, and that is what ended the sequence. A by-the-checklist review, a
red-team pass that built about thirty-five false histories, and the mechanical
sweep together returned six escapes at once, all of one kind: a range read as if
it were two points, or a question asked in a form that answers something else.
Supersession proved only the first and last record, so a fabricated record
between two genuine ones passed; every consecutive change now carries the whole
proof. Five separate walks trusted Git's simplified path history, which omits a
commit whose change was discarded before a merge - exactly the shape of planting
and restoring - so all five now ask for the full history. Membership in the
range was read as descent from the candidate, which a merged side branch also
satisfies. A list was accepted without its elements, so repairing a malformed
declaration read as adding the one label a record may cover. And the record
itself was read from the working tree, where an uncommitted row was a grant
nobody had reviewed; the working tree must now carry exactly what is committed.

What the design says about itself is now checkable in one place rather than
inferable from twelve. Every commit that touched the task file after the
candidate is a plain commit descending from it, and every consecutive pair of
recorded states is either identical or a proved next attempt. Every guard in the
module is neutralised mechanically, one at a time, and none survives: eighty of
eighty are killed by a test. That sweep also reports twenty-one survivors in the
two neighbouring files, all in checks that predate this task except three
defensive branches it adds, which belongs to a separate task and is written down
rather than quietly carried.

Three live proofs on the exact candidate: deleting one record turns the gate red
naming that task and code; a record for a defect that does not exist is refused
as answering nothing; and corrupting a reviewed-candidate binding while adding a
record for it leaves "reviewer did not bind the candidate commit" standing. An
end-to-end test builds a repository, answers an undercounted attempt, and
asserts the later "directly on candidate" and "not integrated in HEAD" checks
still report.

The confirmation round found the last two, and both were the same lesson once
more. A supersession explains the touches where the evidence changed, and the
predicate had stopped there: at the touches in between, where nothing was
superseded, the recorded story could be rewritten and put back. Those touches
now carry the same narrative rule the shape code applies. And a sweep decided
whether a sibling had only its boxes ticked by reading bytes, without first
asking what the object was, so a mode change, a symlink whose target text read
like the file, and a stray text file under the task directory all passed. The
object comes first now: mode 100644 at both ends of the touch, front matter
carrying an id, and - because front matter a file writes about itself is not
identity - a path the ledger itself loads as a task, before any byte is
compared.

Two limitations are recorded rather than left to be discovered. A merge that
leaves the task file untouched is not a touch and is not asked about here: what
such a commit brings into the branch is outside a Done record's subject, and
this validator does not enumerate campaign commits at all, with or without a
record. And the mechanical sweep that finds nothing in the correction module
reports twenty-one guards without a test in the two files around it, all
predating this task except three defensive branches it adds; closing those is a
separate task, not a silent debt.

Attempt 3 exists because the campaign HEAD was fast-forwarded to 4c1b9e54 by
another session while attempt 2 was under review, so the candidate no longer sat
on its checkpoint; the validator consumed attempt 2 and required 3, which is the
same class of unexpressible bookkeeping event this task addresses.
<!-- SECTION:SUMMARY:END -->
