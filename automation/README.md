# Implementation automation

[Project home](../README.md) · [Task ledger](../backlog/README.md) ·
[Delivery model](../docs/delivery/README.md)

This is a small, provider-neutral workflow for implementing the entire current
repository specification. The main Codex or Claude session is the manager;
there is no supervisor service, workflow database or copied specification.

```text
current docs + baseline
          │
          ▼
 main Codex/Claude manager ──► Backlog.md tasks + Git checkpoints
          │
          ├──► worker worktree ──► exact candidate
          │                         │
          └──────── reviewer ◄──────┘
                    │
              integrate / rework
                    │
          final current-doc review
             COMPLETE | BLOCKED
```

## Entry point

The canonical development shell is the
[`.devcontainer/`](../.devcontainer/README.md) environment accepted by
[ADR-002](../docs/architecture/adr/ADR-002.md). When that environment is used,
the main provider session runs or attaches inside it; application processes use
separate inner containers, while the Git/Backlog.md campaign lifecycle below
remains provider-neutral and unchanged.

The user says only:

> Implement the complete system end to end.

That is the campaign authorization. The main session performs preflight,
creates the full Backlog.md plan, independently reviews coverage, implements,
reviews, repairs and integrates without routine approval questions. It stops
only for an emergency instruction or a real external blocker that cannot be
resolved from the repository or environment.

Repository preflight checks committed repository state, documentation,
governance and the task ledger. It does not prove provider access, credentials,
resources, product toolchains or external test systems; the manager measures
those environment facts separately before dispatch.

“One session” means one user-facing manager campaign. Internally the manager
uses short worker/reviewer contexts one task at a time and can recover after
interruption from committed Backlog.md and Git state.

The [coordination limits](skills/manage-campaign/SKILL.md#coordination-limits)
keep manager context and tool output bounded, use cursor-based waits, and allow
reuse of fully bound successful manager checks. Independent candidate review,
full coverage review on start/recovery and current-document gates still apply.

Foundation work is simply the first dependency layer of normal tasks. There is
no `BOOTSTRAP` agent, scope or lifecycle.

## Durable model

- `docs/`, `baseline/` and tracked upstream gitlinks describe the immutable
  current input snapshot for every implementation candidate.
- Backlog.md stores the milestone, tasks, dependencies, acceptance criteria,
  plans, status and final summaries.
- Git stores checkpoints, candidates, integrations and recovery history.
- Native Codex/Claude agents execute one committed task or one exact review.

Candidates never edit canonical `docs/`, `baseline/`, `.gitmodules` or anything
below `upstream/`.
WP-00 turns their accepted semantics into executable contract code, schemas,
resolved locks, test vectors and reference traces under declared implementation
paths. WP-90 may produce only the explicitly allowed derived evidence,
threat-model and data-inventory artefacts; it does not update the canonical
traceability registry. If implementation discovers that canonical semantics or
pins must change, the manager rejects/stops the affected candidate and records
the exact blocker. Only a separate human-controlled, reviewed specification
change outside the candidate workflow may update those inputs. After it lands,
remaining work is fully replanned against the new current files and all affected
locks/G1/G2 evidence is regenerated. The system never selects an old snapshot.

G1 also emits the versioned implementation control-plan schema and exact
profile instance required by the evidence model. It joins every canonical
atomic child exactly once to its row/snapshot digest, concrete component, ACC
IDs, executable oracle and expected evidence. G1 also emits the exact
contract-readiness manifest. Its `contracts[]` contains every canonical CTR
once; every invoked contract is row/snapshot-bound candidate `READY` with
artifact/profile/compatibility/test evidence and `required_reviewer_role`, and blocked/promotion contracts
remain explicit non-invoked gates. Its separate
`external_standard_dispositions[]` contains every standard referenced by the
selected profile/active contracts once, with impacted CTRs and independent
implementation versus promotion status. `SPEC_FROZEN` is reserved for a missing execution option,
schema, decomposition or executable source artefact that the accepted profile
has not otherwise fixed; it blocks that contract, G2 or feature consumer, not
unrelated B10 work. A missing licensed normative artefact does not refreeze an
already accepted, fully machine-defined project-only synthetic profile: its
contract may be `READY` only against that exact profile and project suite, while
the standard entry is `LOCKED_PROJECT_PROFILE + PROMOTION_BLOCKED` and no
standards-conformance claim is allowed. A disabled standard with exact no-route
evidence is `DISABLED_GATE + NOT_APPLICABLE`, not silently promoted to a
required source input. Manifest `READY` becomes effective only after the normal
fresh review of exact candidate C and evidence-bearing G1 `Done` task commit;
C never invents or self-records its later reviewer/verdict. WP-90 later emits
the canonical unsigned result index, its detached DSSE signature over the exact
index-file bytes and the separate release binding. The index binds both G1
manifest digests and joins every prior accepted control-plan entry to one typed
outcome and immutable evidence URI; its own review and final review remain
external campaign evidence. Repository verification plus the independent final
review fail on an incomplete, duplicate or drifted join; canonical traceability
and interface statuses remain separate planning/applicability namespaces.

The canonical input-set algorithm is versioned as
`bgow-canonical-input-set-v1`. Its RFC 8785 JCS descriptor has domain
`BGOW_CANONICAL_INPUT_SET_V1`, a string schema version and UTF-8-path-sorted
unique records. The descriptor permits only JSON strings, arrays and objects;
numbers, booleans and null are invalid. Record schemas are exactly
`{kind:"canonical_blob",mode,path,content_sha256}` for non-derived stage-0
`docs/`/`baseline/` blobs, `{kind:"gitmodules_blob",mode,path,content_sha256}`
for `.gitmodules`, `{kind:"upstream_owned_blob",mode,path,content_sha256}` for
the required `upstream/README.md` and `upstream/member-states/README.md`, and
`{kind:"upstream_gitlink",path,git_object_id}` for each upstream repository.
Blob digests are lowercase hexadecimal SHA-256 over exact stage-0 blob bytes;
modes and paths are exact index strings, and gitlink IDs are exact lowercase
Git object IDs. Records have unique paths and are sorted by path's UTF-8 bytes.
The aggregate is lowercase hexadecimal `SHA-256(RFC8785-JCS(descriptor))` over
UTF-8 bytes with no BOM or trailing newline. Every other tracked non-gitlink
under `upstream/` is rejected. Candidate-writable derived roots
`docs/evidence/artifacts/`, `docs/threat-models/` and
`docs/data-inventories/` are excluded. Those outputs are inventoried/reviewed
separately, so creating an evidence index cannot alter or self-reference its
source snapshot. Every mechanical coverage report builds this descriptor from
the current stage-0 index and emits `canonical_input_set_version`,
`canonical_input_set_digest` and `canonical_input_record_count`; validation,
status, dispatch preflight and completion therefore fail closed on a missing or
malformed `.gitmodules`, required owned upstream file, unexpected upstream
regular file or invalid canonical Git object mode.

The committed plan makes the foundation order executable. Exactly one task is
marked `Foundation gate: G1`, one `Foundation gate: B10` and one `Foundation
gate: G2` in Description. B10 depends transitively on G1; G2 depends
transitively on both; every task covering `WP-20`–`WP-99` carries the `feature`
label and depends transitively on G2. An active or Done engineering task may
depend on `Demo Pending`, but not unfinished engineering. INDEX and FINAL
require all transitive predecessors Done. Backlog loading and therefore status, validation,
dispatch preflight and completion fail closed when this invariant is absent,
mislabeled, bypassed or orphaned.

Every non-campaign task declares exactly one `Work package: WP-##` Description
line. Mechanical WP coverage reads only that field, never arbitrary prose.
G1/G2 map to WP-00, B10 maps to WP-10, and any additional WP-10 platform task
depends on B10 without becoming a feature task. Every task, including the
campaign and blocked/To-Do work, has a nonempty Plan in reviewed `P`. Every
non-campaign task also has a nonempty `modified_files` scope and at least one
local canonical `docs/` or `baseline/` reference. Plan validation rejects
unnormalized scopes and any scope that can never produce a legal candidate:
task-ledger, `.gitmodules` and `upstream/` paths in every mode; canonical docs,
baseline, automation and agent/control paths in ordinary mode; and broad
controlled scopes outside the explicit controlled-change allowlist.

The release/evidence chain has three unique Description markers. `Release
gate: RC` is a feature/WP-99 task after every other non-campaign result task;
the manager-owned `controlled-change` feature/WP-90 `Evidence gate: INDEX`
task has `modified_files` equal to exactly the unsigned index, detached index-
signature and release-binding sibling paths and depends on RC. The manager-
owned `controlled-change` feature/WP-99 `Release gate: FINAL` task depends on
INDEX and has `modified_files` equal to exactly
`docs/evidence/artifacts/synthetic-e2e-v1/real-teardown-observation.json` and
`docs/evidence/artifacts/synthetic-e2e-v1/final-review-request.json`. Other
WP-90 or WP-99 implementation slices are necessarily before RC. The validator
rejects missing, duplicate, misplaced, widened or reordered gates and scopes.

The campaign resolves one exact profile from the explicit build/deployment
input and current governing documents, keeps it through activation, final
acceptance and completion, and never infers it or falls back at runtime. Both
profiles keep and complete the RC → INDEX → FINAL task graph above under their
current committed task contracts; see
[selected profile and final review](skills/manage-campaign/SKILL.md#selected-profile-and-final-review).

For `SYNTHETIC_FULL_V1` ([DEC-030](../docs/governance/decisions/DEC-030.md)),
each final-acceptance point, FINAL and campaign completion, freezes one review
request bound to its exact candidate. Three separate fresh native reviewer
contexts then give procedural assessments, one per ordered `TECHNICAL`,
`SECURITY` and `PRIVACY` scope. Each names its scope, the exact candidate SHA
and the review-request SHA-256, returns `PASS` and is labelled
`synthetic engineering only`; an assessment of another candidate or request is
rejected and repeated. FINAL needs those three `PASS` assessments and its fresh
exact-candidate review before `Done`, and campaign completion obtains three
fresh ones on the exact final commit. FULL needs no external institutional
keyholders, reviewer trust sets, keyholder challenges or signed
`FINAL_REVIEW_VERDICT_DSSE_V1` envelopes, but keeps the ordinary fresh
exact-candidate review, all task evidence and every applicable
domain/security/privacy, hermetic-pin, test, SBOM/provenance, accessibility,
demo/smoke, controller/observer-ownership and completion gate. Ownership is
split as in the parent: the sealed teardown controller closure exports the
purge/non-resurrection evidence, while the fresh isolated `.47` observer
produces only the static, GONE and offline archive-reverification terminal
evidence and verifies that export offline. The FULL run-context and FINAL task
contracts bind where that export is stored, with no E2E external handoff
store. These are engineering assessments, not certification or production
approval.

For an explicitly selected `SYNTHETIC_E2E_V1` campaign, the following parent
release tail remains mandatory; internal FULL assessments never replace its
external keyholder, trust-set and signed-verdict ceremonies.
For `Release gate: RC`, candidate `C` exists before external/content-addressed
distributables, SBOM, provenance and the manifest naming `source_commit=C` are
generated; those bytes never enter tree `C`. Transparency/witness `ACC-014`
evidence is then captured, and the fresh review plus task-only `Done` checkpoint
binds `C` to those digests. `Evidence gate: INDEX` only aggregates these prior
accepted results and signs/binds the three index artefacts; it cannot create
the RC candidate, its manifest or its own missing `ACC-014` evidence. Its
candidate must change all and only those three paths. INDEX finishes while the
run signers are current. At the start of `.50`, the manager first reserves the
fresh run ID and horizon, then materializes the run-bound three-row reviewer
trust set, verifies its caller-held out-of-band pin and obtains one exact
five-minute one-use Ed25519 keyholder challenge proof per scope, with exact
reserved `run_id`, `reserved_run_start` and `reserved_expires_at` in the signed
projection, separately from the proof's five-minute `expires_at`. Only after
three `PASS` proofs inside the matching key intervals may the same horizon be
bootstrap-signed; external-handoff readiness, immutable trigger installation,
nonce consumption, activation and context-lock write must all finish before
every proof expires. `.50` binds the canonical `.36` controller-closure
manifest and installs an empty one-way inventory slot plus an exact-project
fail-safe teardown primitive. `.44` seals the final inventory into that slot
once before candidate freeze; an unsealed slot still tears the invalid run
down on schedule but cannot produce acceptable purge evidence. After the
immutable exact-horizon teardown,
FINAL changes only the derived real-teardown observation and final-review
request. Static/GONE probes use only frozen public DNS/TLS static-edge access
without run private keys, workload mTLS, dynamic upstream or control-plane
access. The precommitted automatic teardown controller exports complete
purge/non-resurrection receipts through one-shot bounded adapters to a separate
caller-controlled external handoff store, destroys its internal access, and
`.47` verifies those self-contained bytes offline; archive replay is also
fully offline. `.47` uploads only its static, GONE and archive roots through a
separate three-type create-if-absent capability and destroys it after verified
read-back. Four
exact finite-inventory-bound content-addressed objects bind the result without
a post-teardown run signature; the request binds that observation plus the RC
manifest, unsigned index, index DSSE and release-binding digests and exact
specialist review scopes, and contains neither its future candidate SHA nor a
verdict. Fresh specialist verdicts remain external task evidence and campaign
completion review occurs after FINAL is Done, so no implementation, integration
or automation source can enter the history after the source-bound RC. The
enforced state barriers are release binding after accepted RC; fresh INDEX
candidate review and INDEX Done; immutable teardown; isolated observation and
final-review request; fresh privacy, security and technical
`FINAL_REVIEW_VERDICT_DSSE_V1` envelopes signed only by the matching
caller-pinned out-of-run Ed25519 scope keys and bound to the exact FINAL
candidate and request digest; FINAL Done; external campaign
completion review; then campaign state-only Done.

Backlog.md `1.48.0` is pinned under this directory. It is used only as the
Markdown task ledger and optional local board. We do not use its MCP server,
browser service, auto-commit, remote operations or suggested human approval
checkpoints. Task mutations go through the public CLI; deterministic checks
read its documented Markdown format without importing internal JavaScript.
The manager never uses Backlog.md task `archive` or `complete`; those shortcuts
can hide work or bypass the evidence-bearing `task edit` transition.

## Serial task loop

The first lean runtime deliberately executes one implementation task at a time:

```text
assess repository against the task's criteria → task edit → commit checkpoint A
          → worker creates candidate C from A
             campaign HEAD stays A while C is validated and reviewed
          PASS → fast-forward A to exact C → task edit Done → state commit
                 (Demo Pending when only explicit human-demo ACs remain)
        REWORK → keep C unintegrated → new attempt checkpoint → new candidate
   2nd REWORK → bounded triage before any further attempt
```

Before dispatch the manager establishes what is already true in the repository
against this task's acceptance criteria, rather than trusting its notes or a
superseded attempt, and dispatches the remaining delta. That assessment is the
manager's reading and the worker verifies anything it relies upon.

A `NON-BLOCKING` review finding is recorded for the next candidate on that task
and does not by itself return a candidate. After a second consecutive rework, or
when two consecutive reviews raise findings in the same area, a bounded triage
runs before any further attempt, and no fourth attempt begins without one. The
triage is one analysis and runs no generation, cascade or review.

When a finished task imposes a constraint on a later one, the manager records it
in the completing task's Final Summary, naming the later task and the declared
path or scope it will need, so the successor meets it in its own plan commit
instead of meeting it as a failing gate.

`A` cannot be written into the task before it exists: it is the commit produced
by the active-task checkpoint. The manager reads the resulting SHA and supplies
it to the worker and reviewer, together with the areas in which the previous
review of that task raised findings. The first attempt is exactly `1`; each later
checkpoint is exactly the previous durable attempt plus one. Every active or
Rework checkpoint is one non-merge, task-file-only commit. Its reviewed parent
already contains the nonempty Plan and full task contract. The checkpoint may
change only status, assignee, benign Backlog timestamp fields and Notes dispatch
data; Description/decisions, references, dependencies, labels, modified paths,
Plan, AC/DoD text and every other section remain byte-equivalent at the parsed
contract level. Task files remain regular non-executable `100644` Git blobs.
After integration, the task's Final Summary
records the exact replayable fields:

```text
Attempt: N
Assigned base: A
Candidate commit: C
Reviewed candidate: C
Review verdict: PASS
Verification result: PASS
Integration commit: C
```

The evidence-bearing `Done` checkpoint is exactly one non-merge commit directly
on `C` and changes only that task file. It preserves the exact reviewed metadata,
Description, references, dependencies, scope, Plan, AC/DoD text and Notes;
only status, assignee/benign timestamp metadata, existing checkbox marks and
Final Summary may change. The final campaign state commit applies the same
contract-preservation rule. The validator rejects a clean net diff that hides
an intermediate commit, executable task-file mode or unreviewed contract/work
in a state transition. Text before the first H2 section is invalid. Headings,
checkboxes and evidence-like fields inside Markdown code fences are treated as
examples, never as ledger control data.

When the only unchecked criteria of an integrated, independently reviewed
candidate are explicit human-demo ACs, the same task-only checkpoint on `C`
records `Demo Pending` instead of `Done`. Every other AC and DoD item is
checked, and Final Summary adds `Deferred human-demo ACs: #N, #N` to the seven
fields above. Such an AC assigns a demonstration or observation to a
human/reviewer or explicitly requires a human-facing demonstration; manager or
reviewer reading and automated smoke are engineering evidence, never
substitutes for that demonstration. `Demo Pending` is unfinished work, never
`Done`, `PASS` or effective readiness. Ordinary engineering, controlled changes
and provisional RC may depend on it through their own completion: a dependent
with all its own criteria met may be `Done` without closing the predecessor's
demo. INDEX and FINAL require every transitive predecessor `Done`, including a
pending demo behind a Done task; campaign completion requires every task `Done`.

All human demonstrations run in one final owner-run campaign walkthrough,
recorded in one chronological per-AC matrix of `sequence`, `task`,
`candidate`, `ac_id`, `selected_profile`, `run_environment`, `command` and
`observation` rows that `validate_demo_matrix` checks against the ledger. The
walkthrough starts once every implementation and RC candidate, automated smoke
drive and independent review is ready, then follows the release order. Before
INDEX it runs the Tier A, Tier B, RC and task-specific pending demonstrations,
including instruction/ownership walkthroughs that claim nothing about later
stages. It then demonstrates the produced evidence index and completes INDEX
`Done` before the immutable horizon. After the automatic cutover, under
`BGOW-001.47` AC6, the owner confirms the actual accepted static/GONE roots,
controller purge evidence and offline archive against their recorded digests;
FINAL `Done`, the completion review and campaign `Done` follow. As each task's
demonstration closes, and before the next release stage, one task-only
checkpoint descended from its `Demo Pending` checkpoint checks those ACs, sets
`Done`, keeps the same candidate and staged summary, and appends one
`Demo evidence: #N PASS <locator>` row per deferred AC. No demonstration is
recorded before the human performs it.

There is no Backlog `Review` commit before integration, because that
would move campaign `HEAD` away from `A` and make the exact fast-forward
impossible. If the manager or reviewer is interrupted, the independent review
is repeated before integration. Recovery derives `A` from the last commit at or
before current `HEAD` that changed the exact task path; it never assumes
`HEAD == A`. An interruption before integration can leave `HEAD == A`; a crash
specifically after fast-forward and before the `Done` commit instead leaves
`HEAD == C` while the task still says `In Progress`. In either case the manager
replays the `A → C` checks and review before integrating or recording the
missing evidence state.

Ordinary tasks use a bounded worker. A task labelled `controlled-change` uses
the same `A → C → review → fast-forward → Done` sequence: an assigned worker
creates `C` in an isolated worktree while the manager retains exclusive lease,
ledger, acceptance and integration ownership. This narrow mode covers required WP-10,
WP-90 and WP-99 control-path changes under automation, generated agent paths,
Backlog configuration and the derived evidence/threat-model/data-inventory
directories named by the delivery plan. It still requires an independent
reviewer and exact declared paths, and cannot alter Backlog task/milestone
state, any canonical `docs/` or `baseline/` input, `.gitmodules` or anything
under `upstream/`.

Every campaign start and recovery reruns a semantic planning review on the exact
committed clean plan SHA before the next dispatch. It compares outstanding tasks
with every current file under
`docs/` and `baseline/`, explicitly including requirements, acceptance criteria,
contracts, capabilities, components, integrations, journeys, risks, work
packages and gates. The deterministic ID/path report is only a smoke check: it
cannot prove correct decomposition or implementation. Follow **Start** step 7
of `manage-campaign` for blocking corrections and independent follow-up reviews;
non-blocking findings alone do not restart planning. Dispatch preflight/claim
may follow only a `PASS` explicitly bound to the unchanged current plan SHA. Reviewer
`PASS` records
a procedural independent assessment bound to a commit; it does not authenticate
the reviewer or turn text supplied by the manager into external authority.

If canonical inputs change after accepted work, replan never hides stale `Done`
evidence. The manager reopens every affected task and transitive dependent in
reverse topological order (feature leaves before the unique G2/B10/G1 roots),
preserves the former SHAs/snapshot digest as explicitly superseded immutable
history, clears current completion assertions, and reuses—never duplicates—the
foundation tasks. Only a new committed-plan validate/review/preflight loop may
resume dispatch.

## Useful commands

During campaign creation, commit the complete draft plan first, then have a worker run
`swarm validate` from that clean commit; repeat edit/commit/validate after every
mechanical finding. The strict
[Plan-only validation route](skills/manage-campaign/SKILL.md#plan-only-validation)
may retain verified unchanged-input unit evidence while a worker still validates
current ledger/history/docs and preflight. Obtain a semantic-review `PASS` explicitly bound to
the unchanged green commit, following the full-review and correction-follow-up
rules in [Start step 7](skills/manage-campaign/SKILL.md#start), and only
then run
`preflight --phase dispatch` from the clean campaign worktree, because dispatch
preflight intentionally validates the committed ledger at `HEAD`. Manager claim
acquisition and task activation come after that green preflight.

```bash
make install-dev

automation/bin/swarm status
automation/bin/swarm preflight --phase plan
automation/bin/swarm preflight --phase dispatch

automation/bin/backlog task list --plain
automation/bin/backlog task view BGOW-001.01 --plain

automation/bin/swarm manager-claim acquire BGOW-001 \
  --owner SESSION_ID --token RANDOM_TOKEN
automation/bin/swarm manager-claim renew BGOW-001 \
  --owner SESSION_ID --token RANDOM_TOKEN

automation/bin/swarm verify-candidate BGOW-001.01 \
  --base BASE_SHA --candidate CANDIDATE_SHA
automation/bin/swarm check-completion
automation/bin/swarm validate
```

The renewable manager claim rejects a competing acquisition and reduces
accidental dual-manager writes when every manager obeys renew-before-effect.
The check-to-mutation interval is cooperative, not a fencing or security
transaction; the claim does not authenticate identity or contain a hostile
process. Worktrees isolate ordinary diffs, not malicious code.

## Safety that remains

- one manager owns task state and campaign integration;
- execution is serial, with one active implementation task/candidate;
- every worker starts from an exact committed task/base and stays within its
  declared paths;
- required control-path work uses the explicit manager-owned, worker-executed
  `controlled-change` mode and still receives a fresh independent review;
- the plan validator rejects missing/orphaned G1/B10/G2 foundation tasks and
  every missing/mislabeled feature task or feature task without a transitive G2
  dependency;
- every candidate gets a fresh independent review before integration;
- task state is checkpointed before agent dispatch;
- stale, non-descendant, protected-path and out-of-scope candidates are
  rejected;
- changed symlink, gitlink and other non-regular tree entries are rejected
  unless a future explicit controlled workflow defines their trust boundary;
- every candidate is exactly one non-merge commit directly on its assigned
  base, so a clean net diff cannot hide forbidden intermediate history;
- every direct `Done` or `Demo Pending` checkpoint is exactly one non-merge,
  task-file-only commit directly on its reviewed candidate; a final-walkthrough
  closure to `Done` is task-only, descends from that `Demo Pending` checkpoint
  and keeps its candidate, and `Demo Pending` never satisfies INDEX, FINAL or
  campaign completion;
- final closure semantically reviews every current `docs/` and `baseline/` file,
  including requirements, acceptance criteria, contracts, capabilities,
  components, integrations, journeys, risks and work packages;
- checked boxes alone never establish completion: the final reviewer binds a
  `PASS` to the exact implementation commit, and the following state-only
  commit may change only the campaign task while recording zero residuals.

No implementation campaign is currently created by this refactor. Current open
P1/P2 governance decisions remain visible in preflight and block only tasks
that declare or activate their production-promotion, provider or disabled
capability scope. The current register has no unresolved P0 decision for
`SYNTHETIC_E2E_V1`; tasks with `Blocking decisions: none` are runnable only
inside the selected profile's exact synthetic boundary and after their
applicable DOR gates.

## Recorded bookkeeping corrections

`automation/ledger-errata.tsv` records corrections for *bookkeeping* defects in the
committed ledger — a mistyped attempt number, a checkpoint commit that also appended a
clause to a criterion, a Done commit that ticked three tasks' boxes at once. The
validator replays every Done task from history, so such a mistake is otherwise
permanent, and the only repair the replay admits is reopening a large dependency
closure and manufacturing candidate changes whose only purpose is to satisfy it.

A correction is **not** an exemption. An exemption says "ignore this failure" and
removes the check. A correction says "this exact commit carried this exact bookkeeping
defect, of this exact shape, and here is why", and it is honoured only because the
validator actually raised that coded failure at that commit, the failure fits the
code's shape predicate, and every other check still ran.

Four properties keep the distinction load-bearing:

- **Opt-in at the raise site.** A failure can be answered only if its own `raise`
  passes a code from `BOOKKEEPING_CODES`. Everything that binds a candidate, a
  reviewer or an integration commit to its evidence passes no code and is
  unanswerable. A check added later is protected without anyone remembering it.
- **A shape predicate per code.** `ledger_errata.PREDICATES` confirms the failure is
  the narrow form the code names: a criterion was *appended to*, not rewritten or
  removed; scope was *widened*, never narrowed, and only into the scopes the task
  may change; a duplicated attempt line carried *one* agreed value; the feature label
  was *added*, nothing else changed; a later touch of a Done task's file left the
  recorded summary byte-identical, narrative included; a late Done record
  *superseded* an earlier one only when that earlier candidate replays as the
  attempt it claimed to be and the new record is the next attempt over it. A record
  that names the right commit and code but does not fit the shape is refused and
  reported.
- **Content is quoted, never admitted by construction.** A code whose defect carries
  content — an appended clause, a widened scope, a replaced reference — requires the
  record's `detail` column to quote that content exactly (the appended clauses in
  order, joined by ` || `; the added paths; `old -> new`), and the predicate compares
  it byte for byte. A shape-only code must carry `-` there.
- **Exact identity.** A record answers one task, one commit and one code together. The
  same defect may be observed more than once, because the same ref is loaded more
  than once during a replay; a second observation carrying different facts is a
  second defect and is refused.
- **No ambient permission.** A record that answers nothing is an error, so a record
  written for a defect that does not exist fails rather than sitting in the file.

An answered failure is an observation, not an exit. `record_or_raise` returns to its
caller, which keeps validating everything after it — the checks that follow an
answered failure run exactly as they would have without it.

A committed row is **immutable**. `assert_append_only` walks the record's own Git
history and requires every version to contain every row of the one before, byte for
byte, then checks the working tree against HEAD the same way. A rationale can
therefore never be corrected after the fact: it is what the review of that row
establishes before it is committed, and a wrong one has to be answered by the truth
of the story, not by an edit.

Because a record can legitimise a second commit touching a Done task's file, the
Done transition is checked at **every** commit that touched it after the candidate,
not only at the last one. While exactly one touch was mandatory, the final state was
the whole history; once more than one is possible, content planted in an
intermediate commit and restored before HEAD would otherwise be validated by
nobody.

To record one, append a row of `task_id`, `defect_commit`, `reason_code`, `detail`
and a rationale a later reader can check, then run `make verify-automation`. If the row does
not correspond to a real coded failure of that shape, the gate says so and names it.
