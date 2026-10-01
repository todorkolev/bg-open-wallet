---
name: manage-campaign
description: Start, resume, or explain the complete BGOW implementation from current docs, Backlog.md and Git when the user explicitly asks the main Codex or Claude session to implement the system.
---

# Manage the implementation campaign

Use this skill only in the main Codex or Claude session. The explicit user
request to start the complete implementation is the single normal approval
boundary. After it, do not ask for per-plan, per-task, rework or integration
approval. Never delegate campaign ownership or create a supervisor service.

## Coordination limits

- Keep one working summary, normally at most 400 words: user stop boundary,
  task/attempt, exact `P`/`A`/`C`, worker/reviewer IDs and cursors, open finding
  IDs, check results with artifact paths, and the next action. Replace stale
  detail at a task boundary; do not append another transcript. It is navigation,
  never another ledger or proof of success. Recovery still checks Git/Backlog.
- Give agents the exact task and relevant paths, remaining delta and previous
  finding areas. They read source files directly. Do not paste complete
  histories, canonical documents or generated bundles into dispatch prompts.
  Read worker results once, then fetch only evidence needed for a decision.
- Prefer a native worker wait with a cursor; retain the returned cursor. Use
  interruptible waits of at most 60 seconds and avoid `status` + `read` +
  `result` chains for the same observation. A timeout warrants another wait,
  not a transcript read or a diagnosis. Before dispatch, record a progress-check
  deadline (default five minutes without meaningful progress), an attempt wall
  deadline sized to the work, and claim-renewal time before lease expiry. On
  progress-check expiry, inspect liveness once and ask for status or the blocker;
  set the next deadline. On wall expiry, triage and explicitly extend with a
  reason or interrupt/recover; never silently wait forever. A single quiet
  interval is not failure. Check/renew the claim before effects and at its
  recorded renewal time. Do not add heartbeat automations or daemons.
- Keep worker/reviewer logs and long reports outside the repository at
  `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/` in the agent's
  execution environment. Retain those files through manager collection and the
  task's evidence-retention obligations; they are distinct from disposable test
  copies. Record the execution environment with each path so the manager can
  retrieve it. Required committed product evidence still follows task scope.
- Keep routine tool output to status, changed facts and artifact paths,
  normally at most 2 KB. Filter/store large output before returning it to the
  manager, and retrieve a targeted excerpt when necessary. A short summary
  must disclose omitted findings and point to the full report. Batch independent
  reads/checks; communicate meaningful progress without narrating unchanged polls.
- Reuse an implementation worker only after its prior task is finished; when
  supported, send `/compact` and wait for completion before a new task. Do not
  compact or interrupt an active attempt just to reduce context. Candidate
  reviewers remain fresh. Preserve the user's provider/model/effort selection.
- Before repeating a successful manager-owned, worker-executed check, consult its
  evidence: exact commit, command and arguments, check code/config and input
  digests, environment/toolchain identity, exit code, completion time and log
  path/digest. Reuse only a complete, readable result with every binding still
  valid, and record the reused evidence. Unknown or changed inputs/environment,
  missing/failed/interrupted results and expiring or live external checks require
  execution by a worker. The manager verifies the bound receipts; an unsupported
  worker self-report is insufficient. Never reuse
  evidence across candidate SHAs or override an explicit rerun requirement.
  Independent reviewer checks, recovery replay and release gates still apply.
- Delegate substantive investigation, planning drafts, implementation and checks,
  including controlled changes, to workers. Keep lease credentials, ledger,
  acceptance and integration exclusively with the manager. Before expensive
  gates on a workflow change, test its full dispatch-to-accepted-completion
  lifecycle, claim recovery and final-gate refusals with cheap focused fixtures.
  Collect related findings and repair them together using the existing CRCP.
  Aim for one initial candidate and one consolidated repair, not a fixed cap;
  additional attempts need a new causal hypothesis or new evidence.
- An engineering iteration is a pinned candidate's gate/review cycle that fails
  on a product finding. Setup, capacity, evidence, metadata and fence-only
  rollovers keep their historical formal counters, are not product iterations,
  and neither count caps or resets attempts; derive both from canonical history.
  After two failed iterations the next narrow source dispatch needs a bounded
  whole-task diagnosis (the bounded triage below is that diagnosis when it
  covers the whole task; the plan check follows it), an independently checked
  coherent repair plan with the per-family rows, and an executable
  scope/setup/fence; new evidence may still justify it. A repeated finding key,
  product or not, still needs the repeat disposition with a changed mechanism
  and a falsifier before another dispatch. A review of exact C before a costly
  gate, with C committed and campaign HEAD still A, uses the ordinary verdicts:
  REWORK with every substantiated BLOCKING finding, otherwise BLOCKED naming
  each pending gate (record NON-BLOCKING findings for the next candidate); never
  PASS, never acceptance. After the gates, review the same unchanged C again
  with a fresh reviewer; reuse valid exact-input receipts under the receipt rule
  above, and the verdict still covers every acceptance criterion, DoD item and
  required gate.
- Apply the same input discipline to expensive generation: inspect the recorded
  inputs and output digests before restarting it, and never claim completion
  until its exit and outputs are verified. Preserve a running operation when
  the user asks to finish the current step, subject to an explicit stop request.
  After two unchanged observations, stop extra inspection and wait for an event
  or a declared deadline. Repeated findings use the bounded triage below.

## Plan-only validation

Within an uninterrupted planning round, a worker may retain a prior successful
automation unit-test receipt when every intervening commit changes only the
Implementation Plan of one existing task that stays `To Do`, plus its Backlog
`updated_date`. Inspect the actual commits, not only their net diff. No other
metadata or sections may change: in particular no status, assignee, labels,
dependencies, references, scope, AC/DoD, Notes or accepted evidence. Source,
tests/fixtures, configuration, canonical docs/baseline, pins and the execution
environment must remain unchanged. This exception concerns plan `P` only; it
never supplies evidence for a new implementation/revalidation candidate or a
release/completion gate.

The worker verifies the prior receipt's exact commit, command, successful exit,
log/digest and completion time, and establishes that every input consumed by
the unit suite and its environment/toolchain is unchanged. Record that provenance
and the affected-input comparison beside the new `P` checks; never relabel the
old aggregate as a fresh PASS on `P`. Missing, failed, unreadable or uncertain
evidence, any changed consumed input, or a broader diff requires the ordinary
full validation. Do not suppress a current failure.

From the exact clean current `P`, the worker still runs these existing commands:

```sh
test "$(automation/bin/backlog --version)" = "1.48.0"
python3 automation/validators/check_markdown.py
python3 automation/validate.py
make verify-docs
```

This preserves current ledger, complete acceptance-history replay, generated
adapters, canonical inventory and docs checks; history replay is not skipped.
After the current-`P` semantic review below, a worker runs the existing dispatch
preflight on that same clean `P`. The manager checks the bound receipts and owns
lease, ledger and dispatch effects. The same reviewer may assess the exact `P`
diff and affected closure under Start step 7; its previous PASS is not reused.

## Selected profile and final review

Before planning or resuming, resolve the exact profile from the explicit
build/deployment input and current governing documents. Keep it fixed through
activation, final acceptance and completion; never infer a profile or fall back
at runtime. At each `SYNTHETIC_FULL_V1` final-acceptance point, freeze one review
request bound to the candidate and obtain three separate fresh native
reviewer-agent assessments: one each for `TECHNICAL`, `SECURITY` and `PRIVACY`.
Each must return `PASS`, name the same exact candidate SHA and review-request
SHA-256, and carry the label `synthetic engineering only`. Keep the ordinary
independent exact-candidate review, all task evidence and applicable
domain/security/privacy, hermetic-pin, test, SBOM/provenance, accessibility,
demo/smoke, controller/observer-ownership and completion gates. FULL review does
not require external institutional keyholders, reviewer trust sets or signed
`FINAL_REVIEW_VERDICT_DSSE_V1` envelopes. This exemption removes only those
E2E external ceremonies: when the current plan and validator require the
`RC`/`INDEX`/`FINAL` markers, dependency graph and tasks, preserve and complete
them using the selected profile's current task contracts. These procedural
assessments do not establish certification or production approval.

For a campaign explicitly selected as `SYNTHETIC_E2E_V1`, retain the
authenticated external keyholder, trust-set and signed-verdict procedures below;
internal FULL assessments never replace them.

## Start

1. Read `AGENTS.md`, `automation/roles/manager.md`, `automation/README.md` and
   `backlog/README.md`, then inspect the current `docs/`, `baseline/`,
   repository and toolchains directly.
2. Run `git status -sb`, `automation/bin/swarm status` and
   `automation/bin/swarm preflight --phase plan`. Create a dedicated campaign
   branch/worktree before task state. This repository preflight does not inspect
   provider access or the external environment. Record unresolved P0 decisions
   as planning inputs; they block only tasks that declare them in `Blocking
   decisions:`. If preflight finds invalid repository state or contradictory
   requirements, record/report `BLOCKED`; never invent a value.
3. Separately measure the intended Codex/Claude invocation, required product
   toolchains, credentials, disk/resources and external test systems. Record an
   unavailable fact as an exact task-local blocker and continue every eligible
   independent task. Report campaign-level `BLOCKED` only when no meaningful
   independent work remains. Promotion-only provider/CAB/real-data systems are
   not required environment facts for `SYNTHETIC_E2E_V1`; never turn a
   repository check or synthetic test into environment qualification.
4. With `automation/bin/backlog`, create one full-implementation milestone and
   one root task labelled `campaign`. Decompose every current file under
   `docs/` and `baseline/` into bounded tasks with dependencies, explicit
   unabridged IDs or closed ranges, current-document references, modified paths,
   acceptance criteria and Definition of Done. Include journeys, risks and
   constraints without dedicated IDs. Build/tooling foundation tasks are the
   first dependency layer, not a separate bootstrap lifecycle. Create exactly
   one task labelled `foundation` with each Description marker `Foundation
   gate: G1`, `Foundation gate: B10` and `Foundation gate: G2`. Make B10 depend
   transitively on G1 and G2 on both. Label every task implementing
   `WP-20`–`WP-99` as `feature` and make it depend transitively on G2; never
   activate or complete a task whose dependency is unfinished engineering.
   The Demo Pending exception below never closes a deferred demo. Put exactly one
   `Work package: WP-##` line in every non-campaign Description. Map G1/G2 to
   WP-00 and B10 to WP-10; make every additional WP-10 task depend on B10.
   When the current release plan includes WP-90/WP-99 feature work, preserve
   exactly one `Release gate: RC` (WP-99), `Evidence gate: INDEX` (WP-90) and
   `Release gate: FINAL` (WP-99) marker as required by the current plan validator.
   Preserve their `RC → INDEX → FINAL` dependencies, the rule that every other
   pre-release non-campaign task precedes RC, and keep INDEX and FINAL as
   manager-owned `controlled-change` tasks with their currently declared
   profile-specific scopes. Do not omit or demote these tasks to avoid a
   profile's review procedure.
   For a campaign explicitly selected as `SYNTHETIC_E2E_V1`, also apply the
   following E2E-specific scope and external ceremony. INDEX covers the exact
   three unsigned-index/detached-signature/release-binding files and no other
   path, and FINAL may modify only
   `docs/evidence/artifacts/synthetic-e2e-v1/real-teardown-observation.json`
   and `docs/evidence/artifacts/synthetic-e2e-v1/final-review-request.json`.
   The observation is produced after the immutable exact-horizon cutover.
   Static/GONE probes use only frozen public-client DNS/TLS static-edge access
   without run private-key, workload mTLS, dynamic upstream or control-plane
   access. The precommitted automatic teardown controller exports complete
   purge/non-resurrection receipts through one-shot bounded adapters to a
   separate caller-controlled external handoff store, destroys its internal
   access, and `.47` verifies those bytes offline; archive replay is fully
   offline from the caller-held anchor and archive bytes. Four exact
   finite-inventory-bound,
   content-addressed objects bind the results without a post-teardown run
   signature. The request binds that observation
   plus the RC manifest/index/signature/release-binding digests and exact
   specialist review scopes, but contains no verdict or future candidate SHA.
   At the start of `.50`, reserve the fresh run ID and immutable horizon before
   materializing the run-bound three-row external reviewer trust set. Require
   the caller-held out-of-band trust-set pin and exactly one fresh
   `BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V1` proof for each scope, whose
   signed projection binds exact `run_id`, `reserved_run_start` and
   `reserved_expires_at`, separately from its five-minute `expires_at`.
   Verification, bootstrap signing, external-handoff readiness, immutable
   trigger installation, nonce consumption, activation and context-lock write
   all finish before every proof expires. `.50` binds the canonical `.36`
   controller-closure manifest, installs an empty one-way inventory slot and
   an exact-project fail-safe teardown primitive; `.44` seals the final
   inventory exactly once before candidate freeze. An unsealed slot still
   tears down the invalid run at the signed horizon but yields no acceptable
   purge evidence.
   Reviewer private keys never enter Git, Compose, manager runtime, `OPS-KEYS`
   or run history. After FINAL commit accept only
   `FINAL_REVIEW_VERDICT_DSSE_V1` signed by those exact out-of-run scope keys.
   All implementation/integration/automation source tasks precede RC. The
   external keyholder, trust-set and signed-verdict procedures in this section
   apply only to E2E. For FULL, keep and complete the current FULL-specific gate
   tasks under their committed AC/Plan/scope, and use the native review branch
   above without generating the E2E external ceremonies.
5. Use only Backlog.md CLI-supported fields and sections. Put the outcome,
   controlled IDs and exact `Blocking decisions: none` or `Blocking decisions:
   Q-..` line in Description; use references, modified files, dependencies,
   acceptance criteria and DoD through their CLI flags. Use Plan for the
   implementation approach, Notes for attempt/branch/verification commands and
   Final Summary for exact accepted evidence. Every task's nonempty Plan is part
   of reviewed `P`, not added or changed during dispatch. Every non-campaign
   task has at least one local canonical `docs/`/`baseline/` reference and a
   nonempty normalized candidate scope. Do not plan a scope forbidden to that
   task mode: `.gitmodules`, `upstream/` and task-ledger paths are forbidden in
   every mode; ordinary tasks also cannot scope canonical docs/baseline or
   automation/agent/control paths; controlled scopes stay inside their exact
   allowlist. Never use Backlog task `archive` or `complete`.
6. Commit the complete draft plan and call that exact clean commit `P`. Have a worker run
   `automation/bin/swarm validate` against committed `P`; historical candidate
   replay and ledger checks require a clean worktree. On any mechanical finding,
   edit the plan, commit a new `P` and repeat until validation is green. Only the
   strict Plan-only validation route above may retain unchanged unit evidence.
7. Against exact clean `P`, have a fresh planning reviewer compare the
   outstanding graph with every current `docs/` and `baseline/` file, including
   requirements, acceptance criteria, contracts, capabilities, components,
   integrations, journeys, risks, work packages and gates. The deterministic
   ID/path coverage report is only a smoke check, not proof of semantic coverage.
   Classify findings as `BLOCKING` or `NON-BLOCKING`; a coverage gap or an
   unverified obligation is blocking. Fix blocking findings in a new committed
   `P` and run clean validation. Within this uninterrupted planning round, the
   same independent planning reviewer may follow up using its full review,
   the exact old/new `P` diff and affected dependency/consumer closure. It must
   resolve each finding, assess new effects and issue a new verdict for current
   `P`; a previous `PASS` never transfers to changed bytes. Start a fresh full
   review on start/recovery, canonical-document or ownership/boundary changes,
   missing review context, or an unclear impact closure. Mechanical coverage
   never substitutes for semantic review. Record non-blocking findings with a
   disposition at the next permitted checkpoint; they alone do not force another
   planning round. Dispatch requires an explicit current-`P` `PASS` with no
   unresolved blocking findings; do not edit the plan after that `PASS`.
8. From the same clean reviewed `P`, have a worker run
   `automation/bin/swarm preflight --phase dispatch`; this phase deliberately
   reads the committed plan at `HEAD` and must be green before the first task is
   activated. Only then acquire the renewable repository manager claim;
   renew/check it before every state mutation and external agent effect. This is
   cooperative exclusion, not a fencing transaction: a successful check does
   not make the later mutation atomic or protect against a non-cooperating
   process.

## Execute

1. Reconcile the committed Backlog.md ledger and Git. This first lean runtime is
   strictly serial: select one unblocked `To Do` task whose dependencies are
   `Done` or, for ordinary engineering, controlled changes and provisional RC,
   `Demo Pending`. Such a task may finish `Done` when all its own criteria are
   met. INDEX and FINAL require every transitive predecessor `Done`; campaign
   completion requires every task `Done`. Never keep a second implementation
   task or candidate active, and never stop eligible engineering for a demo.
2. Through `automation/bin/backlog task edit`, record `In Progress`, assignee,
   attempt `1` for first dispatch or exactly the previous durable attempt plus
   one for every rework, worker branch and verification commands in Notes.
   Notes also carry exactly one CRCP receipt. Only a clean ordinary first
   attempt, after comparing available prior findings, records
   `CRCP Phase A: NONE; no known open or recurrent findings`. REWORK, a
   contract/canonical input change, a failed aggregate or a known open or
   recurrent finding instead records `CRCP Phase A: TRIGGERED`,
   `CRCP Phase A locator: <absolute path>` and
   `CRCP Phase A SHA-256: <digest>`, using your own digest of the worker's
   read-only Phase A. That receipt is prepared before A against the task
   path's last commit, names the task, that commit's full SHA and
   `Next attempt: N`, and claims no A identity. Do
   not add or edit Plan, Description/decisions, references, dependencies,
   labels, modified paths or AC/DoD: they are the exact contract already
   reviewed at `P`. Replace the active dispatch fields instead of blindly
   appending a second set. Preserve prior evidence in a fenced archival block
   or with explicit `Superseded` labels; keep exactly one unfenced current
   Attempt, Worker branch and Verification commands field.
   Before committing `A`, have a worker check the actual staged activation
   draft while campaign HEAD remains `P`: `load_backlog(repo)` must parse its
   proposed `In Progress`/`Rework` state, and
   `validate_task_contract_transition(before_at_P, draft, phase="active")`
   must pass. Compare its attempt with `_previous_attempt(repo, P, task, path)`
   plus one (or 1 when absent), and confirm the index contains only that regular
   task file and agrees with the inspected working-tree bytes. A clean To Do
   plan check does not exercise the active-field parser. Fix any refusal in the
   draft before `A`; retain the ordinary exact-A pre-work checks afterward.
   Commit this active-task checkpoint as exactly one non-merge
   commit that changes only the assigned `100644` task file. Call the resulting
   commit `A` and only now read its full SHA; `A` cannot self-reference itself
   inside the checkpoint. Candidate verification rejects a mixed-file, merge,
   executable-mode or planning-contract-changing checkpoint before reviewing C.
2a. Before dispatch, establish the repository's actual state against this task's
   acceptance criteria rather than trusting its notes or a superseded attempt.
   Give the worker the remaining delta and what is already true, not the whole
   task; state that the assessment is your reading and must be verified before
   it is relied upon. An assessment costs one pass and routinely removes work
   that a superseded note still describes as outstanding.
2b. Supply the reviewer with the areas in which the previous review of this task
   raised findings, so a repeat is visible to someone who cannot see the
   history.
3. Dispatch one native worker with `$implement-task` and give it the exact task
   at `A`, base `A` and allowed paths. For a task labelled `controlled-change`,
   the worker creates `C` using only its declared control paths in an isolated
   worktree; the manager retains state and integration ownership. In
   either mode `C` must be exactly one non-merge commit whose parent is `A`.
   Keep the campaign branch and `HEAD`
   exactly at `A`; do not mutate Backlog.md while implementation or review runs.
   Every attempt, in either mode, starts with
   `automation/bin/swarm preflight --phase pre-work --task TASK --base A --evidence DIR`
   from the exact worker checkout inside the supported devcontainer, where DIR
   is `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/`. That checkout
   is the worker worktree you registered in this repository, never a clone or
   the campaign root, and campaign `HEAD` stays A. It checks the ledger at A,
   attempt sequence, dependency and Demo Pending eligibility, checkout, branch,
   worktree registration, campaign `HEAD`, clean tree, evidence directory and
   CRCP receipt, and only then runs `make dev-doctor` from that checkout. No
   generation, build or focused work starts unless it exits 0. Immediately
   before committing C, stage exactly the intended diff and rerun it with
   `--phase pre-candidate`; a triggered task first freezes Phase B as
   `DIR/CRCP-PHASE-B.json` with a `CRCP-PHASE-B.json.sha256` sidecar, where each
   negative control's log is its unedited preflight JSON report refusing with
   exactly its declared rule. Both phases prove identity, lineage, environment
   and declared coverage fields from local Git metadata and evidence bytes,
   never semantic completeness; they are not a fence against a deliberately
   forged repository.
   An ordinary task with the exact reviewed label `revalidation` may use a
   distinct empty commit (`git commit --allow-empty`). Its most recent historical
   Done state for that same task supplies eligibility and candidate/checkpoint
   traceability only: Description, AC/DoD text and declared source scope must
   match, ignoring checkbox state. The reviewed Plan and dependencies may change
   for the revalidation. Revalidate every current obligation; do not fabricate
   a source edit or reuse historical acceptance. If source repair is needed,
   return to ordinary planning without this label. Campaign and controlled-change
   tasks cannot use this mode. The exact A/C ancestry, fresh checks and review,
   fast-forward and normal task-only Done checkpoint remain mandatory.
   A controlled candidate may never change `backlog/tasks/` or
   `backlog/milestones/`. No candidate mode may change `.gitmodules` or anything
   below `upstream/`.
4. Run `automation/bin/swarm verify-candidate TASK --base A --candidate C` for
   every profile. Reject stale, non-descendant, protected-path or out-of-scope
   diffs. For every selected profile, execute each `RC`, `INDEX` and `FINAL`
   task according to its current committed AC/Plan and declared scope; never
   skip this task graph. For `SYNTHETIC_E2E_V1`, additionally apply the
   following external release-tail steps. For the `Release gate: RC` task,
   generate the external/content-addressed
   distributables, SBOM, provenance and manifest with `source_commit=C`, capture
   the post-manifest transparency/witness evidence, and keep all those bytes out
   of tree `C`. The later INDEX candidate changes exactly its three declared
   derived evidence files and only aggregates prior accepted results; it cannot
   manufacture RC or its own missing `ACC-014` evidence. INDEX must finish
   before the immutable run horizon while its run signers are current. After
   the automatic cutover, FINAL changes exactly the derived
   `real-teardown-observation.json` and `final-review-request.json`, never
   product/integration/automation source and never by using a post-teardown run
   signer or trusted-time refresh. After that candidate exists, obtain fresh
   privacy, security and technical `FINAL_REVIEW_VERDICT_DSSE_V1` envelopes,
   each with one Ed25519 signature from the matching caller-pinned out-of-run
   scope key and bound to its exact SHA and request digest; those verdicts
   remain external task evidence and must precede FINAL Done. For a selected
   FULL acceptance, complete the current FULL-specific RC/INDEX/FINAL tasks and
   their declared evidence, and use the native role assessments above on exact
   `C` and its frozen review-request digest; do not request E2E external
   verdicts. In both profiles, invoke a fresh `$review-task` context while
   campaign `HEAD` remains `A`. For a triggered task, give that reviewer the
   Phase B locator and your own SHA-256 of its bytes; the reviewer checks them
   and that each negative log is the unedited refusal of exactly its rule,
   reproduces `staged_diff_sha256` with
   `git diff-tree -r -z --no-renames A C | sha256sum` and remains the sole
   semantic assessment. For a `NONE` receipt, the reviewer compares that claim
   with the available prior findings instead.
   Do not set or commit Backlog status `Review` before integration. Reviewer
   `PASS` is a procedural, unauthenticated assessment bound to `C`, not mutation
   authority by itself.
5. On `REWORK`, keep `C` unintegrated, preserve the reviewed contract and
   replace Notes with the next monotonic attempt/branch/verification dispatch
   data and a `TRIGGERED` CRCP receipt (step 2), then commit a new `Rework`
   checkpoint/base. Carry into those Notes the
   areas in which this review raised findings: they are the input the next
   reviewer needs to see a repeat, and nothing else persists them across a
   recovery. A needed Plan/scope/AC
   change requires a new `To Do` plan commit `P`, validation and independent
   semantic plan review under **Start** step 7 before activation.
   A `NON-BLOCKING` finding does not by itself return a candidate: record it for
   the next candidate on that task and integrate on `BLOCKING`-free reviews.
   Where the integrating review is the last one there is no next candidate, so
   record the deferred finding in the Final Summary, or as a task when it needs
   work; a deferral with no home is a finding discarded.
   After a SECOND consecutive rework on one task, or when two consecutive
   reviews raise findings in the same area, run a bounded triage before starting
   another attempt, and never begin a fourth attempt without one. The triage is
   one analysis, not a cycle: run no generation, no cascade and no review during
   it. Ask, in order, whether the requirement is proportionate to its threat
   model; whether the cause is an ownership or boundary overlap; whether a
   canonical document is the cause; whether the property is achievable at all;
   and only then whether it is a defect against a proportionate requirement.
   Delegate this bounded investigation and consolidate its findings. Repair
   implementation and ownership defects within the unchanged authorized
   contract autonomously. Escalate only an actual nondelegable decision, a
   canonical change, weakened acceptance or dropped capability; identifying
   a technical cause alone is not an approval boundary.
   Before every candidate, compare changed tests with the previous candidate;
   require a property-to-test mapping for removed or consolidated cases so that
   a green suite cannot conceal lost coverage.
   On `PASS`, confirm applicable checks using still-valid manager evidence under
   **Coordination limits**, have a worker execute missing or invalidated checks, verify
   campaign `HEAD` is still `A`, and fast-forward exactly `A` to `C`. If `HEAD`
   moved, reject `C` as stale and create/review a new attempt; do not silently
   rebase an already reviewed SHA.
6. After the fast-forward, use `automation/bin/backlog task edit` to record the
   task's accepted state. If only explicitly identified human-demo ACs remain,
   require each deferred criterion to assign a demo or observation to a
   human/reviewer or explicitly require a human-facing demonstration; an
   engineering criterion that only refers to demo IDs or the final walkthrough
   remains checked.
   A criterion that explicitly requires a human to perform and record a final
   walkthrough stays unchecked until that human supplies the exact demo
   evidence; manager or reviewer reading and automated smoke are engineering
   evidence, not substitutes.
   check every other AC and all DoD items, set `Demo Pending`, and write exactly
   one each of `Attempt: N`, `Assigned
   base: A`, `Candidate commit: C`, `Reviewed candidate: C`, `Review verdict:
   PASS`, `Verification result: PASS` and `Integration commit: C`, plus
   `Deferred human-demo ACs: #N, #N`, in Final Summary. Record the checkpoint as
   one task-only commit directly on C. It remains unfinished and cannot satisfy
   final acceptance or completion. Only ordinary engineering and provisional RC
   work may depend on it; INDEX and FINAL remain gated on Done for both profiles.

   During the single final owner-run walkthrough, record each task's listed demo
   AC in the ordered per-AC matrix with exact `sequence`, `task`, `candidate`,
   `ac_id`, `selected_profile`, `run_environment`, `command` and `observation`
   fields; run `validate_demo_matrix` against the ledger. Close each task's demo
   ACs with one task-only checkpoint on the current campaign branch after
   confirming its parent descends from that task's Demo Pending checkpoint.
   Check those ACs, set `Done`, preserve the complete staged summary and append
   one `Demo evidence: #N PASS <locator>` row per deferred AC. Keep the exact
   candidate and evidence lineage unchanged. Tasks with no deferred human-demo
   AC may use the ordinary direct Done checkpoint below.

   The direct Done checkpoint writes exactly one each of `Attempt: N`, `Assigned
   base: A`, `Candidate commit: C`, `Reviewed candidate: C`, `Review verdict:
   PASS`, `Verification result: PASS` and `Integration commit: C` in Final
   Summary. Preserve the exact reviewed metadata, Description, references,
   dependencies, scope, Plan, AC/DoD text and Notes; only status, assignee,
   benign Backlog timestamps, checkbox marks and Final Summary may change.
   Commit that evidence-bearing state change as exactly one non-merge commit
   directly on `C` which changes only the assigned `100644` task file. If a task
   is blocked, record it and continue other eligible work serially. Do not ask
   the user to make normal execution choices.
   Record in that Final Summary any constraint this task now imposes on a later
   one, naming the later task and the declared path or scope it will need. The
   successor meets it in its own plan commit, which is the only place another
   task's file may change, rather than discovering it as a failing gate. Before
   planning any task, read the Final Summaries of the tasks it depends on for
   constraints recorded against it: a write with no reader is not a hand-off.
   Extra
   prose there must not create a second match of the active evidence fields
   above, each of which must appear exactly once.
   After acceptance, continue with the next eligible task without a routine
   owner checkpoint. Human demonstrations remain in the one final walkthrough.

Every task plan states outcomes and constraints rather than prescribing an
implementation mechanism. Where a clause does prescribe one, it says why that
mechanism is itself the requirement. A plan that mandates the how forecloses a
better design and turns an improvement into an apparent scope violation. No plan
prescribes another task's mechanism at all: state the cross-task invariant and
leave the means to the task that owns it.

Before dispatching any outstanding task, ensure its referenced docs still match
the current campaign branch. If canonical docs changed, stop that dispatch,
re-read the new files and compute the affected tasks plus every transitive
dependent. Reopen previously `Done` affected tasks in reverse topological order
(outermost feature leaves first, unique G2/B10/G1 roots last) so no active/Done
task ever depends on unfinished work. Use the existing unique foundation tasks;
never create duplicate G1/B10/G2 gates. Move each old Final Summary into a
clearly labelled immutable superseded-evidence note (old candidate/review/
integration SHA and snapshot digest). Historical fields use non-active labels
such as `Superseded attempt`, `Superseded base` and `Superseded candidate`, or a
fenced archival block; they must not duplicate the parser's active `Attempt`,
`Base`, `Candidate`, `Review` or `Integration` fields. The reopened task keeps
exactly one current active value for each required field. Clear its current
completion assertions and uncheck AC/DoD as appropriate, then return the task
to `To Do`; historical content-addressed evidence remains immutable but is not
current acceptance.
Update the reopened/remaining plan, commit a new `P`, and repeat clean validate,
fresh exact-`P` semantic review and dispatch preflight before any new task.
Never retrieve or implement an older snapshot.

## Recover

An ordinary wake or completed worker turn is not an interruption: continue the
known attempt using its current bound evidence and compact summary. Do not
restart planning or duplicate a running gate/review without changed inputs,
missing evidence or an actual interruption. A technical blocker calls for a
bounded worker recovery action; use `recover-run` for a loader/claim circularity.

On interruption, ignore prior chat/session/PID/worktree memory. Read the
campaign branch, committed Backlog.md tasks and actual commits. After an expired
lease, acquire a new lease; a cooperating old manager's next renew/check is
rejected after ownership changes, but an earlier check is not a fence around a
later mutation. Before any outstanding dispatch, treat current clean `HEAD` as
`P` and repeat the exact-commit fresh-review loop from **Start** step 7 plus the
green dispatch preflight; if findings require a plan edit, commit a new `P`, run
clean validation and review again. For an `In Progress`
task, derive checkpoint `A` as the last commit at or before current `HEAD` that
changed that exact task path; do not assume `HEAD == A`. If `HEAD == A`, a
surviving candidate may still be unintegrated. If `HEAD` is candidate `C`, the
manager may have crashed after fast-forward and before the `Done` state commit.
In both cases verify exact `A → C` ancestry and the candidate diff against the
task at `A` (replay `automation/bin/swarm verify-candidate` from a clean
worktree whose `HEAD` is `A` when necessary), recheck any Phase A and Phase B
bytes against their recorded digests and the staged-diff digest against `A..C`,
then always repeat the independent review. Only after a fresh `PASS` may the
manager fast-forward an unintegrated `C` or, when `HEAD == C`, write the missing
evidence-bearing `Done` commit.
Otherwise record the interrupted attempt and create a new checkpoint. Missing
evidence is never inferred from a process, chat or old worktree, and a
pre-integration `Review` state is never required.

## Complete

When ordinary tasks are `Done`, invoke a fresh completion reviewer with
`$verify-completion`. It re-reads every current file under `docs/` and
`baseline/`, including journeys and risks, verifies repository gates and every
gate applicable to the explicitly selected profile, and returns residual tasks
or `PASS` bound to the exact final commit. For FULL, final acceptance also
requires all three fresh native role assessments above to `PASS` on that exact
final commit and one recorded review-request SHA-256. For E2E, retain the
authenticated external FINAL verdicts.
Materialize every residual as a new task and continue the loop.

Only after zero residual tasks, checked AC/DoD, green selected-profile
verification and its exact final-review `PASS` may the manager make one
state-only commit that completes the campaign task, then run
`automation/bin/swarm check-completion`.
That commit may change only the campaign task; the reviewed implementation
commit remains its parent, and it must preserve the reviewed campaign planning
contract just as a task `Done` checkpoint does. Report `COMPLETE` only when the check passes.
Otherwise continue, or report exact `BLOCKED` when no independent work can
progress. This is engineering completion, not regulatory approval,
certification or production promotion.
