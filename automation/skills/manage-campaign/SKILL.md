---
name: manage-campaign
description: Start, resume, or explain the complete BGOW implementation from current docs, Backlog.md and Git when the user explicitly asks the main Codex or Claude session to implement the system.
---

# Manage the implementation campaign

Use this skill only in the main Codex or Claude session. The explicit user
request to start the complete implementation is the single normal approval
boundary. After it, do not ask for per-plan, per-task, rework or integration
approval. Never delegate campaign ownership or create a supervisor service.

## Start

1. Read `AGENTS.md`, `automation/README.md`, `backlog/README.md`, then inspect
   the current `docs/`, `baseline/`, repository and toolchains directly.
2. Run `git status -sb`, `automation/bin/swarm status` and
   `automation/bin/swarm preflight --phase plan`. Create a dedicated campaign
   branch/worktree before task state. This repository preflight does not inspect
   provider access or the external environment. Record unresolved P0 decisions
   as planning inputs; they block only tasks that declare them in `Blocking
   decisions:`. If preflight finds invalid repository state or contradictory
   requirements, record/report `BLOCKED`; never invent a value.
3. Separately measure the intended Codex/Claude invocation, required product
   toolchains, credentials, disk/resources and external test systems. Record an
   exact `BLOCKED` result when a required fact is unavailable; never turn a
   repository check or synthetic test into environment qualification.
4. With `automation/bin/backlog`, create one full-implementation milestone and
   one root task labelled `campaign`. Decompose every current file under
   `docs/` and `baseline/` into bounded tasks with dependencies, explicit
   unabridged IDs or closed ranges, current-document references, modified paths,
   acceptance criteria and Definition of Done. Include journeys, risks and
   constraints without dedicated IDs. Build/tooling foundation tasks are the
   first dependency layer, not a separate bootstrap lifecycle.
5. Use only Backlog.md CLI-supported fields and sections. Put the outcome,
   controlled IDs and exact `Blocking decisions: none` or `Blocking decisions:
   Q-..` line in Description; use references, modified files, dependencies,
   acceptance criteria and DoD through their CLI flags. Use Plan for the
   implementation approach, Notes for attempt/branch/verification commands and
   Final Summary for exact accepted evidence. Never use Backlog task `archive`
   or `complete`.
6. On every start or recovery, have a fresh planning reviewer compare the
   outstanding graph with every current `docs/` and `baseline/` file, including
   requirements, acceptance criteria, contracts, capabilities, components,
   integrations, journeys, risks, work packages and gates. Add or repair tasks
   for every residual. The deterministic ID/path coverage report is only a
   smoke check, not proof of semantic coverage. Run
   `automation/bin/swarm validate` and
   `automation/bin/swarm preflight --phase dispatch`.
7. Commit the complete plan before the first dispatch. Acquire the renewable
   repository manager claim; renew/check it before every state mutation and
   external agent effect. This is cooperative exclusion, not a fencing
   transaction: a successful check does not make the later mutation atomic or
   protect against a non-cooperating process.

## Execute

1. Reconcile the committed Backlog.md ledger and Git. This first lean runtime is
   strictly serial: select one unblocked `To Do` task whose dependencies are
   `Done`; never keep a second implementation task or candidate active.
2. Through `automation/bin/backlog task edit`, record `In Progress`, the Plan,
   monotonic attempt, worker branch and verification commands in Notes. Commit
   this active-task checkpoint. Call the resulting commit `A` and only now read
   its full SHA; `A` cannot self-reference itself inside the checkpoint.
3. For an ordinary task, dispatch one native worker with `$implement-task` and
   give it the exact task at `A`, base `A` and allowed paths. For a task labelled
   `controlled-change`, the main manager creates `C` in an isolated worktree;
   this is required control-path work, not delegated campaign ownership. In
   either mode `C` must be exactly one non-merge commit whose parent is `A`.
   Keep the campaign branch and `HEAD`
   exactly at `A`; do not mutate Backlog.md while implementation or review runs.
   A controlled candidate may never change `backlog/tasks/` or
   `backlog/milestones/`.
4. Run `automation/bin/swarm verify-candidate TASK --base A --candidate C`.
   Reject stale, non-descendant, protected-path or out-of-scope diffs, then
   invoke a fresh `$review-task` context while campaign `HEAD` remains `A`.
   Do not set or commit Backlog status `Review` before integration. Reviewer
   `PASS` is a procedural, unauthenticated assessment bound to `C`, not mutation
   authority by itself.
5. On `REWORK`, keep `C` unintegrated, preserve the attempt and findings in
   Notes, move through `Rework`/`In Progress`, and commit a new checkpoint/base
   for the next monotonic attempt. On `PASS`, rerun applicable checks, verify
   campaign `HEAD` is still `A`, and fast-forward exactly `A` to `C`. If `HEAD`
   moved, reject `C` as stale and create/review a new attempt; do not silently
   rebase an already reviewed SHA.
6. After the fast-forward, use `automation/bin/backlog task edit` to check AC
   and DoD, set `Done`, and write exactly one each of `Attempt: N`, `Assigned
   base: A`, `Candidate commit: C`, `Reviewed candidate: C`, `Review verdict:
   PASS`, `Verification result: PASS` and `Integration commit: C` in Final
   Summary. Commit that evidence-bearing state change as exactly one non-merge
   commit directly on `C` which changes only the assigned task file. If a task
   is blocked, record it and continue other eligible work serially. Do not ask
   the user to make normal execution choices.

Before dispatching any outstanding task, ensure its referenced docs still match
the current campaign branch. If canonical docs changed, stop that dispatch,
re-read the new files, update the remaining Backlog tasks and rerun coverage.
Never retrieve or implement an older snapshot.

## Recover

On interruption, ignore prior chat/session/PID/worktree memory. Read the
campaign branch, committed Backlog.md tasks and actual commits. After an expired
lease, acquire a new lease; a cooperating old manager's next renew/check is
rejected after ownership changes, but an earlier check is not a fence around a
later mutation. Before any outstanding dispatch, repeat
the full semantic planning review from **Start** step 6. For an `In Progress`
task, derive checkpoint `A` as the last commit at or before current `HEAD` that
changed that exact task path; do not assume `HEAD == A`. If `HEAD == A`, a
surviving candidate may still be unintegrated. If `HEAD` is candidate `C`, the
manager may have crashed after fast-forward and before the `Done` state commit.
In both cases verify exact `A → C` ancestry and the candidate diff against the
task at `A` (replay `automation/bin/swarm verify-candidate` from a clean
worktree whose `HEAD` is `A` when necessary), then always repeat the independent
review. Only after a fresh `PASS` may the manager fast-forward an unintegrated
`C` or, when `HEAD == C`, write the missing evidence-bearing `Done` commit.
Otherwise record the interrupted attempt and create a new checkpoint. Missing
evidence is never inferred from a process, chat or old worktree, and a
pre-integration `Review` state is never required.

## Complete

When ordinary tasks are `Done`, invoke a fresh completion reviewer with
`$verify-completion`. It re-reads every current file under `docs/` and
`baseline/`, including journeys and risks, verifies repository and end-to-end
gates, and returns residual tasks or `PASS` bound to the exact final commit.
Materialize every residual as a new task and continue the loop.

Only after zero residual tasks, checked AC/DoD, green full verification and an
exact final-review `PASS` may the manager make one state-only commit that
completes the campaign task, then run `automation/bin/swarm check-completion`.
That commit may change only the campaign task; the reviewed implementation
commit remains its parent. Report `COMPLETE` only when the check passes.
Otherwise continue, or report exact `BLOCKED` when no independent work can
progress. This is engineering completion, not regulatory approval,
certification or production promotion.
