# Campaign lifecycle

[Automation index](../README.md) · [Task/run model](task-run-model.md) ·
[Roles and authority](roles-and-authority.md) ·
[Qualification](qualification.md)

This is the candidate target lifecycle for agent-driven implementation. It
becomes normative only through the project governance path and remains
activation-locked in R0. A future campaign is bounded by an immutable manifest
and one campaign branch. Exactly one main Codex or Claude session acts as
manager; spawnable native definitions exist only for workers and reviewers.

## Preconditions

A run may be activated only when:

1. one content-addressed spec snapshot pins the exact specification, baseline,
   assurance policy, controlled IDs and quality gates;
2. every included task passes the project Definition of Ready;
3. the dependency graph is acyclic and overlapping write scopes are ordered;
4. no planned human decision exists inside the unattended scope;
5. applicable environment and runtime qualification gates are satisfied;
6. the immutable manifest is validated, committed and pushed;
7. a human explicitly changes the validated run to `ACTIVATED`.

These are necessary target preconditions, not an R0 activation procedure. The
checked-in activation lock currently makes `VALIDATED`, `READY`, `ACTIVATED`
and all later states invalid; a human label edit cannot unlock them.

Absence of a run file or a run in `PLANNED`/`VALIDATED` is not permission to
implement anything autonomously.

## Task states

```text
PLANNED -> READY -> RUNNING -> VERIFYING -> DONE
                     ^            |
                     +-- REWORK <--+
                     +-----------> BLOCKED
```

| State | Meaning |
|---|---|
| `PLANNED` | semantic contract exists but readiness is not proven |
| `READY` | frozen contract and all dependencies/gates are satisfied |
| `RUNNING` | a current monotonic attempt was checkpointed before dispatch |
| `VERIFYING` | an immutable candidate commit awaits independent review/gates |
| `REWORK` | a repairable finding opens the next bounded attempt |
| `BLOCKED` | a classified residual cannot be resolved within frozen scope/budget |
| `DONE` | reviewed result is integrated and required evidence is durable |

`DONE` is task acceptance, not a compliance verdict, and can return to
`REWORK` during final verification if a repairable in-scope defect is found.

## Run states

```text
PLANNED -> VALIDATED -> ACTIVATED -> RUNNING -> FINAL_VERIFYING -> COMPLETE
                                            +---------------> BLOCKED
                                            +---------------> ABORTED
```

`ACTIVATED` is the authorization boundary. `COMPLETE` is legal only when every
manifest obligation is closed, the exact final commit passes all applicable
gates and no residual scope remains. Otherwise the run ends honestly as
`BLOCKED` or `ABORTED`.

## Checkpoint order

For unattended levels, the manager commits and pushes durable state before the
next external effect:

1. `RUNNING` plus attempt/base/branch before worker dispatch;
2. `VERIFYING` plus candidate SHA before reviewer dispatch;
3. integration SHA, evidence refs and `DONE` before scheduling dependants;
4. terminal run state before reporting completion.

At-least-once attempts are allowed; duplicate acceptance is not. A result from
anything other than the current `(run_id, task_id, attempt)` is stale and is
never integrated.

## Reconciliation loop

Every fresh or resumed manager session first reads the campaign branch,
validates Markdown state, reconciles branches/commits/evidence and only then
dispatches work. Chat history, process IDs, timers and heartbeats are hints,
never durable truth.
