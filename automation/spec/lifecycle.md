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
2. every included task has exactly one manifest-pinned readiness record whose
   full `DOR-001` through `DOR-012` replay passes against the exact task,
   snapshot and scope;
3. the dependency graph is acyclic and overlapping write scopes are ordered;
4. no planned human decision exists inside the unattended scope;
5. applicable environment and runtime qualification gates are satisfied;
6. the immutable manifest is validated, committed and pushed;
7. an unexpired human authorization binds the exact reviewed PLANNED manifest
   commit, pushed campaign branch and qualification/runtime tuple;
8. a separately reviewed activation implementation applies the transition.

These are necessary target preconditions, not an R0 activation procedure. The
checked-in activation lock currently makes `VALIDATED`, `READY`, `ACTIVATED`
and all later states invalid. The authorization validator can prove the exact
content/commit/expiry binding, not authenticate the claimed human identity,
while still returning `activation_authorized: false`. Identity authentication
belongs to the future activation gate; neither a human label edit nor an
authorization file can unlock the run.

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
| `PLANNED` | semantic contract and readiness record are frozen, but the lifecycle transition is not authorized |
| `READY` | frozen contract and readiness gates pass; dependencies are known, but dispatch still waits until they are `DONE` |
| `RUNNING` | a current monotonic attempt was checkpointed before dispatch |
| `VERIFYING` | an immutable candidate commit awaits independent review/gates |
| `REWORK` | a repairable finding opens the next bounded attempt |
| `BLOCKED` | a classified residual cannot be resolved within frozen scope/budget |
| `DONE` | reviewed result is integrated and every frozen task-level DoD gate has exact green durable evidence |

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

[`lifecycle_oracle.py`](../validators/lifecycle_oracle.py) can now evaluate a
proposed task/run transition and final completion deterministically over an
explicit fact bundle. It is a pure, non-mutating decision oracle: it does not
dispatch agents, execute Git/product commands or write the accepted state.
Those facts must first be established by the dedicated readiness,
execution-fact and external-gate validators and composed from canonical records
by the main manager. `transition_allowed`/`completion_allowed` describe the
validated contract facts only; every report explicitly returns
`state_mutation_authorized: false` and
`caller_fact_bundle_authenticated: false`. The R0 lock therefore still prevents
every real transition shown after `PLANNED`.

## Checkpoint order

For unattended levels, the manager commits and pushes durable state before the
next external effect:

1. `RUNNING` plus attempt/base/branch before worker dispatch;
2. `VERIFYING` plus candidate SHA before reviewer dispatch;
3. integration SHA, evidence refs and `DONE` before scheduling dependants;
4. terminal run state before reporting completion.

At-least-once attempts are allowed; duplicate acceptance is not. A result from
anything other than the current `(run_id, task_id, attempt, task_contract_digest,
base_commit)` and the exact candidate binding recorded for that attempt is stale
and is never integrated. A same-attempt alternate candidate is not current.

## Reconciliation loop

Every fresh or resumed manager session first reads the campaign branch,
validates Markdown state, reconciles branches/commits/evidence and only then
dispatches work. Chat history, process IDs, timers and heartbeats are hints,
never durable truth.
