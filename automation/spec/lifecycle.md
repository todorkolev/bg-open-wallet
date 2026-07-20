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
authorization file can unlock the run. The validator queries the exact current
remote branch head and requires the reviewed manifest commit to be its
ancestor; the authorization digest does not bind that observed remote SHA.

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
by the checked-in committed-fact composer. The composer pins one exact Git
commit, replays canonical records and digests, rejects missing/duplicate/stale
attempt tuples (stale durable history is excluded and reported), replays
BOOTSTRAP plan/scope and semantic readiness, and emits deterministic input
provenance. It still cannot replay snapshot source-ref Git provenance or
authenticate producer identity, recorded command execution, artifact bytes or
external-runner facts. `transition_allowed`/`completion_allowed` describe the
validated contract facts only; every report explicitly returns
`state_mutation_authorized: false` and
`caller_fact_bundle_authenticated: false`. The R0 lock therefore still prevents
every real transition shown after `PLANNED`.

The provider-neutral manager core separates proposal construction, committed
fact validation and the write attempt. A write attempt recomposes from `HEAD`
while holding one OS-backed local manager lock, then returns `BLOCKED` without
writing, checkpointing or performing an external effect. Caller-provided facts
or prior `PASS` reports are never accepted as write authority. Atomic file
replacement exists only as a durability primitive; it is not reachable as an
activated lifecycle writer.

## Checkpoint order

For unattended levels, the manager commits and pushes durable state before the
next external effect:

1. `RUNNING` plus attempt/base/branch before worker dispatch;
2. `VERIFYING` plus candidate SHA before reviewer dispatch;
3. integration SHA, evidence refs and `DONE` before scheduling dependants;
4. terminal run state before reporting completion.

At-least-once attempts are allowed; duplicate acceptance is not. A result from
anything other than the current `(run_id, task_id, attempt)` and, where present,
the current candidate binding is stale and is never integrated. Multiple
candidate results while a `RUNNING` attempt has not pinned one candidate are
ambiguous and fail closed.

The dispatch boundary encodes this order as an exact request plus verified
checkpoint receipt before a worker/reviewer adapter may be called. There is no
production checkpoint writer or Codex/Claude adapter in R0, so the interface
and its deterministic test fakes perform no real dispatch.

## Reconciliation loop

Every fresh or resumed manager session first reads the campaign branch,
validates Markdown state, reconciles branches/commits/evidence and only then
dispatches work. Chat history, process IDs, timers and heartbeats are hints,
never durable truth.

The checked-in reconciliation and remote-recovery commands implement only the
read side of that rule. They reconstruct an exact committed view, classify
current/stale records, reject state-required missing records, and return
deterministic recovery actions. Under the current R0 records, any forged active,
accepted or terminal checkpoint reports `BLOCKED`. The local-bare recovery
simulation reads one exact configured local bare branch ref, requires the
object in the checkout database and verifies the immutable manifest branch; it
does not verify durable bare/remote object storage and does not fetch,
check out, mutate, integrate, push or relaunch. Those external effects remain
blocked pending selected credential/network/checkpoint policy and measured
qualification.
