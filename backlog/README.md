# Agent implementation backlog

[Project home](../README.md) · [Specification bridge](../tools/spec_bridge/README.md) ·
[Automation specification](../automation/README.md) ·
[Task/run model](../automation/spec/task-run-model.md)

> **Current state:** EMPTY — no task, run or autonomous implementation is
> active.

This directory is the explicit contract boundary between the frozen system
specification and agent execution:

```text
schemas/    shared boundary contracts, owned by neither producer nor consumer
snapshots/  immutable content-addressed system-spec inputs
scopes/     immutable READY release scopes compiled from one snapshot/profile
bootstrap-plans/   immutable reviewed preparation plans
bootstrap-scopes/  immutable READY preparation-only scopes
tasks/      one Markdown task contract plus mutable state per file
runs/       one Markdown immutable manifest plus mutable run state per file
records/    readiness, worker, reviewer, evidence and task-DoD-gate records
```

The system-spec package produces snapshots through
[`tools/spec_bridge/`](../tools/spec_bridge/README.md). The automation package
consumes only the committed snapshot digest and never scans the source layout
under `docs/` or `baseline/`. A snapshot captures source commit provenance,
controlled IDs, deterministic source locators, contract/question statuses and
versioned quality gates. It also contains a content manifest of every
controlled baseline artifact. Agents resolve semantics only through those
locators/manifests and exact Git objects; they never guess a source path from
an ID. A snapshot is not a task, run or activation record.

There is no GitHub Issues or database mirror. During an activated run, only the
single active manager is authorized to modify task/run state. Workers and
reviewers return candidate/result records to the manager and never transition
their own tasks. Snapshot, reviewed bootstrap-plan and READY scope files are
immutable and content-addressed; they are generated deterministically and are
never edited in place. A blocked scope compile is diagnostic output and must
not be stored under `scopes/` or `bootstrap-scopes/`.

A bootstrap plan is constrained to `WP-00`/`WP-10`, binds one exact snapshot
and records a review attestation over its canonical content. The tooling
validates that binding but does not authenticate the reviewer. Its compiled
scope is always `PREPARATION_ONLY` with `authorizes_release: false`; it cannot
close or replace a RELEASE scope. Readiness assessments are stored as
`records/<digest>.readiness.json` and must be pinned by both the task and run
manifest before deterministic DoR replay can pass.
Evidence IDs and exact result/review/task-DoD-gate attempt tuples are unique
across the directory. Every applicable task DoD ID must resolve to one exact
green gate record with accepted-commit evidence before `DONE` can be evaluated.

The portable contracts live under `schemas/` and are executed by the local
closed-subset JSON Schema validator. Stored snapshots additionally require
exact Git provenance replay; stored RELEASE scopes additionally require replay
from their bound snapshot/profile, while stored BOOTSTRAP scopes require replay
from their bound snapshot/reviewed plan. A matching self-digest alone is not
sufficient.

Use the inactive examples under [`automation/templates/`](../automation/templates/README.md)
and run `automation/bin/swarm validate` before committing. Merely adding a run
file does not authorize execution; activation requires the explicit gates in
the automation specification and removal of the reviewed R0 activation lock.
