# Agent implementation backlog

[Project home](../README.md) · [Automation specification](../automation/README.md) ·
[Task/run model](../automation/spec/task-run-model.md)

> **Current state:** EMPTY — no task, run or autonomous implementation is
> active.

This directory is the only mutable tracker/runtime state for agent campaigns:

```text
tasks/     one Markdown task contract plus mutable state per file
runs/      one Markdown immutable manifest plus mutable run state per file
records/   small durable worker/reviewer/evidence records
```

There is no GitHub Issues or database mirror. During an activated run, only the
single active manager is authorized to modify these files. Workers and
reviewers return candidate/result records to the manager and never transition
their own tasks.

Use the inactive examples under [`automation/templates/`](../automation/templates/README.md)
and run `automation/bin/swarm validate` before committing. Merely adding a run
file does not authorize execution; activation requires the explicit gates in
the automation specification and removal of the reviewed R0 activation lock.
