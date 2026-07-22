# Implementation task ledger

[Project home](../README.md) · [Automation](../automation/README.md)

This directory is a standard Backlog.md project and is currently empty. During
an explicitly started implementation campaign it contains one full-system
milestone, one top-level task labelled `campaign`, and bounded nested tasks such
as `BGOW-001.01`. Every nested task's parent chain ends at that campaign task.

Backlog.md owns task-file mutations:

```bash
automation/bin/backlog task list --plain
automation/bin/backlog task view BGOW-001 --plain
automation/bin/backlog task create "Title" --parent BGOW-001 \
  --milestone "Full implementation" --type task --ac "Observable result"
automation/bin/backlog task edit BGOW-001 --status "In Progress"
```

The only workflow statuses are `To Do`, `In Progress`, `Rework`, `Blocked` and
`Done`. Tasks stay under `backlog/tasks/` for the entire campaign: do not use
Backlog.md's draft, archive or complete/move commands. This keeps recovery and
completion checks on one visible ledger.

Ordinary nested tasks are implemented by workers. Required changes to declared
control paths use the `controlled-change` label and are implemented by the main
manager in an isolated candidate worktree, followed by the same fresh review
and evidence gates. Even that mode cannot change `backlog/tasks/` or
`backlog/milestones/` inside its candidate.

The manager uses dependencies, current `docs/`/`baseline/` references,
acceptance criteria, Definition of Done, implementation plan, notes, modified
files and final summary. Each task description records exactly one
`Blocking decisions: none` or `Blocking decisions: Q-…` line; the decision
validator checks it separately. The exact G1/B10/G2 tasks have the `foundation`
label and matching `Foundation gate: G1|B10|G2` Description line. Every task
implementing `WP-20`–`WP-99` has the `feature` label and a transitive G2
dependency; an active or Done task cannot have an unfinished dependency. Every
non-campaign task also has exactly one `Work package: WP-##` Description line;
arbitrary WP prose does not satisfy plan coverage. Every non-campaign `Done`
task records:

```text
Attempt: <positive integer>
Assigned base: <full SHA>
Candidate commit: <full SHA>
Reviewed candidate: <same full SHA>
Review verdict: PASS
Verification result: PASS
Integration commit: <same full SHA>
```

Before dispatch, an `In Progress` or `Rework` task has a non-empty
implementation plan and these implementation notes:

```text
Attempt: <positive integer>
Worker branch: <safe Git branch name>
Verification commands: <non-empty command set>
```

The manager reviews a candidate while the campaign branch remains at its exact
assigned base, then fast-forwards only that reviewed candidate. If the campaign
branch moved, the candidate is stale and a new attempt is required. The
campaign task records the final reviewed implementation
commit, current-specification review, repository verification and zero residual
tasks; the following state-only commit may change only that campaign task.
These fields are
mechanical evidence, not reviewer identity authentication or certification.

If the manager crashes after the exact fast-forward and before the `Done`
checkpoint, the task still says `In Progress` while campaign `HEAD` is the
candidate. Recovery derives the assigned base as the last commit that changed
that task file, repeats base-to-candidate validation and independent review, and
only then records the `Done` evidence.

Only the main manager changes this ledger during a campaign. Workers and
reviewers return results; they do not edit task status. Git commits are the
durable checkpoints and recovery log. There are no custom run records,
snapshots, scopes, readiness records or a second task database.
