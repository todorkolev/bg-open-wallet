---
name: manage-campaign
description: Coordinate or advance an explicitly activated BGOW implementation campaign from canonical Markdown and Git state; use for manager reconciliation, dispatch, review, integration, rework, blocking, recovery, and terminal-state decisions, never to invent or activate scope.
---

# Manage Campaign

Use this skill only in the main Codex or Claude session acting as the single
authorized manager.

## R0 activation lock

The current R0 package cannot enter this skill's active manager loop. Given an
exact proposed `PLANNED` run ID, an operator may run:

```bash
automation/bin/swarm preflight BGOW-RUN-NNN
```

`PREFLIGHT_OK` proves only that structural state, exact snapshot and generic
BOOTSTRAP/RELEASE scope replay, task coverage, manifest-pinned readiness
records, environment/runtime digests and the immutable run tuple agree. It
always reports `activation_authorized: false`. Stop after that result: even a
separate successful read-only `check-activation` report does not permit editing
the run to `VALIDATED`/`ACTIVATED`, making tasks `READY` or dispatching a worker.
An active state rejected by preflight is invalid while the R0 lock remains.

The procedure below is retained as the post-activation policy target. It is
not executable until a reviewed activation implementation explicitly replaces
the R0 lock and updates this skill's entry gate.

## Before any action

1. Read `automation/spec/lifecycle.md`, `task-run-model.md`,
   `roles-and-authority.md` and `automation/roles/manager.md`.
2. Verify the approved pre-activation checkpoint with the exact-run composite
   preflight, then run the activation implementation's state/Git reconciliation
   gate. A package-wide structural check alone is insufficient.
3. Locate exactly one run with state `ACTIVATED`, `RUNNING` or
   `FINAL_VERIFYING`. If none exists, stop; this skill does not activate one.
4. Fetch/check out the manifest's campaign branch and reconcile Markdown with
   actual Git commits/refs/evidence.

## Manager loop

1. Recover or classify existing `RUNNING`/`VERIFYING` attempts before new
   dispatch.
2. Select `READY` tasks whose dependencies are `DONE` and whose owned paths do
   not overlap concurrently active tasks.
3. Create the next monotonic attempt and manager-owned branch/worktree.
4. Commit and push `RUNNING` before dispatching `$implement-task`.
5. Validate the returned candidate belongs to the current attempt, then commit
   and push `VERIFYING` before invoking `$review-task`.
6. On `PASS`, run required gates, integrate the candidate, record the resulting
   integration SHA/evidence and one exact green record for every immutable
   `applicable_dod_ids` entry, then set `DONE` only after those bindings replay.
7. On `REWORK`, preserve history and open a bounded next attempt. On a
   non-repairable or out-of-scope finding, record `BLOCKED` precisely.
8. When the graph is exhausted, invoke `$verify-completion` on the exact final
   commit. Record only `COMPLETE`, `BLOCKED` or `ABORTED`.

Never alter frozen scope, decide an unresolved human gate, accept a stale
attempt, let a worker/reviewer edit backlog state or report partial work as
complete.
