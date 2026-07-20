---
name: manage-campaign
description: Coordinate or advance an explicitly activated BGOW implementation campaign from canonical Markdown and Git state; use for manager reconciliation, dispatch, review, integration, rework, blocking, recovery, and terminal-state decisions, never to invent or activate scope.
---

# Manage Campaign

Use this skill only in the main Codex or Claude session acting as the single
authorized manager.

## Before any action

1. Read `automation/spec/lifecycle.md`, `task-run-model.md`,
   `roles-and-authority.md` and `automation/roles/manager.md`.
2. Run `automation/bin/swarm validate`.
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
   integration SHA/evidence and then set `DONE`.
7. On `REWORK`, preserve history and open a bounded next attempt. On a
   non-repairable or out-of-scope finding, record `BLOCKED` precisely.
8. When the graph is exhausted, invoke `$verify-completion` on the exact final
   commit. Record only `COMPLETE`, `BLOCKED` or `ABORTED`.

Never alter frozen scope, decide an unresolved human gate, accept a stale
attempt, let a worker/reviewer edit backlog state or report partial work as
complete.
