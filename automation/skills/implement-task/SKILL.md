---
name: implement-task
description: Implement exactly one manager-assigned BGOW Backlog.md task at an exact Git base in an isolated worktree and return one candidate commit.
---

# Implement one task

1. Read `automation/roles/worker.md` and the exact committed Backlog.md task,
   base SHA, branch and allowed paths supplied by the manager.
   Refuse the task if it is labelled `controlled-change`; the main manager owns
   that narrow execution mode.
2. Read the task's current `docs/` and `baseline/` references at that base. If
   they are missing, contradictory or stale relative to the campaign branch,
   return `BLOCKED`/`STALE_TASK`; do not reinterpret them.
3. Inspect affected code and tests. Implement the smallest complete result
   within `modified_files`, including required positive, negative and failure
   behavior.
4. Run every applicable task verification command. Never weaken an oracle to
   obtain a pass.
5. Inspect the diff for out-of-scope files, secrets, PII, temporary bypasses and
   unpinned dependencies. Create one Conventional Commit candidate.
6. Return task ID, attempt, base/candidate SHAs, changed paths, command results,
   evidence and blockers. Return `READY_FOR_REVIEW`, never `PASS`, `DONE` or
   `COMPLETE`.

Never edit the campaign branch, `backlog/`, `docs/`, `baseline/`, `automation/`,
`.gitmodules`, anything below `upstream/`, or generated agent adapters.
