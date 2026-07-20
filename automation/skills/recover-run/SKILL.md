---
name: recover-run
description: Reconstruct an interrupted BGOW implementation campaign from its pushed Markdown and Git checkpoints; use after manager, worker, container, or host interruption, without relying on prior chat/session memory.
---

# Recover Run

## Workflow

1. Read `automation/spec/environment-and-recovery.md`, `lifecycle.md` and the
   canonical manager role.
2. Start from the exact bootstrap tuple `(remote, run_id, campaign_branch)`.
   Fetch and check out that branch; do not discover a run from chat history.
3. Run `automation/bin/swarm validate` and verify the run tuple, immutable
   manifest digest and task bindings.
4. Reconcile each non-terminal task with actual branches, candidate/integration
   commits and durable evidence.
5. Continue a current, complete `VERIFYING` candidate. If a `RUNNING` attempt
   has no usable candidate, preserve its history and create the next monotonic
   attempt according to budget.
6. Reject every result from a stale run/task/attempt or wrong base. Never infer
   success from an existing worktree or process record alone.
7. Recompute `READY` tasks and resume the manager loop only after state and Git
   agree.

If pushed state/evidence is insufficient, record the exact blocker or redo the
bounded task. Do not fabricate lost state or weaken a recovery gate.
