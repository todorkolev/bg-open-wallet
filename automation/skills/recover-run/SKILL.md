---
name: recover-run
description: Reconstruct an interrupted BGOW implementation campaign from its pushed Markdown and Git checkpoints; use after manager, worker, container, or host interruption, without relying on prior chat/session memory.
---

# Recover Run

## R0 activation lock

R0 has no valid active run to recover. For an exact proposed `PLANNED` run,
`automation/bin/swarm preflight BGOW-RUN-NNN` may replay the structural state,
snapshot Git provenance, generic BOOTSTRAP/RELEASE scope, task coverage,
readiness records, environment/runtime digests and immutable tuple. A
successful result is read-only and always says `activation_authorized: false`;
stop there. A successful `check-activation` report also remains read-only. If
the tuple contains an active state, preflight must fail and this skill must not
try to legitimize or repair that state.

The workflow below is the post-activation recovery policy target. It remains
non-executable until the reviewed activation/recovery gate replaces the R0
lock and updates this skill.

## Workflow

1. Read `automation/spec/environment-and-recovery.md`, `lifecycle.md` and the
   canonical manager role.
2. Start from the exact recovery tuple `(remote, run_id, campaign_branch)`.
   Fetch and check out that branch; do not discover a run from chat history.
3. Prove that the exact reviewed pre-activation checkpoint passed
   `automation/bin/swarm preflight <run_id>`, then run the activation
   implementation's state/Git reconciliation gate. `swarm validate` alone is
   not proof of snapshot provenance or deterministic scope replay.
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
